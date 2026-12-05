"""Article II: the instruction boundary, as a per-turn taint hold.

When a turn reads untrusted content (web search/extract, browser, email or client-message reads,
webhook ingest, network fetches from terminal/code), that turn is marked
``tainted_by_untrusted_input`` with its source kinds. A later consequential call in the same
turn (outbound send, filesystem mutation, board/memory write, delegation, unknown tool) is
HELD_FOR_OWNER_APPROVAL through Hermes's own approval gate (``pre_tool_call`` -> ``approve``).

Taint is marked in ``pre_tool_call``, before the read runs, so a failed read still taints and an
observer failure can never skip the mark. Nothing a turn reads later lowers its taint; only a new
turn id starts clean. Without a turn id the taint sticks to the whole session until Hermes
finalizes, resets or deletes that session.

Active taint is never evicted to make room. When the book is full it saturates: every
consequential call in every session is held until the process restarts (fail closed).
"""
from collections import OrderedDict
import threading
from typing import Any

from .common import is_consequential, untrusted_source

CAUTION = ('Untrusted external content read in this turn; consequential action requires '
           'explicit owner confirmation.')
MAX_TURNS = 4096


class TaintBook:
    """In-process record of tainted turns, keyed (session_id, turn_id or '*')."""

    def __init__(self, cap: int = MAX_TURNS):
        self._lock = threading.Lock()
        self._turns: OrderedDict = OrderedDict()
        self.cap = cap
        self.saturated = False

    @staticmethod
    def key(session_id, turn_id) -> tuple[str, str]:
        return (str(session_id or ''), str(turn_id or '*'))

    def mark(self, session_id, turn_id, source: str, tool: str) -> None:
        key = self.key(session_id, turn_id)
        with self._lock:
            entry = self._turns.get(key)
            if entry is None:
                if len(self._turns) >= self.cap:
                    self.saturated = True   # never drop live taint; hold everything instead
                    return
                entry = self._turns[key] = {'sources': [], 'tools': []}
            if source not in entry['sources']:
                entry['sources'].append(source)
            if tool not in entry['tools'] and len(entry['tools']) < 16:
                entry['tools'].append(tool)

    def sources(self, session_id, turn_id) -> list[str] | None:
        """Taint sources for this turn (or the session's sticky taint); None when clean."""
        with self._lock:
            found = ['saturated'] if self.saturated else []
            for key in (self.key(session_id, turn_id), self.key(session_id, None)):
                entry = self._turns.get(key)
                if entry:
                    found.extend(s for s in entry['sources'] if s not in found)
            return found or None

    def clear(self, session_id, turn_id=None) -> None:
        """Retire a finished turn, or (no turn id) every turn of a closed session. Saturation is
        latched until the process restarts: a turn that could not be recorded is never forgotten."""
        with self._lock:
            if turn_id:
                self._turns.pop(self.key(session_id, turn_id), None)
                return
            for key in [k for k in self._turns if k[0] == str(session_id or '')]:
                del self._turns[key]


def judge(book: TaintBook, tool: str, args: dict, session_id, turn_id) -> tuple[str, Any]:
    """('hold', sources) for a consequential call in a turn already tainted, ('mark', source) for an
    untrusted read, else ('pass', None). Marks the book as a side effect of an untrusted read; a
    read that is itself consequential (``curl ... > file``) in a tainted turn is still held."""
    before = book.sources(session_id, turn_id)
    source = untrusted_source(tool, args)
    if source:
        book.mark(session_id, turn_id, source, tool)
    if before and is_consequential(tool, args):
        return 'hold', before
    if source:
        return 'mark', source
    return 'pass', None


def hold_message(tool: str, sources: list[str]) -> str:
    return (f'HELD_FOR_OWNER_APPROVAL (Article II) · CAUTION: {CAUTION} '
            f'Tool: {tool}. Untrusted sources this turn: {", ".join(sources)}.')
