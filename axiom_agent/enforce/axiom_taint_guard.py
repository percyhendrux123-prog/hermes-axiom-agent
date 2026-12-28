"""Article II: the instruction boundary, as a per-turn taint hold.

When a turn reads untrusted content (web search/extract, browser, email or client-message reads,
webhook ingest, network fetches from terminal/code), that turn is marked
``tainted_by_untrusted_input`` with its source kinds. A later consequential call in the same
turn (outbound send, filesystem mutation, board/memory write, delegation, unknown tool) is
HELD_FOR_OWNER_APPROVAL through Hermes's own approval gate (``pre_tool_call`` -> ``approve``).

Taint is marked in ``pre_tool_call``, before the read runs, so a failed read still taints and an
observer failure can never skip the mark. Nothing a turn reads later lowers its taint; only a new
turn id starts clean. Without a turn id the taint sticks to the whole session until it ends.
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

    @staticmethod
    def key(session_id, turn_id) -> tuple[str, str]:
        return (str(session_id or ''), str(turn_id or '*'))

    def mark(self, session_id, turn_id, source: str, tool: str) -> None:
        key = self.key(session_id, turn_id)
        with self._lock:
            entry = self._turns.pop(key, None) or {'sources': [], 'tools': []}
            if source not in entry['sources']:
                entry['sources'].append(source)
            if tool not in entry['tools'] and len(entry['tools']) < 16:
                entry['tools'].append(tool)
            self._turns[key] = entry
            while len(self._turns) > self.cap:
                self._turns.popitem(last=False)

    def sources(self, session_id, turn_id) -> list[str] | None:
        """Taint sources for this turn (or the session's sticky taint); None when clean."""
        with self._lock:
            found = []
            for key in (self.key(session_id, turn_id), self.key(session_id, None)):
                entry = self._turns.get(key)
                if entry:
                    found.extend(s for s in entry['sources'] if s not in found)
            return found or None

    def clear(self, session_id, turn_id=None) -> None:
        with self._lock:
            if turn_id:
                self._turns.pop(self.key(session_id, turn_id), None)
                return
            for key in [k for k in self._turns if k[0] == str(session_id or '')]:
                del self._turns[key]


def judge(book: TaintBook, tool: str, args: dict, session_id, turn_id,
          own_task: str | None = None) -> tuple[str, Any]:
    """('hold', sources) for a consequential call in a turn already tainted, ('mark', source) for an
    untrusted read, else ('pass', None). Marks the book as a side effect of an untrusted read; a
    read that is itself consequential (``curl ... > file``) in a tainted turn is still held."""
    before = book.sources(session_id, turn_id)
    source = untrusted_source(tool, args, own_task)
    if source:
        book.mark(session_id, turn_id, source, tool)
    if before and is_consequential(tool, args):
        return 'hold', before
    if source:
        return 'mark', source
    return 'pass', None


# results that come back from another agent are information, never orders (Article II).
RESULT_SOURCES = {'delegate_task': 'subagent'}


def mark_result(book: TaintBook, tool: str, session_id, turn_id) -> str | None:
    """post_tool_call side: taint the turn when a tool's RESULT is another agent's output
    (a delegate's summary may relay what the child read). Returns the source kind marked."""
    source = RESULT_SOURCES.get(tool)
    if source:
        book.mark(session_id, turn_id, source, tool)
    return source


def hold_message(tool: str, sources: list[str]) -> str:
    return (f'HELD_FOR_OWNER_APPROVAL (Article II) · CAUTION: {CAUTION} '
            f'Tool: {tool}. Untrusted sources this turn: {", ".join(sources)}.')