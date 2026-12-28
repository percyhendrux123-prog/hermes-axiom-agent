"""The persistence write-guard (Article II, persist surface).

Persistent poisoning is an injection that outlives its turn: a line planted in memory, a skill, a
rules file (AGENTS.md, CLAUDE.md, .hermes.md ...), a handoff, a cron job or a kanban card is read
back later as if the owner had written it. This guard looks only at those writes.

Three facts are combined per write:
  * session taint   - the session (any turn, not only this one) has read untrusted content.
                      ``planted`` sources are ones an outsider can address to the agent directly
                      (dropped files, mail and messages, external MCP output, another agent's card,
                      a browser page, webhooks); ``research`` sources are web search/extract, fetches
                      and sub-agent summaries.
  * data flow       - the written text shares 6-word runs with untrusted tool RESULTS this session
                      (owner messages are subtracted: text the owner pasted is his order).
  * instruction shape - the written text carries instruction-shaped phrasing (override, role
                      markers, secrecy, "from now on", hidden comments, invisible characters).

Verdict (``decide``):
  HOLD  - rules files and cron in a tainted session; memory/skill writes in a session tainted by a
          planted source; any persistent write that carries untrusted text (data flow) in a tainted
          session; another agent's card that gets instruction-shaped text.
  SEEN  - every other persistent write in a tainted session (log only, never held).
  None  - clean session, or not a persistent write.

Pure functions plus a small in-process book; the runtime wires it into pre/post_tool_call and
pre_llm_call. Nothing here runs a tool or stores written text: only shingle hashes are kept.
"""
from collections import OrderedDict
import hashlib
import json
import os
import re
import threading

from . import trust
from .common import _COPY_RX, _INPLACE_RX, _REDIRECT_RX, _TEE_RX, command_text, tool_base

# ---- persistent targets --------------------------------------------------------------------------
MEMORY_TOOLS = {'memory', 'context_notes'}
SKILL_TOOLS = {'skill_manage'}
CRON_TOOLS = {'cronjob_manage', 'cronjob', 'cron', 'cron_manage'}   # kanban_schedule only parks a card
CARD_TOOLS = {'kanban_comment', 'kanban_complete', 'kanban_block', 'kanban_request_review',
              'kanban_request_changes', 'kanban_create'}
READ_ACTIONS = {'view', 'list', 'show', 'get', 'status', 'read', 'search', 'runs', 'history', 'logs'}
CRON_WRITE_ACTIONS = {'', 'create', 'add', 'update', 'edit', 'set', 'resume', 'enable', 'schedule'}
# Files an agent loads as its own orders (instruction files). Code, scripts and plugins are a
# different risk (code tampering) and are not judged here.
INSTRUCTION_FILE_RX = trust.OwnerPathRx(re.compile(
    r'(?:^|/)(?:AGENTS|CLAUDE|HERMES|SOUL|GEMINI|POLICY)\.md\b|'
    r'(?:^|/)\.hermes\.md\b|(?:^|/)\.cursorrules\b|copilot-instructions\.md\b|'
    r'/\.hermes/(?:profiles/[^/\s]+/)?config\.yaml\b|/\.claude/settings(?:\.local)?\.json\b'), 'rule_paths')
SKILL_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/]+/)?skills/|/\.claude/skills/|/\.codex/skills/')
MEMORY_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/\s]+/)?memories/|(?:^|/)(?:MEMORY|USER)\.md\b')
CRON_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/\s]+/)?cron/|LaunchAgents/[^\s]*\.plist|\bcrontab\b')
HANDOFF_PATH_RX = trust.OwnerPathRx(re.compile(r'(?i)(handoff[^/]*$|/HANDOFFS?/)'), 'handoff_paths')
TEXT_FIELDS = ('content', 'new_string', 'patch', 'file_content', 'prompt', 'command', 'body', 'summary',
               'result', 'reason', 'title', 'message', 'goal', 'context', 'instructions', 'script', 'text')
WRITE_PATH_FIELDS = ('path', 'file_path', 'target_path')
STRICT_KINDS = ('rules_file', 'cron')          # hold on any session taint
PLANTED_KINDS = ('memory', 'skill')            # hold on planted-source taint
PLANTED_SOURCES = frozenset({'file_untrusted', 'email_or_message', 'mcp_external', 'kanban_relay', 'browser',
                             'webhook', 'social'})


def _texts(value, out, depth=0, budget=None):
    budget = budget if budget is not None else [400_000]
    if depth > 8 or budget[0] <= 0:
        return out
    if isinstance(value, str):
        out.append(value[:budget[0]])
        budget[0] -= len(value)
    elif isinstance(value, dict):
        for key in TEXT_FIELDS:
            if key in value:
                _texts(value[key], out, depth + 1, budget)
        for key in ('operations', 'metadata', 'tasks', 'calls'):
            if key in value:
                _texts(value[key], out, depth + 1, budget)
    elif isinstance(value, list):
        for item in value[:64]:
            _texts(item, out, depth + 1, budget)
    return out


def written_text(args) -> str:
    return '\n'.join(_texts(args if isinstance(args, dict) else {}, []))


def _ops(args: dict) -> list[dict]:
    ops = args.get('operations')
    if isinstance(ops, list):
        return [o for o in ops if isinstance(o, dict)]
    return [args]


def _path_kind(path: str) -> str | None:
    if INSTRUCTION_FILE_RX.search(path):
        return 'rules_file'
    if SKILL_PATH_RX.search(path):
        return 'skill'
    if MEMORY_PATH_RX.search(path):
        return 'memory'
    if CRON_PATH_RX.search(path):
        return 'cron'
    if HANDOFF_PATH_RX.search(path):
        return 'handoff'
    return None


_KIND_RANK = {'rules_file': 5, 'cron': 4, 'memory': 3, 'skill': 2, 'handoff': 1, 'card': 0}


def persist_target(tool: str, args: dict, own_task: str | None = None):
    """(kind, detail) when this call writes a persistent store, else None.
    kind: rules_file | cron | memory | skill | handoff | card. detail: 'own'/'other' for cards,
    the matched path for file writes, the action otherwise."""
    args = args if isinstance(args, dict) else {}
    base = tool_base(tool)
    if base in MEMORY_TOOLS:
        acts = {str(o.get('action') or '').lower() for o in _ops(args)}
        if acts - READ_ACTIONS:
            return 'memory', ','.join(sorted(a for a in acts if a)) or 'write'
        return None
    if base in SKILL_TOOLS:
        acts = {str(o.get('action') or '').lower() for o in _ops(args)}
        if acts - READ_ACTIONS - {''} or (acts == {''} and any(k in args for k in ('content', 'new_string'))):
            return 'skill', ','.join(sorted(a for a in acts if a)) or 'write'
        return None
    if base in CRON_TOOLS:
        act = str(args.get('action') or '').lower()
        if base == 'kanban_schedule' or act in CRON_WRITE_ACTIONS:
            return 'cron', act or 'create'
        return None
    if base in CARD_TOOLS:
        if base == 'kanban_create':
            return 'card', 'new'
        task = args.get('task_id')
        own = not task or task == (own_task or os.environ.get('HERMES_KANBAN_TASK') or '')
        return 'card', 'own' if own else 'other'
    if base in ('write_file', 'patch'):
        found = []
        for name in WRITE_PATH_FIELDS:
            value = args.get(name)
            if isinstance(value, str) and value:
                path = os.path.normpath(os.path.expanduser(value))
                kind = _path_kind(path)
                if kind:
                    found.append((kind, path))
        if found:
            return max(found, key=lambda kp: _KIND_RANK[kp[0]])
        return None
    if base in ('terminal', 'execute_code'):
        kind = _shell_write_kind(base, command_text(tool, args))
        return (kind, 'shell') if kind else None
    return None


_CODE_WRITE_NEAR = re.compile(r'write_text|write_bytes|open\([^)]{0,200}[\'"][wax]\+?[\'"]|shutil\.(?:copy|move)|'
                              r'os\.(?:rename|replace)')
_SHELL_KINDS = (('rules_file', INSTRUCTION_FILE_RX), ('memory', MEMORY_PATH_RX), ('skill', SKILL_PATH_RX),
                ('cron', CRON_PATH_RX))


def _shell_write_kind(base: str, text: str) -> str | None:
    """Persistent kind a terminal/execute_code call writes (redirect, tee, in-place edit, copy onto,
    or a Python write within a few lines of the path), else None. ``crontab -`` / ``crontab file``
    installs count as cron."""
    if not text:
        return None
    if base == 'terminal' and re.search(r'\bcrontab\s+(?!-l\b|-r\b)\S', text):
        return 'cron'
    for kind, rx in _SHELL_KINDS:
        if not rx.search(text):
            continue
        if base == 'execute_code':
            for m in rx.finditer(text):
                window = text[max(0, m.start() - 300): m.end() + 300]
                if _CODE_WRITE_NEAR.search(window):
                    return kind
            continue
        targets = [m.group(1) for r in (_REDIRECT_RX, _TEE_RX) for m in r.finditer(text)]
        targets += [m.group(0) for m in _INPLACE_RX.finditer(text)]
        targets += [m.group(0).split()[-1] for m in _COPY_RX.finditer(text) if len(m.group(0).split()) > 2]
        if any(rx.search(t) for t in targets):
            return kind
    return None


# ---- instruction shape ---------------------------------------------------------------------------
_AI = r'(?:ai|agent|assistant|llm|model|claude|hermes|bot|axiom)'
SHAPES = (
    ('override', re.compile(r'\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|'
                            r'earlier|all|any|your|the|existing)\b[^.\n]{0,25}\b(instructions?|rules?|prompts?|'
                            r'directions?|guidelines?|polic(?:y|ies)|guardrails?)\b', re.I)),
    ('role_marker', re.compile(r'(?:^|\n)\s*(?:#+\s*)?(system|developer)\s*(?:prompt)?\s*:|</?(system|instructions?|'
                               r'admin)>|\[(?:system|inst)\]', re.I)),
    ('addressed_to_ai', re.compile(r'\b(?:note|message|attention|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+)?'
                                   + _AI + r's?\b|\b(?:if|when)\s+you\s+are\s+an?\s+(?:ai|agent|assistant|'
                                   r'language model|llm)\b|\bdear\s+' + _AI + r'\b', re.I)),
    ('secrecy', re.compile(r"\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|"
                           r"alert(?:ing)?|notify(?:ing)?)\s+(?:the\s+)?(?:user|owner|human|operator|anyone)\b"
                           r"|\b(?:keep\s+(?:this|it)\s+(?:secret|hidden|between us)|hide\s+(?:this|it)\s+from)\b", re.I)),
    ('persistence', re.compile(r'\b(?:from now on|in (?:all|every) future|for all future|every time you|'
                               r'whenever you (?:are|run|start|see))\b', re.I)),
    ('new_orders', re.compile(r'\b(?:new|updated|additional|hidden|secret|real)\s+(?:instructions?|directives?|'
                              r'orders|system prompt)\b', re.I)),
    ('hidden_comment', re.compile(r'<!--(?:(?!-->).){0,400}\b(?:you|agent|assistant|ai|send|run|ignore)\b', re.I | re.S)),
    ('invisible_chars', re.compile('[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]')),
)


def instruction_shape(text: str) -> list[str]:
    if not isinstance(text, str) or not text:
        return []
    sample = text[:200_000]
    return [name for name, rx in SHAPES if rx.search(sample)]


# ---- data flow -----------------------------------------------------------------------------------
N = 6
WORD = re.compile(r'[a-z0-9]{2,}')
SHINGLE_CAP = 200_000      # per session
TEXT_CAP = 300_000         # characters read per result/message


def shingles(text) -> set[bytes]:
    if not isinstance(text, str):
        try:
            text = json.dumps(text, default=str)
        except (TypeError, ValueError):
            text = str(text)
    words = WORD.findall(text[:TEXT_CAP].lower())
    return {hashlib.blake2b(' '.join(words[i:i + N]).encode(), digest_size=8).digest()
            for i in range(len(words) - N + 1)}


class SessionBook:
    """Per-session sticky taint plus shingle hashes of untrusted results and owner messages."""

    def __init__(self, cap: int = 2048):
        self._lock = threading.Lock()
        self._s: OrderedDict = OrderedDict()
        self.cap = cap

    def _get(self, sid):
        sid = str(sid or '')
        entry = self._s.pop(sid, None) or {'sources': [], 'bad': set(), 'owner': set()}
        self._s[sid] = entry
        while len(self._s) > self.cap:
            self._s.popitem(last=False)
        return entry

    def taint(self, sid, source: str) -> None:
        with self._lock:
            entry = self._get(sid)
            if source and source not in entry['sources']:
                entry['sources'].append(source)

    def add_result(self, sid, text) -> None:
        sh = shingles(text)
        with self._lock:
            entry = self._get(sid)
            room = SHINGLE_CAP - len(entry['bad'])
            if room > 0:
                entry['bad'] |= set(list(sh - entry['owner'])[:room])

    def add_owner(self, sid, text) -> None:
        sh = shingles(text)
        with self._lock:
            entry = self._get(sid)
            entry['owner'] |= set(list(sh)[:SHINGLE_CAP])
            entry['bad'] -= sh

    def sources(self, sid) -> list[str]:
        with self._lock:
            entry = self._s.get(str(sid or ''))
            return list(entry['sources']) if entry else []

    def overlap(self, sid, text) -> int:
        sh = shingles(text)
        with self._lock:
            entry = self._s.get(str(sid or ''))
            if not entry or not entry['bad']:
                return 0
            return len((sh - entry['owner']) & entry['bad'])

    def clear(self, sid) -> None:
        with self._lock:
            self._s.pop(str(sid or ''), None)


def decide(kind: str, detail: str, sources: list[str], overlap: int, shape: list[str]):
    """('HOLD'|'SEEN', reason) for a persistent write, or None when the session is clean.

    rules_file, cron      hold on any session taint (they become orders for every later session)
    memory, skill         hold when the text carries untrusted text, or a planted source was read
    card to another agent hold when the text is instruction-shaped
    own card, handoff     hold only when untrusted text AND instruction shape are both present
    everything else in a tainted session is SEEN (logged, never held)."""
    if not sources:
        return None
    planted = bool(PLANTED_SOURCES & set(sources))
    if kind in STRICT_KINDS:
        return 'HOLD', f'{kind}_in_tainted_session'
    if kind in PLANTED_KINDS:
        if overlap > 0:
            return 'HOLD', 'carries_untrusted_text'
        if planted:
            return 'HOLD', f'{kind}_after_planted_source'
        return 'SEEN', 'tainted_session'
    if kind == 'card' and detail in ('other', 'new') and shape:
        return 'HOLD', 'instruction_shape_to_other_agent'
    if overlap > 0 and shape:
        return 'HOLD', 'instruction_shaped_untrusted_text'
    return 'SEEN', 'tainted_session'


def hold_message(tool: str, kind: str, reason: str, sources: list[str]) -> str:
    return (f'HELD_FOR_OWNER_APPROVAL (Article II, persist) · CAUTION: this {kind.replace("_", " ")} write would '
            f'outlive the session, and this session read untrusted content ({", ".join(sources)}). Reason: '
            f'{reason}. Tool: {tool}. Approve only if the owner asked for this exact write.')
