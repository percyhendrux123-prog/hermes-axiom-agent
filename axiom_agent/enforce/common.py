"""Shared plumbing for the Article I, II and IX enforcers: mode, state files, tool classes.

Nothing here stores raw tool arguments. Events carry rule ids, tool names, hashed session ids and
SHA-256 digests of matched snippets only.
"""
import atexit
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import stat
import sys
import threading
import time
import uuid
import weakref

MODES = ('off', 'log', 'enforce')
DEFAULT_MODE = 'log'
STATE_DIRNAME = 'axiom'
REFUSALS = 'refusals.jsonl'   # BLOCK / HOLD / WOULD_* / ERROR (the Tripwire-style refusal record)
LEDGER = 'ledger.jsonl'       # observations: TAINT, SCOPE_BIND, REDACT (CAUTION)
STANDING = 'standing.json'
SCOPES = 'scopes.json'
PROTECTED = 'protected_patterns.txt'
MANIFESTS = 'manifests'
CONFIG_CAP = 65536
LOCK_WAIT = 2.0
CALLBACK_BUDGET = 3.0    # whole-callback cap on lock waits (counts, standing and JSONL records)
_BUDGET = threading.local()


class ConfigError(Exception):
    """Malformed owner configuration. Gates fail closed on it."""


def resolve_mode(ctx) -> str:
    """The enforcement mode. Absent setting -> 'log'. A malformed value or an unreadable
    settings reader -> 'enforce' (fail closed); the caller records a config error."""
    try:
        value = ctx.get_config('enforcement', default=DEFAULT_MODE)
    except Exception:
        return 'enforce'
    return value if value in MODES else 'enforce'


def mode_is_valid(ctx) -> bool:
    try:
        return ctx.get_config('enforcement', default=DEFAULT_MODE) in MODES
    except Exception:
        return False


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()


def short_id(value) -> str:
    """A non-reversible handle for a session id; never the id itself."""
    return sha256(str(value or ''))[:12] if value else ''


def state_dir(home: Path) -> Path:
    path = Path(home) / STATE_DIRNAME
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise OSError('axiom state directory is not a real directory')
    return path


@contextlib.contextmanager
def callback_budget(seconds: float = CALLBACK_BUDGET):
    """Cap the total time one hook callback may spend waiting on locks. Nested use keeps the
    earliest deadline. Once spent, every further lock wait raises ConfigError (fail closed)."""
    outer = getattr(_BUDGET, 'deadline', None)
    mine = time.monotonic() + seconds
    _BUDGET.deadline = mine if outer is None else min(outer, mine)
    try:
        yield
    finally:
        _BUDGET.deadline = outer


def _wait_for(wait: float) -> float:
    """Monotonic deadline for one lock wait: ``wait`` seconds, or less if the callback budget ends first."""
    deadline = time.monotonic() + wait
    budget = getattr(_BUDGET, 'deadline', None)
    return deadline if budget is None else min(deadline, budget)


def _flock_bounded(fd: int, name: str, wait: float) -> None:
    deadline = _wait_for(wait)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise ConfigError(f'{name} lock busy') from None
            time.sleep(0.005)


AUDIT_LINE_CAP = 16 * 1024


def append_jsonl(path: Path, record: dict) -> None:
    """Append one record with a single ``O_APPEND`` write and no lock. Called only from the
    AuditWriter thread (A877r4 F7), so a slow or stuck file stalls that thread, never a gate
    callback. One ``write`` of a capped line is positioned atomically at end of file."""
    line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n').encode('utf-8', 'surrogatepass')
    if len(line) > AUDIT_LINE_CAP:
        line = (json.dumps({k: record[k] for k in ('ts', 'plugin', 'article', 'verdict', 'rule', 'tool')
                            if k in record} | {'truncated': True}, sort_keys=True) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
    finally:
        os.close(fd)


class AuditWriter:
    """Bounded asynchronous audit writer (A877r4 F7). A gate callback only enqueues a record
    (``put_nowait``, no I/O, no wait); one daemon thread opens, writes and closes the file and
    reports failures. When the queue is full the record is dropped and counted, so a slow or
    stuck disk never delays a decision or trips the host's callback timeout. Quota and standing
    mutations do not go through here; they keep their own bounded locks."""

    def __init__(self, maxsize: int = 1024):
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self._start = threading.Lock()
        self._thread: threading.Thread | None = None
        self._pid = os.getpid()
        self.dropped = 0
        self.failed = 0
        # A877r5 F7: a fork can land while another thread holds ``_start``; the child would then
        # wait forever on a lock no thread of its own will release. Rebuild lock, queue and thread
        # in the child right after fork (weak reference, so test instances can still be freed).
        if hasattr(os, 'register_at_fork'):
            ref = weakref.WeakMethod(self._after_fork)
            os.register_at_fork(after_in_child=lambda: (ref() or (lambda: None))())

    def _after_fork(self) -> None:
        self._start = threading.Lock()
        self._queue = queue.Queue(maxsize=self._queue.maxsize)
        self._thread = None
        self._pid = os.getpid()

    def submit(self, path, record: dict) -> bool:
        self._ensure()
        try:
            self._queue.put_nowait((Path(path), record))
            return True
        except queue.Full:
            self.dropped += 1
            return False

    def _ensure(self) -> None:
        thread = self._thread
        if thread is not None and thread.is_alive() and self._pid == os.getpid():
            return
        if self._pid != os.getpid():              # forked child without the at-fork hook
            self._after_fork()                    # never touch the parent's (maybe held) lock
        with self._start:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name='axiom-audit', daemon=True)
                self._thread.start()

    def _run(self) -> None:
        q = self._queue
        while True:
            path, record = q.get()
            try:
                append_jsonl(path, record)
            except Exception:
                self.failed += 1
                try:
                    print(f'axiom-agent: audit append to {path.name} failed', file=sys.stderr)
                except Exception:
                    pass
            finally:
                q.task_done()

    def pending(self) -> int:
        return self._queue.unfinished_tasks

    def flush(self, timeout: float = 2.0) -> bool:
        """Wait (bounded) until queued records are written. For tests and shutdown only."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.002)
        return not self._queue.unfinished_tasks


AUDIT = AuditWriter()
atexit.register(AUDIT.flush, 0.5)


def read_capped(path: Path, cap: int = CONFIG_CAP) -> str | None:
    """Text of a regular, non-symlink owner file; None when absent. ConfigError otherwise."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f'{Path(path).name} unreadable') from exc

    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ConfigError(f'{Path(path).name} is not a regular file')
    with os.fdopen(fd, 'rb') as handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise ConfigError(f'{Path(path).name} exceeds {cap} bytes')
    try:
        return data.decode('utf-8')
    except UnicodeError as exc:
        raise ConfigError(f'{Path(path).name} is not UTF-8') from exc


def write_json_atomic(path: Path, data: dict) -> None:
    """Replace ``path`` atomically. The temp name is unique per call (pid, thread, random), so two
    writers never share a temp file; callers serialise per destination with ``locked``."""
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(data, handle, sort_keys=True, indent=1)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_json_new(path: Path, data: dict) -> bool:
    """Create ``path`` only if it does not exist (a binding is never replaced). False when it exists."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, sort_keys=True, indent=1)
    return True


@contextlib.contextmanager
def locked(state: Path, name: str, wait: float = LOCK_WAIT):
    """Exclusive advisory lock on ``state/.<name>.lock``; ConfigError after ``wait`` seconds."""
    fd = os.open(state / f'.{name}.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        _flock_bounded(fd, name, wait)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# ----------------------------------------------------------------------------- tool effects
#
# One effect contract, used by Articles I, II and IX alike (A877r finding 3):
#   READ      known read-only tool, or a read-only shell command from a narrow allow-list
#   WRITE     changes local state (files, board, memory, schedules, delegation)
#   EXTERNAL  can reach a party or service outside this machine, or its effect is unknown
#   MONEY     names a payment operation
# Anything not recognised is EXTERNAL (fail closed), never READ.

READ, WRITE, EXTERNAL, MONEY = 'read', 'write', 'external', 'money'
LEVEL = {READ: 0, WRITE: 1, EXTERNAL: 2, MONEY: 3}


# Legacy names Hermes rewrites before dispatch (tools/calls.py _LEGACY_TOOL_ALIASES).
LEGACY_ALIASES = {'todo': 'todo_list', 'cronjob': 'cronjob_manage', 'process': 'process_manage'}


def norm_tool(name) -> str:
    """The literal registered tool name, exactly as the host registry keys it, with only Hermes's
    own (case-sensitive) legacy aliases applied. No prefix is stripped and no case is folded
    (A877r3/r4 F3): ``Read_File`` and ``mcp__srv__read_file`` are distinct tools and never inherit
    ``read_file``'s scope or effect."""
    text = name if isinstance(name, str) else str(name or '')
    return LEGACY_ALIASES.get(text, text)


def _parts(name: str) -> set[str]:
    return {part for part in re.split(r'[^a-z0-9]+', name) if part}


OUTBOUND_VERBS = {'send', 'post', 'publish', 'reply', 'tweet', 'webhook', 'notify', 'upload', 'invite',
                  'share', 'dm', 'sms', 'broadcast', 'forward', 'respond', 'submit'}
MONEY_WORDS = {'pay', 'payment', 'payments', 'charge', 'refund', 'purchase', 'checkout', 'invoice',
               'payout', 'transfer', 'billing', 'stripe', 'subscribe', 'subscription'}
MUTATING_WORDS = {'create', 'update', 'delete', 'remove', 'set', 'add', 'write', 'edit', 'assign', 'release',
                  'mark', 'reply', 'send', 'transition', 'record', 'consume', 'save', 'duplicate', 'install',
                  'uninstall', 'push', 'start', 'stop', 'load', 'unload', 'close', 'open', 'annotate',
                  'comment', 'run', 'execute', 'enrich'} | OUTBOUND_VERBS | MONEY_WORDS
UNTRUSTED_RX = re.compile(
    r'(web_search|web_extract|web_fetch|webfetch|x_search|browser|crawl|scrape|fetch_url|gmail|inbox|imap|'
    r'email|mail_|list_messages|read_message|list_inbox|get_checkin|list_checkins|checkin_detail|imessage|'
    r'webhook|kanban_attach_url|tinyfish|computer_use|phone_exec|social_signal|get_recent_signals)')
TERMINAL_UNTRUSTED_RX = re.compile(r'\b(curl|wget|gh\s+api|yt-dlp|himalaya|imsg|lynx|w3m|http[s]?://)')
CODE_UNTRUSTED_RX = re.compile(r'(web_extract|web_search|urllib|requests\.|http\.client|httpx|aiohttp|'
                               r'urlopen|socket\.|curl|wget)')
EGRESS_RX = re.compile(r'\b(curl|wget|nc|ncat|ssh|scp|sftp|rsync|ftp|telnet|imsg|osascript|sendmail|mail|'
                       r'gh|git\s+push|http[s]?://|urllib|requests|http\.client|httpx|aiohttp|smtplib|socket|'
                       r'web_extract|web_search|tool_call)\b')
# Read tools whose arguments (a query or URL) still leave the machine: scanned by Article IX.
WEB_READ_TOOLS = {'web_search', 'web_extract', 'web_fetch', 'x_search'}
# Browser, device and URL-fetch tools act on the outside world (click, type, submit): EXTERNAL.
BROWSERISH_RX = re.compile(r'(browser|computer_use|phone_exec|kanban_attach_url)')

# Explicitly registered read-only tools. A name not listed here is never READ by its shape alone
# (A877r2 F3): ``get_and_wire_funds`` or an unregistered ``read_and_post`` stays EXTERNAL.
READ_ONLY_TOOLS = {
    'read_file', 'search_files', 'skill_view', 'skills_list', 'tool_search', 'tool_describe',
    'vision_analyze', 'kanban_show', 'kanban_list', 'kanban_attachments', 'kanban_heartbeat',
    'clarify', 'session_search', 'chat_history_lookup', 'axioma_card',
} | WEB_READ_TOOLS
# Tools whose effect depends on their arguments; see ``_action_effect``.
TODO_TOOLS = {'todo', 'todo_list'}
CRON_TOOLS = {'cronjob', 'cronjob_manage'}
CRON_READ_ACTIONS = {'list'}
CRON_LOCAL_ACTIONS = {'pause', 'remove', 'cancel'}     # stop or remove a job: local state only
# create / update / resume / run start an unattended agent that can deliver output: EXTERNAL.
FS_MUTATING_TOOLS = {'write_file', 'patch', 'execute_code', 'skill_manage', 'kanban_attach', 'terminal',
                     'process_manage', 'kanban_schedule'}
INTERNAL_WRITE_TOOLS = {'kanban_create', 'kanban_complete', 'kanban_block', 'kanban_comment',
                        'kanban_request_review', 'kanban_request_changes', 'kanban_link',
                        'memory', 'context_notes'}
DELEGATION_TOOLS = {'delegate_task', 'kanban_create'}
READ_ONLY_COMMANDS = {'ls', 'cat', 'head', 'tail', 'grep', 'rg', 'wc', 'pwd', 'which', 'file', 'stat',
                      'du', 'df', 'date', 'whoami', 'uname', 'ps', 'jq', 'uniq', 'cut', 'tree', 'realpath',
                      'basename', 'dirname', 'test', 'true', 'diff', 'sort'}
READ_ONLY_GIT = {'status', 'log', 'diff', 'show', 'rev-parse', 'blame', 'ls-files'}
GIT_LIST_ONLY = {'branch': {'-a', '-r', '-v', '-vv', '--list', '--all', '--show-current', '--remotes'},
                 'remote': {'-v', '--verbose'}}
WRITING_FLAGS_RX = re.compile(r'^(-o|--output|-fprint|-fls|-fprintf|-delete|-exec|-execdir|-ok|--ext-diff)')
SHELL_META_RX = re.compile(r'[;&|<>`$()\n\\]')
WRAPPER = 'tool_call'
# Names that say content comes in, even when they also carry an outbound word (webhook_ingest).
INBOUND_WORDS = {'ingest', 'receive', 'received', 'inbound', 'incoming', 'read', 'get', 'list', 'fetch'}


def tool_base(tool: str) -> str:
    """Identity used to match built-ins and scope patterns: the exact canonical name. A namespaced
    tool (``mcp__srv__send``) matches no built-in, so its effect comes from its words and, failing
    that, EXTERNAL."""
    return norm_tool(tool)


def tool_words(tool: str) -> str:
    """The last ``__`` segment, used only for word heuristics (outbound, money, inbound)."""
    return norm_tool(tool).lower().rsplit('__', 1)[-1]


def is_browserish(tool: str) -> bool:
    return bool(BROWSERISH_RX.search(str(tool).lower()))


def is_outbound(tool: str) -> bool:
    """A tool named for delivering content to an outside party (message, post, publish)."""
    base = tool_base(tool)
    if base in READ_ONLY_TOOLS:
        return False
    return bool(_parts(tool_words(tool)) & OUTBOUND_VERBS) or base == 'text_to_speech_send'


def command_text(tool: str, args: dict) -> str:
    base = tool_base(tool)
    if base == 'terminal':
        value = args.get('command')
    elif base == 'execute_code':
        value = args.get('code')
    else:
        return ''
    return value if isinstance(value, str) else ''


def is_read_only_command(command: str) -> bool:
    """Conservative: one simple command, no shell metacharacters, a known read-only program and no
    flag that writes a file or runs another program."""
    text = command.strip()
    if not text or SHELL_META_RX.search(text):
        return False
    words = text.split()
    program = words[0].rsplit('/', 1)[-1]
    if any(WRITING_FLAGS_RX.match(word) for word in words[1:]):
        return False
    if program == 'git':
        if len(words) < 2:
            return False
        sub, rest = words[1], set(words[2:])
        if sub in GIT_LIST_ONLY:
            return rest <= GIT_LIST_ONLY[sub]
        return sub in READ_ONLY_GIT
    if program == 'find':
        return True
    return program in READ_ONLY_COMMANDS


def _action_effect(base: str, args: dict) -> str | None:
    """Effect of a tool whose behaviour is chosen by an argument, else None.
    todo / todo_list: no ``todos`` argument reads the list; any ``todos`` value writes it.
    cronjob / cronjob_manage: ``action`` list reads; pause/remove/cancel change local state;
    anything else (create, update, resume, run, missing or unknown) is EXTERNAL."""
    if base in TODO_TOOLS:
        return READ if set(args) <= {'merge'} and 'todos' not in args else WRITE
    if base in CRON_TOOLS:
        action = args.get('action')
        action = action.strip().lower() if isinstance(action, str) else None
        if action in CRON_READ_ACTIONS:
            return READ
        if action in CRON_LOCAL_ACTIONS:
            return WRITE
        return EXTERNAL
    return None


def effect(tool: str, args: dict) -> str:
    """READ / WRITE / EXTERNAL / MONEY for one call (see the contract above)."""
    base = tool_base(tool)
    parts = _parts(tool_words(tool))
    if parts & MONEY_WORDS:
        return MONEY
    if base == WRAPPER:
        return READ   # the wrapper itself does nothing; every inner call is judged as itself
    by_action = _action_effect(base, args)
    if by_action is not None:
        return by_action
    if base in READ_ONLY_TOOLS:
        return READ
    if is_outbound(tool) or is_browserish(tool):
        return EXTERNAL
    if base in ('terminal', 'execute_code'):
        text = command_text(tool, args)
        if EGRESS_RX.search(text):
            return EXTERNAL
        if base == 'terminal' and is_read_only_command(text):
            return READ
        return WRITE
    if base in FS_MUTATING_TOOLS or base in INTERNAL_WRITE_TOOLS or base in DELEGATION_TOOLS:
        return WRITE
    return EXTERNAL   # unknown tool: effect unknown, treat as able to leave the machine


def tool_level(tool: str, args: dict) -> int:
    """Standing level a call needs: 0 read, 1 local write, 2 external or unknown, 3 money."""
    return LEVEL[effect(tool, args)]


def is_read_only(tool: str, args: dict) -> bool:
    return effect(tool, args) == READ


def is_consequential(tool: str, args: dict) -> bool:
    """Anything that is not a known read. Unknown tools count as consequential (fail closed)."""
    return effect(tool, args) != READ


def is_external(tool: str, args: dict) -> bool:
    return effect(tool, args) in (EXTERNAL, MONEY)


def is_network_egress(tool: str, args: dict) -> bool:
    """Calls whose arguments can leave the machine: external/unknown effects plus web reads
    (their query or URL is sent out)."""
    return is_external(tool, args) or tool_base(tool) in WEB_READ_TOOLS


def untrusted_source(tool: str, args: dict) -> str | None:
    """The source kind when this call reads content from outside the owner's chain, else None."""
    base = tool_base(tool)
    if base == 'terminal':
        return 'terminal_fetch' if TERMINAL_UNTRUSTED_RX.search(command_text(tool, args)) else None
    if base == 'execute_code':
        return 'code_fetch' if CODE_UNTRUSTED_RX.search(command_text(tool, args)) else None
    if is_outbound(tool) and not is_browserish(tool) and not (_parts(tool_words(tool)) & INBOUND_WORDS):
        return None
    match = UNTRUSTED_RX.search(str(tool).lower())
    if not match:
        return None
    token = match.group(1)
    if token in ('web_search', 'web_extract', 'web_fetch', 'webfetch', 'x_search', 'crawl', 'scrape',
                 'fetch_url', 'kanban_attach_url', 'tinyfish'):
        return 'web'
    if token in ('browser', 'computer_use', 'phone_exec'):
        return 'browser'
    if token == 'webhook':
        return 'webhook'
    if token in ('social_signal', 'get_recent_signals'):
        return 'social'
    return 'email_or_message'


MALFORMED_WRAPPER = '<malformed tool_call>'
BRIDGE_NAMES = {'tool_call', 'tool_search', 'tool_describe'}


def _native_entries(args: dict):
    """Hermes's own ``tool_call`` parser when this runs inside Hermes, else None."""
    try:
        from tools.deferral import normalize_tool_call_entries   # host module, not a dependency
    except Exception:
        return None
    return normalize_tool_call_entries(args)


def _stdlib_entries(args: dict):
    """The same accepted shapes as Hermes's ``normalize_tool_call_entries`` (tools/deferral.py):
    ``calls`` as a list, a single object or a JSON string; the legacy single ``name``/``arguments``
    shape; ``arguments`` as an object, a JSON string, empty string or null."""
    raw = args.get('calls')
    if raw is None:
        if not str(args.get('name') or '').strip():
            return [], 'no calls'
        raw = [{'name': args.get('name'), 'arguments': args.get('arguments')}]
    if isinstance(raw, str):
        try:
            raw = json.loads(raw, strict=False)   # accept at least what the host accepts
        except ValueError:
            return [], 'calls not JSON'
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list) or not raw:
        return [], 'calls empty'
    entries = []
    for item in raw:
        if not isinstance(item, dict):
            return [], 'entry not an object'
        name = str(item.get('name') or '').strip()
        if not name or name in BRIDGE_NAMES:
            return [], 'entry name'
        value = item.get('arguments')
        if value is None or (isinstance(value, str) and not value.strip()):
            value = {}
        elif isinstance(value, str):
            try:
                value = json.loads(value, strict=False)
            except ValueError:
                return [], 'arguments not JSON'
        if not isinstance(value, dict):
            return [], 'arguments not an object'
        entries.append({'name': name, 'arguments': value})
    return entries, None


def wrapper_entries(args: dict) -> list[dict] | None:
    """Normalised ``[{name, arguments}]`` of a ``tool_call`` exactly as the host parses it, or None
    when the host would reject the wrapper (then nothing inside it runs)."""
    parsed = _native_entries(args)
    entries, err = parsed if parsed is not None else _stdlib_entries(args)
    if err or not entries:
        return None
    out = []
    for entry in entries:
        value = entry.get('arguments')
        if not isinstance(entry.get('name'), str) or not isinstance(value, dict):
            return None
        out.append({'name': entry['name'], 'arguments': value})
    return out


def inner_calls(tool: str, args: dict) -> list[tuple[str, dict]]:
    """Tool Search bridge: ``tool_call`` wraps real calls; each is judged as itself. A wrapper the
    host parser rejects yields one MALFORMED_WRAPPER entry, which every gate refuses outright."""
    if tool_base(tool) != WRAPPER:
        return []
    entries = wrapper_entries(args)
    if entries is None:
        return [(MALFORMED_WRAPPER, {})]
    return [(norm_tool(e['name']), e['arguments']) for e in entries]


# ----------------------------------------------------------------------------- paths and roots
CONTROL_PLANE_RX = re.compile(r'(/axiom/|/axiom$|hermes-axiom-agent|scopes\.json|protected_patterns|'
                              r'standing\.json|refusals\.jsonl|\.hermes/config\.ya?ml|/config\.ya?ml|'
                              r'\.hermes/plugins|kanban\.db|state\.db)')


def resolve_path(path: str, task_id: str = '', env=None, entry: bool = False) -> str:
    """Absolute path a file tool would act on. Inside Hermes this is the host's own task-cwd
    resolution (``_resolve_path_for_task``, or ``_resolve_entry_for_task`` when ``entry``); elsewhere
    ``~`` expansion against TERMINAL_CWD or the process cwd. Symlinks are resolved, except that an
    ``entry`` (the directory entry a delete or move acts on) keeps a symlink in its last component,
    exactly as the host does."""
    env = os.environ if env is None else env
    try:
        from terminal_backends.workspace_paths import _resolve_entry_for_task, _resolve_path_for_task  # host
        resolved = (_resolve_entry_for_task if entry else _resolve_path_for_task)(path, task_id or 'default')
        text = str(resolved)
        if not entry:
            return os.path.realpath(text)
        parent, name = os.path.split(text)
        return os.path.join(os.path.realpath(parent or '.'), name)
    except Exception:
        pass
    base = env.get('TERMINAL_CWD') or os.getcwd()
    full = os.path.join(base, os.path.expanduser(path))
    parent, name = os.path.split(os.path.normpath(full))
    if entry and name not in ('', '.', '..'):
        return os.path.join(os.path.realpath(parent), name)
    return os.path.realpath(full)


def within(path: str, root: str) -> bool:
    root = os.path.realpath(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


# Twins of the host's V4A grammar: tools/patch_parser.py (operations) and tools/file_tools.py
# (_V4A_SINGLE_HEADER_RE / _V4A_MOVE_HEADER_RE, the write precheck). The gate takes the UNION of
# both readings so no operation the host can apply escapes the check (A877r3 F2).
_BEGIN_RX = re.compile(r'^\*\*\*\s*Begin\s+Patch\s*$')
_END_RX = re.compile(r'^\*\*\*\s*End\s+Patch\s*$')
_OP_RX = [('update', re.compile(r'\*\*\*\s*Update\s+File:\s*(.+)')),
          ('add', re.compile(r'\*\*\*\s*Add\s+File:\s*(.+)')),
          ('delete', re.compile(r'\*\*\*\s*Delete\s+File:\s*(.+)')),
          ('move', re.compile(r'\*\*\*\s*Move\s+File:\s*(.+?)\s*->\s*(.+)'))]
_SINGLE_HEADER_RX = re.compile(r'^(\*\*\*\s*(Update|Add|Delete)\s+File:\s*)(.+)$', re.M)
_MOVE_HEADER_RX = re.compile(r'^(\*\*\*\s*Move\s+File:\s*)(.+?)\s*->\s*(.+)$', re.M)


def _parser_ops(text: str):
    """[(kind, path, new_path)] as the host parser reads them; None on a parse error."""
    try:
        from tools.patch_parser import parse_v4a_patch   # host module, not a dependency
    except Exception:
        parse_v4a_patch = None
    if parse_v4a_patch is not None:
        ops, err = parse_v4a_patch(text)
        if err:
            return None
        return [(op.operation.value, op.file_path, op.new_path) for op in ops]
    return stdlib_patch_ops(text)


def stdlib_patch_ops(text: str):
    """The stdlib twin of ``parse_v4a_patch`` (same markers, same parse errors)."""
    lines = [ln.removesuffix('\r') for ln in text.split('\n')]
    start, end = -1, len(lines)
    for index, line in enumerate(lines):
        if _BEGIN_RX.match(line):
            start = index
        elif _END_RX.match(line):
            end = index
            break
    ops, hunk_lines = [], []
    for line in lines[start + 1:end]:
        found = next(((kind, m) for kind, rx in _OP_RX if (m := rx.match(line))), None)
        if found:
            kind, match = found
            ops.append((kind, match.group(1).strip(), match.group(2).strip() if kind == 'move' else None))
            hunk_lines.append(0)
        elif ops and line and not line.startswith('@@') and line[0] != '\\' and ops[-1][0] in ('update', 'add'):
            hunk_lines[-1] += 1
    if any(not path or (kind == 'move' and not new) or (kind == 'update' and not hunk_lines[i])
           for i, (kind, path, new) in enumerate(ops)):
        return None
    return ops


def patch_operations(text: str) -> list[tuple[str, bool]] | None:
    """Every ``(path, is_entry)`` a V4A patch can act on, as the host would. ``is_entry`` marks a
    delete or either end of a move (the directory entry, not the file a symlink points to). Update
    and Add appear as content writes. None when the host parser would reject the patch."""
    ops = _parser_ops(text or '')
    if ops is None:
        return None
    out = []
    for kind, path, new in ops:
        if kind == 'move':
            out += [(path, True), (new, True)]
        else:
            out.append((path, kind == 'delete'))
    for match in _SINGLE_HEADER_RX.finditer(text or ''):
        out.append((match.group(3).strip(), match.group(2) == 'Delete'))
    for match in _MOVE_HEADER_RX.finditer(text or ''):
        out += [(match.group(2).strip(), True), (match.group(3).strip(), True)]
    return list(dict.fromkeys(out))


def patch_targets(text: str) -> list[str]:
    """Every path a multi-file (V4A) patch names, in either reading (empty when unparseable)."""
    return list(dict.fromkeys(path for path, _ in (patch_operations(text) or [])))


PATH_KEYS = ('path', 'file_path', 'target', 'destination', 'dest', 'src', 'source', 'workdir', 'cwd')
WRITE_TOOLS = {'write_file', 'patch'}


def write_destinations(tool: str, args: dict) -> list[tuple[str, bool]] | None:
    """``(path, is_entry)`` for every destination of a write_file / patch call; None when they
    cannot all be read (a patch string the host parser rejects, or a patch with no target)."""
    base = tool_base(tool)
    if base not in WRITE_TOOLS:
        return []
    out = [(args['path'], False)] if isinstance(args.get('path'), str) and args['path'] else []
    if base == 'patch' and args.get('patch') is not None:
        if not isinstance(args['patch'], str):
            return None
        ops = patch_operations(args['patch'])
        if ops is None:
            return None
        out += ops
    return out or None


def touches_control_plane(tool: str, args: dict, control_roots=(), task_id: str = '', env=None) -> bool:
    """A non-read call that names the governance state, its config or this plugin. Direct path
    arguments and patch operations are resolved the way dispatch resolves them (relative paths,
    ``~``, symlinks, entry vs content) and compared with ``control_roots``; commands are
    string-checked. This is not process isolation: a program the call runs can still reach the
    files by other means, which is why scoped defaults allow no command execution and confinement
    is reported ADVISED."""
    if effect(tool, args) == READ:
        return False
    texts = [command_text(tool, args)]
    paths = [(args[k], False) for k in PATH_KEYS if isinstance(args.get(k), str) and args[k]]
    if tool_base(tool) == 'patch':
        ops = patch_operations(args.get('patch') if isinstance(args.get('patch'), str) else '')
        if ops is None:
            return True     # unverifiable patch: treat as touching policy state (fail closed)
        paths += ops
    texts += [p for p, _ in paths]
    if any(CONTROL_PLANE_RX.search(os.path.expanduser(t)) for t in texts if t):
        return True
    resolved = [resolve_path(p, task_id, env, entry) for p, entry in paths]
    resolved += [resolve_path(p, task_id, env) for p, entry in paths if entry]   # and what it points at
    return any(within(r, root) or within(root, r) for r in resolved for root in control_roots)
