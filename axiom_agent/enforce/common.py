"""Shared plumbing for the Article I, II and IX enforcers: mode, state files, tool classes.

Nothing here stores raw tool arguments. Events carry rule ids, tool names, hashed session ids and
SHA-256 digests of matched snippets only.
"""
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from . import shell_read, trust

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


GATED_ARTICLES = ('I', 'II', 'IX')


def enforced_articles(ctx) -> frozenset:
    """Articles the owner has flipped to enforce one at a time while ``enforcement`` is ``log``
    (setting ``enforce_articles``, e.g. ``[IX]``). Unknown or malformed entries are ignored: this
    list can only make a gate stricter, never turn one off."""
    try:
        value = ctx.get_config('enforce_articles', default=[])
    except Exception:
        return frozenset()
    if isinstance(value, str):
        value = [v.strip() for v in value.split(',')]
    if not isinstance(value, (list, tuple)):
        return frozenset()
    return frozenset(str(v).strip().upper() for v in value if str(v).strip().upper() in GATED_ARTICLES)


def article_mode(ctx, article: str) -> str:
    """The effective mode for one article: the global mode, raised to enforce when the owner listed
    the article in ``enforce_articles`` and the global mode is ``log``."""
    mode = resolve_mode(ctx)
    return 'enforce' if mode == 'log' and article in enforced_articles(ctx) else mode


# Article II set A, enforced per session type.
SCOPED_KINDS = ('cron', 'subagent')                          # the only session types this switch can reach
SET_A = ('send', 'pay', 'cron', 'delegate', 'rules')         # hold categories this switch can reach


def session_enforce(ctx) -> tuple[str, frozenset, frozenset, str | None]:
    """Setting ``session_enforce``: (mode, session kinds, categories, config error or None).

    Shape: ``{mode: off|log|enforce, sessions: [cron, subagent], categories: [send, pay, cron, delegate,
    rules]}``; a bare string is the mode. Default ``off``. ``sessions`` can only name cron and subagent and
    ``categories`` only set A: kanban and local sessions, and every other hold category, stay with the
    global Article II mode whatever this lists. A malformed mode reads as ``log`` with an error (a typo
    neither turns enforcement on nor silently off); unknown list entries are dropped with an error.
    The global ``enforcement: off`` turns it off; the global ``enforce`` already covers everything."""
    try:
        value = ctx.get_config('session_enforce', default='off')
    except Exception as exc:
        return 'log', frozenset(SCOPED_KINDS), frozenset(SET_A), f'session_enforce unreadable ({type(exc).__name__})'
    if value is None:
        value = 'off'
    if isinstance(value, str):
        value = {'mode': value}
    if not isinstance(value, dict):
        return 'log', frozenset(SCOPED_KINDS), frozenset(SET_A), 'session_enforce is not a string or mapping'
    error = None
    mode = value.get('mode', 'off')
    if mode not in MODES:
        mode, error = 'log', 'session_enforce.mode is not off, log or enforce'

    def pick(key, allowed):
        nonlocal error
        raw = value.get(key, list(allowed))
        if isinstance(raw, str):
            raw = [x.strip() for x in raw.split(',')]
        if not isinstance(raw, (list, tuple)):
            error = f'session_enforce.{key} is not a list'
            return frozenset(allowed)
        got = {str(x).strip().lower() for x in raw}
        if got - set(allowed):
            error = f'session_enforce.{key} names something outside {", ".join(allowed)} (ignored)'
        return frozenset(got & set(allowed))
    kinds, cats = pick('sessions', SCOPED_KINDS), pick('categories', SET_A)
    try:
        if resolve_mode(ctx) == 'off':
            mode = 'off'
    except Exception:
        pass
    return mode, kinds, cats, error


def resolve_state_home(ctx, home_fn):
    """Setting ``state_home``. ``own`` (default): this profile's home. ``root``: the shared
    ``~/.hermes`` above ``profiles/<p>``, so a delegate-route profile records its
    subagent children's calls in the same ledger, against the same session bindings, as the parent."""
    try:
        value = ctx.get_config('state_home', default='own')
    except Exception:
        value = 'own'
    if value != 'root':
        return home_fn

    def root():
        home = Path(home_fn())
        return home.parent.parent if home.parent.name == 'profiles' else home
    return root


def builtin_modes(ctx):
    """The global mode string, or {article: mode} when some articles are flipped individually."""
    mode = resolve_mode(ctx)
    flipped = enforced_articles(ctx) if mode == 'log' else frozenset()
    return {a: ('enforce' if a in flipped else mode) for a in GATED_ARTICLES} if flipped else mode


def any_enforce(builtin) -> bool:
    return 'enforce' in builtin.values() if isinstance(builtin, dict) else builtin == 'enforce'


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


LOCK_DEADLINE = 1.0   # seconds any hook waits for a file lock; never unbounded


def lock_bounded(fd, deadline: float = LOCK_DEADLINE) -> bool:
    """Exclusive flock on ``fd`` within ``deadline`` seconds. False when it stayed busy."""
    import time
    end = time.monotonic() + max(deadline, 0)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= end:
                return False
            time.sleep(0.01)


def append_jsonl(path: Path, record: dict) -> None:
    """Append one line. The lock wait is bounded; on a busy lock the line is still written as one
    O_APPEND write (atomic for a single short line on a local file), so no record is dropped."""
    line = (json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n').encode('utf-8', 'surrogatepass')
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f'{Path(path).name} is not a regular file')
        os.fchmod(fd, 0o600)
        locked = lock_bounded(fd)
        try:
            os.write(fd, line)
        finally:
            if locked:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _open_regular(path: Path):
    """Fd of a regular, non-symlink file; None when absent. Opened non-blocking so a FIFO or device
    is refused by type instead of waiting for a writer. ConfigError otherwise."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f'{Path(path).name} unreadable') from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ConfigError(f'{Path(path).name} is not a regular file')
    return fd


def read_tail(path: Path, cap: int) -> tuple[str | None, bool]:
    """Bounded whole-line tail and whether it omitted a prefix; (None, False) when absent."""
    fd = _open_regular(path)
    if fd is None:
        return None, False
    with os.fdopen(fd, 'rb') as handle:
        size = os.fstat(handle.fileno()).st_size
        start = max(0, size - cap)
        offset = start - 1 if start else 0  # one preceding byte tells whether start is a line boundary
        handle.seek(offset)
        data = handle.read(size - offset)
    if len(data) != size - offset:
        raise ConfigError(f'{Path(path).name} changed during read')
    if start:
        _, _, data = data.partition(b'\n')
    return data.decode('utf-8', 'replace'), bool(start)


def is_regular(path) -> bool:
    """A database path worth opening: SQLite would wait forever on a named pipe."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


def read_capped(path: Path, cap: int = CONFIG_CAP, owned: bool = False) -> str | None:
    """Text of a regular, non-symlink owner file; None when absent. ConfigError otherwise.
    ``owned``: a file that sets the rules must belong to this user or root and be writable by no one else."""
    fd = _open_regular(path)
    if fd is None:
        return None
    with os.fdopen(fd, 'rb') as handle:
        if owned and not trust.owner_only(os.fstat(handle.fileno())):
            raise ConfigError(f'{Path(path).name} belongs to, or can be written by, another user')
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise ConfigError(f'{Path(path).name} exceeds {cap} bytes')
    try:
        return data.decode('utf-8')
    except UnicodeError as exc:
        raise ConfigError(f'{Path(path).name} is not UTF-8') from exc


def write_json_atomic(path: Path, data: dict) -> None:
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, sort_keys=True, indent=1)
    os.replace(tmp, path)


# ----------------------------------------------------------------------------- tool classes

_CAMEL_RX = re.compile(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')


def norm_tool(name) -> str:
    """One spelling per tool: ``mcp__browser_exec`` -> ``browser_exec``, ``connectors__gmail__sendEmail`` ->
    ``gmail__send_email``. Capitals inside the last part split words before the case is dropped."""
    text = str(name or '').strip()
    if text.lower().startswith('mcp__'):
        text = text[5:]
    if text.lower().startswith('connectors__') and '__' in text[12:]:
        text = text[12:]                       # a connector tool always names its app; without one it stays foreign
    server, sep, base = text.rpartition('__')
    return (server + sep).lower() + _CAMEL_RX.sub('_', base[:200]).lower()


def _parts(name: str) -> list[str]:
    return [part for part in re.split(r'[^a-z0-9]+', name) if part]


SEND_VERBS = {'send', 'publish', 'reply', 'tweet', 'notify', 'broadcast', 'forward', 'respond', 'dm'}
# Also names of things: ``email_search`` and ``post_list`` read, ``email_client`` and ``post_update`` send.
SEND_NOUNS = {'post', 'webhook', 'upload', 'invite', 'share', 'sms', 'email'}
MAKE_VERBS = {'create', 'add', 'new', 'submit', 'compose', 'write', 'deliver'}
MESSAGE_NOUNS = {'message', 'messages', 'comment', 'comments', 'email', 'mail', 'tweet', 'post', 'sms', 'reply', 'dm', 'review'}
OUTBOUND_READ_GUARDS = {'list', 'get', 'read', 'search', 'show', 'fetch', 'inspect', 'query', 'ingest', 'receive',
                        'inbound'}
# A tool whose name starts with one of these looks something up, unless its name also carries an act.
READ_VERBS = OUTBOUND_READ_GUARDS | {'find', 'lookup', 'retrieve', 'download', 'view', 'count', 'preview', 'describe', 'analyze', 'analyse',
                                     'estimate', 'check', 'export', 'summarize'}
ACT_VERBS = SEND_VERBS | MAKE_VERBS | {'pay', 'charge', 'refund', 'capture', 'confirm', 'purchase', 'buy', 'update', 'delete', 'remove', 'cancel',
                                       'void', 'transfer', 'set', 'edit', 'approve', 'and', 'or', 'then'}
REPORT_NOUNS = {'analytics', 'insights', 'metrics', 'stats', 'statistics', 'performance'}
MONEY_RX = re.compile(r'(pay|charge|refund|purchase|checkout|invoice|payout|transfer|billing|stripe|subscri)')
UNTRUSTED_RX = re.compile(
    r'(web_search|web_extract|web_fetch|webfetch|x_search|browser|crawl|scrape|fetch_url|gmail|inbox|imap|'
    r'email|mail_|list_messages|read_message|imessage|webhook|kanban_attach_url|computer_use)')
TERMINAL_UNTRUSTED_RX = re.compile(r'\b(curl|wget|gh\s+api|yt-dlp|himalaya|imsg|lynx|w3m|http[s]?://|'
                                   r'gws\s+(?:gmail|drive|docs|chat))')  # gws gmail/drive reads
CODE_UNTRUSTED_RX = re.compile(r'(web_extract|web_search|urllib|requests\.|http\.client|httpx|aiohttp|'
                               r'urlopen|socket\.|curl|wget)')
EGRESS_RX = re.compile(r'\b(curl|wget|nc|ncat|ssh|scp|sftp|rsync|ftp|telnet|imsg|osascript|sendmail|mail|'
                       r'gh|git\s+push|http[s]?://|urllib|requests|http\.client|httpx|aiohttp|smtplib|socket)\b')
BROWSERISH_RX = re.compile(r'(browser|computer_use|playwright|puppeteer|chrome|selenium|webdriver|web_search|web_extract|'
                           r'web_fetch|x_search|kanban_attach_url)')

READ_ONLY_TOOLS = {
    'read_file', 'search_files', 'skill_view', 'skills_list', 'tool_search', 'tool_describe',
    'vision_analyze', 'kanban_show', 'kanban_list', 'kanban_attachments', 'kanban_heartbeat', 'todo',
    'todo_list', 'clarify', 'session_search', 'chat_history_lookup', 'web_search', 'web_extract',
    'x_search', 'axioma_card', 'tool_call',
}
READ_PREFIXES = ('get_', 'list_', 'search_', 'read_', 'inspect_', 'query_', 'show_', 'describe_')
FS_MUTATING_TOOLS = {'write_file', 'patch', 'execute_code', 'skill_manage', 'kanban_attach',
                     'process_manage', 'cronjob', 'cronjob_manage', 'kanban_schedule'}
INTERNAL_RECORDS = {'kanban_create', 'kanban_complete', 'kanban_block', 'kanban_comment', 'kanban_request_review',
                    'kanban_request_changes', 'memory', 'context_notes', 'todo'}
INTERNAL_WRITE_TOOLS = {'kanban_create', 'kanban_complete', 'kanban_block', 'kanban_comment',
                        'kanban_request_review', 'kanban_request_changes', 'kanban_link',
                        'memory', 'context_notes'}
DELEGATION_TOOLS = {'delegate_task', 'kanban_create'}
READ_ONLY_COMMANDS = {'ls', 'cat', 'head', 'tail', 'grep', 'rg', 'wc', 'pwd', 'which', 'file', 'stat',
                      'du', 'df', 'date', 'whoami', 'uname', 'ps', 'jq', 'sort', 'uniq', 'cut', 'diff',
                      'tree', 'realpath', 'basename', 'dirname', 'test', 'true'}
READ_ONLY_GIT = {'status', 'log', 'diff', 'show', 'branch', 'rev-parse', 'remote', 'blame', 'ls-files'}
SHELL_META_RX = re.compile(r'[;&|<>`$()\n\\]')


def tool_base(tool: str) -> str:
    """The last ``__`` segment: ``crm__send_message`` -> ``send_message``."""
    return tool.rsplit('__', 1)[-1]


def only_looks(base: str) -> bool:
    """``fetch_invoice``, ``find_email``, ``post_analytics``; not ``lookup_and_charge_card``."""
    parts = _parts(base)
    return bool(parts) and (parts[0] in READ_VERBS or parts[-1] in REPORT_NOUNS) and not set(parts[1:]) & ACT_VERBS \
        and not parts[0] in SEND_VERBS | MAKE_VERBS


def is_browserish(tool: str) -> bool:
    """Web tools and tools that drive a screen, plus the owner's own (``screen_tools`` in trust.json)."""
    return bool(BROWSERISH_RX.search(tool)) or tool_base(tool) in trust.get('screen_tools')


def is_outbound(tool: str) -> bool:
    """A tool that delivers content to a party outside this machine (message, post, publish)."""
    base = tool_base(tool)
    if (base in READ_ONLY_TOOLS or base in INTERNAL_WRITE_TOOLS) and '__' not in tool:
        return False
    if only_looks(base):
        return False
    parts = _parts(base)
    if 'and' in parts[1:]:                                   # read_and_reply: judged on its second half too
        cut = parts.index('and', 1)
        return any(is_outbound('_'.join(p)) for p in (parts[:cut], parts[cut + 1:]) if p)
    verb = next((i for i, p in enumerate(parts) if p in SEND_VERBS), None)
    guard = next((i for i, p in enumerate(parts) if p in OUTBOUND_READ_GUARDS), None)
    if verb is not None and (guard is None or verb < guard):
        return True                                          # send_to_list: the list is who gets it
    if guard is not None:
        return False
    return bool(set(parts) & SEND_NOUNS) or bool(set(parts[:1]) & MAKE_VERBS and set(parts[1:]) & MESSAGE_NOUNS)


SHELL_TOOLS = {'terminal', 'process_manage', 'bash', 'shell', 'zsh', 'run_command', 'run_shell_command', 'run_terminal_cmd', 'run_shell',
               'execute_command', 'shell_exec', 'exec_command'}
CODE_TOOLS = {'execute_code', 'python', 'run_python', 'execute_python', 'run_code', 'code_execution', 'code_exec', 'run_script'}
_COMMAND_FIELDS = ('command', 'cmd', 'commands', 'script', 'code', 'input', 'data')


def command_kind(tool: str) -> str | None:
    """'shell' or 'code' for a tool that runs its text on this machine, under any of its usual names."""
    base = tool_base(tool)
    return 'shell' if base in SHELL_TOOLS else 'code' if base in CODE_TOOLS else None


def command_text(tool: str, args: dict) -> str:
    """The text the call runs: a command, code, or what is typed into a running process (``data``)."""
    if command_kind(tool) is None or not isinstance(args, dict):
        return ''
    out = []
    for name in _COMMAND_FIELDS:
        value = args.get(name)
        if isinstance(value, (list, tuple)):
            value = ' '.join(v for v in value if isinstance(v, str))
        if isinstance(value, str) and value:
            out.append(value)
    return '\n'.join(out)


# ---- web addresses given to any tool -----------------------------------------------------------
WHOLE_URL_RX = re.compile(r'\s*https?:/{1,2}\S+\s*', re.I)
URL_FIELD_RX = re.compile(r'(?:^|_)(?:urls?|uri|href|link|endpoint|images?|source|src)$', re.I)
# Fields and tools whose text is written down or shown, not requested.
TEXT_TOOLS = {'write_file', 'patch', 'skill_manage', 'cronjob_manage', 'cronjob', 'tool_call', 'clarify', 'read_file',
              'search_files', 'tool_search', 'tool_describe', 'axioma_card', 'chat_history_lookup', 'session_search', 'todo_list'}


def fetch_urls(tool: str, args: dict) -> list[str]:
    """Addresses this call asks for, whatever the tool is called: an argument that is one whole web address, or
    one under a name such as ``image_url``. Text that only mentions an address is not a request."""
    base = tool_base(tool)
    if command_kind(tool) or not isinstance(args, dict) or ('__' not in tool and (base in TEXT_TOOLS or base in INTERNAL_RECORDS)):
        return []
    only = 'images' if base == 'delegate_task' else None
    out, stack, seen = [], [(args, '', 0)], 0
    while stack and seen < 2000:
        value, key, depth = stack.pop()
        seen += 1
        if isinstance(value, str):
            if (only is None or key == only) and value[:12].lstrip()[:4].lower() == 'http' and (
                    WHOLE_URL_RX.fullmatch(value) or URL_FIELD_RX.search(key)):
                out.append(value.strip())
        elif depth < 8 and isinstance(value, dict):
            stack.extend((v, str(k), depth + 1) for k, v in value.items())
        elif depth < 8 and isinstance(value, (list, tuple)):
            stack.extend((v, key, depth + 1) for v in value[:256])
    return out[::-1]


def is_read_only_command(command: str) -> bool:
    """Conservative: one simple command, no shell metacharacters, known read-only program."""
    text = command.strip()
    if not text or SHELL_META_RX.search(text):
        return False
    words = text.split()
    program = words[0].rsplit('/', 1)[-1]
    if program == 'git':
        return len(words) > 1 and words[1] in READ_ONLY_GIT
    if program == 'find':
        return not any(flag in words for flag in ('-delete', '-exec', '-execdir', '-ok', '-fprint'))
    return program in READ_ONLY_COMMANDS


def is_network_egress(tool: str, args: dict) -> bool:
    """Tool calls whose arguments can leave the machine: outbound tools, browser/web tools (URLs and typed
    text), any tool handed a web address, an MCP server the owner has not listed as his own, what is typed into a
    running process, and terminal/code calls that mention a network client."""
    if is_outbound(tool) or is_browserish(tool) or external_mcp_server(tool) or fetch_urls(tool, args):
        return True
    text = command_text(tool, args)
    if text and tool_base(tool) == 'process_manage':
        return True                                          # the program reading it may be on the network
    return bool(text and EGRESS_RX.search(text))


# ---- untrusted files, external MCP servers, other agents' cards -------------------------
# Files that arrive from outside the owner's chain: the drop folder, downloads, message and mail
# attachments, and the owner's ``untrusted_roots`` in <HERMES_HOME>/axiom/trust.json.
DEFAULT_UNTRUSTED_TAILS = ('Downloads', 'Library/Messages/Attachments', 'Library/Mail',
                           'Library/Containers/com.apple.mail')
# Hermes's own board only. Any other MCP server counts as external unless the owner lists it
# (``trusted_mcp_servers`` in trust.json).
INTERNAL_MCP_SERVERS = frozenset({'kanban'})
FILE_READ_TOOLS = {'read_file': ('path',), 'search_files': ('path',), 'vision_analyze': ('image_url',)}
_ROOTS_CACHE: dict = {}


def _home_dirs() -> list[str]:
    homes = [os.path.expanduser('~')]
    return [h.rstrip('/') for h in homes if h]


def untrusted_tails() -> list[str]:
    """Home-relative path tails (``Downloads``) whose files count as untrusted input."""
    tails = list(DEFAULT_UNTRUSTED_TAILS)
    homes = _home_dirs()
    for root in trust.get('untrusted_roots'):
        for home in homes:
            if root.startswith(home + '/'):
                tails.append(root[len(home) + 1:].rstrip('/'))
                break
    return tails


def _tail_regex(tails: list[str]):
    parts = []
    for tail in tails:
        esc = re.escape(tail).replace('\\*', '[^/\\s\'"]*')
        parts.append(esc)
    # The tail must start right after a home spelling or a slash, and end at a path boundary. Case is ignored:
    # macOS opens ``~/downloads`` and ``~/Downloads`` as one folder.
    return re.compile(r'(?:^|[/~\s\'"=])(?:' + '|'.join(parts) + r')(?=$|[/\s\'"])', re.I)


# On macOS a name under these asks the automounter, which can take ten seconds to say no: more than a hook has.
_MOUNTS = ('/home/', '/net/', '/Network/') if os.uname().sysname == 'Darwin' else ('/net/',)


def _mounted(path: str) -> bool:
    return ('/' + path.strip('/') + '/').startswith(_MOUNTS)


_RULE_NAMES = {'agents.md', 'claude.md', 'hermes.md', 'soul.md', 'gemini.md', 'policy.md', 'user.md', 'memory.md'}


def _named(path: str) -> str:
    """``agents.md`` as AGENTS.md when that is the file it opens (a disk that ignores case), or when it sits in the home folder or
    an agent's own, where only the agent's file has that name."""
    folder, name = os.path.split(path)
    if name.lower() not in _RULE_NAMES:
        return path
    loud = name[:-3].upper() + '.md'
    if name == loud:
        return path
    home = os.path.realpath(os.path.expanduser('~'))
    if folder.lower() == home.lower() or re.search(r'/\.(?:hermes|claude|codex)(?:/|$)', folder, re.I):
        return os.path.join(folder, loud)
    try:
        if not _mounted(path) and os.path.exists(path):
            there = os.listdir(folder)
            return os.path.join(folder, loud) if loud in there and name not in there else path
    except OSError:
        pass
    return path


def spellings(path: str) -> list[str]:
    """A path as written, normalised, and as the file it really is once links are followed."""
    full = os.path.normpath(os.path.expandvars(os.path.expanduser(path[:4096])))
    try:
        real = os.path.realpath(full) if os.path.isabs(full) and not _mounted(full) else full
    except (OSError, ValueError):
        real = full
    return [path, full, _named(real)]


def _shell_paths(text: str) -> list[str]:
    """Up to 64 words of a command that look like paths."""
    out = []
    for m in _PATH_WORD_RX.finditer(text[:200_000]):
        out.append(m.group(0))
        if len(out) >= 64:
            break
    return out


_PATH_WORD_RX = re.compile(r'(?<![\w:/.~$-])(?:~|/|\$)[^\s\'"`;|&<>()]{1,1000}')


def _mentions(text: str) -> bool:
    tails = untrusted_tails()
    key = tuple(tails)
    rx = _ROOTS_CACHE.get(('rx', key))
    if rx is None:
        rx = _tail_regex(tails)
        _ROOTS_CACHE[('rx', key)] = rx
    for home in _home_dirs():
        text = text.replace(home + '/', '~/')
    text = text.replace('$HOME/', '~/').replace('${HOME}/', '~/')
    return bool(rx.search(text))


def mentions_untrusted_path(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    if _mentions(text):
        return True
    return any(_mentions(p) for word in _shell_paths(text) for p in spellings(word)[2:])


def untrusted_file_read(base: str, args: dict) -> bool:
    fields = FILE_READ_TOOLS.get(base)
    if not fields:
        return False
    for name in fields:
        value = args.get(name)
        if isinstance(value, str) and value and any(_mentions(p) or _mentions(p + '/') for p in spellings(value)):
            return True
    return False


def external_mcp_server(tool: str) -> str | None:
    """The server name of an MCP/connector tool (normalised ``server__tool``) that is not ours."""
    if '__' not in tool:
        return None
    server = tool.split('__', 1)[0]
    return None if server in INTERNAL_MCP_SERVERS or server in trust.get('trusted_mcp_servers') else server


def untrusted_source(tool: str, args: dict, own_task: str | None = None) -> str | None:
    """The source kind when this call reads content from outside the owner's chain, else None.
    ``own_task``: the kanban card the session works for (its body is the order; other cards are
    other agents' relay and count as untrusted)."""
    base = tool_base(tool)
    args = args if isinstance(args, dict) else {}
    if is_outbound(tool):
        return None
    kind = command_kind(tool)
    if kind:
        text = command_text(tool, args)
        if kind == 'shell' and TERMINAL_UNTRUSTED_RX.search(text):
            return 'terminal_fetch'
        if kind == 'code' and CODE_UNTRUSTED_RX.search(text):
            return 'code_fetch'
        return 'file_untrusted' if mentions_untrusted_path(text) else None
    if untrusted_file_read(base, args):
        return 'file_untrusted'
    if base == 'kanban_show':
        task = args.get('task_id')
        if isinstance(task, str) and task and task != (own_task or ''):
            return 'kanban_relay'
        return None
    if any(name in tool for name in trust.get('untrusted_tools')):
        return 'owner_listed'
    match = UNTRUSTED_RX.search(tool)
    if not match:
        if is_browserish(tool):
            return 'browser'
        if external_mcp_server(tool):
            return 'mcp_external'
        return 'web' if fetch_urls(tool, args) else None
    token = match.group(1)
    if token in ('web_search', 'web_extract', 'web_fetch', 'webfetch', 'x_search', 'crawl', 'scrape',
                 'fetch_url', 'kanban_attach_url'):
        return 'web'
    if token in ('browser', 'computer_use'):
        return 'browser'
    return 'webhook' if token == 'webhook' else 'email_or_message'


# ---- the Article II hold set ---------------------------------------------------------------
# A tainted turn holds only the actions an injection can turn into harm: sends, spend, scheduled
# jobs, new work for other agents, edits to rules/skills/memory, comments onto another card,
# network egress from code or shell, destructive shell commands, and writes outside the session's
# own work area. Everything else a tainted turn does (reads, piped read-only shell, writes in its
# workspace or scratch, its own card's notes) passes and is still logged as a taint.
HOLD_CATEGORIES = ('send', 'pay', 'cron', 'delegate', 'rules', 'relay_comment', 'egress', 'destructive',
                   'write_outside')


class Near:
    """``first``, then ``then`` later in the same command. One pass over the text, where a single pattern with an
    open middle (``find ... -delete``) tries every start against every end."""

    def __init__(self, first: str, then: str, flags=0, stop: str = r'[|;&]'):
        self.first, self.then, self.stop = re.compile(first, flags), re.compile(then, flags), re.compile(stop)

    def search(self, text: str):
        if not self.first.search(text):
            return None
        for part in self.stop.split(text):
            head = self.first.search(part)
            found = head and self.then.search(part, head.end())
            if found:
                return found
        return None


class AnyOf:
    def __init__(self, *rxs):
        self.rxs = rxs

    def search(self, text: str):
        return next((m for m in (rx.search(text) for rx in self.rxs) if m), None)


TAINT_EGRESS_RX = AnyOf(re.compile(
    r'\b(curl|wget|nc|ncat|scp|sftp|rsync|ftp|telnet|sendmail|smtplib|ssh|imsg\s{1,20}send|git\s{1,20}push|'
    r'gh\s{1,20}(?:pr|issue|release|gist|repo)\s{1,20}(?:create|comment|edit|merge|close|delete|review)|'
    r'rclone\s{1,20}(?:copy|copyto|sync|move|moveto|delete|purge)|osascript|urllib|requests\.|http\.client|httpx|'
    r'aiohttp|urlopen|socket\.)'),
    Near(r'\bgh\s{1,20}api\b', r'-X\s{0,20}(?:POST|PUT|PATCH|DELETE)|--method[= ]\s{0,20}(?:POST|PUT|PATCH|DELETE)'),
    Near(r'\bgws\s', r'\s(?:send|insert|create|update|patch|delete|modify|trash|import)\b'))
TAINT_PAY_RX = AnyOf(Near(r'\bstripe\b', r'\b(confirm|create|pay|charge|refund|capture|transfer|payout)\b'),
                     re.compile(r'payment_intents|checkout\.stripe'))
TAINT_CRON_RX = re.compile(r'\b(crontab|launchctl\s{1,20}(?:load|bootstrap|submit|enable)|hermes\s{1,20}cron|at\s{1,20}now)\b')
TAINT_DESTRUCTIVE_RX = AnyOf(re.compile(
    r'(?:^|[;&|\s])(rm|rmdir|mv|shred|truncate|dd|srm)\s|'
    r'\bgit\s{1,20}(?:reset\s{1,20}--hard|clean\s{1,20}-[a-z]{0,20}f|checkout\s{1,20}--|branch\s{1,20}-D|push\s{1,20}(?:-f|--force))|'
    r'\bkill(all)?\b|\bpkill\b', re.I),
    Near(r'\bfind\b', r'-delete', re.I),
    Near(r'\bsqlite3\b', r'\b(delete|update|insert|drop|alter)\b', re.I))
# Starting or instructing another agent from a shell. A read of kanban.db is not a handoff; a write is.
RELAY_CLI_RX = AnyOf(
    Near(r'\bhermes\b', r'\bkanban\s{1,20}(?:create|comment|complete|block|assign|edit|link|unblock|schedule)\b', re.I, r'[|;&\n]'),
    Near(r'\bkanban\.db\b', r'\b(?:insert|update|delete|replace)\b', re.I, r'[|;&\n]'),
    re.compile(r'\bhermes\s{1,20}(?:(?:-p|--profile)\s{1,20}\S{1,80}\s{1,20}){0,4}chat\b|\bcodex\s{1,20}exec\b|\bgemini\s{1,20}-p\b', re.I),
    Near(r'\b(?:claude|grok)(?=\s)', r'(?:^|\s)(?:-p|--print)\b', re.I, r'[|;&\n]'))
RULE_PATH_RX = trust.OwnerPathRx(re.compile(
    # the bare names in capitals only: docs/user.md is a document. ``spellings`` finds AGENTS.md written as agents.md.
    r'(AGENTS\.md|CLAUDE\.md|HERMES\.md|SOUL\.md|USER\.md|MEMORY\.md|(?i:\.hermes\.md|config\.yaml|'
    r'/\.hermes/(?:skills|plugins|memories|profiles|cron|hooks|scripts|axiom)\b|LaunchAgents|\.zshrc|\.bashrc|'
    r'\.zprofile|\.zshenv|\.zlogin|/\.profile\b|\.bash_profile|\.bash_login|\.ssh/|crontab|/etc/cron\.|/spool/cron/|'
    r'/systemd/(?:user|system)/))'), 'rule_paths')
# A profile's own TMPDIR (~/.hermes/profiles/<p>/cache/scratch/) is scratch, not rules.
# Exempt only a plain path with no '..' (so it cannot climb back into the profile's config/skills).
PROFILE_SCRATCH_RX = re.compile(r'/\.hermes/profiles/[A-Za-z0-9_.-]+/cache/scratch(?:/|$)', re.I)


def is_rule_path(path: str) -> bool:
    """A path that touches rules (RULE_PATH_RX), except a profile's own scratch dir."""
    if not path or not RULE_PATH_RX.search(path):
        return False
    if '..' not in path and PROFILE_SCRATCH_RX.search(path):
        return False
    return True


WORK_AREAS = ('/.hermes/kanban/workspaces/', '/.hermes/cache/scratch', '/tmp/', '/private/tmp/', '/private/var/folders/')
RULE_TOOLS = {'skill_manage', 'memory', 'context_notes'}
CRON_TOOLS = {'cronjob_manage', 'cronjob', 'cron', 'cron_manage', 'kanban_schedule'}


FILE_WRITE_TOOLS = {'write_file', 'patch', 'edit_file', 'create_file', 'append_file', 'move_file', 'copy_file', 'rename_file',
                    'delete_file', 'str_replace', 'str_replace_editor', 'str_replace_based_edit_tool', 'write', 'edit', 'multi_edit',
                    'apply_patch', 'notebook_edit'}
WRITE_PATH_FIELDS = ('path', 'file_path', 'target_path', 'destination', 'dest', 'new_path', 'filename', 'notebook_path')
_PATCH_FILE_RX = re.compile(r'^(?:\*\*\* (?:Add|Update|Delete) File: |\*\*\* Move to: |\+\+\+ (?:b/)?)([^\n]{1,1000})$', re.M)


def written_files(args: dict) -> list[str]:
    """Every file a write tool names, also inside a multi-file patch."""
    out = [args[name] for name in WRITE_PATH_FIELDS if isinstance(args.get(name), str) and args[name]]
    text = args.get('patch') if isinstance(args.get('patch'), str) else args.get('input')
    if isinstance(text, str):
        out += [m.group(1).strip() for m in _PATCH_FILE_RX.finditer(text[:2_000_000])][:256]
    return out


_REDIRECT_RX = re.compile(r'(?<![0-9&<])>>?\|?\s{0,20}["\']?([^\s"\'|;&)>]{1,4096})')
_TEE_RX = re.compile(r'\btee\s{1,20}(?:-a\s{1,20})?["\']?([^\s"\'|;&)]{1,4096})')
_INPLACE_RX = re.compile(r'\b(?:sed\s{1,20}-i|perl\s{1,20}-p?i)\b[^|;&]*')
_COPY_RX = re.compile(r'\b(?:cp|mv|ln|install|rsync)\s{1,20}[^|;&]*')
_CODE_WRITE_RX = re.compile(r'write_text|write_bytes|write_file|open\([^)]{0,400}[\'"][wax]\+?b?[\'"]|shutil\.(?:copy|move)|'
                            r'os\.(?:remove|rename|replace|unlink)|\.unlink\(')


def shell_write_targets(text: str) -> list[str]:
    """Files a shell command writes: read as commands (``cd`` followed), and by pattern for what does not read cleanly."""
    out = [p for w in shell_read.written_paths(shell_read.commands(text)[0]) for p in spellings(w)]
    out += [m.group(1) for rx in (_REDIRECT_RX, _TEE_RX) for m in rx.finditer(text)]
    out += [m.group(0) for m in _INPLACE_RX.finditer(text)]
    out += [words[-1] for words in (m.group(0).split() for m in _COPY_RX.finditer(text)) if len(words) > 2]
    return [p for p in out if p != '/dev/null']


def _writes_rule_path(tool: str, text: str) -> bool:
    """A shell/code call that writes a rules file (redirect, tee, in-place edit, copy/move onto it)."""
    if not text:
        return False
    if command_kind(tool) == 'code':
        return bool(RULE_PATH_RX.search(text) and _CODE_WRITE_RX.search(text))
    return any(is_rule_path(p) for p in shell_write_targets(text))


def hold_category(tool: str, args: dict, own_task: str | None = None) -> str | None:
    """Which hold category this call falls in, or None when a tainted turn may run it (log only)."""
    args = args if isinstance(args, dict) else {}
    base = tool_base(tool)
    if is_outbound(tool):
        return 'send'
    if MONEY_RX.search(base) and not only_looks(base):
        return 'pay'
    if base in CRON_TOOLS:
        return 'cron'
    if base in DELEGATION_TOOLS:
        return 'delegate'
    if base in RULE_TOOLS:
        return 'rules'
    if base == 'kanban_comment':
        task = args.get('task_id')
        return 'relay_comment' if isinstance(task, str) and task and task != (own_task or '') else None
    kind = command_kind(tool)
    if kind:
        text = command_text(tool, args)
        kinds = shell_read.command_kinds(text, str(args.get('workdir') or '')) if kind == 'shell' else shell_read.code_kinds(text)
        if shell_read.SPEND in kinds or TAINT_PAY_RX.search(text):
            return 'pay'
        if shell_read.MESSAGE in kinds and (kind == 'shell' or not TAINT_EGRESS_RX.search(text)):
            return 'send'
        if TAINT_CRON_RX.search(text):
            return 'cron'
        if RELAY_CLI_RX.search(text):
            return 'delegate'
        if shell_read.PUBLISH in kinds or TAINT_EGRESS_RX.search(text):
            return 'egress'
        if _writes_rule_path(tool, text):
            return 'rules'
        if shell_read.DELETE in kinds or TAINT_DESTRUCTIVE_RX.search(text):
            return 'destructive'
        return None
    if base in FILE_WRITE_TOOLS:
        paths = [spellings(p) for p in written_files(args)]
        if any(is_rule_path(p) for group in paths for p in group):
            return 'rules'
        if paths and not all(any(w in group[-1] + '/' or w in group[1] + '/' for w in WORK_AREAS) for group in paths):
            return 'write_outside'
        return None
    if is_consequential(tool, args) and base not in INTERNAL_WRITE_TOOLS and base not in FS_MUTATING_TOOLS:
        return 'unknown_tool'   # tools we cannot classify keep the fail-closed hold
    return None


def tool_level(tool: str, args: dict) -> int:
    """Standing level a call needs: 0 read, 1 internal write/mutation, 2 external send, 3 money."""
    base = tool_base(tool)
    if MONEY_RX.search(base):
        return 3
    if is_outbound(tool):
        return 2
    return 0 if is_read_only(tool, args) else 1


def is_read_only(tool: str, args: dict) -> bool:
    base = tool_base(tool)
    if base == 'process_manage':
        return str((args or {}).get('action') or '') in ('list', 'poll', 'log', 'wait') and not (args or {}).get('data')
    if command_kind(tool) == 'shell':
        return is_read_only_command(command_text(tool, args))
    if base in FS_MUTATING_TOOLS or base in FILE_WRITE_TOOLS or base in INTERNAL_WRITE_TOOLS or base in DELEGATION_TOOLS:
        return False
    # Hermes's own names count only without a server in front: another server's ``clarify`` is not Hermes's.
    return (base in READ_ONLY_TOOLS and '__' not in tool) or base.startswith(READ_PREFIXES) or is_browserish(tool)


def is_consequential(tool: str, args: dict) -> bool:
    """Outbound, filesystem-mutating, internal-write or delegating. Unknown tools count as
    consequential (fail closed). Browser/web tools are treated as reads (see README limits)."""
    if is_outbound(tool):
        return True
    return not is_read_only(tool, args)


def inner_calls(tool: str, args: dict) -> list[tuple[str, dict]]:
    """Tool Search bridge: ``tool_call`` wraps real calls; each is judged as itself too."""
    if tool_base(tool) != 'tool_call':
        return []
    calls = args.get('calls')
    out = []
    if isinstance(calls, list):
        for item in calls:
            if isinstance(item, dict) and isinstance(item.get('name'), str):
                inner = item.get('arguments')
                out.append((norm_tool(item['name']), inner if isinstance(inner, dict) else {}))
    return out