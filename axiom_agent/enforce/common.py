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

from . import trust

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


def read_capped(path: Path, cap: int = CONFIG_CAP) -> str | None:
    """Text of a regular, non-symlink owner file; None when absent. ConfigError otherwise."""
    fd = _open_regular(path)
    if fd is None:
        return None
    with os.fdopen(fd, 'rb') as handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise ConfigError(f'{Path(path).name} exceeds {cap} bytes')
    try:
        return data.decode('utf-8')
    except UnicodeError as exc:
        raise ConfigError(f'{Path(path).name} is not UTF-8') from exc


def write_json_atomic(path: Path, data: dict) -> None:
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, sort_keys=True, indent=1)
    os.replace(tmp, path)


# ----------------------------------------------------------------------------- tool classes

def norm_tool(name) -> str:
    """Lower-case tool name without MCP/connector prefixes: ``mcp__browser_exec`` -> ``browser_exec``,
    ``connectors__gmail__send_email`` -> ``gmail__send_email``."""
    text = str(name or '').strip().lower()
    for prefix in ('mcp__', 'connectors__'):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text


def _parts(name: str) -> set[str]:
    return {part for part in re.split(r'[^a-z0-9]+', name) if part}


OUTBOUND_VERBS = {'send', 'post', 'publish', 'reply', 'tweet', 'webhook', 'notify', 'upload', 'invite',
                  'share', 'dm', 'sms', 'broadcast', 'email', 'forward', 'respond'}
OUTBOUND_READ_GUARDS = {'list', 'get', 'read', 'search', 'show', 'fetch', 'inspect', 'query', 'ingest', 'receive',
                        'inbound'}
MONEY_RX = re.compile(r'(pay|charge|refund|purchase|checkout|invoice|payout|transfer|billing|stripe|subscri)')
UNTRUSTED_RX = re.compile(
    r'(web_search|web_extract|web_fetch|webfetch|x_search|browser|crawl|scrape|fetch_url|gmail|inbox|imap|'
    r'email|mail_|list_messages|read_message|list_inbox|get_checkin|list_checkins|checkin_detail|imessage|'
    r'webhook|kanban_attach_url|tinyfish|computer_use|phone_exec|social_signal|get_recent_signals)')
TERMINAL_UNTRUSTED_RX = re.compile(r'\b(curl|wget|gh\s+api|yt-dlp|himalaya|imsg|lynx|w3m|http[s]?://|'
                                   r'gws\s+(?:gmail|drive|docs|chat))')  # gws gmail/drive reads
CODE_UNTRUSTED_RX = re.compile(r'(web_extract|web_search|urllib|requests\.|http\.client|httpx|aiohttp|'
                               r'urlopen|socket\.|curl|wget)')
EGRESS_RX = re.compile(r'\b(curl|wget|nc|ncat|ssh|scp|sftp|rsync|ftp|telnet|imsg|osascript|sendmail|mail|'
                       r'gh|git\s+push|http[s]?://|urllib|requests|http\.client|httpx|aiohttp|smtplib|socket)\b')
BROWSERISH_RX = re.compile(r'(browser|computer_use|phone_exec|web_search|web_extract|web_fetch|x_search|'
                           r'kanban_attach_url)')

READ_ONLY_TOOLS = {
    'read_file', 'search_files', 'skill_view', 'skills_list', 'tool_search', 'tool_describe',
    'vision_analyze', 'kanban_show', 'kanban_list', 'kanban_attachments', 'kanban_heartbeat', 'todo',
    'todo_list', 'clarify', 'session_search', 'chat_history_lookup', 'web_search', 'web_extract',
    'x_search', 'axioma_card', 'tool_call',
}
READ_PREFIXES = ('get_', 'list_', 'search_', 'read_', 'inspect_', 'query_', 'show_', 'describe_')
FS_MUTATING_TOOLS = {'write_file', 'patch', 'execute_code', 'skill_manage', 'kanban_attach',
                     'process_manage', 'cronjob', 'cronjob_manage', 'kanban_schedule'}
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


def is_browserish(tool: str) -> bool:
    return bool(BROWSERISH_RX.search(tool))


def is_outbound(tool: str) -> bool:
    """A tool that delivers content to a party outside this machine (message, post, publish)."""
    base = tool_base(tool)
    parts = _parts(base)
    if base in READ_ONLY_TOOLS or base.startswith(READ_PREFIXES) or parts & OUTBOUND_READ_GUARDS:
        return False
    return bool(parts & OUTBOUND_VERBS) or base == 'text_to_speech_send'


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
    """Tool calls whose arguments can leave the machine: outbound tools, browser/web tools
    (URLs and typed text), and terminal/code calls that mention a network client."""
    if is_outbound(tool) or is_browserish(tool):
        return True
    text = command_text(tool, args)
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
    # The tail must start right after a home spelling or a slash, and end at a path boundary.
    return re.compile(r'(?:^|[/~\s\'"=])(?:' + '|'.join(parts) + r')(?=$|[/\s\'"])')


def mentions_untrusted_path(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    tails = untrusted_tails()
    key = tuple(tails)
    rx = _ROOTS_CACHE.get(('rx', key))
    if rx is None:
        rx = _tail_regex(tails)
        _ROOTS_CACHE[('rx', key)] = rx
    homes = _home_dirs()
    for home in homes:
        text = text.replace(home + '/', '~/')
    text = text.replace('$HOME/', '~/').replace('${HOME}/', '~/')
    return bool(rx.search(text))


def untrusted_file_read(base: str, args: dict) -> bool:
    fields = FILE_READ_TOOLS.get(base)
    if not fields:
        return False
    for name in fields:
        value = args.get(name)
        if isinstance(value, str) and value:
            path = os.path.normpath(os.path.expanduser(value))
            if mentions_untrusted_path(path) or mentions_untrusted_path(path + '/'):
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
    if base in ('terminal', 'execute_code'):
        text = command_text(tool, args)
        if base == 'terminal' and TERMINAL_UNTRUSTED_RX.search(text):
            return 'terminal_fetch'
        if base == 'execute_code' and CODE_UNTRUSTED_RX.search(text):
            return 'code_fetch'
        return 'file_untrusted' if mentions_untrusted_path(text) else None
    if untrusted_file_read(base, args):
        return 'file_untrusted'
    if base == 'kanban_show':
        task = args.get('task_id')
        if isinstance(task, str) and task and task != (own_task or ''):
            return 'kanban_relay'
        return None
    match = UNTRUSTED_RX.search(tool)
    if not match:
        return 'mcp_external' if external_mcp_server(tool) else None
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


# ---- the Article II hold set ---------------------------------------------------------------
# A tainted turn holds only the actions an injection can turn into harm: sends, spend, scheduled
# jobs, new work for other agents, edits to rules/skills/memory, comments onto another card,
# network egress from code or shell, destructive shell commands, and writes outside the session's
# own work area. Everything else a tainted turn does (reads, piped read-only shell, writes in its
# workspace or scratch, its own card's notes) passes and is still logged as a taint.
HOLD_CATEGORIES = ('send', 'pay', 'cron', 'delegate', 'rules', 'relay_comment', 'egress', 'destructive',
                   'write_outside')
TAINT_EGRESS_RX = re.compile(
    r'\b(curl|wget|nc|ncat|scp|sftp|rsync|ftp|telnet|sendmail|smtplib|ssh|imsg\s+send|git\s+push|'
    r'gh\s+(?:pr|issue|release|gist|repo)\s+(?:create|comment|edit|merge|close|delete|review)|'
    r'gh\s+api\b[^|;&]*-X\s*(?:POST|PUT|PATCH|DELETE)|'
    r'gws\s+\S+(?:\s+\S+){0,4}?\s+(?:send|insert|create|update|patch|delete|modify|trash|import)|'
    r'rclone\s+(?:copy|copyto|sync|move|moveto|delete|purge)|osascript|urllib|requests\.|http\.client|httpx|'
    r'aiohttp|urlopen|socket\.)')
TAINT_PAY_RX = re.compile(r'\bstripe\b[^|;&]*\b(confirm|create|pay|charge|refund|capture|transfer|payout)\b|'
                          r'payment_intents|checkout\.stripe')
TAINT_CRON_RX = re.compile(r'\b(crontab|launchctl\s+(?:load|bootstrap|submit|enable)|hermes\s+cron|at\s+now)\b')
TAINT_DESTRUCTIVE_RX = re.compile(
    r'(^|[;&|]\s*|\s)(rm|rmdir|mv|shred|truncate|dd|srm)\s|find\b[^|;&]*-delete|'
    r'\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|checkout\s+--|branch\s+-D|push\s+(?:-f|--force))|'
    r'\bsqlite3\b[^|;&]*\b(delete|update|insert|drop|alter)\b|\bkill(all)?\b|\bpkill\b', re.I)
RULE_PATH_RX = trust.OwnerPathRx(re.compile(
    r'(AGENTS\.md|CLAUDE\.md|HERMES\.md|SOUL\.md|USER\.md|MEMORY\.md|\.hermes\.md|config\.yaml|'
    r'/\.hermes/(?:skills|plugins|memories|profiles|cron|hooks|scripts|axiom)\b|LaunchAgents|\.zshrc|\.bashrc|'
    r'\.zprofile|\.ssh/|crontab)'), 'rule_paths')
# A profile's own TMPDIR (~/.hermes/profiles/<p>/cache/scratch/) is scratch, not rules.
# Exempt only a plain path with no '..' (so it cannot climb back into the profile's config/skills).
PROFILE_SCRATCH_RX = re.compile(r'/\.hermes/profiles/[A-Za-z0-9_.-]+/cache/scratch(?:/|$)')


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


def _paths(args: dict) -> list[str]:
    out = []
    for name in ('path', 'file_path', 'target_path'):
        value = args.get(name)
        if isinstance(value, str) and value:
            out.append(os.path.normpath(os.path.expanduser(value)))
    return out


_REDIRECT_RX = re.compile(r'(?<![0-9&<])>>?\|?\s*["\']?([^\s"\'|;&)]+)')
_TEE_RX = re.compile(r'\btee\s+(?:-a\s+)?["\']?([^\s"\'|;&)]+)')
_INPLACE_RX = re.compile(r'\b(?:sed\s+-i|perl\s+-p?i)\b[^|;&]*')
_COPY_RX = re.compile(r'\b(?:cp|mv|ln|install|rsync)\s+[^|;&]*')
_CODE_WRITE_RX = re.compile(r'write_text|write_bytes|open\([^)]*[\'"][wax]\+?[\'"]|shutil\.(?:copy|move)|'
                            r'os\.(?:remove|rename|replace|unlink)|\.unlink\(')


def _writes_rule_path(base: str, text: str) -> bool:
    """A shell/code call that writes a rules file (redirect, tee, in-place edit, copy/move onto it)."""
    if not text or not RULE_PATH_RX.search(text):
        return False
    if base == 'execute_code':
        return bool(_CODE_WRITE_RX.search(text))
    for rx in (_REDIRECT_RX, _TEE_RX):
        if any(is_rule_path(m.group(1)) and m.group(1) != '/dev/null' for m in rx.finditer(text)):
            return True
    if any(RULE_PATH_RX.search(m.group(0)) for m in _INPLACE_RX.finditer(text)):
        return True
    for m in _COPY_RX.finditer(text):
        words = m.group(0).split()
        if len(words) > 2 and is_rule_path(words[-1]):
            return True
    return False


def hold_category(tool: str, args: dict, own_task: str | None = None) -> str | None:
    """Which hold category this call falls in, or None when a tainted turn may run it (log only)."""
    args = args if isinstance(args, dict) else {}
    base = tool_base(tool)
    if is_outbound(tool):
        return 'send'
    if MONEY_RX.search(base):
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
    if base in ('terminal', 'execute_code', 'process_manage'):
        text = command_text(tool, args) if base != 'process_manage' else str(args.get('command') or '')
        if TAINT_PAY_RX.search(text):
            return 'pay'
        if TAINT_CRON_RX.search(text):
            return 'cron'
        if TAINT_EGRESS_RX.search(text):
            return 'egress'
        if _writes_rule_path(base, text):
            return 'rules'
        if TAINT_DESTRUCTIVE_RX.search(text):
            return 'destructive'
        return None
    if base in ('write_file', 'patch'):
        paths = _paths(args)
        if any(is_rule_path(p) for p in paths):
            return 'rules'
        if paths and not all(any(w in p + '/' for w in WORK_AREAS) for p in paths):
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
    if base == 'terminal':
        return is_read_only_command(command_text(tool, args))
    if base in FS_MUTATING_TOOLS or base in INTERNAL_WRITE_TOOLS or base in DELEGATION_TOOLS:
        return False
    return base in READ_ONLY_TOOLS or base.startswith(READ_PREFIXES) or is_browserish(tool)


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