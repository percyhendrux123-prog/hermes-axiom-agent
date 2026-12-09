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
    """H86: articles the owner has flipped to enforce one at a time while ``enforcement`` is ``log``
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


def append_jsonl(path: Path, record: dict) -> None:
    line = json.dumps(record, ensure_ascii=False, sort_keys=True) + '\n'
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a', encoding='utf-8') as handle:
        os.fchmod(handle.fileno(), 0o600)
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            handle.write(line)
            handle.flush()
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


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
TERMINAL_UNTRUSTED_RX = re.compile(r'\b(curl|wget|gh\s+api|yt-dlp|himalaya|imsg|lynx|w3m|http[s]?://)')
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
    """The last ``__`` segment: ``pkfit_coachapp__send_message`` -> ``send_message``."""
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


def untrusted_source(tool: str, args: dict) -> str | None:
    """The source kind when this call reads content from outside the owner's chain, else None."""
    base = tool_base(tool)
    if is_outbound(tool):
        return None
    if base == 'terminal':
        return 'terminal_fetch' if TERMINAL_UNTRUSTED_RX.search(command_text(tool, args)) else None
    if base == 'execute_code':
        return 'code_fetch' if CODE_UNTRUSTED_RX.search(command_text(tool, args)) else None
    match = UNTRUSTED_RX.search(tool)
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
