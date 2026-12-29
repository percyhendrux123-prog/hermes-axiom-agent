"""What this owner trusts, read from ``<HERMES_HOME>/axiom/trust.json``. Nothing is built in.

    {
      "owned_hosts":         ["example.com", "*--mysite.netlify.app"],
      "trusted_mcp_servers": ["my_notes_server"],
      "untrusted_roots":     ["~/Clients"],
      "rule_paths":          ["TEAM-RULES.md"],
      "handoff_paths":       ["/journal.md"],
      "untrusted_tools":     ["client_inbox"],
      "screen_tools":        ["phone_run"]
    }

``owned_hosts`` and ``trusted_mcp_servers`` loosen a check, so a missing or malformed file grants
neither. The others name more things to watch: ``untrusted_tools`` are pieces of tool names whose results
come from outside, ``screen_tools`` are tools that drive a browser or a phone. A malformed file, or one that
another user owns or can write, is a configuration error: ``check()`` raises, a guard that enforces blocks, and
log records it.

An administrator can keep this file (and ``scopes.json`` and ``protected_patterns.txt``) in ``/etc/hermes-axiom-agent``.
A file there is used instead of the one in the Hermes home, and the agent's own user cannot change it.
"""
import json
import os
import re
import stat

FILENAME = 'trust.json'
LOCKED_DIR = '/etc/hermes-axiom-agent'
CAP = 256_000
KEYS = ('owned_hosts', 'trusted_mcp_servers', 'untrusted_roots', 'rule_paths', 'handoff_paths',
        'untrusted_tools', 'screen_tools')
MAX_ITEMS = 256
HOST_RX = re.compile(r'^(?:\*--)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$')
TOOL_RX = re.compile(r'^[a-z0-9_]{3,64}$')
SERVER_RX = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
# Hosts where anyone can publish: naming the whole host would trust every tenant on it.
SHARED_HOSTS = frozenset({
    'netlify.app', 'vercel.app', 'github.io', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com',
    'herokuapp.com', 'onrender.com', 'fly.dev', 'amazonaws.com', 's3.amazonaws.com', 'cloudfront.net',
    'blogspot.com', 'wordpress.com', 'ngrok.io', 'ngrok-free.app', 'googleapis.com', 'co.uk', 'com.au'})
_EMPTY = {key: () for key in KEYS}
_CACHE: dict = {}
_RX_CACHE: dict = {}


class TrustError(ValueError):
    """trust.json is unreadable or malformed."""


def owner_only(info) -> bool:
    """The file belongs to this user or root, and no other user can write it."""
    return info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022


def locked(name: str) -> str | None:
    """The administrator's copy of a settings file, when there is one."""
    path = os.path.join(LOCKED_DIR, name)
    return path if os.path.lexists(path) else None


def _path() -> str | None:
    """The administrator's file, else this home's, else the shared ``~/.hermes`` one. None when there is none."""
    found = locked(FILENAME)
    if found:
        return found
    for home in (os.environ.get('HERMES_HOME'), os.path.expanduser('~/.hermes')):
        if home:
            path = os.path.join(home, 'axiom', FILENAME)
            if os.path.lexists(path):
                return path
    return None


def _items(data: dict, key: str) -> list[str]:
    value = data.get(key, [])
    if (not isinstance(value, list) or len(value) > MAX_ITEMS
            or not all(isinstance(v, str) and v.strip() == v and len(v) > 2 for v in value)):
        raise TrustError(f'{FILENAME}: {key} must be a list of at most {MAX_ITEMS} plain strings')
    return value


def parse(text: str) -> dict:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise TrustError(f'{FILENAME} is not valid JSON') from exc
    if not isinstance(data, dict) or set(data) - set(KEYS):
        raise TrustError(f'{FILENAME} must be an object with only: {", ".join(KEYS)}')
    out = {key: tuple(_items(data, key)) for key in KEYS}
    for host in out['owned_hosts']:
        if not HOST_RX.match(host) or host in SHARED_HOSTS or host.removeprefix('*--') in SHARED_HOSTS:
            raise TrustError(f'{FILENAME}: owned_hosts takes lower-case host names you alone publish on')
    for server in out['trusted_mcp_servers']:
        if not SERVER_RX.match(server):
            raise TrustError(f'{FILENAME}: trusted_mcp_servers takes plain server names')
    out['trusted_mcp_servers'] = tuple(s.replace('-', '_') for s in out['trusted_mcp_servers'])
    roots = tuple(os.path.expanduser(r).rstrip('/') for r in out['untrusted_roots'])
    home = os.path.expanduser('~').rstrip('/')
    if not all(r.startswith(home + '/') for r in roots):
        raise TrustError(f'{FILENAME}: untrusted_roots takes folders inside your home directory')
    out['untrusted_roots'] = roots
    for key in ('untrusted_tools', 'screen_tools'):
        if not all(TOOL_RX.match(name) for name in out[key]):
            raise TrustError(f'{FILENAME}: {key} takes lower-case tool names')
    return out


def check() -> dict:
    """The parsed file, or empty lists when there is none. Raises TrustError. Cached by file identity."""
    path = _path()
    if path is None:
        return _EMPTY
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise TrustError(f'{FILENAME} unreadable') from exc
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > CAP:
            raise TrustError(f'{FILENAME} is not a regular file under {CAP} bytes')
        if not owner_only(info):
            raise TrustError(f'{FILENAME} belongs to, or can be written by, another user')
        stamp = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_mode, info.st_uid)
        hit = _CACHE.get(path)
        if hit and hit[0] == stamp:
            if isinstance(hit[1], TrustError):
                raise TrustError(str(hit[1]))
            return hit[1]
        try:
            parsed = parse(handle.read(CAP + 1).decode('utf-8'))
        except UnicodeDecodeError as exc:
            raise TrustError(f'{FILENAME} is not UTF-8') from exc
        except TrustError as exc:
            _CACHE[path] = (stamp, exc)
            raise
    _CACHE[path] = (stamp, parsed)
    return parsed


def get(key: str) -> tuple:
    """One list; empty on any error (the gate reports the error through ``check()``)."""
    try:
        return check()[key]
    except TrustError:
        return ()


def is_owned(host: str) -> bool:
    for own in get('owned_hosts'):
        if own.startswith('*--'):
            label, _, rest = host.partition('.')
            site, _, parent = own[3:].partition('.')
            if rest == parent and label.endswith('--' + site):
                return True
        elif host == own or host.endswith('.' + own):
            return True
    return False


class OwnerPathRx:
    """A built-in path pattern plus the owner's own names for the same kind of file."""

    def __init__(self, rx, key: str):
        self.rx, self.key = rx, key

    def search(self, text: str):
        found = self.rx.search(text)
        rx = None if found else self._extra()
        return rx.search(text) if rx else found

    def finditer(self, text: str):
        yield from self.rx.finditer(text)
        rx = self._extra()
        if rx:
            yield from rx.finditer(text)

    def _extra(self):
        extra = get(self.key)
        if not extra:
            return None
        rx = _RX_CACHE.get((self.key, extra))
        if rx is None:
            rx = _RX_CACHE[(self.key, extra)] = re.compile('|'.join(re.escape(x) for x in extra), re.I)
        return rx
