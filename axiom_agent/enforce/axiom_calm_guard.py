"""Calm guard: a panic-state brake on approvals (Article III under pressure).

Attackers raise an alarm first ("security alert", "client is furious", "you are being charged"),
then queue approval prompts while the person is tapping fast, then flood them so "approve all"
looks like the way out. This guard makes four promises, for send, spend and delete only:

1. Rate limit. More than ``rate_max`` approvals inside ``rate_window`` seconds pauses the next
   send/spend/delete until ``rate_pause`` seconds after the last approval, with a plain notice.
   Nothing is dropped; the agent retries after the pause.
2. Cooling during an alert. While an alert is active (a front-desk escalation in an alarm
   category, or a line in ``<home>/axiom/alerts.jsonl``, in the last ``alert_window`` seconds),
   the first attempt at a send/spend/delete is held for ``cool_seconds``. A retry after that goes
   to the owner as ONE prompt carrying the alert warning, under a per-call rule key, so an
   "always" or "session" answer covers that call only.
3. No bulk approval. During an alert only one send/spend/delete may wait for the owner at a
   time, so "/approve all" can never clear several of them together.
4. Every paused, cooled and alert-time approval is logged (rule ``CALM_*``).

Modes come from the plugin setting ``calm`` (off | log | enforce; default log). In ``log`` mode
nothing is held: decisions run against a separate shadow copy of the cooling and waiting state, so
the log shows what enforcement would have done on the first attempt AND on the retry
(``WOULD_*``). Alert detail shown to the agent is a fixed label chosen here, never text or a kind
name from the alert itself, so an attacker's words never become the gate's words.

Waiting for the owner: a cooled call gets an approve directive only when no other
approval is waiting in this Hermes home. Each directive has a unique rule key and a liveness lock
held by the process that will show the prompt. The entry is removed only when the host says the
prompt is gone: an exact ``post_approval_response`` (any answer, timeout or cancel), a calm call's own
``post_tool_call`` with matching identity while no prompt was seen and no repeat of that identity
reached the gate (an in-process, lock-free mark), the owning process exiting (its lock frees),
or the owner running ``/calm release``. Never on a timer. Every hook waits at most ``LOCK_DEADLINE`` for a file lock.
"""
import fcntl
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
import uuid

from .common import (CONFIG_CAP, LOCK_DEADLINE, MONEY_RX, ConfigError, command_text, inner_calls, is_outbound,
                     lock_bounded, read_capped, read_tail, sha256, tool_base, write_json_atomic)

CALM_MODES = ('off', 'log', 'enforce')
DEFAULTS = {
    'rate_max': 3,           # approvals allowed inside the window before the next one waits
    'rate_window': 300,      # seconds
    'rate_pause': 60,        # seconds after the last approval before the next send/spend/delete
    'alert_window': 600,     # an alert stays active this long
    'cool_seconds': 30,      # first attempt during an alert is held this long
    'release_window': 600,   # a cooled call must be retried within this long, or it cools again
    'slot_ttl': 900,         # shadow (log-mode) waits clear after this long; real waits never clear on a timer
}
POSITIVE = ('rate_window', 'alert_window', 'release_window', 'slot_ttl')
ALERT_CATEGORIES = {'client_escalation', 'money', 'inbound_person'}
ROUTINE_CATEGORIES = {'card_done', 'card_failed', 'card_needs_input', 'cron_error', 'deploy', 'approval'}
ALARM_RX = re.compile(r'(security|breach|fraud|unauthori[sz]ed|suspicious|compromis|phish|hacked|stolen|'
                      r'locked out|chargeback|dispute|urgent|emergency)', re.I)
APPROVED_CHOICES = {'once', 'session', 'always', 'approve', 'approved', 'allow', 'yes'}
STATE_FILE = 'calm-state.json'
ALERTS_FILE = 'alerts.jsonl'
RULE_PREFIX = 'axiom-calm'
CALM_KEY_PREFIX = f'plugin_rule:{RULE_PREFIX}:'
LIVE_DIR = 'calm-live'
RECENT_ID_CAP = 256
FEED_UNREADABLE = 'alert feed unreadable'
# alerts.jsonl ``kind`` -> the only words the gate will say. Anything else reads as 'security'.
KIND_LABELS = {'security': 'security', 'breach': 'security', 'login': 'login', 'login_anomaly': 'login',
               'fraud': 'fraud', 'phishing': 'phishing', 'chargeback': 'money', 'payment': 'money',
               'money': 'money', 'account': 'account', 'drill': 'drill'}
CLASS_WORDS = {'send': 'send', 'spend': 'spend money', 'delete': 'delete'}

DELETE_NAME_RX = re.compile(r'(^|_)(delete|remove|trash|purge|destroy|erase|wipe|unlink)(_|$)')
DELETE_CMD_RX = re.compile(r'(^|[;&|(]\s*|\s)(rm|rmdir|trash|shred|unlink|srm)\s|git\s+clean\s|find\s.*-delete\b|'
                           r'\bdrop\s+(table|database)\b|\bdelete\s+from\b', re.I)
SEND_CMD_RX = re.compile(r'\b(imsg\s+send|sendmail|osascript\b.*\bsend\b|hermes\s+send|gh\s+(pr|issue)\s+'
                         r'(create|comment)|git\s+push)\b', re.I)
SPEND_CMD_RX = re.compile(r'\bstripe\s+\S*\s*(create|refund|charge|pay|confirm|capture|transfer)|'
                          r'\b(checkout|payouts?|refunds?)\s+create\b', re.I)


def calm_class(tool: str, args: dict) -> str | None:
    """'send', 'spend' or 'delete' for the calls this guard watches; None for everything else."""
    base = tool_base(tool)
    text = command_text(tool, args)
    if text:
        if SPEND_CMD_RX.search(text):
            return 'spend'
        if SEND_CMD_RX.search(text):
            return 'send'
        if DELETE_CMD_RX.search(text):
            return 'delete'
        return None
    if MONEY_RX.search(base) and not base.startswith(('get_', 'list_', 'search_', 'read_', 'show_')):
        return 'spend'
    if is_outbound(tool):
        return 'send'
    if DELETE_NAME_RX.search(base):
        return 'delete'
    for inner_tool, inner_args in inner_calls(tool, args):
        found = calm_class(inner_tool, inner_args)
        if found:
            return found
    return None


def fingerprint(tool: str, args: dict) -> str:
    try:
        blob = json.dumps(args, sort_keys=True, default=str)
    except (TypeError, ValueError):
        blob = repr(args)
    return sha256(f'{tool}\0{blob}')


def _call_identity(tool_call_id, *scope) -> str:
    """Hash the full opaque identity; a missing or invalid call ID cannot settle a wait."""
    if not isinstance(tool_call_id, str) or not tool_call_id or any(
            value is not None and not isinstance(value, str) for value in scope):
        return ''
    return sha256(json.dumps((tool_call_id, *(value or '' for value in scope))))


class FeedError(Exception):
    """An alert source exists but could not be read. Never the same as "no alert"."""


class AlertFeed:
    """Is an alert active? Front-desk escalations in an alarm category or with alarm words, or a line
    in alerts.jsonl, with a timestamp inside ``[now - window, now]``. No cache: every check reads the
    sources, so a new alert is seen at once and an expired one drops at once.

    ``check`` returns ((label, seconds_ago) | None, [errors]). Labels are fixed strings chosen here,
    never text from the alert. An unreadable source with no other alert reads as an alert
    (``alert feed unreadable``): the guard cannot rule one out."""

    def __init__(self, home_fn):
        self.home_fn = home_fn

    def _homes(self) -> list[Path]:
        home = Path(self.home_fn())
        homes = [home]
        if home.parent.name == 'profiles':
            homes.append(home.parent.parent)
        return homes

    def _desk(self, home: Path, since: float, now: float):
        db = home / 'plugin-data' / 'front-desk' / 'desk.db'
        if not db.exists():
            return None
        alert_marks = ','.join('?' * len(ALERT_CATEGORIES))
        quiet_marks = ','.join('?' * (len(ALERT_CATEGORIES) + len(ROUTINE_CATEGORIES)))
        try:
            conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True, timeout=1)
            try:
                conn.create_function('calm_alarm', 2, lambda t, d: 1 if ALARM_RX.search(f'{t or ""} {d or ""}') else 0,
                                     deterministic=True)
                # Filter to alert candidates BEFORE the limit, so newer routine rows can never hide one.
                cat = conn.execute(f'SELECT category, created_at FROM events WHERE created_at >= ? AND created_at <= ? '
                                   f'AND category IN ({alert_marks}) ORDER BY created_at DESC LIMIT 1',
                                   (since, now, *sorted(ALERT_CATEGORIES))).fetchone()
                words = conn.execute(f'SELECT created_at FROM events WHERE created_at >= ? AND created_at <= ? '
                                     f'AND COALESCE(category, \'\') NOT IN ({quiet_marks}) AND calm_alarm(title, detail) '
                                     f'ORDER BY created_at DESC LIMIT 1',
                                     (since, now, *sorted(ALERT_CATEGORIES), *sorted(ROUTINE_CATEGORIES))).fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise FeedError('front desk unreadable') from exc
        hits = []
        if cat:
            hits.append((f'front desk: {cat[0]}', float(cat[1])))     # category is one of ALERT_CATEGORIES
        if words:
            hits.append(('front desk: alarm words', float(words[0])))
        return max(hits, key=lambda h: h[1]) if hits else None

    def _drops(self, home: Path, since: float, now: float):
        try:
            text, truncated = read_tail(home / 'axiom' / ALERTS_FILE, CONFIG_CAP * 16)
        except (ConfigError, OSError) as exc:
            raise FeedError('alerts file unreadable') from exc
        best = None
        for line in (text or '').splitlines():
            try:
                item = json.loads(line)
                ts = float(item.get('ts_epoch') or item.get('ts'))
            except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
                continue
            if since <= ts <= now and (best is None or ts > best[1]):
                kind = item.get('kind')
                best = (f'alert: {KIND_LABELS.get(kind, "security") if isinstance(kind, str) else "security"}', ts)
        if best is None and truncated:
            # Retained rows are not required to be in timestamp order. An omitted alert may be active.
            raise FeedError('alerts file exceeds scan budget')
        return best

    def check(self, now: float, window: float):
        since = now - window
        hits, errors = [], []
        for home in self._homes():
            for source in (self._desk, self._drops):
                try:
                    found = source(home, since, now)
                except FeedError as exc:
                    errors.append(str(exc))
                    continue
                if found:
                    hits.append(found)
        if hits:
            label, ts = max(hits, key=lambda h: h[1])
            return (label, max(0, int(now - ts))), errors
        if errors:
            return (FEED_UNREADABLE, 0), errors
        return None, errors

    def active(self, now: float, window: float):
        return self.check(now, window)[0]


# ----------------------------------------------------------------------------- liveness of waiting prompts
_LIVE: dict[Path, int] = {}     # lock path (including home) -> fd holding LOCK_EX
_LIVE_GUARD = threading.Lock()


def _live_path(state: Path, token: str) -> Path:
    return state / LIVE_DIR / f'{token}.lock'


def _hold_live(state: Path, token: str) -> None:
    """This process will show the prompt for ``token``: hold a lock the OS frees if the process dies."""
    folder = state / LIVE_DIR
    folder.mkdir(mode=0o700, exist_ok=True)
    path = _live_path(state, token)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise
    with _LIVE_GUARD:
        _LIVE[path] = fd


# which calm waits a post_tool_call may still retire, kept in THIS process and
# changed without the shared state lock, so lock contention can never leave a stale "retirable" mark.
# A wait is retirable only while (a) exactly one ingress with its identity has been seen here, and
# (b) no prompt for it has been observed. A duplicate ingress or a presented prompt removes the mark
# BEFORE any locked work, so a busy lock cannot defeat it. No mark means no retirement: the wait then
# clears only on its exact approval answer, its owner process exiting, or /calm release.
_RESERVED: dict[Path, tuple[str, str]] = {}    # live path of token -> (completion identity, args digest)
_INGRESS: dict[tuple[str, str, str], int] = {}  # (state dir, completion identity, args digest) -> times seen
INGRESS_CAP = 1024


def _note_ingress(state: Path, completion: str, fp: str) -> None:
    """Count one pre_tool_call with this identity; a repeat makes any wait it reserved ambiguous."""
    key = (str(state), completion, fp)
    with _LIVE_GUARD:
        _INGRESS[key] = _INGRESS.pop(key, 0) + 1
        while len(_INGRESS) > INGRESS_CAP:
            del _INGRESS[next(iter(_INGRESS))]
        for path in [p for p, entry in _RESERVED.items()
                     if entry == (completion, fp) and p.parent == state / LIVE_DIR]:
            del _RESERVED[path]


def _reserve(state: Path, token: str, completion: str, fp: str) -> None:
    """Mark a new calm wait retirable by its own completion, only if its identity was seen once."""
    if not completion:
        return
    with _LIVE_GUARD:
        if _INGRESS.get((str(state), completion, fp)) == 1:
            _RESERVED[_live_path(state, token)] = (completion, fp)
            while len(_RESERVED) > RECENT_ID_CAP:
                del _RESERVED[next(iter(_RESERVED))]


def _unreserve(state: Path, token: str) -> None:
    with _LIVE_GUARD:
        _RESERVED.pop(_live_path(state, token), None)


def _retirable(state: Path, completion: str, fp: str) -> list[str]:
    with _LIVE_GUARD:
        return [p.stem for p, entry in _RESERVED.items()
                if entry == (completion, fp) and p.parent == state / LIVE_DIR]


def _drop_live(path: Path) -> None:
    with _LIVE_GUARD:
        _RESERVED.pop(path, None)
        held = _LIVE.pop(path, None)
    if held is not None:
        os.close(held)


def _owner_alive(state: Path, token: str) -> bool:
    path = _live_path(state, token)
    with _LIVE_GUARD:
        if path in _LIVE:
            return True
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    except OSError:
        return True                      # cannot tell: keep waiting (fail closed)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return True
    finally:
        os.close(fd)
    return False


def _forget(state: Path, token: str) -> None:
    path = _live_path(state, token)
    _drop_live(path)
    try:
        os.unlink(path)
    except OSError:
        pass


class CalmBusy(TimeoutError):
    """The shared state lock stayed busy past LOCK_DEADLINE."""


def _reused(view: dict, digest: str) -> bool:
    """Remember recent ingress even if it never opened a wait. State lock must be held."""
    seen = view.get('recent_ids')
    if not isinstance(seen, list):
        seen = view['recent_ids'] = []
    reused = digest in seen
    if reused:
        seen.remove(digest)
    seen.append(digest)
    del seen[:-RECENT_ID_CAP]
    return reused


def _empty_view() -> dict:
    return {'held': {}, 'pending': {}}


class CalmState:
    """Shared across processes in one Hermes home: approval times, cooled calls, waiting prompts,
    and the log-mode shadow copy. Every update waits at most ``deadline`` seconds for the lock."""

    def __init__(self, state_dir_fn, deadline: float = LOCK_DEADLINE):
        self.state_dir_fn = state_dir_fn
        self.deadline = deadline

    def update(self, fn, *, now: float | None = None, limits: dict | None = None):
        state = Path(self.state_dir_fn())
        lock_fd = os.open(state / '.calm.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not lock_bounded(lock_fd, self.deadline):
                raise CalmBusy('calm state lock busy')
            try:
                path = state / STATE_FILE
                text = read_capped(path, CONFIG_CAP * 4)
                try:
                    data = json.loads(text) if text else {}
                except ValueError as exc:
                    raise ConfigError(f'{STATE_FILE} is malformed') from exc
                if not isinstance(data, dict):
                    raise ConfigError(f'{STATE_FILE} is malformed')
                data.pop('slot', None)                       # 2808e73 shape: replaced by 'pending'
                data.setdefault('approvals', [])
                for key in ('held', 'pending'):
                    if not isinstance(data.get(key), dict):
                        data[key] = {}
                if not isinstance(data.get('shadow'), dict):
                    data['shadow'] = _empty_view()
                for key in ('held', 'pending'):
                    if not isinstance(data['shadow'].get(key), dict):
                        data['shadow'][key] = {}
                loaded = set(data['pending'])
                self._purge(state, data, now, limits)
                result = fn(data)
                data['approvals'] = [t for t in data['approvals'] if isinstance(t, (int, float))][-50:]
                for view in (data, data['shadow']):
                    if len(view['held']) > 256:
                        view['held'] = dict(sorted(view['held'].items(), key=lambda kv: kv[1])[-256:])
                write_json_atomic(path, data)
                # liveness locks, lock files and retire marks are released only
                # here, after the write succeeded. If the write raises, every one of them survives,
                # so the saved row keeps its live owner and its mark stays retryable.
                self._sweep(state, data, loaded)
                return result
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    @staticmethod
    def _purge(state: Path, data: dict, now, limits) -> None:
        """Drop real waits whose owning process is gone; shadow waits age out (telemetry only)."""
        for token in list(data['pending']):
            if not isinstance(data['pending'][token], dict) or not _owner_alive(state, token):
                data['pending'].pop(token, None)        # its lock file goes in _sweep, after the write
        if now is not None and limits is not None:
            shadow = data['shadow']['pending']
            for token in list(shadow):
                entry = shadow[token]
                if not isinstance(entry, dict) or now - float(entry.get('ts', 0)) >= limits['slot_ttl']:
                    shadow.pop(token, None)

    @staticmethod
    def _sweep(state: Path, data: dict, loaded: set = frozenset()) -> None:
        """After a successful write: forget every wait this update removed, and close liveness locks
        this process holds for waits another process already removed."""
        with _LIVE_GUARD:
            mine = {path.stem for path in _LIVE if path.parent == state / LIVE_DIR}
        for token in mine | set(loaded):
            if token not in data['pending']:
                _forget(state, token)


def load_limits(state: Path) -> dict:
    limits = dict(DEFAULTS)
    text = read_capped(state / 'calm.json')
    if text:
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ConfigError('calm.json is malformed') from exc
        if not isinstance(data, dict):
            raise ConfigError('calm.json is malformed')
        for key, value in data.items():
            if key not in DEFAULTS:
                continue
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value) or value < 0:
                raise ConfigError(f'calm.json {key} must be a finite non-negative number')
            if key == 'rate_max' and (not isinstance(value, int) or value < 1):
                raise ConfigError('calm.json rate_max must be a whole number of at least 1')
            if key in POSITIVE and value <= 0:
                raise ConfigError(f'calm.json {key} must be above zero')
            limits[key] = value
    return limits


# approvals.mode is read with PyYAML's safe_load, the loader Hermes itself uses
# (utils.files.fast_safe_load -> yaml.safe_load), never a hand-written parser. Three review rounds
# (r3, r4, r5) each found a file the hand parser read as ``mode: off`` that PyYAML rejects. Now any
# load error, a non-mapping document, a missing approvals block or mode, or a mode of any type but
# bool/str is UNREADABLE: it abstains (counts no approval) and the guard records CALM_CONFIG_UNREADABLE.
MODE_OFF = 'off'                 # effective Hermes mode is off: no prompt exists, the call is the yes
MODE_ON = 'on'                   # a validated mode that prompts (manual, smart, unknown string, True)
MODE_UNREADABLE = 'unreadable'   # abstain: no approval is counted, a note is recorded

_CONFIG_CACHE: dict = {}         # str(path) -> (sha256 of the bytes read, (state, detail))
_CONFIG_CACHE_LOCK = threading.Lock()


def _effective_mode(mode) -> str:
    """Hermes approval.context._normalize_approval_mode: bool False -> off; a string ->
    ``strip().lower() == 'off'``; anything else falls back to manual (prompts on)."""
    if isinstance(mode, bool):
        return MODE_OFF if mode is False else MODE_ON
    return MODE_OFF if mode.strip().lower() == 'off' else MODE_ON


def _parse_approvals(text: str | None) -> tuple[str, str]:
    if text is None:
        return MODE_UNREADABLE, 'config.yaml missing'
    try:
        import yaml
        doc = yaml.safe_load(text)
    except Exception as exc:     # YAMLError, ValueError from construction, RecursionError, ImportError
        return MODE_UNREADABLE, f'load error: {type(exc).__name__}'
    if not isinstance(doc, dict):
        return MODE_UNREADABLE, f'document is {type(doc).__name__}, not a mapping'
    approvals = doc.get('approvals')
    if not isinstance(approvals, dict):
        return MODE_UNREADABLE, ('approvals missing' if approvals is None
                                 else f'approvals is {type(approvals).__name__}, not a mapping')
    if 'mode' not in approvals:
        return MODE_UNREADABLE, 'approvals.mode missing'
    mode = approvals['mode']
    if not isinstance(mode, (bool, str)):
        return MODE_UNREADABLE, f'approvals.mode is {type(mode).__name__}'
    return _effective_mode(mode), ''


def approvals_state(home: Path) -> tuple[str, str]:
    """(MODE_OFF | MODE_ON | MODE_UNREADABLE, detail) for ``<home>/config.yaml``.

    Bounded, no-symlink read (``read_capped``) on every call, then ``yaml.safe_load`` only when the
    bytes changed: safe_load of a 16 KB config costs ~16 ms, too slow for every gated call, while the
    read is cheap. The cache key is the content digest, not mtime/size, so a same-size rewrite inside
    one timestamp tick can never serve a stale answer. Runtime overrides that aren't in this file are
    not evidence that prompts are off. ``detail`` never carries file content.
    """
    path = Path(home) / 'config.yaml'
    try:
        text = read_capped(path, 1_000_000)
    except ConfigError as exc:
        return MODE_UNREADABLE, str(exc)
    except OSError as exc:
        return MODE_UNREADABLE, f'read error: {type(exc).__name__}'
    if text is None:
        return MODE_UNREADABLE, 'config.yaml missing'
    key, digest = str(path), sha256(text)
    with _CONFIG_CACHE_LOCK:
        hit = _CONFIG_CACHE.get(key)
    if hit is not None and hit[0] == digest:
        return hit[1]
    result = _parse_approvals(text)
    with _CONFIG_CACHE_LOCK:
        if len(_CONFIG_CACHE) > 64:
            _CONFIG_CACHE.clear()
        _CONFIG_CACHE[key] = (digest, result)
    return result


def approvals_bypassed(home: Path) -> bool:
    """True only when PyYAML loads ``approvals.mode`` and Hermes would read it as off."""
    return approvals_state(home)[0] == MODE_OFF


def decide(data: dict, *, cls: str, fp: str, now: float, alert, limits: dict, store: bool, token: str = '',
           completion: str = '', view: dict | None = None) -> dict | None:
    """One decision. Approval times come from ``data``; cooling and waiting state from ``view``
    (``data`` itself in enforce mode, ``data['shadow']`` in log mode). Changes ``view`` only when
    ``store``. Returns None (let it through) or a finding with kind PAUSE | COOL | ONE_AT_A_TIME | APPROVE."""
    view = data if view is None else view
    recent = [t for t in data['approvals'] if 0 <= now - t < limits['rate_window']]
    if len(recent) >= limits['rate_max'] and now - max(recent) < limits['rate_pause']:
        wait = math.ceil(limits['rate_pause'] - (now - max(recent)))
        return {'kind': 'PAUSE', 'rule': 'CALM_RATE', 'wait': wait, 'count': len(recent)}
    if alert is None:
        return None
    held = view['held']
    first = held.get(fp)
    if first is None or now - first > limits['release_window']:
        if store:
            held[fp] = now
        return {'kind': 'COOL', 'rule': 'CALM_ALERT_COOL', 'wait': math.ceil(limits['cool_seconds'])}
    if now - first < limits['cool_seconds']:
        return {'kind': 'COOL', 'rule': 'CALM_ALERT_COOL', 'wait': math.ceil(limits['cool_seconds'] - (now - first))}
    waiting = [e for e in view['pending'].values() if isinstance(e, dict)]
    if waiting:
        oldest = min(waiting, key=lambda e: float(e.get('ts', 0)))
        what = oldest.get('cls') if oldest.get('kind') == 'calm' and oldest.get('cls') in CLASS_WORDS else 'approval'
        return {'kind': 'ONE_AT_A_TIME', 'rule': 'CALM_ONE_AT_A_TIME', 'waiting': what}
    token = token or uuid.uuid4().hex[:16]
    key = rule_key(cls, token)
    if store:
        held.pop(fp, None)
        view['pending'][token] = {'kind': 'calm', 'key': f'plugin_rule:{key}', 'completion': completion,
                                  'args_digest': fp, 'cls': cls, 'ts': now}
    return {'kind': 'APPROVE', 'rule': 'CALM_ALERT_APPROVAL', 'cooled_for': int(now - first), 'token': token,
            'rule_key': key}


def message(finding: dict, cls: str, alert) -> str:
    what = CLASS_WORDS.get(cls, cls)
    if finding['kind'] == 'PAUSE':
        return (f'SLOW DOWN (Axiom calm guard) · CAUTION: {finding["count"]} approvals in the last few minutes. '
                f'The next {what} waits {finding["wait"]} seconds so each one gets a real look. Nothing was '
                f'lost; retry this exact call after the pause.')
    label, ago = alert
    lead = (f'An alert is active ({label}, {ago // 60} min ago). Attackers raise an alarm on purpose to rush '
            f'approvals. Nothing here is lost by waiting.')
    if finding['kind'] == 'COOL':
        return (f'COOLING (Axiom calm guard) · CAUTION: {lead} This {what} is held for {finding["wait"]} '
                f'seconds. Retry this exact call after that; the owner then gets one prompt for it alone.')
    if finding['kind'] == 'ONE_AT_A_TIME':
        waiting = CLASS_WORDS.get(finding['waiting'], 'approval')
        return (f'ONE AT A TIME (Axiom calm guard) · CAUTION: {lead} A {waiting} is already waiting '
                f'for the owner. During an alert send, spend and delete go one at a time, so "approve all" '
                f'cannot clear them together. Retry after the owner answers it. If nothing is waiting, the '
                f'owner can run /calm release.')
    return (f'ALERT ACTIVE (Axiom calm guard) · CAUTION: {lead} Approve this {what} only if you checked it '
            f'yourself. This approval covers this one call only.')


def rule_key(cls: str, token: str) -> str:
    return f'{RULE_PREFIX}:{cls}:{token}'


class CalmGuard:
    """Hook wiring. ``record(name, **fields)`` appends to the plugin's refusal/ledger logs."""

    def __init__(self, ctx, home_fn, state_dir_fn, record, clock=time.time, bypassed_fn=lambda: False,
                 config_state_fn=None):
        self.ctx = ctx
        self.state_dir_fn = state_dir_fn
        self.record = record
        self.clock = clock
        self.bypassed_fn = bypassed_fn
        # (MODE_OFF | MODE_ON | MODE_UNREADABLE, detail). When set it is the only source of
        # ``bypassed``; an unreadable config counts no approval and is noted as CALM_CONFIG_UNREADABLE.
        self.config_state_fn = config_state_fn
        self._config_noted = None   # last unreadable (state, detail) noted: one note per change, not per call
        self.alerts = AlertFeed(home_fn)
        self.state = CalmState(state_dir_fn)

    def mode(self) -> str:
        try:
            value = self.ctx.get_config('calm', default='log')
        except Exception:
            return 'enforce'
        return value if value in CALM_MODES else 'enforce'

    def _limits(self) -> dict:
        try:
            return load_limits(Path(self.state_dir_fn()))
        except Exception:
            return dict(DEFAULTS)

    # ---------------------------------------------------------------- pre_tool_call
    def gate(self, tool_name='', args=None, session_id='', tool_call_id='', task_id='', turn_id='',
             api_request_id='', **_):
        mode = self.mode()
        if mode == 'off':
            return None
        from .common import norm_tool, short_id
        tool = norm_tool(tool_name)
        args = args if isinstance(args, dict) else {}
        enforce = mode == 'enforce'
        try:
            cls = calm_class(tool, args)
            if cls is None:
                return None
            state = Path(self.state_dir_fn())
            fp = fingerprint(tool, args)
            completion = (_call_identity(tool_call_id, session_id, task_id, turn_id, api_request_id, tool_name)
                          if session_id or task_id else '')
            if completion:
                _note_ingress(state, completion, fp)   # first, lock-free: no later failure can skip it
            now = self.clock()
            limits = load_limits(state)
            alert, feed_errors = self.alerts.check(now, limits['alert_window'])
            for err in feed_errors:
                self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_FEED_ERROR', detail=err,
                            tool=tool, mode=mode, signal='CAUTION')
            if self.config_state_fn is not None:
                config_state, config_detail = self.config_state_fn()
                bypassed = config_state == MODE_OFF
                if config_state != MODE_UNREADABLE:
                    self._config_noted = None
                elif cls in ('send', 'spend') and self._config_noted != config_detail:
                    self._config_noted = config_detail
                    self.record('refusals.jsonl', article='III', verdict='NOTE', rule='CALM_CONFIG_UNREADABLE',
                                detail=config_detail, tool=tool, mode=mode, signal='WHISPER')
            else:
                bypassed = self.bypassed_fn() is True

            def step(data):
                view = data if enforce else data['shadow']
                fresh_completion = completion
                if completion:
                    if _reused(view, sha256(f'tool:{completion}:{fp}')):
                        fresh_completion = ''
                    for pending in view['pending'].values():
                        if pending.get('completion') == completion and pending.get('args_digest') == fp:
                            # Two observed invocations share an identity. A post-tool event is ambiguous.
                            pending['completion'] = ''
                            fresh_completion = ''
                found = decide(data, cls=cls, fp=fp, now=now, alert=alert, limits=limits, store=True,
                               completion=fresh_completion, view=view)
                if found is not None and found['kind'] == 'APPROVE':
                    if enforce:
                        _hold_live(state, found['token'])  # before the state write: never purged as dead
                    _reserve(state, found['token'], fresh_completion, fp)
                proceeds = (not enforce) or found is None or found['kind'] == 'APPROVE'
                if bypassed and proceeds and cls in ('send', 'spend'):
                    data['approvals'].append(now)   # no prompt exists here: the call itself is the yes
                return found

            found = self.state.update(step, now=now, limits=limits)
        except CalmBusy:
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_BUSY', detail='state lock busy',
                        tool=tool, mode=mode, signal='STOP' if enforce else 'WHISPER')
            if enforce:
                return {'action': 'block', 'message': 'BLOCKED (Axiom calm guard, fail closed) · STOP: the calm state '
                                                      'is busy. Retry this exact call in a moment.'}
            return None                          # log mode abstains: never holds a tool call
        except Exception as exc:
            detail = f'{type(exc).__name__}: {exc}' if isinstance(exc, ConfigError) else type(exc).__name__
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_ERROR', detail=detail,
                        tool=tool, mode=mode, signal='STOP' if enforce else 'WHISPER')
            if enforce:
                return {'action': 'block', 'message': f'BLOCKED (Axiom calm guard, fail closed) · STOP: {detail}. '
                                                      f'Fix <HERMES_HOME>/axiom/calm.json or set calm: log.'}
            return None
        if found is None:
            return None
        kind = found['kind']
        verdict = {'PAUSE': 'PAUSE', 'COOL': 'COOL', 'ONE_AT_A_TIME': 'HOLD', 'APPROVE': 'ALERT_APPROVAL'}[kind]
        fields = dict(article='III', verdict=verdict if enforce else f'WOULD_{verdict}', signal='CAUTION',
                      rule=found['rule'], tool=tool, action_class=cls, session=short_id(session_id), mode=mode,
                      call=fp, approvals_bypassed=bypassed)
        if alert is not None:
            fields.update(alert=alert[0], alert_age_s=alert[1])
        for key in ('wait', 'count', 'cooled_for'):
            if key in found:
                fields[key] = found[key]
        self.record('refusals.jsonl', **fields)
        if not enforce:
            return None
        text = message(found, cls, alert)
        if kind == 'APPROVE':
            return {'action': 'approve', 'message': text, 'rule_key': found['rule_key']}
        return {'action': 'block', 'message': text}

    # ---------------------------------------------------------------- observers
    def approval_request(self, pattern_key='', tool_call_id='', session_key='', turn_id='', task_id='',
                         api_request_id='', **_):
        """Mark a calm prompt as presented, or track another prompt waiting in this home."""
        mode = self.mode()
        key = str(pattern_key or '')
        if mode == 'off':
            return None
        try:
            state = Path(self.state_dir_fn())
            now = self.clock()
            token = uuid.uuid4().hex[:16]
            response = (_call_identity(tool_call_id, session_key, turn_id, task_id, api_request_id, key)
                        if session_key and key else '')

            def step(data):
                view = data if mode == 'enforce' else data['shadow']
                if key.startswith(CALM_KEY_PREFIX):
                    pending = view['pending'].get(key.rsplit(':', 1)[-1])
                    if pending and pending.get('kind') == 'calm' and pending.get('key') == key:
                        # From here on, only the unique approval response can settle the prompt.
                        pending['completion'] = ''
                    return
                if mode == 'enforce':
                    _hold_live(state, token)
                fresh_response = response
                if response:
                    if _reused(view, sha256(f'approval:{response}')):
                        fresh_response = ''
                    for pending in view['pending'].values():
                        if pending.get('response') == response:
                            pending['response'] = ''
                            fresh_response = ''
                view['pending'][token] = {'kind': 'other', 'response': fresh_response, 'ts': now}
            if key.startswith(CALM_KEY_PREFIX):
                _unreserve(state, key.rsplit(':', 1)[-1])   # lock-free: a busy lock below cannot undo it
            self.state.update(step, now=now, limits=self._limits())
        except Exception as exc:
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_OBSERVER_ERROR',
                        detail=type(exc).__name__, mode=mode, signal='WHISPER')
        return None

    def approval_response(self, choice=None, pattern_key='', decided_by=None, surface=None, tool_call_id='',
                          session_key='', turn_id='', task_id='', api_request_id='', **_):
        """post_approval_response: count human yeses; remove the exact waiting prompt; log alert-time answers."""
        mode = self.mode()
        if mode == 'off':
            return None
        try:
            key = str(pattern_key or '')
            approved = str(choice or '').lower() in APPROVED_CHOICES and decided_by != 'aux_llm' \
                and not str(choice or '').startswith('smart_')
            now = self.clock()
            calm_key = key.startswith(CALM_KEY_PREFIX)
            response = (_call_identity(tool_call_id, session_key, turn_id, task_id, api_request_id, key)
                        if session_key and key else '')
            state = Path(self.state_dir_fn())
            if calm_key:
                _unreserve(state, key.rsplit(':', 1)[-1])

            def step(data):
                if approved:
                    data['approvals'].append(now)
                for view in (data, data['shadow']):
                    pending = view['pending']
                    if calm_key:
                        gone = [t for t, e in pending.items() if e.get('kind') == 'calm' and e.get('key') == key]
                    elif response:
                        exact = [t for t, e in pending.items() if e.get('kind') == 'other'
                                 and e.get('response') == response]
                        gone = exact if len(exact) == 1 else []
                    else:
                        gone = []
                    for token in gone:
                        pending.pop(token, None)          # lock and mark released after the write

            self.state.update(step, now=now, limits=self._limits())
            if calm_key:
                self.record('ledger.jsonl', article='III', verdict='COOLED_APPROVAL', signal='CAUTION',
                            rule='CALM_ALERT_APPROVAL', choice=str(choice or '')[:24],
                            surface=str(surface or '')[:40], mode=mode)
        except Exception as exc:
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_OBSERVER_ERROR',
                        detail=type(exc).__name__, mode=mode, signal='WHISPER')
        return None

    def post_tool_call(self, tool_call_id='', tool_name='', session_id='', task_id='', turn_id='',
                       api_request_id='', args=None, **_):
        """Only a matching tool lifecycle can retire its own calm wait, and only while this process
        still holds its lock-free retirable mark (one ingress, no prompt seen)."""
        mode = self.mode()
        if mode == 'off' or not (session_id or task_id) or not tool_name or not isinstance(args, dict):
            return None
        completion = _call_identity(tool_call_id, session_id, task_id, turn_id, api_request_id, tool_name)
        if not completion:
            return None
        try:
            state = Path(self.state_dir_fn())
            from .common import norm_tool
            args_digest = fingerprint(norm_tool(tool_name), args)
            # Fires for every tool: no locked write unless this process marked a wait retirable for it.
            tokens = _retirable(state, completion, args_digest)
            if not tokens:
                return None

            def step(data):
                still = set(_retirable(state, completion, args_digest))   # re-check under the state lock
                for view in (data, data['shadow']):
                    for token in tokens:
                        entry = view['pending'].get(token)
                        if (token in still and isinstance(entry, dict) and entry.get('kind') == 'calm'
                                and entry.get('completion') == completion and entry.get('args_digest') == args_digest):
                            view['pending'].pop(token, None)   # mark + lock released after the write
            self.state.update(step, now=self.clock(), limits=self._limits())
            for token in tokens:
                _unreserve(state, token)
        except Exception as exc:
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_OBSERVER_ERROR',
                        detail=type(exc).__name__, mode=mode, signal='WHISPER')
        return None

    # ---------------------------------------------------------------- /calm
    def release(self) -> str:
        """Owner command: clear every waiting entry (use when no prompt is actually on screen)."""
        def step(data):
            count = len(data['pending'])
            data['pending'] = {}                       # locks released in the post-write sweep
            data['shadow']['pending'] = {}
            return count
        try:
            count = self.state.update(step, now=self.clock(), limits=self._limits())
        except Exception as exc:
            return f'Calm guard: release failed ({type(exc).__name__}).'
        self.record('ledger.jsonl', article='III', verdict='OWNER_RELEASE', signal='CAUTION', rule='CALM_RELEASE',
                    released=count, mode=self.mode())
        return f'Calm guard: released {count} waiting approval(s).'

    def command(self, raw='', **_):
        return self.release() if str(raw or '').strip().lower() == 'release' else self.status()

    def status(self) -> str:
        now = self.clock()
        try:
            limits = load_limits(Path(self.state_dir_fn()))
            alert = self.alerts.active(now, limits['alert_window'])
            data = self.state.update(lambda d: json.loads(json.dumps(d)), now=now, limits=limits)
        except Exception as exc:
            return f'Calm guard ({self.mode()}): state unreadable ({type(exc).__name__}).'
        recent = len([t for t in data['approvals'] if 0 <= now - t < limits['rate_window']])
        held = len([t for t in data['held'].values() if now - t < limits['release_window']])
        waiting = len(data['pending'])
        lines = [f'Calm guard: {self.mode()}.',
                 f'Alert: {"active, " + alert[0] + f", {alert[1] // 60} min ago" if alert else "none"}.',
                 f'Approvals in the last {int(limits["rate_window"] // 60)} min: {recent} '
                 f'(pause after {limits["rate_max"]}).',
                 f'Calls cooling: {held}. Waiting for the owner: {waiting or "none"}'
                 f'{" (/calm release clears it if no prompt is on screen)" if waiting else ""}.']
        return '\n'.join(lines)
