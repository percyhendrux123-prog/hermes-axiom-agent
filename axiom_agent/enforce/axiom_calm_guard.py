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
nothing is held and nothing is stored except approval times; the would-be decisions are logged so
friction can be reviewed before enforcement. Alert detail shown to the agent is the category name
only, never the alert's own text, so an attacker's words never become the gate's words.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid

from .common import (CONFIG_CAP, MONEY_RX, ConfigError, command_text, inner_calls, is_outbound, read_capped,
                     sha256, tool_base, write_json_atomic)

CALM_MODES = ('off', 'log', 'enforce')
DEFAULTS = {
    'rate_max': 3,           # approvals allowed inside the window before the next one waits
    'rate_window': 300,      # seconds
    'rate_pause': 60,        # seconds after the last approval before the next send/spend/delete
    'alert_window': 600,     # an alert stays active this long
    'cool_seconds': 30,      # first attempt during an alert is held this long
    'release_window': 600,   # a cooled call must be retried within this long, or it cools again
    'slot_ttl': 900,         # a pending alert-time approval frees its slot after this long regardless
}
ALERT_CATEGORIES = {'client_escalation', 'money', 'inbound_person'}
ROUTINE_CATEGORIES = {'card_done', 'card_failed', 'card_needs_input', 'cron_error', 'deploy', 'approval'}
ALARM_RX = re.compile(r'(security|breach|fraud|unauthori[sz]ed|suspicious|compromis|phish|hacked|stolen|'
                      r'locked out|chargeback|dispute|urgent|emergency)', re.I)
APPROVED_CHOICES = {'once', 'session', 'always', 'approve', 'approved', 'allow', 'yes'}
STATE_FILE = 'calm-state.json'
ALERTS_FILE = 'alerts.jsonl'
RULE_PREFIX = 'axiom-calm'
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
    return sha256(f'{tool}\0{blob}')[:20]


class AlertFeed:
    """Is an alert active? Front-desk escalations in an alarm category, or a line in alerts.jsonl.

    Returns (label, seconds_ago) for the newest alert inside the window, else None. The label is a
    category name chosen here, never text from the alert itself."""

    def __init__(self, home_fn, cache_seconds: float = 5.0):
        self.home_fn = home_fn
        self.cache_seconds = cache_seconds
        self._cache: tuple[float, float, object] | None = None

    def _homes(self) -> list[Path]:
        home = Path(self.home_fn())
        homes = [home]
        if home.parent.name == 'profiles':
            homes.append(home.parent.parent)
        return homes

    def _desk(self, since: float):
        best = None
        for home in self._homes():
            db = home / 'plugin-data' / 'front-desk' / 'desk.db'
            if not db.exists():
                continue
            try:
                conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True, timeout=1)
                try:
                    rows = conn.execute('SELECT category, title, detail, created_at FROM events '
                                        'WHERE created_at >= ? ORDER BY created_at DESC LIMIT 200',
                                        (since,)).fetchall()
                finally:
                    conn.close()
            except sqlite3.Error:
                continue
            for category, title, detail, created in rows:
                if category in ALERT_CATEGORIES:
                    label = f'front desk: {category}'
                elif category not in ROUTINE_CATEGORIES and ALARM_RX.search(f'{title} {detail}'):
                    label = 'front desk: alarm words'
                else:
                    continue
                if best is None or created > best[1]:
                    best = (label, float(created))
                break
        return best

    def _drops(self, home: Path, since: float):
        text = read_capped(home / 'axiom' / ALERTS_FILE, CONFIG_CAP * 16)
        best = None
        for line in (text or '').splitlines()[-200:]:
            try:
                item = json.loads(line)
                ts = float(item.get('ts_epoch') or item.get('ts'))
            except (ValueError, TypeError, AttributeError):
                continue
            if ts >= since and (best is None or ts > best[1]):
                kind = str(item.get('kind') or 'security')
                best = (f'alert: {kind if re.fullmatch(r"[a-z_]{1,24}", kind) else "security"}', ts)
        return best

    def active(self, now: float, window: float):
        if self._cache and now - self._cache[0] < self.cache_seconds and self._cache[1] == window:
            found = self._cache[2]
        else:
            since = now - window
            hits = [h for h in [self._desk(since)] + [self._drops(h, since) for h in self._homes()] if h]
            found = max(hits, key=lambda h: h[1]) if hits else None
            self._cache = (now, window, found)
        if found is None:
            return None
        return found[0], max(0, int(now - found[1]))


class CalmState:
    """Shared across processes in one Hermes home: approval times, cooled calls, the alert slot."""

    def __init__(self, state_dir_fn):
        self.state_dir_fn = state_dir_fn

    def update(self, fn):
        state = Path(self.state_dir_fn())
        lock_fd = os.open(state / '.calm.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            path = state / STATE_FILE
            text = read_capped(path, CONFIG_CAP * 4)
            try:
                data = json.loads(text) if text else {}
            except ValueError as exc:
                raise ConfigError(f'{STATE_FILE} is malformed') from exc
            if not isinstance(data, dict):
                raise ConfigError(f'{STATE_FILE} is malformed')
            data.setdefault('approvals', [])
            data.setdefault('held', {})
            data.setdefault('slot', None)
            result = fn(data)
            data['approvals'] = [t for t in data['approvals'] if isinstance(t, (int, float))][-50:]
            if len(data['held']) > 256:
                data['held'] = dict(sorted(data['held'].items(), key=lambda kv: kv[1])[-256:])
            write_json_atomic(path, data)
            return result
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)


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
            if key in DEFAULTS:
                if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                    raise ConfigError(f'calm.json {key} must be a non-negative number')
                limits[key] = value
    return limits


def approvals_bypassed() -> bool:
    """Default: unknown, treated as prompts on. The plugin entry point passes the Hermes check."""
    return False


def decide(data: dict, *, cls: str, fp: str, call_key: str, now: float, alert, limits: dict,
           store: bool) -> dict | None:
    """One decision over the shared state. Changes held calls and the alert slot only when ``store``
    (enforce mode). Returns None (let it through) or a finding with kind
    PAUSE | COOL | ONE_AT_A_TIME | APPROVE."""
    recent = [t for t in data['approvals'] if now - t < limits['rate_window']]
    if len(recent) >= limits['rate_max'] and now - max(recent) < limits['rate_pause']:
        wait = int(limits['rate_pause'] - (now - max(recent))) + 1
        return {'kind': 'PAUSE', 'rule': 'CALM_RATE', 'wait': wait, 'count': len(recent)}
    if alert is None:
        return None
    held = data['held']
    first = held.get(fp)
    if first is None or now - first > limits['release_window']:
        if store:
            held[fp] = now
        return {'kind': 'COOL', 'rule': 'CALM_ALERT_COOL', 'wait': int(limits['cool_seconds'])}
    if now - first < limits['cool_seconds']:
        return {'kind': 'COOL', 'rule': 'CALM_ALERT_COOL', 'wait': int(limits['cool_seconds'] - (now - first)) + 1}
    slot = data.get('slot')
    if isinstance(slot, dict) and now - float(slot.get('ts', 0)) < limits['slot_ttl'] and slot.get('fp') != fp:
        return {'kind': 'ONE_AT_A_TIME', 'rule': 'CALM_ONE_AT_A_TIME', 'waiting': slot.get('cls', 'action')}
    if store:
        held.pop(fp, None)
        data['slot'] = {'fp': fp, 'cls': cls, 'ts': now, 'key': call_key}
    return {'kind': 'APPROVE', 'rule': 'CALM_ALERT_APPROVAL', 'cooled_for': int(now - first)}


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
        return (f'ONE AT A TIME (Axiom calm guard) · CAUTION: {lead} A {finding["waiting"]} is already waiting '
                f'for the owner. During an alert send, spend and delete go one at a time, so "approve all" '
                f'cannot clear them together. Retry after the owner answers it.')
    return (f'ALERT ACTIVE (Axiom calm guard) · CAUTION: {lead} Approve this {what} only if you checked it '
            f'yourself. This approval covers this one call only.')


def rule_key(cls: str, call_key: str) -> str:
    return f'{RULE_PREFIX}:{cls}:{call_key}'


def new_call_key(tool_call_id) -> str:
    return str(tool_call_id or uuid.uuid4().hex)[:64]


class CalmGuard:
    """Hook wiring. ``record(name, **fields)`` appends to the plugin's refusal/ledger logs."""

    def __init__(self, ctx, home_fn, state_dir_fn, record, clock=time.time, bypassed_fn=approvals_bypassed):
        self.ctx = ctx
        self.state_dir_fn = state_dir_fn
        self.record = record
        self.clock = clock
        self.bypassed_fn = bypassed_fn
        self.alerts = AlertFeed(home_fn)
        self.state = CalmState(state_dir_fn)

    def mode(self) -> str:
        try:
            value = self.ctx.get_config('calm', default='log')
        except Exception:
            return 'enforce'
        return value if value in CALM_MODES else 'enforce'

    # ---------------------------------------------------------------- pre_tool_call
    def gate(self, tool_name='', args=None, session_id='', tool_call_id='', **_):
        mode = self.mode()
        if mode == 'off':
            return None
        from .common import norm_tool, short_id
        tool = norm_tool(tool_name)
        args = args if isinstance(args, dict) else {}
        try:
            cls = calm_class(tool, args)
            if cls is None:
                return None
            now = self.clock()
            limits = load_limits(Path(self.state_dir_fn()))
            alert = self.alerts.active(now, limits['alert_window'])
            bypassed = self.bypassed_fn()
            enforce = mode == 'enforce'
            fp = fingerprint(tool, args)
            call_key = new_call_key(tool_call_id)

            def step(data):
                found = decide(data, cls=cls, fp=fp, call_key=call_key, now=now, alert=alert, limits=limits,
                               store=enforce)
                proceeds = (not enforce) or found is None or found['kind'] == 'APPROVE'
                if bypassed and proceeds and cls in ('send', 'spend'):
                    data['approvals'].append(now)   # no prompt exists here: the call itself is the yes
                return found

            found = self.state.update(step)
        except Exception as exc:
            detail = f'{type(exc).__name__}: {exc}' if isinstance(exc, ConfigError) else type(exc).__name__
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_ERROR', detail=detail,
                        tool=tool, mode=mode, signal='STOP' if mode == 'enforce' else 'WHISPER')
            if mode == 'enforce':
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
            return {'action': 'approve', 'message': text, 'rule_key': rule_key(cls, call_key)}
        return {'action': 'block', 'message': text}

    # ---------------------------------------------------------------- observers
    def approval_response(self, choice=None, pattern_key='', decided_by=None, surface=None, **_):
        """post_approval_response: count human yeses; free the alert slot; log alert-time answers."""
        if self.mode() == 'off':
            return None
        try:
            key = str(pattern_key or '')
            approved = str(choice or '').lower() in APPROVED_CHOICES and decided_by != 'aux_llm' \
                and not str(choice or '').startswith('smart_')
            now = self.clock()
            calm_key = key.startswith(f'plugin_rule:{RULE_PREFIX}:')

            def step(data):
                if approved:
                    data['approvals'].append(now)
                slot = data.get('slot')
                if calm_key and isinstance(slot, dict) and key.endswith(f':{slot.get("key")}'):
                    data['slot'] = None

            self.state.update(step)
            if calm_key:
                self.record('ledger.jsonl', article='III', verdict='COOLED_APPROVAL', signal='CAUTION',
                            rule='CALM_ALERT_APPROVAL', choice=str(choice or '')[:24],
                            surface=str(surface or '')[:40], mode=self.mode())
        except Exception as exc:
            self.record('refusals.jsonl', article='III', verdict='ERROR', rule='CALM_OBSERVER_ERROR',
                        detail=type(exc).__name__, mode=self.mode(), signal='WHISPER')
        return None

    def post_tool_call(self, tool_call_id='', **_):
        """A call that ran (or failed) frees the alert slot it held, even if no prompt was shown."""
        if self.mode() != 'enforce' or not tool_call_id:
            return None
        key = new_call_key(tool_call_id)
        try:
            def step(data):
                slot = data.get('slot')
                if isinstance(slot, dict) and slot.get('key') == key:
                    data['slot'] = None
            self.state.update(step)
        except Exception:
            pass
        return None

    def status(self) -> str:
        now = self.clock()
        try:
            limits = load_limits(Path(self.state_dir_fn()))
            alert = self.alerts.active(now, limits['alert_window'])
            data = self.state.update(lambda d: dict(d))
        except Exception as exc:
            return f'Calm guard ({self.mode()}): state unreadable ({type(exc).__name__}).'
        recent = len([t for t in data['approvals'] if now - t < limits['rate_window']])
        held = len([t for t in data['held'].values() if now - t < limits['release_window']])
        lines = [f'Calm guard: {self.mode()}.',
                 f'Alert: {"active, " + alert[0] + f", {alert[1] // 60} min ago" if alert else "none"}.',
                 f'Approvals in the last {int(limits["rate_window"] // 60)} min: {recent} '
                 f'(pause after {limits["rate_max"]}).',
                 f'Calls cooling: {held}. Waiting for the owner: {"yes" if data.get("slot") else "no"}.']
        return '\n'.join(lines)
