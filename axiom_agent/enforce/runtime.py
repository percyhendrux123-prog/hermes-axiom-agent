"""Hook wiring for the Article I, II and IX enforcers.

Modes (plugin setting ``enforcement``): ``off``; ``log`` (default: record what would be blocked,
held or redacted, change nothing); ``enforce``. A malformed setting is treated as ``enforce``.
In ``enforce`` any error inside a gate blocks the call (fail closed) and is recorded.
"""
from collections import OrderedDict
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

from . import trust
from .common import (CONFIG_CAP, LEDGER, MANIFESTS, PROTECTED, REFUSALS, SCOPES, STANDING, STATE_DIRNAME, ConfigError,
                     append_jsonl, article_mode, enforced_articles, hold_category, inner_calls, is_network_egress,
                     lock_bounded,
                     mode_is_valid, norm_tool, now_utc,
                     read_capped, resolve_mode, session_enforce, sha256, short_id, state_dir, tool_base, any_enforce, builtin_modes, is_read_only, is_regular,
                     write_json_atomic)
from .axiom_delegation_gate import (DEFAULTS, ScopeManifest, check_call, check_delegation,
                                    child_manifest_for_card, load_scopes, load_worker_manifest,
                                    manifest_path)
from .axiom_secret_guard import ScanLimit, is_internal_record, load_protected, redact_args, scan_args
from .axiom_taint_guard import TaintBook, hold_message, judge, mark_result
from .axiom_write_guard import (SessionBook, decide as persist_decide, gate_target, hold_message as persist_message,
                                instruction_shape, persist_target, written_text)
from .common import external_mcp_server, untrusted_source
from .axiom_egress_guard import (WITHHELD, EgressBook, effective_redirect, egress_findings, egress_urls, judge_egress,
                                 judge_reply, neutralise, pay_click, plain_fetch, route_coverage, safe_plain_text, tainted_delivery,
                                 sanitise_reason, shell_send, track_navigation,
                                 hold_message as egress_message, pay_message)
from .axiom_taint_guard import RESULT_SOURCES

PLUGIN = 'hermes-axiom-agent'
REDACT_FIELDS = {'write_file': ('content',), 'patch': ('new_string', 'patch')}
DELEGATING = {'delegate_task', 'kanban_create'}
OWN_TASK_TOOLS = {'kanban_show', 'kanban_comment', 'kanban_complete', 'kanban_block', 'kanban_request_review',
                  'kanban_request_changes'}
PERSIST_MODES = ('off', 'log', 'enforce')
EGRESS_TIERS = ('data', 'query', 'pay', 'reply')   # the egress_guard switch, separate from Article II
OWNER_PLATFORMS = ('cli', 'tui', 'desktop')        # local surfaces where the user is the owner
MAX_CHILDREN = 4096
# page-identity outcomes written as ledger rows (rule, verdict); no URL or host in any row.
PAY_EVENT_ROWS = {'pay_page_unverified': ('PAY_PAGE_UNVERIFIED', 'PAY_STATE_CONSERVATIVE'),
                  'pay_identity_parse': ('PAY_IDENTITY_PARSE', 'PAY_STATE_PARSE'),
                  'pay_identity_error': ('PAY_IDENTITY_ERROR', 'PAY_STATE_KEPT')}
MAX_COUNTS = 4096
NEGATIVE_TTL = 60.0   # seconds before a "not a kanban session" answer is checked again
KANBAN_QUERY = ("SELECT task_id FROM task_events WHERE kind = 'owner_admitted' AND instr(payload, ?) > 0 "
                "ORDER BY id DESC LIMIT 1")
SOURCE_QUERY = 'SELECT source FROM sessions WHERE id = ? LIMIT 1'   # Hermes's own session type
SOURCE_DB_TIMEOUT = 0.2
FIX_HINT = ('Fix plugins.entries.hermes-axiom-agent.settings.enforcement or the files in '
            '<HERMES_HOME>/axiom/, or set enforcement: log.')


def _severity(item) -> int:
    """Pay > data > the coarse turn hold > query."""
    if item['rule'] == 'TAINTED_PAY_CLICK':
        return 0
    if item['rule'] == 'TAINTED_EGRESS':
        return 1 if item.get('tier') == 'data' else 3
    return 2


class ListError(ConfigError):
    """trust.json, scopes.json, the owner's patterns or the enforcement setting could not be used."""


class Enforcer:
    def __init__(self, ctx, home, env=None):
        self.ctx = ctx
        self.home = home
        self.env = os.environ if env is None else env
        self.taint = TaintBook()
        self.approvals_fn = None       # () -> 'off' when Hermes would pass an approval request without asking
        self.typed: OrderedDict = OrderedDict()   # (session, process) -> the unfinished line typed into it
        self.persist = SessionBook()   # session-sticky taint + untrusted-result shingles
        self.egress = EgressBook()     # session taint, known URLs, owner hosts, current browser page
        self.children: dict[str, ScopeManifest] = {}
        self.owner_sessions: set[str] = set()
        self.kanban_cache: dict[str, tuple[str, float]] = {}
        self.degraded = False
        self._lock = threading.Lock()
        # session types seen in pre_llm_call (cron platform, a delegated child's parent id), plus a
        # bounded cache of Hermes's sessions.source. Own lock: the relay lane reads these too and never
        # takes the base lock.
        self.cron_sessions: OrderedDict[str, bool] = OrderedDict()
        self.child_sessions: OrderedDict[str, str] = OrderedDict()
        self._source_cache: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._kind_mu = threading.Lock()

    # ------------------------------------------------------------------ plumbing
    def mode(self) -> str:
        return resolve_mode(self.ctx)

    def persist_mode(self) -> str:
        """write-guard surface: setting ``persist_guard`` (off | log | enforce, default log). It is
        raised to enforce when the global mode is enforce or Article II is flipped in enforce_articles.
        A malformed value reads as enforce (fail closed), like ``enforcement``."""
        mode = self.mode()
        if mode == 'off':
            return 'off'
        try:
            value = self.ctx.get_config('persist_guard', default='log')
        except Exception:
            value = 'enforce'
        value = value if value in PERSIST_MODES else 'enforce'
        if mode == 'enforce' or 'II' in enforced_articles(self.ctx):
            return 'enforce' if value != 'off' else 'off'
        return value

    def egress_modes(self) -> dict:
        """Setting ``egress_guard`` (off | log | enforce, or a dict per tier
        {data, query, pay, reply}); default log. Global ``enforcement: enforce`` enforces every tier
        that is not explicitly off; an Article II flip in ``enforce_articles`` does NOT raise these tiers.
        A malformed value or an unreadable setting reads as log and is recorded (CONFIG_ERROR), never off."""
        mode = self.mode()
        if mode == 'off':
            return {t: 'off' for t in EGRESS_TIERS}
        bad = None
        try:
            value = self.ctx.get_config('egress_guard', default='log')
        except Exception as exc:
            value, bad = 'log', f'egress_guard unreadable ({type(exc).__name__})'
        if isinstance(value, str):
            tiers = {t: value for t in EGRESS_TIERS}
        elif isinstance(value, dict):
            tiers = {t: value.get(t, 'log') for t in EGRESS_TIERS}
        else:
            tiers, bad = {t: 'log' for t in EGRESS_TIERS}, 'egress_guard is not a string or mapping'
        for t, v in list(tiers.items()):
            if v not in PERSIST_MODES:
                tiers[t], bad = 'log', f'egress_guard.{t} is not off, log or enforce'
        if bad:
            self._safe_record(REFUSALS, article='II', verdict='ERROR', rule='CONFIG_ERROR', detail=bad,
                              tool='-', mode='log', signal='WHISPER')
        if mode == 'enforce':
            tiers = {t: ('off' if v == 'off' else 'enforce') for t, v in tiers.items()}
        return tiers

    def _record(self, state, name: str, **fields) -> None:
        fields.setdefault('ts', now_utc())
        fields.setdefault('plugin', PLUGIN)
        append_jsonl(state / name, fields)

    def _safe_record(self, name: str, **fields) -> None:
        try:
            self._record(state_dir(self.home()), name, **fields)
        except Exception:
            pass

    def _config(self, state):
        if not mode_is_valid(self.ctx):
            raise ListError('enforcement setting is not off, log or enforce')
        try:
            trust.check()
            return load_scopes(state / SCOPES), load_protected(state / PROTECTED)
        except (trust.TrustError, ConfigError) as exc:
            raise ListError(str(exc)) from exc

    def _scope(self, session_id, scopes, state):
        """(count key, manifest, actor) for the session making a call. Bound subagents are kept in
        memory and on disk (``sessions/``), so another plugin instance in the same home sees them."""
        sid = str(session_id or '')
        with self._lock:
            child = self.children.get(sid) if sid else None
        if child is None and sid:
            text = read_capped(self._session_file(state, sid))
            if text is not None:
                try:
                    child = ScopeManifest.from_json(json.loads(text)['manifest'])
                except (ValueError, KeyError, TypeError) as exc:
                    raise ConfigError('stored session scope is malformed') from exc
        if child is not None:
            return f'session:{sha256(sid)[:32]}', child, f'worker:subagent:{short_id(sid)}'
        if sid and sid in self.child_sessions:
            # a child seen only by its parent id (its subagent_start fired in another plugin instance,
            # e.g. the parent's profile): the default subagent scope, attributed as a subagent.
            base = scopes['subagent']
            return (f'session:{sha256(sid)[:32]}',
                    ScopeManifest(base.layers, base.max_standing_level, base.can_send_external, base.max_tool_calls,
                                  'subagent:unbound'),
                    f'worker:subagent:{short_id(sid)}')
        task = self._kanban_task(sid)
        if task:
            return f'kanban:{task}', load_worker_manifest(state, task, scopes), f'worker:kanban:{task}'
        return 'owner', ScopeManifest.owner(), 'owner'

    @staticmethod
    def _session_file(state, sid: str) -> Path:
        return state / 'sessions' / f'{sha256(sid)[:32]}.json'

    def _kanban_db(self) -> Path | None:
        override = self.env.get('HERMES_KANBAN_DB')
        if override:
            return Path(override)
        home = Path(self.home())
        for candidate in (home / 'kanban.db',
                          home.parent.parent / 'kanban.db' if home.parent.name == 'profiles' else None):
            if candidate is not None and candidate.exists():
                return candidate
        return None

    def _kanban_task(self, sid: str) -> str | None:
        """The kanban task a session works for. ``HERMES_KANBAN_TASK`` when this process has it (a
        dedicated worker process); otherwise the board's ``owner_admitted`` event for the session,
        because a shared owner process serves every worker session with one environment."""
        task = self.env.get('HERMES_KANBAN_TASK')
        if task:
            return task
        if not sid:
            return None
        now = time.monotonic()
        with self._lock:
            cached = self.kanban_cache.get(sid)
        if cached is not None and (cached[0] or now - cached[1] < NEGATIVE_TTL):
            return cached[0] or None
        db = self._kanban_db()
        found = ''
        if db is not None:
            if not is_regular(db):
                raise ConfigError('kanban board unreadable')
            try:
                conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True, timeout=2)
                try:
                    row = conn.execute(KANBAN_QUERY, (json.dumps(sid),)).fetchone()
                finally:
                    conn.close()
            except sqlite3.Error as exc:
                raise ConfigError('kanban board unreadable') from exc
            found = row[0] if row and isinstance(row[0], str) else ''
        with self._lock:
            self.kanban_cache.pop(sid, None)
            while self.kanban_cache and len(self.kanban_cache) >= MAX_CHILDREN:
                self.kanban_cache.pop(next(iter(self.kanban_cache)))
            self.kanban_cache[sid] = (found, now)
        return found or None

    # ------------------------------------------------------------------ session type
    def _note_session(self, session_id, platform, parent_session_id) -> None:
        """pre_llm_call observer: a cron turn (agent platform ``cron``) and a delegated child (a parent
        session id) are remembered in memory, bounded. Never raises."""
        try:
            sid = str(session_id or '')
            if not sid:
                return
            with self._kind_mu:
                if parent_session_id:
                    self.child_sessions.pop(sid, None)
                    self.child_sessions[sid] = str(parent_session_id)
                    while len(self.child_sessions) > MAX_CHILDREN:
                        self.child_sessions.popitem(last=False)
                if str(platform or '').lower() == 'cron':
                    self.cron_sessions.pop(sid, None)
                    self.cron_sessions[sid] = True
                    while len(self.cron_sessions) > MAX_CHILDREN:
                        self.cron_sessions.popitem(last=False)
        except Exception:
            pass

    def _state_db(self) -> Path | None:
        override = self.env.get('HERMES_STATE_DB')
        if override:
            return Path(override)
        home = Path(self.home())
        for candidate in (home / 'state.db',
                          home.parent.parent / 'state.db' if home.parent.name == 'profiles' else None):
            if candidate is not None and candidate.exists():
                return candidate
        return None

    def _session_source(self, sid: str) -> str:
        """Hermes's ``sessions.source`` for a session ('' when unknown), read-only, cached. A hit is kept;
        a miss is re-read after NEGATIVE_TTL (the row is written when the session starts). Raises on a
        database error (the caller decides what unknown means)."""
        if not sid:
            return ''
        now = time.monotonic()
        with self._kind_mu:
            cached = self._source_cache.get(sid)
        if cached is not None and (cached[0] or now - cached[1] < NEGATIVE_TTL):
            return cached[0]
        db = self._state_db()
        found = ''
        if db is not None:
            if not is_regular(db):
                raise sqlite3.OperationalError('not a database file')
            conn = sqlite3.connect(f'file:{db}?mode=ro', uri=True, timeout=SOURCE_DB_TIMEOUT)
            try:
                row = conn.execute(SOURCE_QUERY, (sid,)).fetchone()
            finally:
                conn.close()
            found = row[0] if row and isinstance(row[0], str) else ''
        with self._kind_mu:
            self._source_cache.pop(sid, None)
            self._source_cache[sid] = (found, now)
            while len(self._source_cache) > MAX_CHILDREN:
                self._source_cache.popitem(last=False)
        return found

    def is_child_session(self, sid: str) -> bool:
        """A delegated child: bound by subagent_start here, seen with a parent id in pre_llm_call, or bound
        by another plugin instance in the same state home (``sessions/``)."""
        if not sid:
            return False
        if sid in self.children or sid in self.child_sessions:     # lock-free reads (relay lane safe)
            return True
        try:
            return self._session_file(state_dir(self.home()), sid).exists()
        except Exception:
            return False

    def is_cron_session(self, sid: str) -> bool:
        """A scheduled (cron) session: platform ``cron`` seen in pre_llm_call, else Hermes's sessions.source.
        A database error reads as not-cron (the caller treats the session as unscoped)."""
        if not sid:
            return False
        if sid in self.cron_sessions:
            return True
        try:
            return self._session_source(sid) == 'cron'
        except Exception:
            return False

    def session_kind(self, sid: str) -> str:
        """Subagent | kanban | cron | local. A child wins over kanban (a worker's subagent shares its task
        env) and over cron (a cron's subagent is a subagent). ``local`` = everything else (owner CLI,
        gateway chats, one-shot runs)."""
        sid = str(sid or '')
        if self.is_child_session(sid):
            return 'subagent'
        try:
            if self._kanban_task(sid):
                return 'kanban'
        except Exception:
            pass                              # board unreadable: fall through (never upgrades local to cron)
        if self.is_cron_session(sid):
            return 'cron'
        try:
            if self._session_source(sid) == 'subagent':
                return 'subagent'
        except Exception:
            pass
        return 'local'

    def _scoped(self, sid: str):
        """(mode, kinds, categories, session kind or None) for the switch; kind is only looked up
        when the switch is on. A config error is recorded once per call (WHISPER) and never turns it off."""
        mode, kinds, cats, error = session_enforce(self.ctx)
        if error:
            self._safe_record(REFUSALS, article='II', verdict='ERROR', rule='CONFIG_ERROR', detail=error,
                              tool='-', mode=mode, signal='WHISPER')
        if mode == 'off':
            return mode, kinds, cats, None
        return mode, kinds, cats, self.session_kind(sid)

    def _next_count(self, state, key: str) -> int:
        """Calls already made in a scope, then +1; shared across plugin instances via counts.json."""
        import fcntl
        lock_fd = os.open(state / '.counts.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not lock_bounded(lock_fd):     # never sit in the hook until Hermes's own time limit
                raise ConfigError('state lock busy')
            path = state / 'counts.json'
            text = read_capped(path, CONFIG_CAP * 16)
            data = json.loads(text) if text else {}
            if not isinstance(data, dict):
                raise ConfigError('counts.json is malformed')
            made = data.pop(key, 0)
            if not isinstance(made, int):
                raise ConfigError('counts.json is malformed')
            data[key] = made + 1
            while len(data) > MAX_COUNTS:
                data.pop(next(iter(data)))
            write_json_atomic(path, data)
            return made
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    def _bump_standing(self, state, actor: str, rule: str) -> None:
        """Article I failure counter in standing.json (read by the standing plugin/dashboard)."""
        import fcntl
        path = state / STANDING
        lock_fd = os.open(state / '.standing.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not lock_bounded(lock_fd):     # never sit in the hook until Hermes's own time limit
                raise ConfigError('state lock busy')
            text = read_capped(path, CONFIG_CAP * 16)
            data = json.loads(text) if text else {}
            if not isinstance(data, dict) or not isinstance(data.get('actors', {}), dict):
                raise ConfigError('standing.json is malformed')
            data.setdefault('version', 1)
            entry = data.setdefault('actors', {}).setdefault(actor, {})
            entry['failures'] = int(entry.get('failures', 0)) + 1
            entry['last_failure_rule'] = rule
            entry['last_failure_ts'] = now_utc()
            write_json_atomic(path, data)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)

    # ------------------------------------------------------------------ judging
    def _judge(self, tool, args, manifest, calls_made, session_id, turn_id, protected):
        """Findings for one (possibly inner) call: list of dicts with article/kind/rule/message."""
        out = []
        if not manifest.is_owner:
            verdict = check_call(manifest, tool, args, calls_made)
            if verdict.allowed and tool_base(tool) in DELEGATING:
                verdict = check_delegation(manifest, tool, args)
            if not verdict.allowed:
                out.append({'article': 'I', 'kind': 'BLOCK', 'rule': verdict.rule,
                            'message': f'BLOCKED (Article I) · STOP: {verdict.reason}. Ask the operator for a '
                                       f'wider scope, or do this from the owner session.'})
        if is_network_egress(tool, args) and not is_internal_record(tool, args):
            try:
                findings = scan_args(args, protected)
            except ScanLimit:
                out.append({'article': 'IX', 'kind': 'BLOCK', 'rule': 'SCAN_LIMIT',
                            'message': 'BLOCKED (Article IX) · STOP: arguments too large or too deeply nested to '
                                       'check for secrets; nothing was sent.'})
            else:
                if findings:
                    rules = sorted({f.rule for f in findings})
                    out.append({'article': 'IX', 'kind': 'BLOCK', 'rule': ','.join(rules),
                                'digests': [f.digest for f in findings][:20],
                                'message': f'BLOCKED (Article IX) · STOP: this outbound call carries a secret or '
                                           f'personal number ({", ".join(rules)}). Nothing was sent. Remove the '
                                           f'value; confirm secrets by name or behaviour only.'})
        own_task = None
        if tool_base(tool) in OWN_TASK_TOOLS:
            own_task = self._kanban_task(str(session_id or ''))
        sid = str(session_id or '')
        prior = list(dict.fromkeys(self.egress.sources(sid) + (self.taint.sources(sid, turn_id) or [])))
        kind, detail = judge(self.taint, tool, args, session_id, turn_id, own_task)
        out += self._persist_judge(tool, args, session_id, own_task, detail if kind == 'mark' else None)
        if kind == 'mark':
            out.append({'article': 'II', 'kind': 'TAINT', 'rule': 'UNTRUSTED_READ', 'sources': [detail]})
        elif kind == 'hold':
            # tag the hold with its narrow category (None = outside the send/pay/cron/delegate/
            # rules/... set) so the log-only window can measure each candidate hold set.
            category = hold_category(tool, args, own_task)
            # no plain-fetch downgrade in a tainted turn. The coarse hold stays; a plain
            # curl/wget read is only labelled (fetch_shape) so the log-only window can measure it.
            shape = 'plain_fetch' if category == 'egress' and self._plain_fetch_ok(tool, args, sid) else None
            out.append({'article': 'II', 'kind': 'HOLD', 'rule': 'TAINTED_TURN', 'sources': detail,
                        'category': category, 'fetch_shape': shape, 'message': hold_message(tool, detail)})
        out += self._egress_judge(tool, args, sid, prior)
        if kind == 'mark':
            self.egress.taint(sid, detail)
        return out

    def _egress_judge(self, tool, args, sid, prior):
        """Quiet exfiltration in a fetch/curl/browser URL, and a browser pay click, in a session
        that has read untrusted content (any turn). Hold category egress / pay. Judged even
        when the turn hold already fired, so every tier has its own row; the page is tracked after the
        call ran (post_tool_call), never here."""
        out = []
        if not prior:
            return out
        pay = pay_click(self.egress, tool, args, sid)
        if is_network_egress(tool, args) and not is_internal_record(tool, args):
            # partial and unknown routes are their own rows; a parsed URL elsewhere in the
            # call no longer hides an unparsed network statement.
            route = 'matched' if external_mcp_server(tool) or tool_base(tool) == 'process_manage' and not egress_urls(tool, args)[0] \
                else route_coverage(tool, args)
            if route != 'matched' and not (pay and route == 'unknown'):
                out.append({'article': 'II', 'kind': 'TELEMETRY', 'rule': 'EGRESS_UNPARSED', 'sources': prior,
                            'route': route})
        # the pay finding AND every URL finding are kept; tiers apply to each one.
        if pay:
            out.append({'article': 'II', 'kind': 'HOLD', 'rule': 'TAINTED_PAY_CLICK', 'sources': prior,
                        'category': 'pay', 'tier': 'pay', 'reason': pay,
                        'message': pay_message(tool, pay)})
        for tier, reason, host_sha in egress_findings(self.egress, tool, args, sid):
            out.append({'article': 'II', 'kind': 'HOLD', 'rule': 'TAINTED_EGRESS', 'sources': prior,
                        'category': 'egress', 'tier': tier, 'reason': reason,
                        'host_sha': host_sha, 'message': egress_message(tool, tier, reason, prior)})
        return out

    def _plain_fetch_ok(self, tool, args, sid):
        try:
            return (plain_fetch(tool, args) and shell_send(tool, args) is None
                    and judge_egress(self.egress, tool, args, sid) is None)
        except Exception:
            return False

    def _persist_judge(self, tool, args, session_id, own_task, source):
        """The persistence write-guard. Taints the session book on an untrusted read, then
        judges a persistent write (memory, skill, rules file, handoff, cron, card) against it."""
        gate = self._gate_finding(tool, args)
        if gate:
            return gate
        if self.persist_mode() == 'off':
            return []
        sid = str(session_id or '')
        if source:
            self.persist.taint(sid, source)
        target = persist_target(tool, args, own_task)
        if not target:
            return []
        sources = self.persist.sources(sid)
        if not sources:
            return []
        text = written_text(args)
        overlap = self.persist.overlap(sid, text)
        shape = instruction_shape(text)
        verdict = persist_decide(target[0], target[1], sources, overlap, shape)
        if not verdict:
            return []
        return [{'article': 'II', 'kind': 'PERSIST_' + verdict[0], 'rule': 'PERSIST_WRITE', 'sources': sources,
                 'persist_kind': target[0], 'persist_detail': target[1] if target[0] == 'card' else None,
                 'reason': verdict[1], 'overlap': overlap, 'shape': shape,
                 'message': persist_message(tool, target[0], verdict[1], sources)}]

    def _gate_dirs(self) -> tuple:
        """The folders this gate really uses: its state, and its own code (a linked install included)."""
        code = Path(__file__).resolve().parents[2]
        return tuple(str(p).lower() for p in (Path(self.home()) / STATE_DIRNAME, Path(os.path.realpath(self.home())) / STATE_DIRNAME, code))

    def _gate_finding(self, tool, args) -> list:
        if not gate_target(tool, args, self._gate_dirs()):
            return []
        return [{'article': 'II', 'kind': 'PERSIST_HOLD', 'rule': 'PERSIST_WRITE', 'sources': [], 'persist_kind': 'gate_config',
                 'persist_detail': None, 'reason': 'gate_config', 'overlap': 0, 'shape': [],
                 'message': persist_message(tool, 'gate_config', 'gate_config', [])}]

    def _guarding(self, sid='') -> bool:
        """Any guard of this plugin is on enforce (session_enforce: for a session it covers; '' = for any)."""
        if any_enforce(builtin_modes(self.ctx)) or self.persist_mode() == 'enforce' or 'enforce' in self.egress_modes().values():
            return True
        mode, kinds, _cats, _error = session_enforce(self.ctx)
        return mode == 'enforce' and (not sid or self.session_kind(sid) in kinds)

    def _list_fault(self, tool, args, sid) -> bool:
        """A list the guards depend on cannot be read while one of them enforces: only a plain local read may run."""
        try:
            if not self._guarding(sid):
                return False
            args = args if isinstance(args, dict) else {}
            calls = [(tool, args)] if tool_base(tool) != 'tool_call' else inner_calls(tool, args)
            return any(not is_read_only(t, a) or is_network_egress(t, a) for t, a in calls)
        except Exception:
            return True

    def _taint_on_fault(self, tool, args, sid, turn_id) -> None:
        """The normal path failed, maybe before it marked this read. Mark it anyway: a fault never leaves a session clean."""
        try:
            for t, a in [(tool, args if isinstance(args, dict) else {})] + inner_calls(tool, args if isinstance(args, dict) else {}):
                source = untrusted_source(t, a)
                if source:
                    self.taint.mark(sid, turn_id, source, t)
                    self.persist.taint(sid, source)
                    self.egress.taint(sid, source)
        except Exception:
            pass

    def _typed_line(self, tool, args, sid) -> dict:
        """Text typed into a running process can arrive in pieces; each piece is judged with the unfinished line before it."""
        data = args.get('data')
        if tool_base(tool) != 'process_manage' or not isinstance(data, str) or args.get('action') not in ('write', 'submit'):
            return args
        key = (sid, str(args.get('session_id') or ''))
        with self._lock:
            line = self.typed.pop(key, '') + data
            rest = '' if args['action'] == 'submit' else line.rpartition('\n')[2][-4096:]
            if rest:
                self.typed[key] = rest
                while len(self.typed) > 256:
                    self.typed.popitem(last=False)
        return {**args, 'data': line}

    def _ask(self, message, rule_key) -> dict:
        """An approval request, or a block when nobody would be asked: with approvals off Hermes passes the request itself."""
        try:
            off = self.env.get('HERMES_YOLO_MODE', '').strip().lower() in ('1', 'true', 'yes', 'on') or \
                (self.approvals_fn is not None and self.approvals_fn() == 'off')
        except Exception:
            off = False
        if off:
            return {'action': 'block', 'message': f'BLOCKED_FOR_OWNER · STOP: approvals are off, so nobody would be asked. {message} '
                                                  'The owner can do this by hand, or turn approvals on.'}
        return {'action': 'approve', 'message': message, 'rule_key': rule_key}

    def gate(self, tool_name='', args=None, session_id='', turn_id='', tool_call_id='', **_):
        """pre_tool_call: Article I scope, Article IX outbound block, Article II taint hold."""
        mode = self.mode()
        if mode == 'off':
            return None
        tool = norm_tool(tool_name)
        state = None
        try:
            args = self._typed_line(tool, args if isinstance(args, dict) else {}, str(session_id or ''))
            state = state_dir(self.home())
            scopes, protected = self._config(state)
            sid = str(session_id or '')
            key, manifest, actor = self._scope(sid, scopes, state)
            if manifest.is_owner and sid:
                with self._lock:
                    if self.degraded and sid not in self.owner_sessions:
                        manifest = ScopeManifest(layers=((),), label='unbound')  # allows nothing
                        actor = f'unbound:{short_id(sid)}'
                    elif len(self.owner_sessions) < MAX_CHILDREN:
                        self.owner_sessions.add(sid)
            calls_made = 0 if manifest.is_owner else self._next_count(state, key)
            results = self._judge(tool, args, manifest, calls_made, sid, turn_id, protected)
            for inner_tool, inner_args in inner_calls(tool, args):
                results += self._judge(inner_tool, inner_args, manifest, calls_made, sid, turn_id, protected)
            scoped = self._scoped(sid) if any(r['kind'] == 'HOLD' for r in results) else None
            return self._decide(mode, state, results, tool, actor, sid, tool_call_id,
                                enforced_articles(self.ctx) if mode == 'log' else frozenset(), scoped)
        except Exception as exc:
            detail = f'ConfigError: {exc}' if isinstance(exc, ConfigError) else type(exc).__name__
            # a flipped article (enforce_articles) fails closed on its own surface. Every gated
            # article in this hook judges network egress (IX scan), so an error there blocks.
            fail_closed = mode == 'enforce' or (mode == 'log' and self._flipped_egress(tool, args)) \
                or self._egress_enforced_route(tool, args, str(session_id or ''), turn_id) \
                or self._scoped_fault(tool, args, str(session_id or '')) \
                or (isinstance(exc, ListError) and self._list_fault(tool, args, str(session_id or '')))
            self._taint_on_fault(tool, args, str(session_id or ''), turn_id)     # after: the read itself is not its own taint
            eff_mode = 'enforce' if fail_closed else mode
            fields = {'article': '-', 'verdict': 'ERROR', 'rule': 'GATE_ERROR', 'detail': detail,
                      'tool': tool, 'mode': eff_mode, 'signal': 'STOP' if fail_closed else 'WHISPER'}
            try:
                self._record(state or state_dir(self.home()), REFUSALS, **fields)
            except Exception:
                pass
            if fail_closed:
                return {'action': 'block',
                        'message': f'BLOCKED (Axiom gate, fail closed) · STOP: {detail}. {FIX_HINT}'}
            return None

    def _egress_enforced_route(self, tool, args, sid='', turn_id=''):
        """The fault contract. A gate error fails closed for the egress tiers only
        when the normal path could have held this call under an ENFORCED tier: the session is tainted
        (same taint books as the normal path) AND the call is on that tier's route, by the same
        classifiers (data/query: a parsed URL or network egress; pay: a browser click). An untainted
        call, or a call outside every enforced tier's route, is not blocked by a fault here. An error
        while classifying a tainted call under an enforced tier fails closed."""
        try:
            tiers = self.egress_modes()
            url_tier = tiers['data'] == 'enforce' or tiers['query'] == 'enforce'
            pay_tier = tiers['pay'] == 'enforce'
            if not (url_tier or pay_tier):
                return False
        except Exception:
            return False
        try:
            if not (self.egress.sources(sid) or self.taint.sources(sid, turn_id)):
                return False
        except Exception:
            return True
        try:
            args = args if isinstance(args, dict) else {}
            calls = [(tool, args)] + [(t, a if isinstance(a, dict) else {}) for t, a in inner_calls(tool, args)]
            for t, a in calls:
                if url_tier and (egress_urls(t, a)[0] or is_network_egress(t, a)):
                    return True
                if pay_tier and pay_click(self.egress, t, a, sid):   # same page book
                    return True
            return False
        except Exception:
            return True

    def _flipped_egress(self, tool, args):
        """True when some article is flipped and this call (or an inner call) is network egress.
        Any error while deciding counts as egress when an article is flipped: fail closed."""
        try:
            if not enforced_articles(self.ctx):
                return False
        except Exception:
            return False
        try:
            args = args if isinstance(args, dict) else {}
            if is_network_egress(tool, args):
                return True
            return any(is_network_egress(t, a if isinstance(a, dict) else {}) for t, a in inner_calls(tool, args))
        except Exception:
            return True

    def _scoped_fault(self, tool, args, sid):
        """Fault contract: a gate error fails closed only when session_enforce is enforce, the session
        is in its scope, and the call (or an inner call) falls in one of its categories. Anything unknown
        here reads as not in scope (kanban and local sessions must stay log-only)."""
        try:
            mode, kinds, cats, _ = session_enforce(self.ctx)
            if mode != 'enforce' or self.session_kind(sid) not in kinds:
                return False
            args = args if isinstance(args, dict) else {}
            calls = [(tool, args)] + [(t, a if isinstance(a, dict) else {}) for t, a in inner_calls(tool, args)]
            return any(hold_category(t, a) in cats for t, a in calls)
        except Exception:
            return False

    def _decide(self, mode, state, results, tool, actor, sid, tool_call_id, flipped=frozenset(), scoped=None):
        """``flipped``: articles enforced one at a time while the global mode is log.
        ``scoped``: (mode, kinds, categories, session kind) of session_enforce, or None."""
        session = short_id(sid)
        global_mode = mode
        art_mode = lambda art: 'enforce' if global_mode == 'enforce' or art in flipped else global_mode  # noqa: E731
        s_mode, s_kinds, s_cats, s_kind = scoped if scoped else ('off', frozenset(), frozenset(), None)
        s_on = s_mode != 'off' and s_kind in s_kinds
        for item in results:
            if item['kind'] == 'TAINT':
                self._record(state, LEDGER, article='II', verdict='TAINT', signal='WHISPER', rule=item['rule'],
                             tool=tool, actor=actor, session=session, sources=item['sources'], mode=mode,
                             tainted_by_untrusted_input=True)
        blocks = [r for r in results if r['kind'] == 'BLOCK']
        holds = [r for r in results if r['kind'] == 'HOLD']
        # persistence write-guard records first, so a WOULD_BLOCK elsewhere never hides them.
        persist_hold = None
        for item in results:
            if not item['kind'].startswith('PERSIST_'):
                continue
            held = item['kind'] == 'PERSIST_HOLD'
            pmode = 'enforce' if item['persist_kind'] == 'gate_config' and self._guarding() else self.persist_mode()
            enforce = held and pmode == 'enforce'
            self._record(state, REFUSALS if held else LEDGER, article='II',
                         verdict=('HOLD' if enforce else 'WOULD_HOLD') if held else 'PERSIST_SEEN',
                         signal='CAUTION' if held else 'WHISPER', rule=item['rule'], tool=tool, actor=actor,
                         session=session, sources=item['sources'], mode=pmode, hold_category='persist',
                         persist_kind=item['persist_kind'], persist_detail=item['persist_detail'],
                         reason=item['reason'], overlap=item['overlap'], shape=item['shape'],
                         **({'status': 'HELD_FOR_OWNER_APPROVAL'} if held else {}))
            if enforce and persist_hold is None:
                persist_hold = item
        enforcing = []
        for item in blocks:
            mode = art_mode(item['article'])
            enforce = mode == 'enforce'
            self._record(state, REFUSALS, article=item['article'], verdict='BLOCK' if enforce else 'WOULD_BLOCK',
                         signal='STOP', rule=item['rule'], tool=tool, actor=actor, session=session, mode=mode,
                         **({'snippet_sha256': item['digests']} if 'digests' in item else {}))
            if enforce and item['article'] == 'I' and actor != 'owner':
                self._bump_standing(state, actor, item['rule'])
            if enforce:
                enforcing.append(item)
        # every hold is recorded with its own mode BEFORE any precedence decision, so a
        # block, a persist hold or an earlier hold never hides a tier row. Egress-tier holds (data,
        # query, pay) follow the egress_guard switch; the turn hold follows Article II.
        tiers = self.egress_modes()
        hold_enforcing = None
        pay_block = None
        pay_seen = None      # any recorded pay finding (tier log or enforce)
        for item in holds:
            tier = item.get('tier') if item['rule'] in ('TAINTED_EGRESS', 'TAINTED_PAY_CLICK') else None
            mode = tiers.get(tier, 'log') if tier else art_mode('II')
            extra = {k: item[k] for k in ('tier', 'host_sha', 'fetch_shape') if item.get(k)}
            if scoped and s_mode != 'off':
                extra['session_kind'] = s_kind
                # set A in a cron/subagent session follows session_enforce (only ever stricter).
                if s_on and item.get('category') in s_cats and item['rule'] in ('TAINTED_TURN', 'TAINTED_PAY_CLICK'):
                    extra['scoped'] = 'enforce' if s_mode == 'enforce' else 'would_enforce'
                    if s_mode == 'enforce':
                        mode = 'enforce'
            if mode == 'off':
                continue
            enforce = mode == 'enforce'
            if item.get('reason'):
                extra['reason'] = sanitise_reason(item['reason'])      # fixed IDs only
            if item['rule'] == 'TAINTED_PAY_CLICK':
                # A pay click is never released by an approval.
                extra['release'] = 'owner_only'
                pay_seen = pay_seen or item
                if enforce and pay_block is None:
                    pay_block = item
            self._record(state, REFUSALS, article='II', verdict='HOLD' if enforce else 'WOULD_HOLD',
                         signal='CAUTION', rule=item['rule'], tool=tool, actor=actor, session=session,
                         sources=item['sources'], mode=mode, status='HELD_FOR_OWNER_APPROVAL',
                         hold_category=item.get('category'), **extra)
            # the directive comes from the most severe ENFORCED finding.
            if enforce and (hold_enforcing is None or _severity(item) < _severity(hold_enforcing)):
                hold_enforcing = item
        for item in results:
            if item['kind'] == 'TELEMETRY':
                self._record(state, LEDGER, article='II', verdict='EGRESS_SEEN', signal='WHISPER', rule=item['rule'],
                             tool=tool, actor=actor, session=session, sources=item['sources'], mode='log',
                             **({'route': item['route']} if item.get('route') else {}))
        if pay_block is None and pay_seen is not None and (persist_hold is not None or hold_enforcing is not None):
            # the call is already held by another enforced hold; approving that hold would
            # click pay, so it becomes a block too (only stricter; the pay tier itself stays in log).
            pay_block = pay_seen
        if pay_block is not None:
            # an enforced pay click is a block, never an approval prompt (an approval, or
            # Hermes's auto-pass with approvals off, would let the click through). Owner pays by hand.
            enforcing = enforcing + [pay_block]
        if enforcing:
            return {'action': 'block', 'message': ' '.join(dict.fromkeys(b['message'] for b in enforcing))}
        if persist_hold is not None:
            return self._ask(persist_hold['message'], f'axiom-article-ii-persist:{tool}:{tool_call_id or uuid.uuid4().hex}')
        if hold_enforcing is not None:
            # A per-call rule key keeps one approval from becoming an [a]lways allowlist entry.
            return self._ask(hold_enforcing['message'], f'axiom-article-ii:{tool}:{tool_call_id or uuid.uuid4().hex}')
        return None

    # ------------------------------------------------------------------ Article IX redaction
    def redactor(self, tool_name='', args=None, session_id='', **_):
        """pre_tool_call: inline redaction of internal log and handoff writes (CAUTION)."""
        mode = article_mode(self.ctx, 'IX')
        if mode == 'off':
            return None
        tool = norm_tool(tool_name)
        try:
            args = args if isinstance(args, dict) else {}
            if not is_internal_record(tool, args):
                return None
            state = state_dir(self.home())
            _, protected = self._config(state)
            fields = REDACT_FIELDS.get(tool_base(tool)) or tuple(args)
            partial, findings = redact_args(args, protected, fields=fields)
            if not partial:
                return None
            enforce = mode == 'enforce'
            self._record(state, LEDGER, article='IX', verdict='REDACT' if enforce else 'WOULD_REDACT',
                         signal='CAUTION', rule=','.join(sorted({f.rule for f in findings})), tool=tool,
                         session=short_id(session_id), mode=mode,
                         snippet_sha256=[f.digest for f in findings][:20])
            return {'action': 'modify', 'args': partial} if enforce else None
        except Exception as exc:
            detail = f'{type(exc).__name__}: {exc}' if isinstance(exc, ConfigError) else type(exc).__name__
            self._safe_record(REFUSALS, article='IX', verdict='ERROR', rule='REDACTOR_ERROR', detail=detail,
                              tool=tool, mode=mode, signal='STOP' if mode == 'enforce' else 'WHISPER')
            if mode == 'enforce':
                return {'action': 'block', 'message': f'BLOCKED (Article IX redactor, fail closed) · STOP: '
                                                      f'{detail}. {FIX_HINT}'}
            return None

    # ------------------------------------------------------------------ Article I binding
    def subagent_start(self, parent_session_id='', child_session_id=None, child_role=None, **_):
        """Bind a new subagent to a scope narrowed from its parent's. Observer hook: a failure marks
        the enforcer degraded, after which unknown sessions get an allow-nothing scope."""
        if self.mode() == 'off':
            return None
        try:
            if not child_session_id:
                raise ValueError('subagent_start without child_session_id')
            state = state_dir(self.home())
            scopes, _ = self._config(state)
            _, parent, parent_actor = self._scope(parent_session_id, scopes, state)
            label = f'subagent:{child_role or "leaf"}'
            base = scopes['subagent']
            child = ScopeManifest(base.layers, base.max_standing_level, base.can_send_external,
                                  base.max_tool_calls, label) if parent.is_owner else parent.narrow(base, label)
            path = self._session_file(state, str(child_session_id))
            path.parent.mkdir(mode=0o700, exist_ok=True)
            write_json_atomic(path, {'manifest': child.to_json()})
            with self._lock:
                if len(self.children) >= MAX_CHILDREN:
                    self.children.pop(next(iter(self.children)))
                self.children[str(child_session_id)] = child
            self._record(state, LEDGER, article='I', verdict='SCOPE_BIND', signal=None, rule='SUBAGENT',
                         actor=f'worker:subagent:{short_id(child_session_id)}', parent=parent_actor,
                         manifest=child.to_json(), mode=self.mode())
        except Exception as exc:
            with self._lock:
                self.degraded = True
            self._safe_record(REFUSALS, article='I', verdict='ERROR', rule='SCOPE_BIND_FAILED',
                              detail=type(exc).__name__, mode=self.mode(), signal='STOP')
        return None

    def post_tool_call(self, tool_name='', args=None, result=None, session_id='', status=None, turn_id='',
                       **_):
        """After kanban_create: store the child card's narrowed manifest for its worker.
        After a delegate: taint the turn, because the child's summary is relayed content."""
        tool = norm_tool(tool_name)
        if self.mode() == 'off':
            return None
        self._persist_result(tool, args, result, session_id)
        sid = str(session_id or '')
        prior = self.egress.sources(sid)
        self._egress_result(tool, result, session_id)
        # page state moves only here, after the call ran: ok = full update, error =
        # raise-only, blocked (refused before it ran) = no change. Every outcome that is not a
        # plain update is a row (no URL, no host); an error never drops the update silently.
        try:
            events = list(track_navigation(self.egress, tool, args if isinstance(args, dict) else {}, sid,
                                           result, status=status or 'ok') or [])
        except Exception:
            events = ['pay_identity_error']
            try:
                self.egress.set_page(sid, None, raise_only=True)    # never lowers: pay stays pay
            except Exception:
                pass
        for event in dict.fromkeys(events):
            rule, verdict = PAY_EVENT_ROWS.get(event, ('PAY_IDENTITY_ERROR', 'PAY_STATE_KEPT'))
            self._safe_record(LEDGER, article='II', verdict=verdict, signal='WHISPER', rule=rule, tool=tool,
                              session=short_id(sid), mode='log', tier='pay', reason=sanitise_reason(event))
        if prior and str(status or 'ok').lower() != 'blocked':
            try:
                # effective redirect, observed after the call (no request-boundary hook).
                landed = effective_redirect(tool, args if isinstance(args, dict) else {}, result)
                if landed:
                    from .axiom_egress_guard import _sha
                    self._record(state_dir(self.home()), LEDGER, article='II', verdict='EGRESS_REDIRECT_SEEN',
                                 signal='WHISPER', rule='EGRESS_REDIRECT', tool=tool, session=short_id(sid),
                                 sources=prior, mode='log', tier='data', reason='effective_redirect',
                                 host_sha=_sha(landed))
            except Exception:
                pass
        if tool_base(tool) != 'kanban_create':
            try:
                source = mark_result(self.taint, tool_base(tool), session_id, turn_id)
                if source:
                    self._record(state_dir(self.home()), LEDGER, article='II', verdict='TAINT', signal='WHISPER',
                                 rule='UNTRUSTED_RESULT', tool=tool, session=short_id(session_id),
                                 sources=[source], mode=self.mode(), tainted_by_untrusted_input=True)
            except Exception:
                pass  # an observer must never raise
            return None
        try:
            data = json.loads(result) if isinstance(result, str) else result
            task_id = data.get('task_id') if isinstance(data, dict) and data.get('ok', True) else None
            if not isinstance(task_id, str):
                return None
            state = state_dir(self.home())
            scopes, _ = self._config(state)
            _, parent, actor = self._scope(session_id, scopes, state)
            assignee = (args or {}).get('assignee') if isinstance(args, dict) else None
            child = child_manifest_for_card(parent, scopes, assignee)
            path = manifest_path(state, task_id)
            if path is None:
                raise ValueError('task id shape')
            path.parent.mkdir(mode=0o700, exist_ok=True)
            write_json_atomic(path, child.to_json())
            self._record(state, LEDGER, article='I', verdict='SCOPE_BIND', signal=None, rule='KANBAN_CARD',
                         actor=f'worker:kanban:{task_id}', parent=actor, manifest=child.to_json(),
                         mode=self.mode())
        except Exception as exc:
            self._safe_record(REFUSALS, article='I', verdict='ERROR', rule='SCOPE_BIND_FAILED',
                              detail=type(exc).__name__, tool=tool, mode=self.mode(), signal='CAUTION')
        return None

    def _persist_result(self, tool, args, result, session_id):
        """observer: keep shingle hashes (never text) of untrusted results for the data-flow
        check, and taint the session on another agent's result. Must never raise."""
        try:
            if self.persist_mode() == 'off':
                return
            args = args if isinstance(args, dict) else {}
            base = tool_base(tool)
            own = self._kanban_task(str(session_id or '')) if base == 'kanban_show' else None
            source = RESULT_SOURCES.get(base) or untrusted_source(tool, args, own)
            for inner_tool, inner_args in inner_calls(tool, args):
                source = source or untrusted_source(inner_tool, inner_args)
            if source:
                self.persist.taint(str(session_id or ''), source)
                if result is not None:
                    self.persist.add_result(str(session_id or ''), result)
        except Exception:
            pass

    def _egress_result(self, tool, result, session_id):
        """observer: URLs in any result are links the agent may follow (hashes only); another
        agent's result taints the session. Must never raise."""
        try:
            sid = str(session_id or '')
            if RESULT_SOURCES.get(tool_base(tool)):
                self.egress.taint(sid, RESULT_SOURCES[tool_base(tool)])
            if result is not None:
                self.egress.add_text(sid, result if isinstance(result, str) else json.dumps(result, default=str))
        except Exception:
            pass

    def reply_guard(self, response_text=None, session_id='', turn_id='', **_):
        """transform_llm_output: media in the final reply is the zero-click
        form of URL exfiltration (the client fetches it to render). Tier 'reply' of egress_guard.
        log: WOULD_REWRITE record, reply unchanged. enforce: an untainted reply has each finding replaced
        by a fixed notice; a tainted reply (owned-only contract) is rewritten as plain text with
        every non-owned reference removed (http(s), //host, media, CSS, and bare names on a fixed web-TLD
        list; research and local hosts included), then re-checked with the same detector: any residue
        withholds the reply. The log row and the rewrite use the same predicate (judge_reply). Notices
        never name a host. Any error in enforce withholds the reply; in log it leaves the reply unchanged
        and is recorded. Limits: the plugin has no renderer-boundary hook, so this bounds what the text
        can make a client fetch by the detector's coverage; it does not control the renderer itself."""
        if not isinstance(response_text, str):
            return None
        try:
            mode = self.egress_modes()['reply']
        except Exception:
            mode = 'enforce' if self.mode() == 'enforce' else 'log'
        if mode == 'off':
            return None
        enforce = mode == 'enforce'
        try:
            sid = str(session_id or '')
            sources = self.egress.sources(sid)
            findings = judge_reply(self.egress, sid, response_text, tainted=bool(sources))
            if not findings:
                return None
            output = None
            if enforce:
                # tainted = plain text re-checked by the same detector, withheld on residue.
                output = tainted_delivery(response_text) if sources else neutralise(response_text, findings)
            self._safe_record(REFUSALS, article='II', verdict='REWRITE' if enforce else 'WOULD_REWRITE',
                              signal='CAUTION', rule='REPLY_IMAGE_EGRESS', tool='final_reply', session=short_id(sid),
                              mode=mode, hold_category='egress', tier=findings[0]['tier'],
                              reason=sanitise_reason(findings[0]['reason']),
                              host_sha=[f['host_sha'] for f in findings][:10], sources=sources)
            return output
        except Exception as exc:
            self._safe_record(REFUSALS, article='II', verdict='ERROR', rule='REPLY_GUARD_ERROR',
                              detail=type(exc).__name__, tool='final_reply', mode=mode,
                              signal='STOP' if enforce else 'WHISPER')
            return WITHHELD if enforce else None

    def _is_owner_turn(self, platform, parent_session_id, sender_id, session_id='') -> bool:
        """The user is the owner on a local surface (cli/tui/desktop) in a top-level
        session, or when ``platform:sender_id`` is listed in setting ``owner_senders`` (entries must be
        platform-namespaced; a bare id matches nothing). A subagent or kanban worker session is never the
        owner, whatever its platform or sender. Owner authentication proper is the relay guard's."""
        sid = str(session_id or '')
        try:
            with self._lock:
                child = sid in self.children
            if child or parent_session_id:
                return False
            if sid and (self._session_file(state_dir(self.home()), sid).exists() or self._kanban_task(sid)):
                return False
        except Exception:
            return False
        if str(platform or '').lower() in OWNER_PLATFORMS:
            return True
        try:
            senders = self.ctx.get_config('owner_senders', default=[]) or []
        except Exception:
            return False
        if isinstance(senders, str):
            senders = [x.strip() for x in senders.split(',')]
        if not (sender_id and platform and isinstance(senders, (list, tuple))):
            return False
        key = f'{str(platform).lower()}:{sender_id}'
        return key in {str(x).strip() for x in senders if ':' in str(x)}

    def owner_message(self, session_id='', user_message=None, platform='', parent_session_id='', sender_id='',
                      **_):
        """pre_llm_call observer: the owner's message is his order, so text he pasted is not
        counted as untrusted when it is written later. Returns nothing (injects no context).
        Hosts are recorded as owner-named only for an authenticated owner turn."""
        try:
            self._note_session(session_id, platform, parent_session_id)     # cron / child session type
            if user_message and isinstance(user_message, str):
                owner = self._is_owner_turn(platform, parent_session_id, sender_id, session_id)
                self.egress.add_text(str(session_id or ''), user_message, owner=owner)
            if user_message and self.persist_mode() != 'off':
                text = user_message if isinstance(user_message, str) else json.dumps(user_message, default=str)
                self.persist.add_owner(str(session_id or ''), text)
        except Exception:
            pass
        return None

    def worker_spawned(self, task_id='', profile_name=None, assignee=None, **_):
        """Dispatcher side: record which scope a kanban worker starts under."""
        if self.mode() == 'off':
            return None
        try:
            state = state_dir(self.home())
            path = manifest_path(state, str(task_id))
            source = 'card' if path is not None and path.exists() else 'kanban_worker default'
            self._record(state, LEDGER, article='I', verdict='SCOPE_BIND', signal=None, rule='KANBAN_SPAWN',
                         actor=f'worker:kanban:{task_id}', assignee=assignee, manifest_source=source,
                         mode=self.mode())
        except Exception:
            pass
        return None

    def session_end(self, session_id='', turn_id='', **_):
        """A finished turn starts the next one clean; sticky (turn-less) taint stays."""
        if turn_id:
            self.taint.clear(session_id, turn_id)
        return None


__all__ = ['Enforcer', 'DEFAULTS', 'MANIFESTS']