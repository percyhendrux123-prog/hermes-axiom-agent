"""Hook wiring for the Article I, II and IX enforcers.

Modes (plugin setting ``enforcement``): ``off``; ``log`` (default: record what would be blocked,
held or redacted, change nothing); ``enforce``. A malformed setting is treated as ``enforce``.
In ``enforce`` any error inside a gate blocks the call (fail closed) and is recorded.
"""
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

from .common import (CONFIG_CAP, LEDGER, MANIFESTS, PROTECTED, REFUSALS, SCOPES, STANDING, ConfigError,
                     append_jsonl, article_mode, enforced_articles, inner_calls, is_network_egress, mode_is_valid, norm_tool, now_utc,
                     read_capped, resolve_mode, sha256, short_id, state_dir, tool_base, write_json_atomic)
from .axiom_delegation_gate import (DEFAULTS, ScopeManifest, check_call, check_delegation,
                                    child_manifest_for_card, load_scopes, load_worker_manifest,
                                    manifest_path)
from .axiom_secret_guard import ScanLimit, is_internal_record, load_protected, redact_args, scan_args
from .axiom_taint_guard import TaintBook, hold_message, judge

PLUGIN = 'hermes-axiom-agent'
REDACT_FIELDS = {'write_file': ('content',), 'patch': ('new_string', 'patch')}
DELEGATING = {'delegate_task', 'kanban_create'}
MAX_CHILDREN = 4096
MAX_COUNTS = 4096
NEGATIVE_TTL = 60.0   # seconds before a "not a kanban session" answer is checked again
KANBAN_QUERY = ("SELECT task_id FROM task_events WHERE kind = 'owner_admitted' AND instr(payload, ?) > 0 "
                "ORDER BY id DESC LIMIT 1")
FIX_HINT = ('Fix plugins.entries.hermes-axiom-agent.settings.enforcement or the files in '
            '<HERMES_HOME>/axiom/, or set enforcement: log.')


class Enforcer:
    def __init__(self, ctx, home, env=None):
        self.ctx = ctx
        self.home = home
        self.env = os.environ if env is None else env
        self.taint = TaintBook()
        self.children: dict[str, ScopeManifest] = {}
        self.owner_sessions: set[str] = set()
        self.kanban_cache: dict[str, tuple[str, float]] = {}
        self.degraded = False
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ plumbing
    def mode(self) -> str:
        return resolve_mode(self.ctx)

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
            raise ConfigError('enforcement setting is not off, log or enforce')
        return load_scopes(state / SCOPES), load_protected(state / PROTECTED)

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

    def _next_count(self, state, key: str) -> int:
        """Calls already made in a scope, then +1; shared across plugin instances via counts.json."""
        import fcntl
        lock_fd = os.open(state / '.counts.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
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
        lock_fd = os.open(state / '.standing.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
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
        kind, detail = judge(self.taint, tool, args, session_id, turn_id)
        if kind == 'mark':
            out.append({'article': 'II', 'kind': 'TAINT', 'rule': 'UNTRUSTED_READ', 'sources': [detail]})
        elif kind == 'hold':
            out.append({'article': 'II', 'kind': 'HOLD', 'rule': 'TAINTED_TURN', 'sources': detail,
                        'message': hold_message(tool, detail)})
        return out

    def gate(self, tool_name='', args=None, session_id='', turn_id='', tool_call_id='', **_):
        """pre_tool_call: Article I scope, Article IX outbound block, Article II taint hold."""
        mode = self.mode()
        if mode == 'off':
            return None
        tool = norm_tool(tool_name)
        state = None
        try:
            args = args if isinstance(args, dict) else {}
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
            return self._decide(mode, state, results, tool, actor, sid, tool_call_id,
                                enforced_articles(self.ctx) if mode == 'log' else frozenset())
        except Exception as exc:
            detail = f'{type(exc).__name__}: {exc}' if isinstance(exc, ConfigError) else type(exc).__name__
            # H86f: a flipped article (enforce_articles) fails closed on its own surface. Every gated
            # article in this hook judges network egress (IX scan), so an error there blocks.
            fail_closed = mode == 'enforce' or (mode == 'log' and self._flipped_egress(tool, args))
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

    def _decide(self, mode, state, results, tool, actor, sid, tool_call_id, flipped=frozenset()):
        """``flipped``: articles enforced one at a time while the global mode is log (H86)."""
        session = short_id(sid)
        global_mode = mode
        art_mode = lambda art: 'enforce' if global_mode == 'enforce' or art in flipped else global_mode  # noqa: E731
        for item in results:
            if item['kind'] == 'TAINT':
                self._record(state, LEDGER, article='II', verdict='TAINT', signal='WHISPER', rule=item['rule'],
                             tool=tool, actor=actor, session=session, sources=item['sources'], mode=mode,
                             tainted_by_untrusted_input=True)
        blocks = [r for r in results if r['kind'] == 'BLOCK']
        holds = [r for r in results if r['kind'] == 'HOLD']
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
        if enforcing:
            return {'action': 'block', 'message': ' '.join(dict.fromkeys(b['message'] for b in enforcing))}
        if blocks and not flipped:
            return None  # all-log (or enforce handled above): unchanged pre-H86 behaviour
        if holds:
            item = holds[0]
            mode = art_mode('II')
            enforce = mode == 'enforce'
            self._record(state, REFUSALS, article='II', verdict='HOLD' if enforce else 'WOULD_HOLD',
                         signal='CAUTION', rule=item['rule'], tool=tool, actor=actor, session=session,
                         sources=item['sources'], mode=mode, status='HELD_FOR_OWNER_APPROVAL')
            if enforce:
                # A per-call rule key keeps one approval from becoming an [a]lways allowlist entry.
                return {'action': 'approve', 'message': item['message'],
                        'rule_key': f'axiom-article-ii:{tool}:{tool_call_id or uuid.uuid4().hex}'}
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
            partial, findings = {}, []
            for name in fields:
                if name in args:
                    value, found = redact_args(args[name], protected)
                    if found:
                        partial[name] = value
                        findings.extend(found)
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

    def post_tool_call(self, tool_name='', args=None, result=None, session_id='', status=None, **_):
        """After kanban_create: store the child card's narrowed manifest for its worker."""
        tool = norm_tool(tool_name)
        if tool_base(tool) != 'kanban_create' or self.mode() == 'off':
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
