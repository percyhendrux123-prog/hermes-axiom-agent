"""Hook wiring for the Article I, II and IX enforcers.

Modes (plugin setting ``enforcement``): ``off``; ``log`` (default: record what would be blocked,
held or redacted, change nothing); ``enforce``. A malformed setting is treated as ``enforce``.
In ``enforce`` any error inside a gate blocks the call (fail closed) and is recorded.

Who is calling (Article I) is decided from positive evidence only, never from absence:
1. a subagent session bound by ``subagent_start`` (binding file under the shared root);
2. a kanban worker: ``HERMES_KANBAN_TASK`` in this process, or the board's ``owner_admitted`` event;
3. the owner: a top-level session in Hermes's session store (no parent, not a kanban session).
Anything else (unknown session, unbound subagent, card with no binding) is UNBOUND and may do
nothing. Unknown answers are never cached; only positive identities are.
"""
import json
import os
from pathlib import Path
import sqlite3
import threading
import time

from .common import (CONFIG_CAP, LEDGER, MANIFESTS, PROTECTED, REFUSALS, SCOPES, STANDING, ConfigError,
                     append_jsonl, inner_calls, is_network_egress, locked, mode_is_valid, norm_tool, now_utc,
                     read_capped, resolve_mode, sha256, short_id, state_dir, tool_base, write_json_atomic,
                     write_json_new)
from .axiom_delegation_gate import (DEFAULTS, PROFILE_RX, TASK_ID_RX, UNBOUND, ScopeManifest, check_call,
                                    check_delegation, child_manifest_for_card, load_scopes,
                                    load_worker_manifest, manifest_path)
from .axiom_secret_guard import ScanLimit, is_internal_record, load_protected, redact_args, scan_args
from .axiom_taint_guard import TaintBook, hold_message, judge

PLUGIN = 'hermes-axiom-agent'
REDACT_FIELDS = {'write_file': ('content',), 'patch': ('new_string', 'patch')}
DELEGATING = {'delegate_task', 'kanban_create'}
ROLES = {'leaf', 'orchestrator'}
CACHE_CAP = 4096
MAX_COUNTS = 4096
MAX_ACTORS = 4096
COUNT_IDLE = 7 * 86400.0    # a quota idle this long may be pruned when the file is full
KANBAN_QUERY = ("SELECT task_id FROM task_events WHERE kind = 'owner_admitted' AND instr(payload, ?) > 0 "
                "ORDER BY id DESC LIMIT 1")
CREATED_QUERY = "SELECT payload FROM task_events WHERE task_id = ? AND kind = 'created' ORDER BY id LIMIT 1"
SESSION_QUERY = 'SELECT source, parent_session_id FROM sessions WHERE id = ?'
FIX_HINT = ('Fix plugins.entries.hermes-axiom-agent.settings.enforcement or the files in '
            '<HERMES_HOME>/axiom/, or set enforcement: log.')


def _ro(db: Path) -> sqlite3.Connection:
    return sqlite3.connect(f'file:{db}?mode=ro', uri=True, timeout=1)


class Enforcer:
    def __init__(self, ctx, home, env=None):
        self.ctx = ctx
        self.home = home
        self.env = os.environ if env is None else env
        self.taint = TaintBook()
        self.known: dict[str, tuple] = {}    # positive identities only: sid -> (kind, value)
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

    def _shared(self) -> Path:
        """State shared by every profile home: next to the shared kanban board, else this home."""
        db = self._kanban_db()
        return state_dir(db.parent if db is not None else Path(self.home()))

    def _config(self, shared):
        if not mode_is_valid(self.ctx):
            raise ConfigError('enforcement setting is not off, log or enforce')
        return load_scopes(shared / SCOPES), load_protected(shared / PROTECTED)

    def _remember(self, sid: str, value: tuple) -> None:
        with self._lock:
            while len(self.known) >= CACHE_CAP:
                self.known.pop(next(iter(self.known)))
            self.known[sid] = value

    # ------------------------------------------------------------------ identity (Article I)
    @staticmethod
    def _session_file(shared, sid: str) -> Path:
        return shared / 'sessions' / f'{sha256(sid)[:32]}.json'

    def _bound_child(self, shared, sid: str) -> ScopeManifest | None:
        text = read_capped(self._session_file(shared, sid))
        if text is None:
            return None
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ConfigError('stored session scope is not JSON') from exc
        if not isinstance(data, dict) or set(data) != {'manifest'}:
            raise ConfigError('stored session scope is malformed')
        return ScopeManifest.from_json(data['manifest'])

    def _query(self, db: Path, sql: str, param: str, what: str):
        try:
            conn = _ro(db)
            try:
                return conn.execute(sql, (param,)).fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise ConfigError(f'{what} unreadable') from exc

    def _board_task(self, sid: str) -> str | None:
        task = self.env.get('HERMES_KANBAN_TASK')
        if task:
            return task
        db = self._kanban_db()
        if db is None or not sid:
            return None
        row = self._query(db, KANBAN_QUERY, json.dumps(sid), 'kanban board')
        return row[0] if row and isinstance(row[0], str) else None

    def _delegated(self, task: str) -> bool | None:
        """True when a scoped worker created the card, False when the owner did, None when the
        board has no such card."""
        db = self._kanban_db()
        row = self._query(db, CREATED_QUERY, task, 'kanban board') if db is not None else None
        if not row:
            return None
        try:
            payload = json.loads(row[0]) if isinstance(row[0], str) else None
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            raise ConfigError('kanban card record is malformed')
        return bool(payload.get('creator_task_id'))

    def _session_kind(self, sid: str) -> str:
        """'owner', 'subagent', 'kanban' or 'unknown' from Hermes's own session store."""
        db = Path(self.home()) / 'state.db'
        if not sid or not db.exists():
            return 'unknown'
        row = self._query(db, SESSION_QUERY, sid, 'session store')
        if not row:
            return 'unknown'
        if row[1]:
            return 'subagent'
        return 'kanban' if row[0] == 'kanban' else 'owner'

    def _scope(self, sid: str, scopes, shared):
        """(count key, manifest, actor) for the session making a call."""
        with self._lock:
            hit = self.known.get(sid) if sid else None
        child_key = f'session:{sha256(sid)[:32]}'
        if hit and hit[0] == 'child':
            return child_key, hit[1], f'worker:subagent:{short_id(sid)}'
        if sid and not hit:
            child = self._bound_child(shared, sid)
            if child is not None:
                self._remember(sid, ('child', child))
                return child_key, child, f'worker:subagent:{short_id(sid)}'
        task = hit[1] if hit and hit[0] == 'task' else self._board_task(sid)
        if task:
            if not TASK_ID_RX.match(task):
                raise ConfigError('kanban task id has an unexpected shape')
            delegated = self._delegated(task)
            if delegated is None:
                return f'kanban:{task}', UNBOUND, f'unbound:kanban:{task}'
            if sid and not self.env.get('HERMES_KANBAN_TASK'):
                self._remember(sid, ('task', task))
            return (f'kanban:{task}', load_worker_manifest(shared, task, scopes, delegated),
                    f'worker:kanban:{task}')
        if hit and hit[0] == 'owner':
            return 'owner', ScopeManifest.owner(), 'owner'
        kind = self._session_kind(sid)
        if kind == 'owner':
            self._remember(sid, ('owner', None))
            return 'owner', ScopeManifest.owner(), 'owner'
        return f'unbound:{sha256(sid)[:32]}', UNBOUND, f'unbound:{kind}:{short_id(sid)}'

    # ------------------------------------------------------------------ counters
    def _charge(self, shared, key: str, mode: str, calls: int) -> int:
        """Calls already made in a scope, then +calls. Log and enforce keep separate counts, so
        a day of logging does not start enforcement pre-spent. Idle quotas are pruned only when
        the file is full; if it is still full, fail closed rather than reset a live quota."""
        path = shared / f'counts-{mode}.json'
        with locked(shared, f'counts-{mode}'):
            text = read_capped(path, CONFIG_CAP * 16)
            try:
                data = json.loads(text) if text else {}
            except ValueError as exc:
                raise ConfigError(f'counts-{mode}.json is malformed') from exc
            if not isinstance(data, dict) or not all(
                    isinstance(v, list) and len(v) == 2 and isinstance(v[0], int) and not isinstance(v[0], bool)
                    and isinstance(v[1], (int, float)) for v in data.values()):
                raise ConfigError(f'counts-{mode}.json is malformed')
            now = time.time()
            made = data.get(key, [0, now])[0]
            data[key] = [made + calls, now]
            if len(data) > MAX_COUNTS:
                for stale in [k for k, v in data.items() if now - v[1] > COUNT_IDLE]:
                    del data[stale]
            if len(data) > MAX_COUNTS:
                raise ConfigError('call quota store is full')
            write_json_atomic(path, data)
            return made

    def _bump_standing(self, shared, actor: str, rule: str) -> None:
        """Article I failure counter in standing.json, bounded: the oldest actors rotate out."""
        path = shared / STANDING
        with locked(shared, 'standing'):
            text = read_capped(path, CONFIG_CAP * 16)
            try:
                data = json.loads(text) if text else {}
            except ValueError as exc:
                raise ConfigError('standing.json is malformed') from exc
            if not isinstance(data, dict) or not isinstance(data.get('actors', {}), dict):
                raise ConfigError('standing.json is malformed')
            data.setdefault('version', 1)
            actors = data.setdefault('actors', {})
            entry = actors.setdefault(actor, {})
            if not isinstance(entry, dict):
                raise ConfigError('standing.json is malformed')
            failures = entry.get('failures', 0)
            entry['failures'] = (failures if isinstance(failures, int) else 0) + 1
            entry['last_failure_rule'] = rule
            entry['last_failure_ts'] = now_utc()
            while len(actors) > MAX_ACTORS:
                oldest = min(actors, key=lambda a: str((actors[a] or {}).get('last_failure_ts', '')))
                del actors[oldest]
            write_json_atomic(path, data)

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
            shared = self._shared()
            scopes, protected = self._config(shared)
            sid = str(session_id or '')
            key, manifest, actor = self._scope(sid, scopes, shared)
            inner = inner_calls(tool, args)
            # A wrapped batch is charged one call for the wrapper plus one per inner call.
            calls_made = 0 if manifest.is_owner else self._charge(shared, key, mode, 1 + len(inner))
            results = self._judge(tool, args, manifest, calls_made, sid, turn_id, protected)
            for index, (inner_tool, inner_args) in enumerate(inner, start=1):
                results += self._judge(inner_tool, inner_args, manifest, calls_made + index, sid, turn_id,
                                       protected)
            return self._decide(mode, state, shared, results, tool, actor, sid, tool_call_id)
        except Exception as exc:
            detail = f'{type(exc).__name__}: {exc}' if isinstance(exc, ConfigError) else type(exc).__name__
            fields = {'article': '-', 'verdict': 'ERROR', 'rule': 'GATE_ERROR', 'detail': detail,
                      'tool': tool, 'mode': mode, 'signal': 'STOP' if mode == 'enforce' else 'WHISPER'}
            try:
                self._record(state or state_dir(self.home()), REFUSALS, **fields)
            except Exception:
                pass
            if mode == 'enforce':
                return {'action': 'block',
                        'message': f'BLOCKED (Axiom gate, fail closed) · STOP: {detail}. {FIX_HINT}'}
            return None

    def _decide(self, mode, state, shared, results, tool, actor, sid, tool_call_id):
        session = short_id(sid)
        for item in results:
            if item['kind'] == 'TAINT':
                self._record(state, LEDGER, article='II', verdict='TAINT', signal='WHISPER', rule=item['rule'],
                             tool=tool, actor=actor, session=session, sources=item['sources'], mode=mode,
                             tainted_by_untrusted_input=True)
        blocks = [r for r in results if r['kind'] == 'BLOCK']
        holds = [r for r in results if r['kind'] == 'HOLD']
        enforce = mode == 'enforce'
        for item in blocks:
            self._record(state, REFUSALS, article=item['article'], verdict='BLOCK' if enforce else 'WOULD_BLOCK',
                         signal='STOP', rule=item['rule'], tool=tool, actor=actor, session=session, mode=mode,
                         **({'snippet_sha256': item['digests']} if 'digests' in item else {}))
            if enforce and item['article'] == 'I' and actor != 'owner':
                self._bump_standing(shared, actor, item['rule'])
        if blocks:
            return {'action': 'block', 'message': ' '.join(dict.fromkeys(b['message'] for b in blocks))} \
                if enforce else None
        if holds:
            item = holds[0]
            self._record(state, REFUSALS, article='II', verdict='HOLD' if enforce else 'WOULD_HOLD',
                         signal='CAUTION', rule=item['rule'], tool=tool, actor=actor, session=session,
                         sources=item['sources'], mode=mode, status='HELD_FOR_OWNER_APPROVAL')
            if enforce:
                # A per-call rule key keeps one approval from becoming an [a]lways allowlist entry.
                return {'action': 'approve', 'message': item['message'],
                        'rule_key': f'axiom-article-ii:{tool}:{tool_call_id or os.urandom(8).hex()}'}
        return None

    # ------------------------------------------------------------------ Article IX redaction
    @staticmethod
    def _redact_one(tool, args, protected):
        """(partial args, findings) for one internal record write; ({}, []) when clean or not one."""
        if not is_internal_record(tool, args):
            return {}, []
        fields = REDACT_FIELDS.get(tool_base(tool)) or tuple(args)
        partial, findings = {}, []
        for name in fields:
            if name in args:
                value, found = redact_args(args[name], protected, field=name)
                if found:
                    partial[name] = value
                    findings.extend(found)
        return partial, findings

    def redactor(self, tool_name='', args=None, session_id='', **_):
        """pre_tool_call: inline redaction of internal log and handoff writes (CAUTION), including
        writes wrapped in ``tool_call``. Hermes merges this ``modify`` with the gate's ``approve``, so
        an approved held write runs with the redacted arguments (checked in hermes_runtime_check)."""
        mode = self.mode()
        if mode == 'off':
            return None
        tool = norm_tool(tool_name)
        try:
            args = args if isinstance(args, dict) else {}
            inner = inner_calls(tool, args)
            if not inner and not is_internal_record(tool, args):
                return None
            _, protected = self._config(self._shared())
            if inner:
                calls, findings = [], []
                raws = args.get('calls') if isinstance(args.get('calls'), list) else []
                for (inner_tool, inner_args), raw in zip(inner, raws):
                    partial, found = self._redact_one(inner_tool, inner_args, protected)
                    findings.extend(found)
                    calls.append({**raw, 'arguments': {**inner_args, **partial}} if partial else raw)
                partial = {'calls': calls} if findings else {}
            else:
                partial, findings = self._redact_one(tool, args, protected)
            if not findings:
                return None
            enforce = mode == 'enforce'
            self._record(state_dir(self.home()), LEDGER, article='IX',
                         verdict='REDACT' if enforce else 'WOULD_REDACT', signal='CAUTION',
                         rule=','.join(sorted({f.rule for f in findings})), tool=tool,
                         session=short_id(session_id), mode=mode, snippet_sha256=[f.digest for f in findings][:20])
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
    @staticmethod
    def _bind(path: Path, data: dict) -> bool:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        if path.parent.is_symlink():
            raise OSError('binding folder is a symlink')
        return write_json_new(path, data)

    def subagent_start(self, parent_session_id='', child_session_id=None, child_role=None, **_):
        """Bind a new subagent to a scope narrowed from its parent's, once; never replaced.
        Observer hook: if binding fails the child still starts, but it is unbound, so the gate
        refuses its calls (it is a subagent in the session store with no binding)."""
        if self.mode() == 'off':
            return None
        try:
            if not child_session_id:
                raise ValueError('subagent_start without child_session_id')
            shared = self._shared()
            scopes, _ = self._config(shared)
            _, parent, parent_actor = self._scope(str(parent_session_id or ''), scopes, shared)
            label = f'subagent:{child_role if child_role in ROLES else "other"}'
            base = scopes['subagent']
            child = ScopeManifest(base.layers, base.max_standing_level, base.can_send_external,
                                  base.max_tool_calls, label) if parent.is_owner else parent.narrow(base, label)
            created = self._bind(self._session_file(shared, str(child_session_id)), {'manifest': child.to_json()})
            self._record(state_dir(self.home()), LEDGER, article='I',
                         verdict='SCOPE_BIND' if created else 'SCOPE_BIND_EXISTS', signal=None, rule='SUBAGENT',
                         actor=f'worker:subagent:{short_id(child_session_id)}', parent=parent_actor,
                         label=label, manifest_sha256=sha256(json.dumps(child.to_json(), sort_keys=True)),
                         mode=self.mode())
        except Exception as exc:
            self._safe_record(REFUSALS, article='I', verdict='ERROR', rule='SCOPE_BIND_FAILED',
                              detail=type(exc).__name__, mode=self.mode(), signal='STOP')
        return None

    def post_tool_call(self, tool_name='', args=None, result=None, session_id='', status=None, **_):
        """After kanban_create: store the child card's narrowed manifest, once, in the shared root.
        A card created inside a ``tool_call`` wrapper gets no binding and its worker is unbound."""
        tool = norm_tool(tool_name)
        if tool_base(tool) != 'kanban_create' or self.mode() == 'off':
            return None
        try:
            data = json.loads(result) if isinstance(result, str) else result
            task_id = data.get('task_id') if isinstance(data, dict) and data.get('ok', True) else None
            if not isinstance(task_id, str):
                return None
            shared = self._shared()
            scopes, _ = self._config(shared)
            _, parent, actor = self._scope(str(session_id or ''), scopes, shared)
            assignee = (args or {}).get('assignee') if isinstance(args, dict) else None
            child = child_manifest_for_card(parent, scopes, assignee)
            path = manifest_path(shared, task_id)
            if path is None:
                raise ValueError('task id shape')
            created = self._bind(path, child.to_json())
            self._record(state_dir(self.home()), LEDGER, article='I',
                         verdict='SCOPE_BIND' if created else 'SCOPE_BIND_EXISTS', signal=None, rule='KANBAN_CARD',
                         actor=f'worker:kanban:{task_id}', parent=actor, label=child.label,
                         manifest_sha256=sha256(json.dumps(child.to_json(), sort_keys=True)), mode=self.mode())
        except Exception as exc:
            self._safe_record(REFUSALS, article='I', verdict='ERROR', rule='SCOPE_BIND_FAILED',
                              detail=type(exc).__name__, tool=tool, mode=self.mode(), signal='CAUTION')
        return None

    def worker_spawned(self, task_id='', profile_name=None, assignee=None, **_):
        """Dispatcher side: record which scope a kanban worker starts under (validated ids only)."""
        if self.mode() == 'off':
            return None
        try:
            task = str(task_id or '')
            path = manifest_path(self._shared(), task)
            source = 'card' if path is not None and path.exists() else 'none'
            self._record(state_dir(self.home()), LEDGER, article='I', verdict='SCOPE_BIND', signal=None,
                         rule='KANBAN_SPAWN', actor=f'worker:kanban:{task}' if path is not None else 'worker:kanban:-',
                         assignee=assignee if isinstance(assignee, str) and PROFILE_RX.match(assignee) else '-',
                         manifest_source=source, mode=self.mode())
        except Exception:
            pass
        return None

    def session_end(self, session_id='', turn_id='', **_):
        """A finished turn starts the next one clean; sticky (turn-less) taint stays."""
        if turn_id:
            self.taint.clear(session_id, turn_id)
        return None

    def session_closed(self, session_id='', **_):
        """on_session_finalize / reset / delete: retire every taint entry of that session."""
        if session_id:
            self.taint.clear(session_id)
        return None


__all__ = ['Enforcer', 'DEFAULTS', 'MANIFESTS']
