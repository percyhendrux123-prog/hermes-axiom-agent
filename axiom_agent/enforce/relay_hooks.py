"""Relay guard hooks, layered OUTSIDE the base Enforcer.

contract (one boundary):
- ``relay_guard`` (off | log | enforce, default off) and the global ``enforcement`` value are read ONCE, when
  the enforcer is built (plugin load). Global ``enforcement: enforce`` and an Article II flip never raise
  it; global ``off`` at load turns it off, and a later global ``off`` makes the lane skip its work. An
  invalid or unreadable value is ``off``; its one RELAY_CONFIG_ERROR row goes to ``relay.jsonl`` only.
- Every hook runs the base Enforcer first and keeps its result. All relay work (store, board, owner
  check, rows, health, drop and config diagnostics) runs on ONE daemon thread that drains a bounded
  FIFO queue (``RelayLane``). The caller only enqueues (``put_nowait``); nothing relay-side is read or
  written on the caller. A full queue drops the job, counts it, and marks the session
  ``inherited:observation_lost`` on the lane (fail safe for enforce, visible in log).
- log: the base return value is returned unchanged (same object); the caller never waits.
  enforce: the caller waits at most ``RELAY_WALL`` for its own job; a relay hold (approve) only when the
  base decision is None.

Non-interference: outside enforce the relay side of every hook is ONE
bounded, no-throw step (``_shadow``): after the base result is in hand, the caller builds one job from the
RAW hook inputs (argument object by reference, never inspected on the caller) and offers it to
the lane, which takes the capped snapshot (``_lane_snapshot``) or records an explicit ``uncaptured`` gap. The lane mutex is taken with an
acquisition deadline (``SUBMIT_WAIT``); past it the job is dropped and counted (fail open). No tool-name
normalisation, classification, string conversion or text scan runs on the caller: the lane does all of it.
Owner/start/stop/post adapters use the same step in every non-off mode. The envelope hook returns None
before any preprocessing whenever the pinned mode is not enforce; enforce keeps its fail-closed block.

contract: the relay never calls base ``_kanban_task``/``_scope`` and never reads or writes
``kanban_cache``. It has its own read-only resolver (``_relay_task``: env, then the board's
``owner_admitted`` row with a 50 ms timeout) with a separate, bounded, positive-only cache. The
owner check is consumed through a read-only view that swaps in that resolver.
"""
import hashlib
import json
import os
import threading
import time
from collections import OrderedDict, deque

from .common import (inner_calls, norm_tool, resolve_mode, short_id, state_dir, tool_base, untrusted_source)
from .axiom_delegation_gate import manifest_path
from .axiom_relay_guard import (LOST_SOURCE, RELAY_LOG_MAX, RELAY_TOOLS, TASK_RX, UNKNOWN_HOLDS, WRAP_FIELDS,
                                RelayGuard, StoreUnknown, create_calls, effect, envelope_args, hold_message, judge_relay,
                                shared_root)
from .runtime import Enforcer

RELAY_MODES = ('off', 'log', 'enforce')
# every relay row (observations, WOULD_HOLD, health, drops, config error) goes to its own file, so log
# mode adds no row to the base ledger/refusals. Only an enforced HOLD (Article VI) goes to refusals.jsonl.
RELAY_LOG = 'relay.jsonl'
REFUSALS = 'refusals.jsonl'
RELAY_WALL = 0.2          # seconds an enforce-mode hook may wait for its relay job; log never waits
RELAY_QUEUE = 256         # pending relay jobs; past this a job is dropped and counted
RELAY_TASK_CACHE = 1024   # relay-only positive resolver cache (never the base kanban_cache)
MAX_LOST = 4096
SWEEP_EVERY = 4096        # lane jobs between store sweeps / relay.jsonl rotation checks
SUBMIT_WAIT = 0.005       # seconds a caller may wait for the lane mutex; past it the job drops (fail open)
ARG_SNAPSHOT_KEYS = 64    # top-level argument keys the LANE copies (never the caller); the rest are cut
OK, ERROR, TIMEOUT, BUSY, QUEUED = 'ok', 'error', 'timeout', 'busy', 'queued'


class _Job:
    __slots__ = ('fn', 'args', 'hook', 'tool', 'sid', 'done', 'value', 'error', 'submitted', 'finished')

    def __init__(self, fn, args, hook, tool, sid, wait):
        self.fn, self.args, self.hook, self.tool, self.sid = fn, args, hook, tool, sid
        self.done = threading.Event() if wait else None
        self.value = self.error = self.finished = None
        self.submitted = time.monotonic()


class RelayLane:
    """The one bounded, exception-contained boundary. A FIFO (at most ``maxsize`` jobs) drained by one
    daemon thread. ``submit`` never blocks on I/O and never raises; a full lane drops the job and counts it.
    ``after`` (health, drop rows) runs on the lane thread, never on the caller."""

    def __init__(self, after, maxsize=RELAY_QUEUE):
        self.maxsize = maxsize
        self.after = after
        self.dropped = 0
        self.contended = 0               # submits that missed the mutex deadline (also dropped)
        self.pending = 0                 # queued + running (drain uses it)
        self._q = deque()
        self._cv = threading.Condition(threading.Lock())
        self.thread = threading.Thread(target=self._run, name='axiom-relay-lane', daemon=True)
        self.thread.start()

    def submit(self, job) -> bool:
        try:
            if not self._cv.acquire(True, SUBMIT_WAIT):      # bounded wait, then fail open
                self.contended += 1
                return False
            try:
                if len(self._q) >= self.maxsize:
                    self.dropped += 1
                    return False
                self._q.append(job)
                self.pending += 1
                self._cv.notify()
            finally:
                self._cv.release()
            return True
        except Exception:
            return False

    def _run(self):
        while True:
            with self._cv:
                while not self._q:
                    self._cv.wait()
                job = self._q.popleft()
            try:
                try:
                    job.value = job.fn(*job.args)
                except BaseException as exc:      # noqa: BLE001 - contained, reported on the lane
                    job.error = exc
                job.finished = time.monotonic()
                if job.done is not None:
                    job.done.set()
                try:
                    self.after(job)
                except BaseException:             # noqa: BLE001 - telemetry must never kill the lane
                    pass
            finally:
                with self._cv:
                    self.pending -= 1

    def drain(self, timeout=5.0) -> bool:
        """Tests and harness only: wait until every queued job has run."""
        end = time.monotonic() + timeout
        while self.pending:
            if time.monotonic() >= end:
                return False
            time.sleep(0.002)
        return True


class _OwnerView:
    """A read-only stand-in for the base Enforcer so the owner check (``_is_owner_turn``) runs
    unchanged, but resolves kanban sessions through the relay's isolated resolver and never takes or
    writes base state."""
    _session_file = staticmethod(Enforcer._session_file)

    def __init__(self, enf):
        self.ctx, self.home, self.children = enf.ctx, enf.home, enf.children
        self._lock = threading.Lock()            # private; the base lock is never taken by the relay
        self._kanban_task = enf._relay_task

    def is_owner_turn(self, platform, parent_session_id, sender_id, session_id) -> bool:
        return Enforcer._is_owner_turn(self, platform, parent_session_id, sender_id, session_id)


class RelayEnforcer(Enforcer):
    def __init__(self, ctx, home, env=None):
        super().__init__(ctx, home, env)
        self.relay_wall = RELAY_WALL
        self._relay_tasks: OrderedDict[str, str] = OrderedDict()
        self._relay_tasks_mu = threading.Lock()
        self.relay = RelayGuard(lambda: shared_root(self.home()), self._kanban_db, self._relay_task)
        self._lost: set[str] = set()
        self._lost_q: deque = deque()            # raw session values of dropped shadow jobs (lane normalises)
        self._lost_all = False
        self._drops_reported = 0
        self._relay_setting, config_error = self._read_relay_setting()
        self.lane = None
        if self._relay_setting != 'off' or config_error:
            try:
                self.lane = RelayLane(self._after)
            except Exception:
                self._relay_setting, self.lane = 'off', None
        self.relay.mode = self._relay_setting
        self._jobs = 0
        if self.lane is not None and self._relay_setting != 'off':
            self.lane.submit(_Job(self._housekeep, (), 'install', '-', '', False))
        if config_error and self.lane is not None:
            self.lane.submit(_Job(self._lane_record, (RELAY_LOG, dict(
                article='II', verdict='ERROR', rule='RELAY_CONFIG_ERROR', detail=config_error, tool='-', mode='off',
                signal='WHISPER', hold_category='relay')), 'config', '-', '', False))

    # ------------------------------------------------------------------ mode (pinned at load)
    def _read_relay_setting(self):
        """(mode, config error or None). Read once at load, on the loader thread, never in a hook."""
        try:
            if resolve_mode(self.ctx) == 'off':
                return 'off', None
        except Exception:
            return 'off', None
        try:
            value = self.ctx.get_config('relay_guard', default='off')
        except Exception as exc:
            return 'off', f'relay_guard unreadable ({type(exc).__name__})'
        if value not in RELAY_MODES:
            return 'off', 'relay_guard is not off, log or enforce'
        return value, None

    def relay_mode(self) -> str:
        return self._relay_setting

    # ------------------------------------------------------------------ isolated resolver
    def _relay_task(self, sid) -> str | None:
        """The kanban task a session works for, for relay use only: ``HERMES_KANBAN_TASK``, else the board's
        ``owner_admitted`` row (read-only, 50 ms). A miss is not cached; a board error is StoreUnknown
        (UNKNOWN, never absence). Never touches the base ``kanban_cache``."""
        task = self.env.get('HERMES_KANBAN_TASK')
        if task:
            return task
        sid = str(sid or '')
        if not sid:
            return None
        with self._relay_tasks_mu:
            hit = self._relay_tasks.get(sid)
            if hit is not None:
                self._relay_tasks.move_to_end(sid)
                return hit
        found = self.relay.board.task_of_session(sid)
        if found:
            with self._relay_tasks_mu:
                self._relay_tasks[sid] = found
                self._relay_tasks.move_to_end(sid)
                while len(self._relay_tasks) > RELAY_TASK_CACHE:
                    self._relay_tasks.popitem(last=False)
        return found or None

    def _base_kind(self, sid: str, own) -> str:
        # a subagent binding wins over kanban attribution (a worker's subagent shares its task env)
        if sid and (sid in self.children or sid in self.child_sessions):   # lock-free reads; base lock never taken
            return 'subagent'
        try:
            if sid and self._session_file(state_dir(self.home()), sid).exists():
                return 'subagent'
        except Exception:
            pass
        if own:
            return 'kanban'
        # a scheduled (cron) session is owner-scheduled, not an unknown actor.
        return 'cron' if self.is_cron_session(sid) else 'owner'

    def _actor(self, sid, own, turn=''):
        return self.relay.actor(sid, own, self._base_kind(sid, own), turn)

    # ------------------------------------------------------------------ boundary
    def _submit(self, hook, tool, sid, fn, *args, wait=False):
        """(status, value). Caller side: enqueue only; in enforce wait at most relay_wall. Never raises."""
        try:
            lane = self.lane
            if lane is None:
                return BUSY, None
            job = _Job(fn, args, hook, tool, sid, wait)
            if not lane.submit(job):
                self._note_lost(sid)
                return BUSY, None
            if not wait:
                return QUEUED, None
            if not job.done.wait(self.relay_wall):
                return TIMEOUT, None
            if job.error is not None:
                return ERROR, job.error
            return OK, job.value
        except Exception as exc:
            return ERROR, exc

    def _note_lost(self, sid):
        if not sid:
            return
        if len(self._lost) >= MAX_LOST:
            self._lost_all = True
        else:
            self._lost.add(sid)

    def _shadow(self, hook, raw_sid, raw_tool, fn, *args) -> None:
        """The caller side of every non-enforce relay step. O(1) on the caller: builds one job from
        raw inputs and offers it to the lane (mutex deadline ``SUBMIT_WAIT``). Never raises, never waits
        longer than the deadline. A miss keeps the raw session value for the lane's lost mark."""
        try:
            lane = self.lane
            if lane is None or lane.submit(_Job(fn, args, hook, raw_tool, '', False)):
                return
        except Exception:
            pass
        try:
            if len(self._lost_q) >= MAX_LOST:
                self._lost_all = True
            else:
                self._lost_q.append(raw_sid)
        except Exception:
            pass

    def _active(self) -> bool:
        """Lane side: a later global ``off`` stops relay work without a caller-side read."""
        try:
            return self.mode() != 'off'
        except Exception:
            return False

    def _lane_record(self, name, fields):
        self._record(state_dir(self.home()), name, **fields)

    def _health(self, status, detail, tool='-', hook='gate'):
        self._record(state_dir(self.home()), RELAY_LOG, article='II', verdict='ERROR', rule='RELAY_ERROR', hook=hook,
                     detail=f'{status}:{type(detail).__name__ if isinstance(detail, BaseException) else detail}',
                     tool=tool, mode=self.relay_mode(), signal='WHISPER', hold_category='relay')

    def _after(self, job):
        """Lane thread, after every job: health for an error or a job that outran the caller's wall, a drop
        row with the count since the last one, and lost-session marks."""
        tool = job.tool[:128] if type(job.tool) is str else '-'      # raw on shadow jobs
        if job.error is not None and not isinstance(job.error, _Skip):
            self._health(ERROR, job.error, tool, job.hook)
        elif job.done is not None and job.finished - job.submitted > self.relay_wall:
            self._health(TIMEOUT, 'late', tool, job.hook)
        lane = self.lane
        contended = lane.contended if lane else 0
        dropped = (lane.dropped if lane else 0) + contended
        if dropped > self._drops_reported:
            self._record(state_dir(self.home()), RELAY_LOG, article='II', verdict='ERROR', rule='RELAY_DROP',
                         dropped=dropped - self._drops_reported, total=dropped, contended=contended,
                         mode=self.relay_mode(), signal='WHISPER', hold_category='relay')
            self._drops_reported = dropped
        self._flush_lost()
        self._jobs += 1
        if self._jobs % SWEEP_EVERY == 0:
            self._housekeep()

    def _flush_lost(self):
        if self._lost_all:
            self.relay.lost_all = True
        while self._lost:
            try:
                sid = self._lost.pop()
            except KeyError:
                break
            try:
                self.relay.mark(sid, LOST_SOURCE)
            except Exception:
                self.relay.lost_all = True
        while self._lost_q:                      # raw values from shadow drops, normalised here
            try:
                raw = self._lost_q.popleft()
            except IndexError:
                break
            try:
                sid = str(raw or '')
            except Exception:
                self.relay.lost_all = True
                continue
            if sid:
                try:
                    self.relay.mark(sid, LOST_SOURCE)
                except Exception:
                    self.relay.lost_all = True

    def _housekeep(self):
        """Lane only: install epoch, store sweep, relay.jsonl rotation."""
        self.relay.mark_installed()
        self.relay.sweep()
        self._rotate()

    def _rotate(self):
        path = state_dir(self.home()) / RELAY_LOG
        try:
            if path.stat().st_size > RELAY_LOG_MAX:
                os.replace(path, path.with_name(RELAY_LOG + '.1'))
        except FileNotFoundError:
            pass

    def _fault_effect(self, tool, args):
        """The one typed effect for the fault path (timeout/error/unknown store), shared by the caller
        fallback and the lane's StoreUnknown branch: the process's own task only, no resolver I/O."""
        return effect(tool, args, self.env.get('HERMES_KANBAN_TASK'))

    def relay_drain(self, timeout=5.0) -> bool:
        lane = self.lane
        return True if lane is None else lane.drain(timeout)

    # ------------------------------------------------------------------ pre_tool_call
    def gate(self, tool_name='', args=None, session_id='', turn_id='', tool_call_id='', **kw):
        decision = super().gate(tool_name, args, session_id, turn_id, tool_call_id, **kw)
        try:
            rmode = self._relay_setting
            if rmode == 'off':
                return decision
            if rmode != 'enforce':          # one bounded no-throw step; all work on the lane
                # the RAW argument reference goes to the lane; the caller never inspects it
                self._shadow('gate', session_id, tool_name, self._shadow_gate, tool_name, args, session_id,
                             turn_id, tool_call_id, time.time())
                return decision
        except Exception:
            return decision
        try:
            tool = norm_tool(tool_name)
            a = dict(args) if isinstance(args, dict) else {}
            sid = str(session_id or '')
            status, value = self._submit('gate', tool, sid, self._relay_pre, tool, a, sid, str(turn_id or ''),
                                         str(tool_call_id or ''), rmode, time.time(),
                                         wait=rmode == 'enforce' and decision is None)
            if rmode != 'enforce' or decision is not None:
                return decision
            if status == OK:
                return value or decision
            eff = self._fault_effect(tool, a)
            if eff in UNKNOWN_HOLDS:
                item = {'rule': 'RELAY_ERROR', 'sources': [], 'reason': status}
                return {'action': 'approve', 'message': hold_message(tool, item),
                        'rule_key': self._rule_key('unknown', '-', tool, a, tool_call_id, short_id(session_id))}
        except Exception:
            pass
        return decision

    def _shadow_gate(self, raw_tool, raw_args, raw_sid, raw_turn, raw_call, obs):
        """Lane side of a non-enforce gate: snapshot and normalise the raw inputs, then the ordinary observation."""
        tool = norm_tool(raw_tool)
        args = self._lane_args(raw_args, tool, 'gate')
        return self._relay_pre(tool, args, str(raw_sid or ''), str(raw_turn or ''), str(raw_call or ''),
                               self._relay_setting, obs)

    def _lane_args(self, raw, tool, hook):
        """Lane only: the argument snapshot the relay judges. Only an exact ``dict`` with exact
        ``str`` keys is copied (at most ``ARG_SNAPSHOT_KEYS``; past it a ``capped`` row). Anything else is not
        inspected at all (no mapping method, key hash/eq or ``__class__`` runs) and is judged as ``{}`` with an
        explicit ``uncaptured`` row, so a missed observation is visible in relay.jsonl, never silent."""
        args, status = _lane_snapshot(raw)
        if status:
            # fixed reason code: the opaque input's type (and any metaclass code) is never consulted
            self._health(status, 'args:opaque' if status == 'uncaptured' else f'args>{ARG_SNAPSHOT_KEYS}',
                         tool, hook)
        return args

    @staticmethod
    def _rule_key(actor, scope, tool, args, call_id, session='-') -> str:
        """Binds actor kind + exact acting session + effective scope + tool + args hash + call id, the
        same per-call shape as the base keys (consumed, not a second approval system): one approval
        never becomes an allowlist entry and never transfers to another session, scope or argument set."""
        try:
            ah = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]
        except Exception:
            ah = '-'
        return f'axiom-article-ii-relay:{actor}:{scope}:{session or "-"}:{tool}:{ah}:{call_id or "-"}'

    def _relay_pre(self, tool, args, sid, turn, call_id, rmode, obs):
        """Marks the read (independent of any other disposition), writes ahead a card label,
        judges, records. Returns an enforce directive or None. StoreUnknown -> UNKNOWN_PROVENANCE."""
        if not self._active():
            raise _Skip()
        state = state_dir(self.home())
        actor, findings, srcs, own = 'unknown', [], [], None
        try:
            own = self._relay_task(sid)
            actor = self._actor(sid, own, turn)
            src = untrusted_source(tool, args, own)
            for it, ia in inner_calls(tool, args):
                src = src or untrusted_source(it, ia if isinstance(ia, dict) else {})
            if src:
                self.relay.mark(sid, src, turn, obs)
            srcs = self.relay.sources(sid, own, actor)
            findings = judge_relay(self.relay, tool, args, sid, own, actor, srcs, turn)
            creates = create_calls(tool, args)          # bridged creates get a write-ahead too
            if creates:
                manifest_ok = actor in ('owner', 'subagent', 'cron') or bool(
                    own and (manifest_path(state, own) or state / 'x-none').exists())
                for cargs in creates:
                    self.relay.write_ahead(sid, cargs, actor, own, turn, srcs, manifest_ok, call_id)
        except StoreUnknown as exc:
            eff = self._fault_effect(tool, args)
            if eff in UNKNOWN_HOLDS:
                findings.append({'kind': 'RELAY_HOLD', 'rule': 'UNKNOWN_PROVENANCE', 'layer': 0, 'category': eff,
                                 'sources': srcs, 'reason': str(exc) or 'store'})
            else:
                self._health('unknown', str(exc) or 'store', tool)
        hold = None
        for item in findings:
            held = item['kind'] == 'RELAY_HOLD'
            enforce = held and rmode == 'enforce'
            self._record(state, REFUSALS if enforce else RELAY_LOG, article='II',
                         verdict=('HOLD' if enforce else 'WOULD_HOLD') if held else 'RELAY_SEEN',
                         signal='CAUTION' if held else 'WHISPER', rule=item['rule'], layer=item['layer'], tool=tool,
                         actor=actor, session=short_id(sid), turn=short_id(turn), call=short_id(call_id),
                         sources=item['sources'], mode=rmode, hold_category='relay', relay_category=item['category'],
                         reason=item.get('reason'),
                         **({'status': 'HELD_FOR_OWNER_APPROVAL' if enforce else 'WOULD_HOLD_LOG_ONLY'}
                            if held else {}))
            if enforce and hold is None:
                hold = item
        if hold is None:
            return None
        return {'action': 'approve', 'message': hold_message(tool, hold),
                'rule_key': self._rule_key(actor, own or '-', tool, args, call_id, short_id(sid))}

    def relay_envelope(self, tool_name='', args=None, session_id='', turn_id='', **_):
        """pre_tool_call, relay enforce only: a handoff from a tainted session goes out as an
        ORDERS/EVIDENCE envelope (modify). Bounded; an error in enforce blocks the handoff.
        outside enforce it returns None before ANY preprocessing (no normalisation, no lane)."""
        try:
            if self._relay_setting != 'enforce':
                return None
        except Exception:
            return None
        try:
            tool = norm_tool(tool_name)
            if tool_base(tool) not in WRAP_FIELDS:
                return None
            a = dict(args) if isinstance(args, dict) else {}
            sid = str(session_id or '')
            status, value = self._submit('envelope', tool, sid, self._envelope, tool, a, sid, str(turn_id or ''),
                                         wait=True)
            if status == OK:
                return value
        except Exception as exc:
            status = f'{ERROR}:{type(exc).__name__}'
        return {'action': 'block', 'message': f'BLOCKED (Article II relay envelope, fail closed) · STOP: {status}. '
                                              'Retry, or set relay_guard: log.'}

    def _envelope(self, tool, args, sid, turn=''):
        if not self._active():
            return None
        own = self._relay_task(sid)
        actor = self._actor(sid, own, turn)
        srcs = self.relay.sources(sid, own, actor)
        if not srcs:
            return None
        order = own if own and not self.relay.inherited(sid, own) and self.relay.card_chain(own)[0] else None
        partial = envelope_args(tool, args, srcs, order)
        if not partial:
            return None
        self._record(state_dir(self.home()), RELAY_LOG, article='II', verdict='RELAY_SEEN', signal='WHISPER',
                     rule='ENVELOPE', layer=2, tool=tool, session=short_id(sid), sources=srcs, mode='enforce',
                     order_card=order, wrapped=sorted(partial))
        return {'action': 'modify', 'args': partial}

    # ------------------------------------------------------------------ post_tool_call
    def post_tool_call(self, tool_name='', args=None, result=None, session_id='', status=None, turn_id='',
                       tool_call_id='', **kw):
        # tool_call_id is a named parameter, so the caller never looks anything up in ``kw``.
        # It is not re-forwarded: the base post hook does not use it (``**_``; pinned by a test), and adding it
        # next to ``**kw`` would make the interpreter's duplicate-keyword check compare it against every key.
        out = super().post_tool_call(tool_name, args, result, session_id, status, turn_id, **kw)
        try:
            if self._relay_setting != 'off':        # classification moved to the lane
                # raw argument reference only; snapshot on the lane
                self._shadow('post', session_id, tool_name, self._shadow_post, tool_name, args, result,
                             session_id, turn_id, status, tool_call_id)
        except Exception:
            pass
        return out

    def _shadow_post(self, raw_tool, raw_args, result, raw_sid, raw_turn, status, raw_call):
        tool = norm_tool(raw_tool)
        args = self._lane_args(raw_args, tool, 'post')
        if not (tool_base(tool) in RELAY_TOOLS or create_calls(tool, args)):
            return None
        return self._relay_post(tool, args, result, str(raw_sid or ''), str(raw_turn or ''), status,
                                str(raw_call or ''))

    def _relay_post(self, tool, args, result, sid, turn, status, call_id=''):
        if not self._active():
            raise _Skip()
        base = tool_base(tool)
        state = state_dir(self.home())
        rmode = self.relay_mode()
        own = self._relay_task(sid)
        if base == 'delegate_task':
            if args.get('action') not in (None, '', 'spawn'):
                return
            tasks = args.get('tasks')
            src = self.relay.delegate_returned(sid, turn, len(tasks) if isinstance(tasks, list) and tasks else 1, result)
            if src:
                self._record(state, RELAY_LOG, article='II', verdict='TAINT', signal='WHISPER',
                             rule='RELAY_CHILD_SUMMARY' if src.startswith('inherited:') else 'RELAY_RESULT_UNKNOWN',
                             session=short_id(sid), sources=[src], mode=rmode, tainted_by_untrusted_input=True)
            return
        if base != 'kanban_create':
            creates = create_calls(tool, args)
            if len(creates) == 1:      # Hermes re-dispatches ONE bridged call as the real
                base, args = 'kanban_create', creates[0]    # tool, so its result is the create's result
        if base == 'kanban_create':
            try:
                data = json.loads(result) if isinstance(result, str) else result
            except ValueError:
                data = None
            task = data.get('task_id') if isinstance(data, dict) and data.get('ok', True) else None
            if str(status or '').lower() == 'blocked' or not isinstance(task, str) or not TASK_RX.match(task):
                # denied or failed create: its provisional write-ahead must not label a later card
                self.relay.drop_pending(sid, call_id)
                return
            rec = self.relay.label_card(task, sid, args.get('title'), call_id, args.get('body'))
            if rec is None:      # the write-ahead never ran (dropped/timeout): label fail-closed
                actor = self._actor(sid, own, turn)
                srcs = self.relay.sources(sid, own, actor)

                def put(d):
                    d['label'] = {'tainted': bool(srcs), 'sources': srcs[:8], 'creator': actor,
                                  'creator_key': '', 'creator_task': own, 'owner_auth': False,
                                  'root_ok': False, 'root_reason': 'no_write_ahead'}
                self.relay.store.update('cards', task, put)
                rec = {'tainted': bool(srcs), 'root_ok': False, 'root_reason': 'no_write_ahead', 'sources': srcs}
            self._record(state, RELAY_LOG, article='II', verdict='RELAY_LABEL', signal=None, rule='CARD', card=task,
                         tainted=rec['tainted'], root_ok=rec['root_ok'], root_reason=rec['root_reason'],
                         sources=rec['sources'], mode=rmode)
            return
        if str(status or '').lower() == 'blocked':
            return
        label_kind = RELAY_TOOLS[base][1]
        if label_kind is None:
            return
        task = args.get('task_id') or own
        if not isinstance(task, str) or not TASK_RX.match(task):
            return
        actor = self._actor(sid, own, turn)
        srcs = self.relay.sources(sid, own, actor)
        text = json.dumps({k: args.get(k) for k in ('body', 'summary', 'result', 'reason', 'metadata', 'url',
                                                     'filename')}, default=str, sort_keys=True)
        rec = self.relay.label_thread(label_kind, task, srcs, text)
        if rec:
            self._record(state, RELAY_LOG, article='II', verdict='RELAY_LABEL', signal=None, rule=label_kind.upper(),
                         card=task, tainted=True, sources=rec['sources'], mode=rmode)

    # ------------------------------------------------------------------ subagents, owner turns
    def subagent_start(self, parent_session_id='', child_session_id=None, child_role=None, parent_turn_id='', **kw):
        out = super().subagent_start(parent_session_id, child_session_id, child_role, **kw)
        try:
            if self._relay_setting != 'off':        # adapter inside the boundary
                self._shadow('subagent_start', child_session_id, '-', self._shadow_bind, parent_session_id,
                             child_session_id, parent_turn_id)
        except Exception:
            pass
        return out

    def _shadow_bind(self, psid, csid, pturn):
        if not csid:
            return None
        return self._relay_bind(str(psid or ''), str(csid), str(pturn or ''))

    def _relay_bind(self, psid, csid, pturn):
        if not self._active():
            raise _Skip()
        ptask = self._relay_task(psid) if psid else None
        pactor = self._actor(psid, ptask, pturn) if psid else 'unknown'
        srcs = self.relay.bind_child(psid, csid, ptask, pturn, pactor)
        if srcs:
            self._record(state_dir(self.home()), RELAY_LOG, article='II', verdict='RELAY_BIND', signal=None,
                         rule='SUBAGENT', session=short_id(csid), parent=short_id(psid), inherited=True,
                         sources=srcs, mode=self.relay_mode())

    def subagent_stop(self, parent_session_id='', child_session_id=None, child_status=None, **_):
        try:
            if self._relay_setting != 'off':        # adapter inside the boundary
                self._shadow('subagent_stop', parent_session_id, '-', self._shadow_stop, parent_session_id,
                             child_session_id, child_status)
        except Exception:
            pass
        return None

    def _shadow_stop(self, psid, csid, status):
        if not (psid and csid):
            return None
        return self._relay_stop(str(psid), str(csid), status)

    def _relay_stop(self, psid, csid, status):
        if not self._active():
            raise _Skip()
        if self.relay.child_stopped(psid, csid, status):
            self._record(state_dir(self.home()), RELAY_LOG, article='II', verdict='TAINT', signal='WHISPER',
                         rule='RELAY_CHILD_SUMMARY', session=short_id(psid), sources=['inherited:child_summary'],
                         mode=self.relay_mode(), tainted_by_untrusted_input=True)

    def owner_message(self, session_id='', user_message=None, platform='', parent_session_id='', sender_id='',
                      turn_id='', **kw):
        out = super().owner_message(session_id, user_message, platform, parent_session_id, sender_id, **kw)
        # only a real user message with a turn id can be an owner authorization; the check itself (
        # _is_owner_turn through the isolated view) runs on the lane, never on the caller.
        # the message is passed by reference; its scan, the id checks and conversions run on the lane.
        try:
            if self._relay_setting != 'off':
                self._shadow('owner_message', None, '-', self._shadow_owner, session_id, user_message, turn_id,
                             platform, parent_session_id, sender_id, time.time())
        except Exception:
            pass
        return out

    def _shadow_owner(self, raw_sid, message, raw_turn, platform, parent_session_id, sender_id, obs):
        if not (raw_sid and raw_turn and isinstance(message, str) and message.strip()):
            return None
        return self._relay_owner(str(raw_sid), str(raw_turn), platform, parent_session_id, sender_id, obs)

    def _relay_owner(self, sid, turn, platform, parent_session_id, sender_id, obs):
        if not self._active():
            raise _Skip()
        if _OwnerView(self).is_owner_turn(platform, parent_session_id, sender_id, sid):
            self.relay.owner_auth(sid, turn, obs)


def _lane_snapshot(args):
    """LANE side only (never the caller): (snapshot, status). status None = captured whole,
    'capped' = first ARG_SNAPSHOT_KEYS entries, 'uncaptured' = not inspected. ``type() is`` checks never
    consult ``__class__``; an exact dict's own iteration and a str key's hash/eq run no user code. None is
    the ordinary "no arguments" input and is not a gap."""
    if args is None:
        return {}, None
    if type(args) is not dict:
        return {}, 'uncaptured'
    out = {}
    for key, value in dict.items(args):
        if type(key) is not str:
            return {}, 'uncaptured'
        if len(out) >= ARG_SNAPSHOT_KEYS:
            return out, 'capped'
        out[key] = value
    return out, None


class _Skip(Exception):
    """Lane job skipped because global enforcement is off now (not an error)."""


__all__ = ['RelayEnforcer', 'RelayLane', 'RELAY_WALL', 'RELAY_QUEUE']
