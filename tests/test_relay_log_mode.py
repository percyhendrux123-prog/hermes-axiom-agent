"""Relay guard: log mode never interferes.

- The envelope hook returns None before any preprocessing.
- Every relay step of every hook is one bounded, no-throw boundary that fails open.
- Classification and argument copies are off the caller thread, and the snapshot is capped.
- At the registered hook boundary each outcome under log equals the outcome under off.

A fault in the enforce envelope still blocks (control). Fake data only (.invalid hosts, made-up t_ ids).
"""
import json
import threading
import time

import pytest

from axiom_agent.enforce import relay_hooks as rh
from axiom_agent.enforce.relay_hooks import RelayEnforcer
from test_relay_lane import _load_with, _plugin_mods
from test_doctrine_enforcers import Ctx, records
from test_registration import Context

T1 = 't_b0004d1'
FAST = 0.1                 # seconds: a log-mode hook must return within this while the relay lane is contended


class Bad:
    """An ingress value whose every conversion raises."""

    def __str__(self):
        raise ValueError('bad str')

    __repr__ = __str__

    def lower(self):
        raise ValueError('bad lower')

    def strip(self):
        raise ValueError('bad strip')

    def __bool__(self):
        raise ValueError('bad bool')

    def __hash__(self):
        raise ValueError('bad hash')


class BadArgs(dict):
    """A dict whose copy and iteration raise."""

    def keys(self):
        raise ValueError('bad keys')

    def items(self):
        raise ValueError('bad items')

    def __iter__(self):
        raise ValueError('bad iter')

    def get(self, *a, **k):
        raise ValueError('bad get')


def enforcer(tmp_path, relay='log', name='h'):
    h = tmp_path / name
    h.mkdir(exist_ok=True)
    return RelayEnforcer(Ctx(enforcement='log', relay_guard=relay), lambda: h, env={'HERMES_KANBAN_DB':
                                                                                    str(tmp_path / 'none.db')})


def outcome(fn, **kw):
    try:
        out = fn(**kw)
    except Exception as exc:          # noqa: BLE001 - compared as a type
        return ('raise', type(exc).__name__)
    if isinstance(out, dict):
        out = {k: v for k, v in out.items() if k != 'rule_key'}
    return ('ok', json.dumps(out, sort_keys=True, default=str))


# ------------------------------------------------------------------ (a) envelope short-circuit
@pytest.mark.parametrize('relay', ['log', 'off'])
@pytest.mark.parametrize('tool', ['delegate_task', 'kanban_complete', Bad(), 123, None])
@pytest.mark.parametrize('args', [{'goal': 'g'}, BadArgs(goal='g'), None, 'x'])
def test_envelope_abstains_before_preprocessing_when_not_enforce(tmp_path, monkeypatch, relay, tool, args):
    e = enforcer(tmp_path, relay)

    def boom(*_a, **_k):
        raise AssertionError('envelope preprocessing ran outside enforce')
    monkeypatch.setattr(rh, 'norm_tool', boom)
    monkeypatch.setattr(rh, 'tool_base', boom)
    monkeypatch.setattr(e, '_submit', boom)
    assert e.relay_envelope(tool_name=tool, args=args, session_id=Bad(), turn_id=Bad()) is None


def test_envelope_reproduction_from_case4c_is_none_in_log(tmp_path):
    e = enforcer(tmp_path, 'log')
    for tool in ('delegate_task', Bad(), 123, None):
        assert e.relay_envelope(tool_name=tool, args={'goal': 'g'}, session_id='s') is None


def test_envelope_fault_still_blocks_in_enforce_control(tmp_path):
    e = enforcer(tmp_path, 'enforce')
    out = e.relay_envelope(tool_name=Bad(), args={'goal': 'g'}, session_id='s')
    assert isinstance(out, dict) and out['action'] == 'block'


# ------------------------------------------------------------------ (b) submit deadline, fail open
def test_lane_submit_has_an_acquisition_deadline_and_fails_open(tmp_path):
    e = enforcer(tmp_path, 'log')
    lane = e.lane
    assert lane.drain(5)
    got = lane._cv.acquire(timeout=5)
    assert got
    try:
        box = {}

        def call():
            t0 = time.perf_counter()
            box['ok'] = lane.submit(rh._Job(lambda: None, (), 'gate', '-', '', False))
            box['dt'] = time.perf_counter() - t0
        th = threading.Thread(target=call, daemon=True)
        th.start()
        th.join(2)
        blocked = th.is_alive()
    finally:
        lane._cv.release()
    th.join(5)
    assert not blocked, 'submit waited on a held lane mutex with no deadline'
    assert box['ok'] is False and box['dt'] < FAST
    assert lane.contended >= 1


HOOKS = ('gate', 'post_tool_call', 'owner_message', 'subagent_start', 'subagent_stop', 'relay_envelope')


def _call(e, hook, i=0):
    sid = f's{i}'
    if hook == 'gate':
        return e.gate('kanban_create', {'title': 'x', 'body': 'b'}, session_id=sid, turn_id='t', tool_call_id=f'c{i}')
    if hook == 'post_tool_call':
        return e.post_tool_call('kanban_create', {'title': 'x', 'body': 'b'}, result=json.dumps({'task_id': T1}),
                                session_id=sid, turn_id='t', tool_call_id=f'c{i}')
    if hook == 'owner_message':
        return e.owner_message(session_id=sid, user_message='go', platform='cli', turn_id=f't{i}')
    if hook == 'subagent_start':
        return e.subagent_start(parent_session_id=sid, child_session_id=f'{sid}-c', parent_turn_id='t')
    if hook == 'subagent_stop':
        return e.subagent_stop(parent_session_id=sid, child_session_id=f'{sid}-c', child_status='completed')
    return e.relay_envelope(tool_name='delegate_task', args={'goal': 'g'}, session_id=sid)


@pytest.mark.parametrize('hook', HOOKS)
def test_every_hook_returns_the_base_result_fast_while_the_lane_mutex_is_held(tmp_path, hook):
    base = enforcer(tmp_path, 'off', 'base')
    e = enforcer(tmp_path, 'log')
    assert e.lane.drain(5)
    expected = outcome(lambda: _call(base, hook))
    assert e.lane._cv.acquire(timeout=5)
    try:
        box = {}

        def drive():
            t0 = time.perf_counter()
            box['out'] = [outcome(lambda: _call(e, hook, i)) for i in range(3)]
            box['dt'] = (time.perf_counter() - t0) / 3
        th = threading.Thread(target=drive, daemon=True)
        th.start()
        th.join(3)
        blocked = th.is_alive()
    finally:
        e.lane._cv.release()
    th.join(10)
    assert not blocked, f'{hook}: the caller waited on the relay lane mutex'
    assert box['dt'] < FAST, (hook, box['dt'])
    assert box['out'][0] == expected


# ------------------------------------------------------------------ (c) classification and copies off the caller
def test_classification_and_normalisation_never_run_on_the_caller_thread(tmp_path, monkeypatch):
    e = enforcer(tmp_path, 'log')
    assert e.lane.drain(5)
    seen = []
    for name in ('norm_tool', 'tool_base', 'inner_calls', 'create_calls', 'short_id', 'untrusted_source'):
        real = getattr(rh, name)

        def spy(*a, _real=real, _name=name, **k):
            seen.append((_name, threading.current_thread().name))
            return _real(*a, **k)
        monkeypatch.setattr(rh, name, spy)
    caller = threading.current_thread().name
    bridged = {'calls': [{'name': 'kanban_create', 'arguments': {'title': 'x', 'body': 'b'}}] * 50}
    e.gate('tool_call', bridged, session_id='s', turn_id='t', tool_call_id='c')
    e.post_tool_call('tool_call', bridged, result='{}', session_id='s', turn_id='t', tool_call_id='c')
    e.owner_message(session_id='s', user_message='go', platform='cli', turn_id='t')
    e.subagent_start(parent_session_id='s', child_session_id='c1', parent_turn_id='t')
    e.subagent_stop(parent_session_id='s', child_session_id='c1', child_status='completed')
    e.relay_envelope(tool_name='delegate_task', args={'goal': 'g'}, session_id='s')
    assert e.relay_drain(10)
    on_caller = sorted({n for n, th in seen if th == caller})
    assert on_caller == [], f'classification on the caller thread: {on_caller}'
    assert seen, 'the lane never ran the relay work'


def test_caller_argument_snapshot_is_capped(tmp_path, monkeypatch):
    e = enforcer(tmp_path, 'log')
    assert e.lane.drain(5)
    jobs = []
    real_submit = e.lane.submit

    def capture(job):
        jobs.append(job)
        return real_submit(job)
    monkeypatch.setattr(e.lane, 'submit', capture)
    # the snapshot moved to the lane (caller copy WAS the). Same cap, asserted where
    # it is now taken: the caller hands over the raw reference; the lane judges a capped copy, never the object.
    snaps = []
    real_snap = rh._lane_snapshot

    def spy(raw):
        out = real_snap(raw)
        snaps.append((raw, out))
        return out
    monkeypatch.setattr(rh, '_lane_snapshot', spy)
    huge = {f'k{i}': i for i in range(50_000)}
    e.gate('web_extract', huge, session_id='s', turn_id='t', tool_call_id='c')
    e.post_tool_call('web_extract', huge, result='x' * 10, session_id='s', turn_id='t')
    assert e.relay_drain(10)
    assert sorted(j.hook for j in jobs) == ['gate', 'post']
    assert all(any(a is huge for a in j.args) for j in jobs)    # caller: reference only, no copy
    assert len(snaps) == 2 and all(raw is huge for raw, _ in snaps)
    assert all(len(d) <= rh.ARG_SNAPSHOT_KEYS and d is not huge and st == 'capped' for _, (d, st) in snaps)


def test_owner_message_text_is_not_scanned_on_the_caller(tmp_path):
    e = enforcer(tmp_path, 'log')
    assert e.lane.drain(5)
    caller = threading.current_thread().name
    stripped = []

    class Msg(str):
        def strip(self, *a):
            stripped.append(threading.current_thread().name)
            return str.strip(self, *a)
    msg = Msg('go')
    e.owner_message(session_id='s', user_message=msg, platform='cli', turn_id='t')
    assert e.relay_drain(10)
    assert caller not in stripped


# ------------------------------------------------------------------ no-throw: ingress and lane faults
FAULT_INPUTS = {
    'gate': [dict(tool_name='read_file', args=BadArgs(path='x'), session_id=Bad(), turn_id=Bad(), tool_call_id=Bad()),
             dict(tool_name='kanban_create', args={'title': Bad(), 'body': Bad()}, session_id='s', turn_id=Bad())],
    'post_tool_call': [dict(tool_name='kanban_create', args=BadArgs(title='x'), result=Bad(), session_id='s',
                            turn_id=Bad(), status=Bad(), tool_call_id=Bad()),
                       dict(tool_name='tool_call', args={'calls': Bad()}, result=None, session_id='s')],
    'owner_message': [dict(session_id='s', user_message='go', platform=Bad(), parent_session_id=Bad(),
                           sender_id=Bad(), turn_id=Bad()),
                      dict(session_id=Bad(), user_message=None, turn_id='t')],
    'subagent_start': [dict(parent_session_id='s', child_session_id=Bad(), child_role='leaf', parent_turn_id=Bad()),
                       dict(parent_session_id=Bad(), child_session_id='c', parent_turn_id='t')],
    'subagent_stop': [dict(parent_session_id=Bad(), child_session_id=Bad(), child_status=Bad()),
                      dict(parent_session_id='s', child_session_id=Bad())],
}


@pytest.mark.parametrize('hook', sorted(FAULT_INPUTS))
@pytest.mark.parametrize('lane_fault', ['none', 'submit_raises', 'job_raises', 'no_lane'])
def test_ingress_and_lane_faults_never_change_the_base_outcome(tmp_path, monkeypatch, hook, lane_fault):
    base = enforcer(tmp_path, 'off', 'base')
    e = enforcer(tmp_path, 'log')
    assert e.lane.drain(5)
    if lane_fault == 'submit_raises':
        monkeypatch.setattr(e.lane, 'submit', lambda job: (_ for _ in ()).throw(RuntimeError('lane')))
    elif lane_fault == 'job_raises':
        monkeypatch.setattr(rh, '_Job', lambda *a, **k: (_ for _ in ()).throw(MemoryError('job')))
    elif lane_fault == 'no_lane':
        e.lane = None
    for kw in FAULT_INPUTS[hook]:
        expected = outcome(getattr(base, hook), **kw)
        assert outcome(getattr(e, hook), **kw) == expected, (hook, lane_fault, kw)
    if e.lane is not None:
        assert e.relay_drain(10)


# ------------------------------------------------------------------ registered hook boundary vs base-only
def _registered(tmp_path, monkeypatch, setting, name):
    home = tmp_path / name
    home.mkdir()
    monkeypatch.setenv('HERMES_KANBAN_DB', str(tmp_path / 'none.db'))
    ctx = Context()
    ctx.settings = {'relay_guard': setting}
    return _load_with(monkeypatch, home, ctx), home


def _lanes(ctx):
    out = []
    for cbs in ctx.hooks.values():
        for cb in cbs:
            lane = getattr(getattr(cb, '__self__', None), 'lane', None)
            if lane is not None and lane not in out:
                out.append(lane)
    return out


def _registered_drive(ctx):
    """Every registered callback the relay layer wraps, with ordinary, ingress-fault and oversize inputs."""
    (before,) = ctx.hooks['pre_llm_call']
    pre, post = ctx.hooks['pre_tool_call'], ctx.hooks['post_tool_call']
    (sstart,) = ctx.hooks['subagent_start']
    (sstop,) = ctx.hooks['subagent_stop']
    huge = {f'k{i}': i for i in range(20_000)}
    bridged = {'calls': [{'name': 'kanban_create', 'arguments': {'title': 'x', 'body': 'b'}}] * 200}
    calls = [('delegate_task', {'goal': 'g'}), ('kanban_create', {'title': 'x', 'body': 'b'}),
             ('web_extract', {'urls': ['https://example.invalid/a']}), ('tool_call', bridged),
             ('read_file', huge), ('kanban_complete', {'summary': 's'}), (Bad(), {'goal': 'g'}),
             ('delegate_task', BadArgs(goal='g')), ('kanban_create', {'title': Bad(), 'body': 'b'})]
    out, lat = [], []

    def timed(fn, **kw):
        t0 = time.perf_counter()
        res = outcome(fn, **kw)
        lat.append(time.perf_counter() - t0)
        return res
    for r in range(4):
        sid, turn = f's{r}', f't{r}'
        out.append(timed(before, session_id=sid, user_message='go ' * 1000, platform='cli', turn_id=turn,
                         is_first_turn=False, model='m', conversation_history=[]))
        out.append(timed(before, session_id=Bad(), user_message='go', platform=Bad(), turn_id=Bad(),
                         is_first_turn=False, model='m', conversation_history=[]))
        for i, (tool, args) in enumerate(calls):
            for cb in pre:
                out.append(timed(cb, tool_name=tool, args=args, session_id=sid, turn_id=turn, tool_call_id=f'c{i}'))
            for cb in post:
                out.append(timed(cb, tool_name=tool, args=args, result=json.dumps({'ok': True, 'task_id': T1}),
                                 session_id=sid, turn_id=turn, tool_call_id=f'c{i}'))
        out.append(timed(sstart, parent_session_id=sid, child_session_id=f'{sid}-c', parent_turn_id=turn))
        out.append(timed(sstart, parent_session_id=sid, child_session_id=Bad(), parent_turn_id=Bad()))
        out.append(timed(sstop, parent_session_id=sid, child_session_id=f'{sid}-c', child_status='completed'))
        out.append(timed(sstop, parent_session_id=Bad(), child_session_id=Bad(), child_status=Bad()))
    return out, lat


@pytest.mark.parametrize('pressure', ['none', 'contended', 'faulting'])
def test_registered_callbacks_match_base_only_under_ingress_contention_and_faults(tmp_path, monkeypatch,
                                                                                      pressure):
    ctl, _ = _registered(tmp_path, monkeypatch, 'off', 'control')
    control, _ = _registered_drive(ctl)
    ctx, home = _registered(tmp_path, monkeypatch, 'log', 'relay')
    lanes = _lanes(ctx)
    assert lanes, 'relay_guard=log built no lane'
    for lane in lanes:
        assert lane.drain(5)
    held = []
    if pressure == 'contended':
        for lane in lanes:
            assert lane._cv.acquire(timeout=5)
            held.append(lane)
    elif pressure == 'faulting':
        rgm = _plugin_mods()['sample_plugin.axiom_agent.enforce.axiom_relay_guard']

        def boom(*_a, **_k):
            raise RuntimeError('relay fault')
        for name, val in list(vars(rgm.RelayGuard).items()):
            if callable(val) and not name.startswith('__'):
                monkeypatch.setattr(rgm.RelayGuard, name, boom)
    box = {}
    th = threading.Thread(target=lambda: box.update(zip(('out', 'lat'), _registered_drive(ctx))), daemon=True)
    try:
        th.start()
        th.join(30)
        blocked = th.is_alive()
    finally:
        for lane in held:
            lane._cv.release()
    th.join(60)
    assert not blocked, f'{pressure}: a registered callback waited on the relay'
    assert box['out'] == control
    assert max(box['lat']) < max(0.5, 10 * max(1e-3, sorted(box['lat'])[len(box['lat']) // 2])), \
        (pressure, max(box['lat']))
    for lane in lanes:
        assert lane.drain(30)
    base_rows = records(home, 'ledger.jsonl') + records(home, 'refusals.jsonl')
    assert not [r for r in base_rows if r.get('hold_category') == 'relay' or str(r.get('rule', '')).startswith('RELAY')]
