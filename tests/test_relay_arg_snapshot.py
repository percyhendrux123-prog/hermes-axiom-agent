"""Relay guard, log mode: the caller never inspects the argument object.

A mapping subclass, a key with its own hash or eq, or a method that stalls or raises must not reach the
hook caller. The caller hands the lane the raw reference; the lane copies only an exact dict with exact
str keys (at most ARG_SNAPSHOT_KEYS) and records anything else as an ``uncaptured`` gap. The base
decision comes back unchanged. Fake data only (.invalid hosts, made-up t_ ids).
"""
import json
import threading
import time

import pytest

from axiom_agent.enforce import relay_hooks as rh
from axiom_agent.enforce import runtime
from axiom_agent.enforce.relay_hooks import RelayEnforcer
from test_doctrine_enforcers import Ctx, records

BOUND = 0.05            # seconds: the relay part of a log-mode hook (base stubbed) must return within this
STALL = 2.0             # seconds a hostile mapping method would block for


class Stop(BaseException):
    """Not an Exception: an ``except Exception`` cannot contain it."""


class Spy:
    """Records which thread runs hostile code; optional stall/raise behaviour."""

    def __init__(self, stall=False, raise_base=False):
        self.calls, self.stall, self.raise_base = [], stall, raise_base
        self.release = threading.Event()

    def hit(self, what):
        self.calls.append((what, threading.current_thread().name))
        if self.raise_base:
            raise Stop(what)
        if self.stall:
            self.release.wait(STALL)

    def on(self, thread_name):
        return [w for w, t in self.calls if t == thread_name]


def spy_mapping(spy, **items):
    class SpyArgs(dict):
        def __iter__(self):
            spy.hit('__iter__')
            return dict.__iter__(self)

        def keys(self):
            spy.hit('keys')
            return dict.keys(self)

        def items(self):
            spy.hit('items')
            return dict.items(self)

        def __getitem__(self, k):
            spy.hit('__getitem__')
            return dict.__getitem__(self, k)

        def __len__(self):
            spy.hit('__len__')
            return dict.__len__(self)

        def copy(self):
            spy.hit('copy')
            return dict.copy(self)
    return SpyArgs(**items)


def spy_key_dict(spy, n=rh.ARG_SNAPSHOT_KEYS + 36):
    class Key(str):
        def __hash__(self):
            spy.hit('__hash__')
            return str.__hash__(self)

        def __eq__(self, other):
            spy.hit('__eq__')
            return str.__eq__(self, other)
    d = {}
    for i in range(n):
        d[Key(f'k{i}')] = i
    spy.calls.clear()               # building the fixture hashed the keys; count only what the hook does
    return d


def class_probe(spy):
    class Probe:
        @property
        def __class__(self):
            spy.hit('__class__')
            return dict
    return Probe()


def sparse_dict(total=400_000, keep=rh.ARG_SNAPSHOT_KEYS + 6):
    d = {f'k{i}': i for i in range(total)}
    for i in range(total - keep):
        del d[f'k{i}']
    return d


SENTINEL = {'action': 'approve', 'message': 'base decision', 'rule_key': 'axiom-base:k1'}
POST_OUT = {'base': 'post'}


@pytest.fixture
def e(tmp_path, monkeypatch):
    """A log-mode relay enforcer whose base gate/post are stubbed: they return fixed objects and never
    touch the arguments, so argument access on the caller thread can only come from the relay layer."""
    monkeypatch.setattr(runtime.Enforcer, 'gate', lambda self, *a, **k: SENTINEL)
    monkeypatch.setattr(runtime.Enforcer, 'post_tool_call', lambda self, *a, **k: POST_OUT)
    h = tmp_path / 'h'
    h.mkdir()
    enf = RelayEnforcer(Ctx(enforcement='log', relay_guard='log'), lambda: h,
                        env={'HERMES_KANBAN_DB': str(tmp_path / 'none.db')})
    assert enf.lane is not None and enf.lane.drain(5)
    return enf


def _drive(e, hook, args):
    if hook == 'gate':
        return e.gate('kanban_create', args, session_id='s', turn_id='t', tool_call_id='c')
    return e.post_tool_call('kanban_create', args, result=json.dumps({'task_id': 't_b0004e1'}), session_id='s',
                            turn_id='t', tool_call_id='c')


def _run_on_caller(e, hook, args):
    """Runs the hook on a named caller thread; returns (result or exception, seconds, finished)."""
    box = {}

    def call():
        t0 = time.perf_counter()
        try:
            box['out'] = _drive(e, hook, args)
        except BaseException as exc:          # noqa: BLE001 - the test inspects it
            box['exc'] = exc
        box['dt'] = time.perf_counter() - t0
    th = threading.Thread(target=call, name='hermes-caller', daemon=True)
    th.start()
    th.join(STALL + 3)
    return box, not th.is_alive()


EXPECT = {'gate': SENTINEL, 'post_tool_call': POST_OUT}
HOOKS = sorted(EXPECT)


# ------------------------------------------------------------------ case 1: mapping methods
@pytest.mark.parametrize('hook', HOOKS)
def test_dict_subclass_methods_never_run_on_the_caller(e, hook):
    spy = Spy()
    args = spy_mapping(spy, title='x', body='b')
    box, finished = _run_on_caller(e, hook, args)
    assert finished and 'exc' not in box
    assert box['out'] is EXPECT[hook]
    assert spy.on('hermes-caller') == [], f'{hook}: mapping methods ran on the caller: {spy.on("hermes-caller")}'


@pytest.mark.parametrize('hook', HOOKS)
def test_a_stalling_mapping_method_does_not_delay_the_hook(e, hook):
    spy = Spy(stall=True)
    args = spy_mapping(spy, title='x', body='b')
    try:
        box, finished = _run_on_caller(e, hook, args)
    finally:
        spy.release.set()
    assert finished and 'exc' not in box
    assert box['out'] is EXPECT[hook]
    assert box['dt'] < BOUND, (hook, box['dt'])


@pytest.mark.parametrize('hook', HOOKS)
def test_a_base_exception_from_a_mapping_method_cannot_escape_the_hook(e, hook):
    spy = Spy(raise_base=True)
    args = spy_mapping(spy, title='x', body='b')
    box, finished = _run_on_caller(e, hook, args)
    assert finished
    assert 'exc' not in box, f'{hook}: {type(box.get("exc")).__name__} escaped the log-mode hook'
    assert box['out'] is EXPECT[hook]


# ------------------------------------------------------------------ case 2: key hash/eq past the cap
@pytest.mark.parametrize('hook', HOOKS)
def test_custom_key_hash_and_eq_never_run_on_the_caller(e, hook):
    spy = Spy()
    args = spy_key_dict(spy)
    box, finished = _run_on_caller(e, hook, args)
    assert finished and 'exc' not in box and box['out'] is EXPECT[hook]
    assert spy.on('hermes-caller') == [], f'{hook}: key methods ran on the caller: {spy.on("hermes-caller")[:4]}'


@pytest.mark.parametrize('hook', HOOKS)
def test_stalling_key_hash_does_not_delay_the_hook(e, hook):
    spy = Spy()
    args = spy_key_dict(spy)
    spy.stall = True
    try:
        box, finished = _run_on_caller(e, hook, args)
    finally:
        spy.release.set()
    assert finished and 'exc' not in box and box['out'] is EXPECT[hook]
    assert box['dt'] < BOUND, (hook, box['dt'])


# ------------------------------------------------------------------ case 3: __class__ via isinstance
@pytest.mark.parametrize('hook', HOOKS)
def test_class_attribute_is_not_consulted_on_the_caller(e, hook):
    spy = Spy()
    box, finished = _run_on_caller(e, hook, class_probe(spy))
    assert finished and 'exc' not in box and box['out'] is EXPECT[hook]
    assert spy.on('hermes-caller') == []


# ------------------------------------------------------------------ case 4: sparse table, no caller walk
@pytest.mark.parametrize('hook', HOOKS)
def test_caller_hands_the_raw_reference_without_walking_or_copying(e, hook, monkeypatch):
    jobs = []
    real = e.lane.submit

    def capture(job):
        jobs.append(job)
        return real(job)
    monkeypatch.setattr(e.lane, 'submit', capture)
    args = sparse_dict()
    box, finished = _run_on_caller(e, hook, args)
    assert finished and 'exc' not in box and box['out'] is EXPECT[hook]
    assert len(jobs) == 1, 'the hook submitted no shadow job (fault-hit)'
    held = [a for a in jobs[0].args if isinstance(a, dict)]
    assert held and all(a is args for a in held), 'the caller built a copy instead of handing over the reference'
    assert e.relay_drain(10)


# ------------------------------------------------------------------ lane side: capture or an explicit gap
def _relay_rows(e):
    return records(e.home(), rh.RELAY_LOG)


@pytest.mark.parametrize('hook', HOOKS)
def test_lane_copies_only_exact_str_keyed_dicts_and_caps_them(e, hook, monkeypatch):
    seen = []
    real_pre, real_post = e._relay_pre, e._relay_post
    monkeypatch.setattr(e, '_relay_pre', lambda tool, args, *r: seen.append(args) or real_pre(tool, args, *r))
    monkeypatch.setattr(e, '_relay_post', lambda tool, args, *r: seen.append(args) or real_post(tool, args, *r))
    huge = {f'k{i}': i for i in range(5_000)}
    huge.update(title='x', body='b')
    _drive(e, hook, huge)
    assert e.relay_drain(10)
    assert len(seen) == 1, 'the lane never judged the call'
    assert type(seen[0]) is dict and seen[0] is not huge and len(seen[0]) <= rh.ARG_SNAPSHOT_KEYS
    assert any(r.get('rule') == 'RELAY_ERROR' and str(r.get('detail', '')).startswith('capped')
               for r in _relay_rows(e))


@pytest.mark.parametrize('hook', HOOKS)
@pytest.mark.parametrize('kind', ['subclass', 'key_type', 'class_probe', 'not_a_mapping'])
def test_lane_records_an_uncaptured_gap_instead_of_inspecting(e, hook, kind):
    spy = Spy()
    args = {'subclass': lambda: spy_mapping(spy, title='x', body='b'),
            'key_type': lambda: spy_key_dict(spy, n=3),
            'class_probe': lambda: class_probe(spy),
            'not_a_mapping': lambda: ['title', 'x']}[kind]()
    out = _drive(e, hook, args)
    assert out is EXPECT[hook]
    assert e.relay_drain(10)
    assert spy.calls == [], f'the lane inspected an opaque input: {spy.calls[:4]}'
    rows = [r for r in _relay_rows(e) if str(r.get('detail', '')).startswith('uncaptured')]
    assert rows, f'{hook}/{kind}: no visible uncaptured-gap row'
    assert all(r.get('hook') == ('gate' if hook == 'gate' else 'post') for r in rows)
    base_rows = records(e.home(), 'ledger.jsonl') + records(e.home(), 'refusals.jsonl')
    assert not [r for r in base_rows if str(r.get('rule', '')).startswith('RELAY')]


def test_exact_small_dict_is_still_observed_normally(e, monkeypatch):
    seen = []
    real_pre = e._relay_pre
    monkeypatch.setattr(e, '_relay_pre', lambda tool, args, *r: seen.append(args) or real_pre(tool, args, *r))
    args = {'title': 'x', 'body': 'b'}
    _drive(e, 'gate', args)
    assert e.relay_drain(10)
    assert seen == [args] and seen[0] is not args
    assert not [r for r in _relay_rows(e) if str(r.get('detail', '')).startswith(('uncaptured', 'capped'))]


# ------------------------------------------------------------------ timing / non-interference, odd inputs
ODD = {
    'plain': lambda s: {'title': 'x', 'body': 'b'},
    'subclass_stall': lambda s: spy_mapping(Spy(stall=True), title='x'),
    'subclass_base_exc': lambda s: spy_mapping(Spy(raise_base=True), title='x'),
    'key_hash_stall': lambda s: (lambda sp: (spy_key_dict(sp), setattr(sp, 'stall', True))[0])(Spy()),
    'class_probe_stall': lambda s: class_probe(Spy(stall=True)),
    'sparse': lambda s: s,
    'huge': lambda s: {f'k{i}': i for i in range(50_000)},
    'none': lambda s: None,
    'str': lambda s: 'x',
}


@pytest.mark.parametrize('hook', HOOKS)
def test_relay_overhead_is_bounded_for_odd_inputs_and_the_base_object_is_returned(e, hook, monkeypatch):
    submitted = []
    real = e.lane.submit
    monkeypatch.setattr(e.lane, 'submit', lambda job: submitted.append(job.hook) or real(job))
    sparse = sparse_dict()
    worst = {}
    for name, make in ODD.items():
        args = make(sparse)
        before = len(submitted)
        box, finished = _run_on_caller(e, hook, args)
        assert finished, f'{hook}/{name}: hook did not return'
        assert 'exc' not in box, (hook, name, type(box.get('exc')).__name__)
        assert box['out'] is EXPECT[hook], (hook, name)
        assert len(submitted) == before + 1, f'{hook}/{name}: no shadow job submitted (fault-hit)'
        worst[name] = box['dt']
    assert max(worst.values()) < BOUND, worst
    assert e.relay_drain(STALL + 10)
