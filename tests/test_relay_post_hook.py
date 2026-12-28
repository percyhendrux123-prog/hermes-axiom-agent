"""Relay guard, log mode: the post hook takes ``tool_call_id`` as a named parameter.

The relay never looks anything up in the extra keywords on the caller, so a hostile key type cannot stall
or raise out of the hook. Fake data only.
"""
import json
import sys
import threading
import time

import pytest

from axiom_agent.enforce import relay_hooks as rh
from axiom_agent.enforce import runtime
from axiom_agent.enforce.relay_hooks import RelayEnforcer
from test_doctrine_enforcers import Ctx, records

STALL = 2.0
BOUND = 0.05
POST_OUT = {'base': 'post'}
RELAY_FILE = rh.__file__.rstrip('c')


class Stop(BaseException):
    pass


def hostile_key(name, mode, hits):
    """A str-subclass keyword name whose hash collides with 'tool_call_id'. Its __eq__ records (and stalls or
    raises) only when relay code compares it against 'tool_call_id', i.e. a kw lookup inside relay_hooks.py.
    Argument binding is done by the interpreter from the test's frame and is not counted."""
    class Key(str):
        def __hash__(self):
            return hash('tool_call_id')

        def __eq__(self, other):
            caller = sys._getframe(1).f_code.co_filename
            if type(other) is str and other == 'tool_call_id' and caller == RELAY_FILE:
                hits.append(threading.current_thread().name)
                if mode == 'stall':
                    time.sleep(STALL)
                elif mode == 'raise':
                    raise Stop('kw lookup')
            return str.__eq__(self, other)

        __ne__ = str.__ne__
    return Key(name)


@pytest.fixture
def e(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime.Enforcer, 'post_tool_call', lambda self, *a, **k: POST_OUT)
    h = tmp_path / 'h'
    h.mkdir()
    enf = RelayEnforcer(Ctx(enforcement='log', relay_guard='log'), lambda: h,
                        env={'HERMES_KANBAN_DB': str(tmp_path / 'none.db')})
    assert enf.lane is not None and enf.lane.drain(5)
    return enf


def _post(e, extra, **named):
    return e.post_tool_call('kanban_create', {'title': 'x'}, result=json.dumps({'task_id': 't_b0004e9'}),
                            session_id='s', turn_id='t', **named, **extra)


def _on_caller(fn):
    box = {}

    def run():
        t0 = time.perf_counter()
        try:
            box['out'] = fn()
        except BaseException as exc:          # noqa: BLE001
            box['exc'] = exc
        box['dt'] = time.perf_counter() - t0
    th = threading.Thread(target=run, name='hermes-caller', daemon=True)
    th.start()
    th.join(STALL + 3)
    return box, not th.is_alive()


@pytest.mark.parametrize('mode', ['spy', 'stall', 'raise'])
def test_post_never_looks_up_tool_call_id_in_extra_keywords_on_the_caller(e, mode):
    hits = []
    extra = {hostile_key('extra_field', mode, hits): 1}
    box, finished = _on_caller(lambda: _post(e, extra, tool_call_id='c1'))
    assert finished, 'post hook did not return'
    assert 'exc' not in box, type(box.get('exc')).__name__
    assert box['out'] is POST_OUT
    assert 'hermes-caller' not in hits, f'relay ran a kw lookup on the caller: {hits}'
    assert box['dt'] < BOUND, box['dt']
    assert e.relay_drain(STALL + 10)


def test_named_tool_call_id_still_reaches_the_lane(e, monkeypatch):
    seen = []
    real = e._shadow_post
    monkeypatch.setattr(e, '_shadow_post', lambda *a: seen.append(a[-1]) or real(*a))
    assert _post(e, {}, tool_call_id='c-named') is POST_OUT
    assert e.relay_drain(10)
    assert seen == ['c-named']


def test_base_post_gets_the_extra_keywords_and_does_not_use_tool_call_id(e, monkeypatch):
    """The relay does not re-forward tool_call_id to the base post hook; that is only safe while the base
    hook ignores it. If the base ever names tool_call_id, this test fails and the forwarding must be revisited."""
    import inspect
    params = inspect.signature(runtime.Enforcer.post_tool_call).parameters
    assert 'tool_call_id' not in params and any(p.kind is p.VAR_KEYWORD for p in params.values())
    got = []
    monkeypatch.setattr(runtime.Enforcer, 'post_tool_call', lambda self, *a, **k: got.append(k) or POST_OUT)
    assert _post(e, {'other': 2}, tool_call_id='c-base') is POST_OUT
    assert got == [{'other': 2}]


def test_uncaptured_row_uses_a_fixed_reason_code_without_reading_the_type_name(e):
    touched = []

    class Meta(type):
        def __getattribute__(cls, name):
            if name == '__name__':
                touched.append(threading.current_thread().name)
            return type.__getattribute__(cls, name)

    class Opaque(metaclass=Meta):
        pass
    e.post_tool_call('kanban_create', Opaque(), result='{}', session_id='s', turn_id='t', tool_call_id='c3')
    assert e.relay_drain(10)
    rows = [r for r in records(e.home(), 'relay.jsonl') if str(r.get('detail', '')).startswith('uncaptured')]
    assert rows
    assert all(r['detail'] == 'uncaptured:args:opaque' for r in rows), [r['detail'] for r in rows]
    assert touched == [], touched
