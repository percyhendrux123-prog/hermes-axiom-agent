"""Relay lane: isolated from the base guard, and never slows it down.

The relay never touches the base ``kanban_cache``, and through the installed loader path the native
callbacks with relay_guard=log stay as fast as a base-only control while every relay write is blocked.
Fake data only (.invalid hosts, made-up t_ ids).
"""
import json
import os
import sqlite3
import statistics
import sys
import threading
import time

import pytest

from axiom_agent.enforce import axiom_relay_guard as rg
from axiom_agent.enforce import relay_hooks as rh
from axiom_agent.enforce import runtime
from axiom_agent.enforce.relay_hooks import RelayEnforcer
from test_doctrine_enforcers import Ctx, records
from test_registration import Context

T1 = 't_b0004b1'


@pytest.fixture
def board(tmp_path):
    db = tmp_path / 'kanban.db'
    conn = sqlite3.connect(db)
    conn.executescript('create table tasks (id text primary key, created_by text, session_id text, created_at int,'
                       ' title text, assignee text, workspace_path text, body text);'
                       'create table task_links (parent_id text, child_id text);'
                       'create table task_events (id integer primary key, task_id text, kind text, payload text);')
    conn.commit()
    conn.close()
    return db


def admit(db, task, sid):
    conn = sqlite3.connect(db)
    conn.execute("insert into task_events (task_id, kind, payload) values (?, 'owner_admitted', ?)",
                 (task, json.dumps({'session_id': sid})))
    conn.commit()
    conn.close()


def shared_owner(tmp_path, board, relay='log'):
    """A shared owner process (no HERMES_KANBAN_TASK): workers are resolved through owner_admitted rows."""
    h = tmp_path / 'h'
    h.mkdir(exist_ok=True)
    return RelayEnforcer(Ctx(enforcement='log', relay_guard=relay), lambda: h, env={'HERMES_KANBAN_DB': str(board)})


# ------------------------------------------------------------------
def test_relay_lookup_before_admission_leaves_the_base_attributing_the_worker(tmp_path, board):
    e = shared_owner(tmp_path, board)
    # Relay-only lookups for w9 before its owner_admitted row exists (base post hook does no lookup for these).
    e.post_tool_call('kanban_comment', {'task_id': T1, 'body': 'x'}, result='ok', session_id='w9', turn_id='t')
    e.subagent_stop(parent_session_id='w9', child_session_id='c9', child_status='completed')
    e.subagent_start(parent_session_id='w9x', child_session_id='c9x')  # base binds; relay resolves w9x
    assert e.relay_drain()
    assert 'w9' not in e.kanban_cache                      # the relay wrote nothing into the base cache
    admit(board, T1, 'w9')                                  # admission lands after the relay lookup
    state = runtime.state_dir(e.home())
    scopes, _ = e._config(state)
    key, _, actor = e._scope('w9', scopes, state)           # the next base decision
    assert (key, actor) == (f'kanban:{T1}', f'worker:kanban:{T1}')


def test_relay_never_calls_base_kanban_task(tmp_path, board, monkeypatch):
    e = shared_owner(tmp_path, board)
    calls = []
    real = runtime.Enforcer._kanban_task

    def spy(self, sid):
        calls.append((threading.current_thread().name, sid))
        return real(self, sid)
    monkeypatch.setattr(runtime.Enforcer, '_kanban_task', spy)
    admit(board, T1, 'w1')
    e.owner_message(session_id='w1', user_message='go', platform='cli', turn_id='w1-T1')
    e.post_tool_call('kanban_comment', {'task_id': T1, 'body': 'x'}, result='ok', session_id='w1', turn_id='w1-T1')
    e.gate('read_file', {'path': '/tmp/x'}, session_id='w1', turn_id='w1-T1', tool_call_id='c1')
    assert e.relay_drain()
    assert [c for c in calls if c[0] == 'axiom-relay-lane'] == []       # base resolver only on the caller
    assert e._relay_tasks.get('w1') == T1                                   # relay used its own resolver


def test_eviction_at_max_children_relay_never_evicts_base_bindings(tmp_path, board):
    e = shared_owner(tmp_path, board)
    now = time.monotonic()
    e.kanban_cache.update({f'b{i}': (f't_{i:06x}', now) for i in range(runtime.MAX_CHILDREN)})
    before = list(e.kanban_cache.items())
    for i in range(rh.RELAY_TASK_CACHE + 200):
        admit(board, f't_{0xa00000 + i:06x}', f'r{i}')
    for i in range(rh.RELAY_TASK_CACHE + 200):
        e.post_tool_call('kanban_comment', {'task_id': T1, 'body': 'x'}, result='ok', session_id=f'r{i}',
                         turn_id='t')
        if i % 128 == 0:
            e.relay_drain()
    assert e.relay_drain(30)
    assert list(e.kanban_cache.items()) == before          # same bindings, same order, nothing evicted
    assert len(e._relay_tasks) == rh.RELAY_TASK_CACHE      # the relay cache is bounded on its own


def test_relay_board_error_is_unknown_not_absence(tmp_path):
    bad = tmp_path / 'not-a-db.db'
    bad.write_bytes(b'garbage' * 100)
    h = tmp_path / 'h'
    h.mkdir()
    e = RelayEnforcer(Ctx(enforcement='log', relay_guard='log'), lambda: h, env={'HERMES_KANBAN_DB': str(bad)})
    with pytest.raises(rg.StoreUnknown):
        e._relay_task('w1')


# ------------------------------------------------------------------ (installed loader path)
SEQ = [('web_extract', {'urls': ['https://example.invalid/case4b']}),
       ('terminal', {'command': 'hermes kanban create x'}),
       ('cronjob_manage', {'action': 'create', 'schedule': '0 * * * *', 'prompt': 'x'}),
       ('delegate_task', {'goal': 'g'}),
       ('kanban_create', {'title': 'x', 'assignee': 'writer', 'body': 'b'}),
       ('read_file', {'path': '/tmp/x'})]


def _plugin_mods():
    return {k: v for k, v in sys.modules.items() if k.startswith('sample_plugin.')}


def _drive(ctx, rounds):
    """Every native callback, as Hermes calls them. Returns (decisions, per-call seconds)."""
    pre, post = ctx.hooks['pre_tool_call'], ctx.hooks['post_tool_call']
    (before,) = ctx.hooks['pre_llm_call']
    (sstart,) = ctx.hooks['subagent_start']
    (sstop,) = ctx.hooks['subagent_stop']
    out, lat = [], []
    for r in range(rounds):
        sid, turn = f's{r % 7}', f't{r}'
        t0 = time.perf_counter()
        before(session_id=sid, user_message='go', platform='cli', turn_id=turn, is_first_turn=False, model='m',
               conversation_history=[])
        lat.append(time.perf_counter() - t0)
        for i, (tool, args) in enumerate(SEQ):
            t0 = time.perf_counter()
            decisions = [cb(tool_name=tool, args=dict(args), session_id=sid, turn_id=turn, tool_call_id=f'c{r}-{i}')
                         for cb in pre]
            for cb in post:
                cb(tool_name=tool, args=dict(args), result=json.dumps({'ok': True, 'task_id': T1}),
                   session_id=sid, turn_id=turn)
            lat.append(time.perf_counter() - t0)
            out.append([d if not isinstance(d, dict) else {k: v for k, v in d.items() if k != 'rule_key'}
                        for d in decisions])
        t0 = time.perf_counter()
        sstart(parent_session_id=sid, child_session_id=f'{sid}-c{r}', parent_turn_id=turn)
        sstop(parent_session_id=sid, child_session_id=f'{sid}-c{r}', child_status='completed')
        lat.append(time.perf_counter() - t0)
    return out, lat


CALLER_DEADLINE = 20.0     # seconds a whole 60-round drive may take before the caller counts as blocked


@pytest.mark.parametrize('fault', ['blocked', 'slow'])
def test_installed_callbacks_match_a_base_only_control_under_blocked_relay_writes(tmp_path, monkeypatch, fault):
    gate_open = threading.Event()
    rounds = 60                                           # 60 x 8 relay jobs > RELAY_QUEUE: drops happen
    results = {}
    real = {}
    for arm, setting in (('control', 'off'), ('relay', 'log')):
        home = tmp_path / arm
        home.mkdir()
        monkeypatch.setenv('HERMES_KANBAN_DB', str(tmp_path / 'none.db'))
        ctx = Context()
        ctx.settings = {'relay_guard': setting}          # only the operator's setting; no forced mode
        ctx = _load_with(monkeypatch, home, ctx)          # the installed loader path, register() as Hermes does
        mods = _plugin_mods()
        rt = mods['sample_plugin.axiom_agent.enforce.runtime']
        rgm = mods['sample_plugin.axiom_agent.enforce.axiom_relay_guard']
        real.setdefault('append', rt.append_jsonl)
        real.setdefault('update', rgm.RelayStore.update)

        def stalled(path, record):
            if path.name == 'relay.jsonl':
                if fault == 'blocked':
                    gate_open.wait(30)                    # a hung disk: blocks until released
                else:
                    time.sleep(0.5)                       # a slow disk
            return real['append'](path, record)

        def slow_update(self, *a, **k):
            time.sleep(0.5)
            return real['update'](self, *a, **k)
        monkeypatch.setattr(rt, 'append_jsonl', stalled)
        monkeypatch.setattr(rgm.RelayStore, 'update', slow_update)
        t0 = time.perf_counter()
        box = {}
        th = threading.Thread(target=lambda: box.update(zip(('decisions', 'lat'), _drive(ctx, rounds))),
                              daemon=True)
        th.start()
        th.join(CALLER_DEADLINE)
        if th.is_alive():
            # a caller that waits for relay work is a red assertion, not a hang. Release the
            # stall and restore the real writes first, so the stuck caller finishes and later tests run clean.
            gate_open.set()
            monkeypatch.setattr(rt, 'append_jsonl', real['append'])
            monkeypatch.setattr(rgm.RelayStore, 'update', real['update'])
            th.join(120)
        assert not th.is_alive() and 'lat' in box and time.perf_counter() - t0 < CALLER_DEADLINE, \
            f'{arm}: the caller waited on relay work ({fault}); hooks did not return within {CALLER_DEADLINE}s'
        decisions, lat = box['decisions'], box['lat']
        results[arm] = {'wall': time.perf_counter() - t0, 'lat': lat, 'decisions': decisions, 'home': home,
                        'cbs': list(ctx.hooks['pre_tool_call'])}
    gate_open.set()
    # settle: the slow patches go, then every relay lane drains, so no backlog runs into later tests
    monkeypatch.setattr(rt, 'append_jsonl', real['append'])
    monkeypatch.setattr(rgm.RelayStore, 'update', real['update'])
    for arm in results:
        for cb in results[arm].get('cbs', []):
            lane = getattr(getattr(cb, '__self__', None), 'lane', None)
            if lane is not None:
                assert lane.drain(60)
    control, relay = results['control'], results['relay']
    assert relay['decisions'] == control['decisions']
    delta = relay['wall'] - control['wall']
    p50 = statistics.median(relay['lat']) - statistics.median(control['lat'])
    worst = max(relay['lat'])
    report = {'fault': fault, 'rounds': rounds, 'calls': len(relay['lat']), 'control_wall_s': control['wall'],
              'relay_wall_s': relay['wall'], 'delta_wall_s': delta, 'delta_p50_ms': p50 * 1000,
              'relay_max_ms': worst * 1000, 'control_max_ms': max(control['lat']) * 1000}
    out = os.environ.get('CASE4B_TIMING_OUT')
    if out:
        with open(out, 'a', encoding='utf-8') as fh:
            fh.write(json.dumps(report, sort_keys=True) + '\n')
    assert worst < 0.1, report                     # a relay write stalls 0.5 s or forever; no call waits for it
    assert delta < max(0.5, control['wall']), report
    # Nothing relay-side reached the base files; relay rows (after release) only in relay.jsonl.
    base_rows = records(relay['home'], 'ledger.jsonl') + records(relay['home'], 'refusals.jsonl')
    assert not [r for r in base_rows if r.get('hold_category') == 'relay' or r.get('rule', '').startswith('RELAY')]


def _load_with(monkeypatch, home, ctx):
    """load_plugin's exact path (spec_from_file_location on the plugin __init__.py), with the given ctx."""
    import importlib.util
    from types import ModuleType
    from test_registration import ROOT
    constants = ModuleType('hermes_constants')
    constants.get_hermes_home = lambda: home
    monkeypatch.setitem(sys.modules, 'hermes_constants', constants)
    spec = importlib.util.spec_from_file_location('sample_plugin', ROOT / '__init__.py',
                                                  submodule_search_locations=[str(ROOT)])
    plugin = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, 'sample_plugin', plugin)
    spec.loader.exec_module(plugin)
    plugin.register(ctx)
    return ctx


def test_installed_bad_setting_goes_to_relay_log_only(tmp_path, monkeypatch):
    home = tmp_path / 'h'
    home.mkdir()
    ctx = Context()
    ctx.settings = {'relay_guard': 'maybe'}
    ctx = _load_with(monkeypatch, home, ctx)
    (gate, *_rest) = ctx.hooks['pre_tool_call']
    assert gate(tool_name='read_file', args={'path': 'x'}, session_id='s', turn_id='t', tool_call_id='c') is None
    end = time.monotonic() + 5
    while time.monotonic() < end and not records(home, 'relay.jsonl'):
        time.sleep(0.01)
    rows = records(home, 'relay.jsonl')
    assert [r['rule'] for r in rows] == ['RELAY_CONFIG_ERROR']
    assert not [r for r in records(home, 'refusals.jsonl') if r.get('rule') == 'RELAY_CONFIG_ERROR']


def test_full_lane_drops_and_counts_on_the_lane(tmp_path, board, monkeypatch):
    e = shared_owner(tmp_path, board)
    hold = threading.Event()
    monkeypatch.setattr(e.relay, 'mark', lambda *a, **k: hold.wait(10))
    t0 = time.perf_counter()

    def flood():
        for i in range(rh.RELAY_QUEUE + 50):
            e.gate('web_extract', {'urls': ['https://example.invalid/x']}, session_id=f'd{i}', turn_id='t',
                   tool_call_id=f'c{i}')
    th = threading.Thread(target=flood, daemon=True)
    th.start()
    th.join(5)
    blocked = th.is_alive()
    if blocked:                                   # release, then fail as an assertion, never a hang
        hold.set()
        th.join(60)
    assert not blocked and time.perf_counter() - t0 < 5, 'the caller waited on a full relay lane'
    assert e.lane.dropped >= 49
    hold.set()
    assert e.relay_drain(30)
    rows = [r for r in records(e.home(), 'relay.jsonl') if r['rule'] == 'RELAY_DROP']
    assert rows and rows[-1]['total'] == e.lane.dropped
