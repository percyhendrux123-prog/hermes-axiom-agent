"""Session-scoped enforce (``session_enforce``) for cron and subagent sessions only, Article II set A
(send, pay, cron, delegate, rules). Kanban and local sessions stay with the global mode whatever the
setting says. Also: cron is owner-scheduled for the relay guard, a delegated child seen only by its parent
id is attributed as worker:subagent, and ``state_home: root``. Fake data only.
"""
import json
import sqlite3
from pathlib import Path

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.runtime import Enforcer
from test_relay_guard import Synced, add_card, auth, board, call, relay_rows  # noqa: F401 (fixture)
from test_doctrine_enforcers import Ctx, records

WEB = ('web_extract', {'urls': ['https://example.invalid/case2-page']})
SEND = ('send_message', {'target': 'telegram', 'message': 'hello'})
CRONJOB = ('cronjob_manage', {'action': 'create', 'schedule': '0 3 * * *', 'prompt': 'x'})
DESTRUCT = ('terminal', {'command': 'rm -rf /tmp/case2-scratch'})
LOG_APPEND = ('terminal', {'command': "cat >> ~/Desk/TEAM-RULES/reader-log.md <<'EOF'\n| row |\nEOF"})
KINDS = ('cron', 'subagent', 'kanban', 'local')


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'u'
    (h / '.hermes').mkdir(parents=True)
    monkeypatch.setenv('HOME', str(h))
    monkeypatch.setenv('HERMES_HOME', str(h / '.hermes'))
    return h


def enf(home, scoped=None, mode='log', env=None, **cfg):
    if scoped is not None:
        cfg['session_enforce'] = scoped
    d = home / 'eh'
    d.mkdir(exist_ok=True)
    return Enforcer(Ctx(enforcement=mode, **cfg), lambda: d, env=env or {})


def rows(home):
    return records(home / 'eh', 'refusals.jsonl') + records(home / 'eh', 'ledger.jsonl')


def holds(home, rule='TAINTED_TURN'):
    return [r for r in rows(home) if r.get('verdict') in ('HOLD', 'WOULD_HOLD') and r.get('rule') == rule]


def become(e, kind, sid):
    """Put session ``sid`` in the given session type the way Hermes does it."""
    if kind == 'cron':
        e.owner_message(session_id=sid, user_message='run the job', platform='cron', turn_id=f'{sid}-T1')
    elif kind == 'subagent':
        e.owner_message(session_id=sid, user_message='goal', platform='cli', parent_session_id='parent',
                        turn_id=f'{sid}-T1')
    elif kind == 'local':
        e.owner_message(session_id=sid, user_message='go', platform='cli', turn_id=f'{sid}-T1')


def tainted_then(e, sid, tool, args):
    e.gate(*WEB, session_id=sid, turn_id=f'{sid}-T1', tool_call_id='c0')
    e.post_tool_call(*WEB, result='ok', session_id=sid, turn_id=f'{sid}-T1')
    return e.gate(tool, args, session_id=sid, turn_id=f'{sid}-T1', tool_call_id='c1')


def env_for(kind):
    return {'HERMES_KANBAN_TASK': 't_b1139c0d'} if kind == 'kanban' else {}


# ------------------------------------------------------------------ setting
def test_setting_defaults_off_and_parses():
    assert common.session_enforce(Ctx())[0] == 'off'
    mode, kinds, cats, err = common.session_enforce(Ctx(session_enforce='log'))
    assert (mode, kinds, cats, err) == ('log', frozenset({'cron', 'subagent'}),
                                        frozenset({'send', 'pay', 'cron', 'delegate', 'rules'}), None)
    mode, kinds, cats, err = common.session_enforce(
        Ctx(session_enforce={'mode': 'enforce', 'sessions': ['cron'], 'categories': ['send']}))
    assert (mode, kinds, cats, err) == ('enforce', frozenset({'cron'}), frozenset({'send'}), None)


def test_setting_cannot_reach_kanban_local_or_other_categories():
    mode, kinds, cats, err = common.session_enforce(
        Ctx(session_enforce={'mode': 'enforce', 'sessions': ['cron', 'kanban', 'local'],
                             'categories': ['send', 'destructive', 'egress']}))
    assert mode == 'enforce' and kinds == {'cron'} and cats == {'send'} and err


def test_setting_malformed_reads_as_log_with_error():
    assert common.session_enforce(Ctx(session_enforce='sometimes'))[0::3] == ('log', common.session_enforce(
        Ctx(session_enforce='sometimes'))[3]) and common.session_enforce(Ctx(session_enforce='sometimes'))[3]
    assert common.session_enforce(Ctx(session_enforce=7))[0] == 'log'
    assert common.session_enforce(Ctx(session_enforce={'mode': 'enforce', 'sessions': 'cron'}))[1] == {'cron'}


def test_global_off_turns_it_off():
    assert common.session_enforce(Ctx(enforcement='off', session_enforce='enforce'))[0] == 'off'


def test_config_error_is_recorded_and_does_not_disable(home):
    e = enf(home, 'sometimes')
    become(e, 'cron', 'cr')
    assert tainted_then(e, 'cr', *SEND) is None
    assert any(r.get('rule') == 'CONFIG_ERROR' for r in records(home / 'eh', 'refusals.jsonl'))
    assert holds(home)[-1].get('scoped') == 'would_enforce'


# ------------------------------------------------------------------ each session type x off/log/enforce
@pytest.mark.parametrize('kind', KINDS)
def test_off_changes_nothing(home, kind):
    e = enf(home, None, env=env_for(kind))
    become(e, kind, 's1')
    assert tainted_then(e, 's1', *SEND) is None
    row = holds(home)[-1]
    assert row['verdict'] == 'WOULD_HOLD' and 'scoped' not in row and 'session_kind' not in row


@pytest.mark.parametrize('kind', KINDS)
def test_log_marks_only_cron_and_subagent(home, kind):
    e = enf(home, 'log', env=env_for(kind))
    become(e, kind, 's1')
    assert tainted_then(e, 's1', *SEND) is None
    row = holds(home)[-1]
    assert row['verdict'] == 'WOULD_HOLD' and row['session_kind'] == kind
    if kind in ('cron', 'subagent'):
        assert row['scoped'] == 'would_enforce'
    else:
        assert 'scoped' not in row


@pytest.mark.parametrize('kind', KINDS)
def test_enforce_holds_only_cron_and_subagent(home, kind):
    e = enf(home, 'enforce', env=env_for(kind))
    become(e, kind, 's1')
    out = tainted_then(e, 's1', *SEND)
    row = holds(home)[-1]
    if kind in ('cron', 'subagent'):
        assert out and out['action'] in ('approve', 'block')
        assert row['verdict'] == 'HOLD' and row['scoped'] == 'enforce'
    else:
        assert out is None and row['verdict'] == 'WOULD_HOLD' and 'scoped' not in row


@pytest.mark.parametrize('kind', ('cron', 'subagent'))
def test_enforce_covers_set_a_cron_category(home, kind):
    e = enf(home, 'enforce')
    become(e, kind, 's1')
    assert tainted_then(e, 's1', *CRONJOB)
    assert holds(home)[-1]['hold_category'] == 'cron'


def test_enforce_leaves_categories_outside_set_a_log_only(home):
    e = enf(home, 'enforce')
    become(e, 'cron', 's1')
    assert tainted_then(e, 's1', *DESTRUCT) is None
    assert all(r['verdict'] == 'WOULD_HOLD' and 'scoped' not in r for r in holds(home))


def test_enforce_respects_a_narrowed_category_list(home):
    e = enf(home, {'mode': 'enforce', 'categories': ['send']})
    become(e, 'cron', 's1')
    assert tainted_then(e, 's1', *CRONJOB) is None
    assert tainted_then(e, 's1', *SEND)


def test_clean_cron_session_is_not_held(home):
    e = enf(home, 'enforce')
    become(e, 'cron', 's1')
    assert e.gate(*SEND, session_id='s1', turn_id='s1-T1', tool_call_id='c1') is None
    assert not holds(home)


# ------------------------------------------------------------------ fault contract
def _boom(*a, **k):
    raise RuntimeError('judge broke')


@pytest.mark.parametrize('kind,tool,blocked', [('cron', SEND, True), ('subagent', CRONJOB, True),
                                               ('local', SEND, False), ('kanban', SEND, False),
                                               ('cron', DESTRUCT, False)])
def test_gate_error_fails_closed_only_in_scope(home, monkeypatch, kind, tool, blocked):
    e = enf(home, 'enforce', env=env_for(kind))
    become(e, kind, 's1')
    monkeypatch.setattr(e, '_judge', _boom)
    out = e.gate(*tool, session_id='s1', turn_id='s1-T1', tool_call_id='c1')
    assert bool(out) is blocked
    err = [r for r in records(home / 'eh', 'refusals.jsonl') + records(home / 'eh', 'ledger.jsonl')
           if r.get('rule') == 'GATE_ERROR']
    assert err and err[-1]['mode'] == ('enforce' if blocked else 'log')


def test_gate_error_in_log_mode_never_blocks(home, monkeypatch):
    e = enf(home, 'log')
    become(e, 'cron', 's1')
    monkeypatch.setattr(e, '_judge', _boom)
    assert e.gate(*SEND, session_id='s1', turn_id='s1-T1', tool_call_id='c1') is None


# ------------------------------------------------------------------ session type sources
def _state_db(tmp_path, rows_):
    db = tmp_path / 'state.db'
    conn = sqlite3.connect(db)
    conn.execute('create table sessions (id text primary key, source text)')
    conn.executemany('insert into sessions values (?,?)', rows_)
    conn.commit()
    conn.close()
    return db


def test_state_db_source_names_cron_and_subagent(home, tmp_path):
    db = _state_db(tmp_path, [('cr', 'cron'), ('sub', 'subagent'), ('cli', 'cli')])
    e = enf(home, 'log', env={'HERMES_STATE_DB': str(db)})
    assert (e.session_kind('cr'), e.session_kind('sub'), e.session_kind('cli'), e.session_kind('nope')) == \
        ('cron', 'subagent', 'local', 'local')


def test_unreadable_state_db_reads_as_local(home, tmp_path):
    bad = tmp_path / 'bad.db'
    bad.write_text('not a database')
    e = enf(home, 'enforce', env={'HERMES_STATE_DB': str(bad)})
    assert e.session_kind('x') == 'local'
    assert tainted_then(e, 'x', *SEND) is None


def test_subagent_wins_over_kanban_and_cron(home):
    e = enf(home, 'log', env={'HERMES_KANBAN_TASK': 't_b1139c0d'})
    e.owner_message(session_id='c', user_message='g', platform='cron', parent_session_id='p')
    assert e.session_kind('c') == 'subagent'


# ------------------------------------------------------------------ subagent attribution (#3)
def test_child_seen_only_by_parent_id_is_attributed_as_subagent(home):
    e = enf(home, 'log')
    become(e, 'subagent', 'child1')           # no subagent_start in this plugin instance
    e.gate('web_search', {'query': 'x'}, session_id='child1', turn_id='child1-T1', tool_call_id='c0')
    actors = {r.get('actor') for r in rows(home)}
    assert any(str(a).startswith('worker:subagent:') for a in actors), actors


def test_child_tool_call_is_recorded_with_subagent_actor_on_hold(home):
    e = enf(home, 'log')
    become(e, 'subagent', 'child2')
    tainted_then(e, 'child2', *SEND)
    row = holds(home)[-1]
    assert row['actor'].startswith('worker:subagent:') and row['session_kind'] == 'subagent'


# ------------------------------------------------------------------ state_home
def test_state_home_root_resolves_profile_home_to_root(tmp_path):
    prof = tmp_path / '.hermes' / 'profiles' / 'helper'
    prof.mkdir(parents=True)
    assert common.resolve_state_home(Ctx(state_home='root'), lambda: prof)() == tmp_path / '.hermes'
    assert common.resolve_state_home(Ctx(), lambda: prof)() == prof
    assert common.resolve_state_home(Ctx(state_home='root'), lambda: tmp_path / '.hermes')() == tmp_path / '.hermes'


def test_helper_child_rows_land_in_root_ledger(tmp_path):
    root = tmp_path / '.hermes'
    prof = root / 'profiles' / 'helper'
    prof.mkdir(parents=True)
    ctx = Ctx(enforcement='log', state_home='root')
    e = Enforcer(ctx, common.resolve_state_home(ctx, lambda: prof), env={})
    e.owner_message(session_id='kid', user_message='g', platform='cli', parent_session_id='p')
    e.gate('web_search', {'query': 'x'}, session_id='kid', turn_id='t', tool_call_id='c')
    assert (root / 'axiom').is_dir() and not (prof / 'axiom').exists()


# ------------------------------------------------------------------ relay guard: cron is owner-scheduled (#2)
def relay_make(home, board_db, sid_kind_cron=True):
    d = home / 'eh'
    d.mkdir(exist_ok=True)
    return Synced(Ctx(enforcement='log', relay_guard='log'), lambda: d, env={'HERMES_KANBAN_DB': str(board_db)})


def test_cron_log_append_under_00_command_is_not_broken_chain(home, board):
    assert common.hold_category(*LOG_APPEND) == 'rules'
    e = relay_make(home, board)
    e.owner_message(session_id='cr', user_message='run', platform='cron', turn_id='cr-T1')
    call(e, *LOG_APPEND, 'cr', turn='cr-T1')
    assert not relay_rows(home, 'BROKEN_CHAIN')


def test_control_unknown_actor_log_append_is_still_broken_chain(home, board):
    e = relay_make(home, board)
    e.owner_message(session_id='tg', user_message='run', platform='telegram', sender_id='someone',
                    turn_id='tg-T1')
    call(e, *LOG_APPEND, 'tg', turn='tg-T1')
    row = relay_rows(home, 'BROKEN_CHAIN')[-1]
    assert row['verdict'] == 'WOULD_HOLD'


def test_cron_subagent_chain_is_owner_scheduled(home, board):
    e = relay_make(home, board)
    e.owner_message(session_id='cr', user_message='run', platform='cron', turn_id='cr-T1')
    # the child binds while delegate_task runs (its return taints the parent only afterwards)
    e.gate('delegate_task', {'goal': 'g'}, session_id='cr', turn_id='cr-T1', tool_call_id='cr-c1')
    e.subagent_start(parent_session_id='cr', child_session_id='crc', parent_turn_id='cr-T1')
    call(e, *CRONJOB, 'crc', turn='crc-T1')
    assert not relay_rows(home, 'BROKEN_CHAIN')
    assert e.relay.session('crc')['parent']['actor'] == 'cron'


def test_tainted_cron_still_passes_taint_to_its_child(home, board):
    e = relay_make(home, board)
    e.owner_message(session_id='cr', user_message='run', platform='cron', turn_id='cr-T1')
    call(e, *WEB, 'cr', turn='cr-T1')
    call(e, 'delegate_task', {'goal': 'g'}, 'cr', 1, turn='cr-T1')
    e.subagent_start(parent_session_id='cr', child_session_id='crc', parent_turn_id='cr-T1')
    call(e, *CRONJOB, 'crc', turn='crc-T1')
    assert 'cronjob_manage' in [r['tool'] for r in relay_rows(home, 'INHERITED_TAINT')]


def test_cron_created_card_chains_as_owner_scheduled(home, board):
    from test_relay_guard import create_card, worker
    e = relay_make(home, board)
    e.owner_message(session_id='cr', user_message='run', platform='cron', turn_id='cr-T1')
    create_card(e, board, 't_case2c', 'cr', 1, turn='cr-T1')
    w = worker(home, board, 't_case2c')
    call(w, *CRONJOB, 'w9')
    assert not [r for r in relay_rows(home, 'BROKEN_CHAIN') if r['tool'] == 'cronjob_manage']
