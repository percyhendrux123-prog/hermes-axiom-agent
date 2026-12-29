"""Calm guard regressions: one test per finding. Fake data only, under tmp_path.
"""
import fcntl
import json
import os
import sqlite3
import threading
import time

import pytest

from axiom_agent.enforce import axiom_calm_guard as acg
from axiom_agent.enforce.axiom_calm_guard import AlertFeed, CalmGuard, DEFAULTS, decide, load_limits, message
from axiom_agent.enforce.common import CONFIG_CAP, ConfigError, append_jsonl, read_capped, state_dir


class Ctx:
    def __init__(self, calm='enforce'):
        self.calm = calm

    def get_config(self, key, default=None):
        return self.calm if key == 'calm' else default


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make_desk(home, rows):
    db = home / 'plugin-data' / 'front-desk' / 'desk.db'
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db)
    conn.execute('CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, category TEXT, title TEXT, '
                 'detail TEXT, created_at REAL)')
    conn.executemany('INSERT INTO events(category,title,detail,created_at) VALUES(?,?,?,?)', rows)
    conn.commit()
    conn.close()


@pytest.fixture
def rig(tmp_path):
    home = tmp_path / 'hermes'
    home.mkdir()
    clock = Clock()
    logs = []

    def record(name, **fields):
        logs.append((name, fields))
        append_jsonl(state_dir(home) / name, fields)

    def build(mode='enforce', bypassed=False):
        return CalmGuard(Ctx(mode), lambda: home, lambda: state_dir(home), record, clock=clock,
                         bypassed_fn=lambda: bypassed)

    yield home, clock, logs, build
    for path in list(getattr(acg, '_LIVE', {})):    # no liveness locks leak between tests
        acg._drop_live(path)


SEND = ('send_message', {'target': 'sms:+155****0100', 'message': 'hi'})
OTHER = ('send_message', {'target': 'sms:+155****0111', 'message': 'x'})


def call(guard, tool_args, cid='c1', session='s1'):
    tool, args = tool_args
    return guard.gate(tool_name=tool, args=args, session_id=session, tool_call_id=cid)


def cooled_pair(guard, clock, first=SEND, second=SEND):
    """Cool two calls, wait out cooling, return the two retries' directives."""
    call(guard, first, cid='a', session='s1')
    call(guard, second, cid='b', session='s2')
    clock.t += 31
    return call(guard, first, cid='a2', session='s1'), call(guard, second, cid='b2', session='s2')


# ----------------------------------------------------------------------------- blocker 1: one directive
def test_b1_identical_payloads_from_two_sessions_get_one_directive(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first, second = cooled_pair(guard, clock)
    assert first['action'] == 'approve'
    assert second['action'] == 'block'                     # never a second approve
    clock.t += 31
    third = call(guard, SEND, cid='b3', session='s2')
    assert third['action'] == 'block' and third['message'].startswith('ONE AT A TIME')


def test_b1_rule_keys_are_unique_per_directive(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first, _ = cooled_pair(guard, clock)
    guard.approval_response(choice='deny', pattern_key=f'plugin_rule:{first["rule_key"]}')
    call(guard, SEND, cid='a2', session='s1')                    # same payload and tool_call_id replayed
    clock.t += 31
    again = call(guard, SEND, cid='a2', session='s1')
    assert again['action'] == 'approve' and again['rule_key'] != first['rule_key']


def test_b1_slot_does_not_reopen_on_ttl_while_the_prompt_owner_lives(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    call(guard, SEND, cid='a'); clock.t += 31
    assert call(guard, SEND, cid='a2')['action'] == 'approve'
    clock.t += DEFAULTS['slot_ttl'] - 20
    make_desk(home, [('money', 'y', '', clock.t)])
    call(guard, OTHER, cid='b'); clock.t += 31                    # cooled inside the release window
    out = call(guard, OTHER, cid='b2')                            # slot is past its ttl now
    assert out['action'] == 'block' and out['message'].startswith('ONE AT A TIME')


def test_b1_slot_frees_when_the_owning_process_is_gone(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first, second = cooled_pair(guard, clock, SEND, OTHER)
    assert second['message'].startswith('ONE AT A TIME')
    acg._drop_live(acg._live_path(state_dir(home), first['rule_key'].rsplit(':', 1)[-1]))
    clock.t += 61
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


def test_b1_release_needs_the_exact_rule_key(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first, _ = cooled_pair(guard, clock, SEND, OTHER)
    token = first['rule_key'].rsplit(':', 1)[-1]
    guard.approval_response(choice='deny', pattern_key=f'plugin_rule:axiom-calm:spend:{token}')   # wrong class
    guard.approval_response(choice='deny', pattern_key=f'plugin_rule:x:axiom-calm:send:{token}')
    assert call(guard, OTHER, cid='b3', session='s2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='timeout', pattern_key=f'plugin_rule:{first["rule_key"]}')    # timeout frees
    assert call(guard, OTHER, cid='b4', session='s2')['action'] == 'approve'


def test_b1_post_tool_call_frees_only_its_own_call(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    cooled_pair(guard, clock, SEND, OTHER)
    guard.post_tool_call(tool_name=SEND[0], session_id='s1', tool_call_id='zz')
    assert call(guard, OTHER, cid='b3', session='s2')['message'].startswith('ONE AT A TIME')
    guard.post_tool_call(tool_name=SEND[0], session_id='s1', tool_call_id='a2', args=SEND[1])
    assert call(guard, OTHER, cid='b4', session='s2')['action'] == 'approve'


@pytest.mark.parametrize('unrelated', [
    {'tool_call_id': 'a' * 64 + 'other'},
    {'tool_call_id': 'a' * 64},
    {'session_id': 's2'},
    {'session_id': ''},
    {'tool_name': 'read_file'},
    {'task_id': 'task-2'},
    {'turn_id': 'turn-2'},
    {'api_request_id': 'req-2'},
    {'args': OTHER[1]},
])
def test_r2_unrelated_completion_does_not_retire_a_calm_prompt(rig, unrelated):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    identity = dict(tool_call_id='a' * 64 + 'original', session_id='s1', tool_name=SEND[0],
                    task_id='task-1', turn_id='turn-1', api_request_id='req-1', args=SEND[1])
    call(guard, SEND, cid='a'); call(guard, OTHER, cid='b'); clock.t += 31
    assert guard.gate(**identity)['action'] == 'approve'
    guard.post_tool_call(**(identity | unrelated))
    out = call(guard, OTHER, cid='b2')
    assert out['action'] == 'block' and out['message'].startswith('ONE AT A TIME')
    guard.post_tool_call(**identity)
    assert call(guard, OTHER, cid='b3')['action'] == 'approve'


def test_r2_completion_cannot_retire_a_presented_calm_prompt(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    identity = dict(tool_name=SEND[0], args=SEND[1], session_id='s1', tool_call_id='a2')
    call(guard, SEND, cid='a'); call(guard, OTHER, cid='b'); clock.t += 31
    first = guard.gate(**identity)
    assert first['action'] == 'approve'
    key = f'plugin_rule:{first["rule_key"]}'
    guard.approval_request(pattern_key=key, tool_call_id='a2')
    guard.post_tool_call(**identity)
    assert call(guard, OTHER, cid='b2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', pattern_key=key)
    assert call(guard, OTHER, cid='b3')['action'] == 'approve'


def test_r2_duplicate_ingress_makes_identical_completion_ambiguous(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    identity = dict(tool_name=SEND[0], args=SEND[1], session_id='s1', tool_call_id='a2')
    call(guard, SEND, cid='a'); call(guard, OTHER, cid='b'); clock.t += 31
    first = guard.gate(**identity)
    assert first['action'] == 'approve'
    assert guard.gate(**identity)['action'] == 'block'
    guard.post_tool_call(**identity)
    assert call(guard, OTHER, cid='b2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', pattern_key=f'plugin_rule:{first["rule_key"]}')
    assert call(guard, OTHER, cid='b3')['action'] == 'approve'


def test_r2_delayed_cooling_completion_does_not_retire_a_reused_identity(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    identity = dict(tool_name=SEND[0], args=SEND[1], session_id='s1', tool_call_id='attempt')
    assert guard.gate(**identity)['message'].startswith('COOLING')
    call(guard, OTHER, cid='b'); clock.t += 31
    first = guard.gate(**identity)
    assert first['action'] == 'approve'
    guard.post_tool_call(**identity)
    assert call(guard, OTHER, cid='b2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', pattern_key=f'plugin_rule:{first["rule_key"]}')
    assert call(guard, OTHER, cid='b3')['action'] == 'approve'


def test_r2_replayed_answer_cannot_retire_a_reused_non_calm_identity(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    identity = dict(pattern_key='plugin_rule:generic', tool_call_id='w1', session_key='gateway-1')
    guard.approval_request(**identity)
    guard.approval_response(choice='deny', **identity)
    guard.approval_request(**identity)
    call(guard, SEND, cid='a'); clock.t += 31
    guard.approval_response(choice='deny', **identity)
    assert call(guard, SEND, cid='b')['message'].startswith('ONE AT A TIME')
    assert 'released 1' in guard.release()
    assert call(guard, SEND, cid='c')['action'] == 'approve'


@pytest.mark.parametrize('unrelated', [
    {'tool_call_id': 'w' * 64 + 'other'},
    {'pattern_key': 'x' * 200 + 'other'},
    {'session_key': 'gateway-2'},
    {'turn_id': 'turn-2'},
    {'task_id': 'task-2'},
    {'api_request_id': 'request-2'},
    {'tool_call_id': ''},
])
def test_r2_unrelated_answer_does_not_retire_a_non_calm_prompt(rig, unrelated):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    identity = dict(pattern_key='x' * 200 + 'original', tool_call_id='w' * 64 + 'original',
                    session_key='gateway-1', turn_id='turn-1', task_id='task-1', api_request_id='request-1')
    guard.approval_request(**identity)
    call(guard, SEND, cid='a'); clock.t += 31
    guard.approval_response(choice='deny', **(identity | unrelated))
    out = call(guard, SEND, cid='b')
    assert out['action'] == 'block' and out['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', **identity)
    assert call(guard, SEND, cid='c')['action'] == 'approve'


@pytest.mark.parametrize('copied_state', [False, True])
def test_r2_updating_another_home_does_not_retire_a_live_wait(rig, copied_state):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first, second = cooled_pair(guard, clock, SEND, OTHER)
    assert first['action'] == 'approve' and second['message'].startswith('ONE AT A TIME')
    other_home = home.parent / 'separate-home'
    other_guard = CalmGuard(Ctx(), lambda: other_home, lambda: state_dir(other_home),
                            lambda *args, **fields: None, clock=clock)
    if copied_state:
        copied = state_dir(other_home) / 'calm-state.json'
        before = (state_dir(home) / 'calm-state.json').read_bytes()
        copied.write_bytes(before)
        other_guard.post_tool_call(tool_name=SEND[0], session_id='s1', tool_call_id='a2', args=SEND[1])
        assert copied.read_bytes() == before      # the foreign completion itself writes nothing
        other_guard.status()      # post_tool no longer touches a home it holds no mark in; any update purges
        assert json.loads(copied.read_text())['pending'] == {}
    else:
        assert call(other_guard, SEND) is None
    assert call(guard, OTHER, cid='b3')['message'].startswith('ONE AT A TIME')


def test_b1_existing_pending_approval_at_alert_onset_blocks_a_second_prompt(rig):
    home, clock, _, build = rig
    guard = build()
    guard.approval_request(pattern_key='plugin_rule:axiom-ii:write_file', tool_call_id='w1',
                           session_key='gateway-1')   # before alert
    make_desk(home, [('money', 'x', '', clock.t)])
    call(guard, SEND, cid='a'); clock.t += 31
    out = call(guard, SEND, cid='a2')
    assert out['action'] == 'block' and out['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='once', pattern_key='plugin_rule:axiom-ii:write_file', tool_call_id='w1',
                            session_key='gateway-1')
    clock.t += 1
    assert call(guard, SEND, cid='a3')['action'] == 'approve'


def test_b1_owner_release_command_clears_a_stuck_slot(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    cooled_pair(guard, clock, SEND, OTHER)
    assert 'released 1' in guard.release()
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


# ----------------------------------------------------------------------------- blocker 2: alerts not missed
def test_b2_new_alert_seen_right_after_a_no_alert_answer(rig):
    home, clock, _, build = rig
    feed = AlertFeed(lambda: home)
    make_desk(home, [('card_done', 'ok', '', clock.t - 5)])
    assert feed.active(clock.t, 600) is None
    make_desk(home, [('money', 'charge', '', clock.t)])
    assert feed.active(clock.t + 1, 600) == ('front desk: money', 1)


def test_b2_expired_alert_is_not_kept_alive_by_a_cache(rig):
    home, clock, _, build = rig
    feed = AlertFeed(lambda: home)
    make_desk(home, [('money', 'charge', '', clock.t - 599.5)])
    assert feed.active(clock.t, 600) is not None
    assert feed.active(clock.t + 1, 600) is None


def test_b2_newer_routine_events_do_not_hide_an_alert(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'charge', '', clock.t - 300)]
              + [('other', 'weekly digest', '', clock.t - 10)] * 250
              + [('card_done', 'done', '', clock.t - 5)] * 250)
    assert AlertFeed(lambda: home).active(clock.t, 600) == ('front desk: money', 300)


def test_b2_alarm_words_found_under_many_newer_quiet_events(rig):
    home, clock, _, build = rig
    make_desk(home, [('other', 'Account compromised', '', clock.t - 300)]
              + [('other', 'weekly digest', '', clock.t - 10)] * 250)
    assert AlertFeed(lambda: home).active(clock.t, 600) == ('front desk: alarm words', 300)


def test_b2_future_timestamps_are_not_active(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t + 3600)])
    append_jsonl(state_dir(home) / 'alerts.jsonl', {'ts_epoch': clock.t + 3600, 'kind': 'security'})
    assert AlertFeed(lambda: home).active(clock.t, 600) is None


def test_b2_unreadable_desk_is_not_no_alert(rig):
    home, clock, logs, build = rig
    db = home / 'plugin-data' / 'front-desk' / 'desk.db'
    db.parent.mkdir(parents=True)
    db.write_bytes(b'not a database' * 100)
    out = call(build(), SEND)
    assert out['action'] == 'block' and out['message'].startswith('COOLING')
    assert 'alert feed unreadable' in out['message']
    assert any(f.get('rule') == 'CALM_FEED_ERROR' for _, f in logs)


def test_b2_newest_drop_found_in_a_large_alerts_file(rig):
    home, clock, _, build = rig
    path = state_dir(home) / 'alerts.jsonl'
    old = json.dumps({'ts_epoch': clock.t - 86_400, 'kind': 'security', 'pad': 'x' * 200}) + '\n'
    path.write_text(old * 6000)                                     # ~1.3 MB, over the read cap
    append_jsonl(path, {'ts_epoch': clock.t - 20, 'kind': 'security'})
    assert AlertFeed(lambda: home).active(clock.t, 600) == ('alert: security', 20)


def test_r2_tail_preserves_a_complete_alert_at_the_budget_boundary(rig):
    home, clock, _, _ = rig
    path = state_dir(home) / 'alerts.jsonl'
    active = (json.dumps({'ts_epoch': clock.t - 20, 'kind': 'drill'}) + '\n').encode()
    path.write_bytes(b'old\n' + active + b' ' * (CONFIG_CAP * 16 - len(active)))
    assert AlertFeed(lambda: home).active(clock.t, 600) == ('alert: drill', 20)


@pytest.mark.parametrize('mode', ['log', 'enforce'])
@pytest.mark.parametrize('invalid', ['', '{"ts_epoch":' + '9' * 400 + '}\n'])
def test_r2_tail_without_an_active_hit_is_not_a_complete_alert_feed(rig, mode, invalid):
    home, clock, logs, build = rig
    path = state_dir(home) / 'alerts.jsonl'
    active = json.dumps({'ts_epoch': clock.t - 20, 'kind': 'security'}) + '\n'
    stale = json.dumps({'ts_epoch': clock.t - 86_400, 'kind': 'security', 'pad': 'x' * 200}) + '\n'
    path.write_text(active + stale * (CONFIG_CAP * 16 // len(stale) + 1) + invalid, encoding='utf-8')
    out = call(build(mode), SEND)
    if mode == 'enforce':
        assert out is not None and out['action'] == 'block' and out['message'].startswith('COOLING')
    else:
        assert out is None
        assert any(f.get('verdict') == 'WOULD_COOL' for _, f in logs)
    assert any(f.get('rule') == 'CALM_FEED_ERROR' for _, f in logs)
    assert any(f.get('alert') == 'alert feed unreadable' for _, f in logs)


# ----------------------------------------------------------------------------- blocker 3: bounded waits
def run_bounded(fn, seconds=5.0):
    box = {}
    worker = threading.Thread(target=lambda: box.setdefault('out', fn()), daemon=True)
    started = time.monotonic()
    worker.start()
    worker.join(seconds)
    return (not worker.is_alive()), box.get('out'), time.monotonic() - started


def test_b3_log_mode_abstains_when_the_state_lock_is_held(rig):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build('log')
    fd = os.open(state_dir(home) / '.calm.lock', os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        done, out, took = run_bounded(lambda: call(guard, SEND))
        assert done and out is None and took < 3
        assert any(f.get('rule') == 'CALM_BUSY' for _, f in logs)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_b3_enforce_mode_fails_closed_when_the_state_lock_is_held(rig):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build('enforce')
    fd = os.open(state_dir(home) / '.calm.lock', os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        done, out, took = run_bounded(lambda: call(guard, SEND))
        assert done and out['action'] == 'block' and 'fail closed' in out['message'] and took < 3
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_b3_audit_append_does_not_wait_forever_on_a_held_lock(tmp_path):
    path = tmp_path / 'refusals.jsonl'
    path.write_text('')
    holder = open(path, 'a')
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        done, _, took = run_bounded(lambda: append_jsonl(path, {'rule': 'X'}))
        assert done and took < 3
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        holder.close()
    assert json.loads(path.read_text())['rule'] == 'X'


def test_b3_fifo_config_is_refused_without_waiting(tmp_path):
    fifo = tmp_path / 'calm.json'
    os.mkfifo(fifo)
    def read():
        try:
            read_capped(fifo)
        except ConfigError as exc:
            return str(exc)
    done, out, took = run_bounded(read)
    assert done and 'not a regular file' in (out or '') and took < 3


# ----------------------------------------------------------------------------- blocker 4: fixed labels
@pytest.mark.parametrize('kind', ['acct_jane_doe', 'ssn_last_four', 'client_jdoe_card', 'pin_was_ok'])
def test_b4_valid_shaped_private_kinds_never_reach_prompt_or_record(rig, kind):
    home, clock, logs, build = rig
    append_jsonl(state_dir(home) / 'alerts.jsonl', {'ts_epoch': clock.t - 10, 'kind': kind})
    out = call(build(), SEND)
    assert out['message'].startswith('COOLING')
    refusals = (home / 'axiom' / 'refusals.jsonl').read_text()
    assert kind not in out['message'] and kind not in refusals
    assert '(alert: security,' in out['message']


def test_b4_known_kinds_map_to_fixed_labels(rig):
    home, clock, _, build = rig
    append_jsonl(state_dir(home) / 'alerts.jsonl', {'ts_epoch': clock.t - 10, 'kind': 'drill'})
    assert AlertFeed(lambda: home).active(clock.t, 600) == ('alert: drill', 10)


# ----------------------------------------------------------------------------- should-fix
@pytest.mark.parametrize('text,want', [
    ('approvals: {mode: off}\n', True),
    ('approvals:\n  mode: off-ish\n', False),
    ('approvals:\n  mode: offline\n', False),
    ('approvals:\n  mode: "off"   # no prompts\n', True),
    ('approvals:\n  mode: manual\n', False),
])
def test_sf_approvals_mode_reads_simple_scalars(tmp_path, text, want):
    (tmp_path / 'config.yaml').write_text(text, encoding='utf-8')
    assert acg.approvals_bypassed(tmp_path) is want


@pytest.mark.parametrize('body', ['{"rate_max": 0}', '{"rate_max": 2.5}', '{"rate_window": NaN}',
                                  '{"rate_pause": Infinity}', '{"alert_window": 0}', '{"slot_ttl": -1}'])
def test_sf_limits_reject_zero_fractional_and_nonfinite(tmp_path, body):
    (tmp_path / 'calm.json').write_text(body)
    with pytest.raises(ConfigError):
        load_limits(tmp_path)


def test_sf_log_mode_models_the_retry_in_shadow_state(rig):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build('log')
    assert call(guard, SEND, cid='a') is None
    clock.t += 31
    assert call(guard, SEND, cid='a2') is None
    assert call(guard, OTHER, cid='b') is None
    clock.t += 31
    assert call(guard, OTHER, cid='b2') is None
    verdicts = [f['verdict'] for n, f in logs if n == 'refusals.jsonl']
    assert verdicts == ['WOULD_COOL', 'WOULD_ALERT_APPROVAL', 'WOULD_COOL', 'WOULD_HOLD']
    state = json.loads((home / 'axiom' / 'calm-state.json').read_text())
    assert state['held'] == {} and state['pending'] == {}           # real state untouched in log mode
    assert not getattr(acg, '_LIVE', {})


# ----------------------------------------------------------------------------- nit
def test_nit_waits_match_the_release_boundary():
    data = {'approvals': [100.0, 110.0, 120.0], 'held': {}, 'pending': {}}
    assert decide(data, cls='send', fp='f', now=150.0, alert=None, limits=DEFAULTS, store=False)['wait'] == 30
    assert decide(data, cls='send', fp='f', now=150.5, alert=None, limits=DEFAULTS, store=False)['wait'] == 30
    data = {'approvals': [], 'held': {'f': 100.0}, 'pending': {}}
    found = decide(data, cls='send', fp='f', now=110.0, alert=('alert: security', 1), limits=DEFAULTS, store=False)
    assert found['kind'] == 'COOL' and found['wait'] == 20
    assert 'held for 20 seconds' in message(found, 'send', ('alert: security', 1))
