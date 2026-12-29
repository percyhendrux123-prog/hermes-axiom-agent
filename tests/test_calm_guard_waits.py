"""Calm guard: no premature retirement of a waiting approval under lock contention.

The "may retire on completion" mark is kept in-process and changes without the shared lock, so a busy
lock can never let a completion retire an unanswered wait. Fake data only, under tmp_path.
"""
import fcntl
import os

import pytest
import yaml

from axiom_agent.enforce import axiom_calm_guard as acg
from axiom_agent.enforce.axiom_calm_guard import CalmGuard
from axiom_agent.enforce.common import append_jsonl, state_dir

from test_calm_guard_review import OTHER, SEND, Clock, Ctx, call, make_desk


@pytest.fixture
def rig(tmp_path):
    home = tmp_path / 'hermes'
    home.mkdir()
    clock = Clock()
    logs = []

    def record(name, **fields):
        logs.append((name, fields))
        append_jsonl(state_dir(home) / name, fields)

    def build(mode='enforce', deadline=0.2):
        guard = CalmGuard(Ctx(mode), lambda: home, lambda: state_dir(home), record, clock=clock)
        guard.state.deadline = deadline
        return guard

    yield home, clock, logs, build
    for path in list(acg._LIVE):
        acg._drop_live(path)
    acg._RESERVED.clear()
    acg._INGRESS.clear()


class HeldStateLock:
    """Hold the real calm state flock from a separate open file description (as another process would)."""

    def __init__(self, home):
        self.path = state_dir(home) / '.calm.lock'

    def __enter__(self):
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


IDENTITY = dict(tool_name=SEND[0], args=SEND[1], session_id='s1', tool_call_id='a2', task_id='task-1',
                turn_id='turn-1', api_request_id='req-1')


def reserve_one(guard, clock, mode='enforce'):
    """Cool SEND and OTHER, then let SEND's retry take the single calm wait. Returns its directive."""
    call(guard, SEND, cid='a', session='s1')
    call(guard, OTHER, cid='b', session='s2')
    clock.t += 31
    return guard.gate(**IDENTITY)


def rules(logs, name='refusals.jsonl'):
    return [f.get('rule') for n, f in logs if n == name]


# ----------------------------------------------------------------------------- B1 under contention
def test_h_b1_contention_presentation_and_duplicate_then_completion_keeps_the_wait(rig):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first = reserve_one(guard, clock)
    assert first['action'] == 'approve'
    key = f'plugin_rule:{first["rule_key"]}'
    with HeldStateLock(home):
        guard.approval_request(pattern_key=key, tool_call_id='a2', session_key='s1')   # prompt is on screen
        dup = guard.gate(**IDENTITY)                                                   # same identity again
    assert 'CALM_OBSERVER_ERROR' in rules(logs) and 'CALM_BUSY' in rules(logs)
    assert dup['action'] == 'block' and 'busy' in dup['message']
    guard.post_tool_call(**IDENTITY)              # the repeated invocation's completion
    out = call(guard, OTHER, cid='b2', session='s2')
    assert out['action'] == 'block' and out['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', pattern_key=key)           # the exact answer still settles it
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


@pytest.mark.parametrize('contended', ['presentation', 'duplicate'])
def test_h_b1_either_lost_update_alone_still_blocks_retirement(rig, contended):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first = reserve_one(guard, clock)
    key = f'plugin_rule:{first["rule_key"]}'
    with HeldStateLock(home):
        if contended == 'presentation':
            guard.approval_request(pattern_key=key, tool_call_id='a2', session_key='s1')
        else:
            assert guard.gate(**IDENTITY)['action'] == 'block'
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    assert 'released 1' in guard.release()        # owner release still clears it


def test_h_b1_duplicate_that_failed_before_the_lock_still_counts(rig):
    """A repeat that errors on a malformed calm.json (before any locked work) is still a repeat."""
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    reserve_one(guard, clock)
    limits = state_dir(home) / 'calm.json'
    limits.write_text('{not json')
    assert guard.gate(**IDENTITY)['action'] == 'block'
    limits.unlink()
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')


def test_h_b1_control_no_prompt_completion_still_retires_its_own_wait(rig):
    """Approvals off / auto-approve: no prompt ever shows, so the call's own completion is the only finish."""
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    assert reserve_one(guard, clock)['action'] == 'approve'
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


def test_h_b1_completion_under_contention_fails_closed_then_release(rig):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    reserve_one(guard, clock)
    with HeldStateLock(home):
        guard.post_tool_call(**IDENTITY)           # busy: nothing retired, logged
    assert 'CALM_OBSERVER_ERROR' in rules(logs)
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    guard.post_tool_call(**IDENTITY)               # mark survived the busy attempt: retries cleanly
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


def test_h_b1_mark_is_per_home(rig, tmp_path):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    reserve_one(guard, clock)
    other_home = tmp_path / 'other'
    other_home.mkdir()
    other = CalmGuard(Ctx(), lambda: other_home, lambda: state_dir(other_home), lambda *a, **f: None, clock=clock)
    assert call(other, SEND, cid='a2', session='s1') is None     # same identity, other home: no alert there
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b2', session='s2')['action'] == 'approve'


def test_h_b1_log_mode_shadow_follows_the_same_rule(rig):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build('log')
    assert reserve_one(guard, clock) is None
    with HeldStateLock(home):
        assert guard.gate(**IDENTITY) is None       # log mode never holds a call, even when busy
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b2', session='s2') is None
    verdicts = [f['verdict'] for n, f in logs if n == 'refusals.jsonl' and f.get('rule') != 'CALM_BUSY']
    assert verdicts[-1] == 'WOULD_HOLD'


# ----------------------------------------------------------------------------- note: reverse ordering
def test_h_reverse_order_non_calm_prompt_after_calm_prompt(rig):
    """Calm prompt first, then a non-calm prompt (the observer cannot veto it). Each answer retires
    only its own wait; no calm completion retires a presented calm prompt; no second calm prompt."""
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first = reserve_one(guard, clock)
    key = f'plugin_rule:{first["rule_key"]}'
    guard.approval_request(pattern_key=key, tool_call_id='a2', session_key='s1')
    other = dict(pattern_key='plugin_rule:axiom-ii:write_file', tool_call_id='w1', session_key='s1')
    assert guard.approval_request(**other) is None
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='once', **other)
    assert call(guard, OTHER, cid='b3', session='s2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', pattern_key=key)
    clock.t += 1
    assert call(guard, OTHER, cid='b4', session='s2')['action'] == 'approve'


def test_h_reverse_order_non_calm_answered_first_under_contention(rig):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first = reserve_one(guard, clock)
    key = f'plugin_rule:{first["rule_key"]}'
    guard.approval_request(pattern_key=key, tool_call_id='a2', session_key='s1')
    other = dict(pattern_key='plugin_rule:axiom-ii:write_file', tool_call_id='w1', session_key='s1')
    guard.approval_request(**other)
    with HeldStateLock(home):
        guard.approval_response(choice='once', **other)        # lost: busy
    guard.post_tool_call(**IDENTITY)
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='once', **other)
    guard.approval_response(choice='deny', pattern_key=key)
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


# ----------------------------------------------------------------------------- note: malformed YAML
MALFORMED = [
    'approvals:\n  mode: off\n  nested:\n    a: 1\n     b: 2\n',          # bad indentation in a skipped mapping
    'approvals:\n  mode: off\n  nested:\n    a: 1\n   b: 2\n',           # dedent to no known level
    'approvals:\n  mode: off\nother:\n  x: a: b\n',                    # mapping value inside a plain scalar
    'approvals:\n  mode: off\nother:\n  x: 1\n    y: 2\n',              # deeper line after a scalar
    'approvals:\n  mode: off\nother:\n  - a\n  b: 1\n',                # sequence then mapping at one indent
    'approvals:\n  mode: off\nother:\n  x: [1, 2\n',                   # unclosed flow
    'approvals:\n  mode: off\nother:\n  x: {a: 1, b: 2}}\n',           # extra close
    'approvals:\n  mode: off\nother:\n  x: *nowhere\n',                # undefined alias
    'approvals:\n  mode: off\nother:\n\t x: 1\n',                      # tab indentation
    'approvals:\n  mode: off\nother:\n  x: "open\n',                   # unclosed quote
    'approvals:\n  mode: off\nlist:\n- a\nb\n',                         # bare scalar after a compact sequence
    'approvals:\n  mode: off\n  deeper:\n    - a\n    x: 1\n',
    'approvals:\n  mode: off\nx: {settings, {calm: log}}\n',     # collection as a flow-map key (fuzz)
    'approvals:\n  mode: off\nx: {[a]: b}\n',                     # unhashable flow-map key
    'approvals:\n  mode: off\nx: [[a]: b]\n',                     # collection key in a single-pair map
]


@pytest.mark.parametrize('text', MALFORMED)
def test_h_malformed_yaml_anywhere_is_never_read_as_bypass(tmp_path, text):
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(text)
    (tmp_path / 'config.yaml').write_text(text, encoding='utf-8')
    assert acg.approvals_bypassed(tmp_path) is False


WELL_FORMED_OFF = [
    'approvals:\n  mode: off\n',
    'model:\n  default: x\n  providers:\n    - name: a\n      url: http://x:1/v1\n    - name: b\napprovals:\n  mode: off\n',
    'plugins:\n  enabled:\n  - one\n  - two\n  entries:\n    one: {settings: {calm: log}}\napprovals:\n  mode: "off"\n',
    'notes: |\n  free text: with colons\n    and depth\napprovals:\n  timeout: 300\n  mode: off  # no prompts\n',
    '# top comment\n\napprovals: {mode: off}\nx: [a, b, {c: d}]\n',
]


@pytest.mark.parametrize('text', WELL_FORMED_OFF)
def test_h_well_formed_off_still_reads_as_bypass_and_matches_pyyaml(tmp_path, text):
    mode = yaml.safe_load(text)['approvals']['mode']
    assert mode in (False, 'off')
    (tmp_path / 'config.yaml').write_text(text, encoding='utf-8')
    assert acg.approvals_bypassed(tmp_path) is True


def test_h_bypass_true_implies_pyyaml_loads_off_over_mutations(tmp_path):
    """Differential: every one-character deletion of a realistic config either abstains or agrees with PyYAML."""
    base = WELL_FORMED_OFF[1] + 'tail:\n  k: v\n  seq:\n    - {a: 1}\n'
    path = tmp_path / 'config.yaml'
    disagreements = []
    for i in range(len(base)):
        text = base[:i] + base[i + 1:]
        path.write_text(text, encoding='utf-8')
        if not acg.approvals_bypassed(tmp_path):
            continue
        try:
            approvals = (yaml.safe_load(text) or {}).get('approvals')
            ok = isinstance(approvals, dict) and approvals.get('mode') in (False, 'off')
        except Exception:               # construction errors (ValueError) count as "not off" too
            ok = False
        if not ok:
            disagreements.append(i)
    assert disagreements == []


def test_h_deep_flow_nesting_abstains_without_recursion(tmp_path):
    (tmp_path / 'config.yaml').write_text('approvals: {mode: off}\nx: ' + '[' * 5000 + ']' * 5000 + '\n')
    assert acg.approvals_bypassed(tmp_path) is False
