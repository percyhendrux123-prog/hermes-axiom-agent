"""Calm guard: commit before cleanup, and malformed YAML never counts as approvals off.

A wait's liveness lock, its lock file and its "may retire on completion" mark are released only after
the state write succeeds. When the writer fails, the saved row keeps its live owner and the same
completion, answer or release can retry. Fake data only, under tmp_path.
"""
import json
import random

import pytest
import yaml

from axiom_agent.enforce import axiom_calm_guard as acg
from axiom_agent.enforce.axiom_calm_guard import CalmGuard
from axiom_agent.enforce.common import state_dir

from test_calm_guard_waits import IDENTITY, reserve_one, rig, rules  # noqa: F401  (rig is a fixture)
from test_calm_guard_review import OTHER, SEND, Ctx, call, make_desk


class WriterFails:
    """Make the next ``n`` calm state writes raise, as a full disk or a failed rename would."""

    def __init__(self, monkeypatch, n=1):
        self.left = n
        real = acg.write_json_atomic

        def flaky(path, data):
            if self.left > 0:
                self.left -= 1
                raise OSError(28, 'No space left on device')
            return real(path, data)
        monkeypatch.setattr(acg, 'write_json_atomic', flaky)


def saved(home):
    return json.loads((state_dir(home) / 'calm-state.json').read_text())


def token_of(directive):
    return directive['rule_key'].rsplit(':', 1)[-1]


def live(home, token):
    path = acg._live_path(state_dir(home), token)
    return path in acg._LIVE, path.exists()


# ----------------------------------------------------------------------------- 1. commit before cleanup
def test_i_completion_write_failure_keeps_row_lock_and_mark_then_retries(rig, monkeypatch):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first = reserve_one(guard, clock)
    token = token_of(first)
    assert first['action'] == 'approve' and live(home, token) == (True, True)
    WriterFails(monkeypatch)
    guard.post_tool_call(**IDENTITY)                        # the write itself fails
    assert 'CALM_OBSERVER_ERROR' in rules(logs)
    assert token in saved(home)['pending']                  # the old row is still on disk ...
    assert live(home, token) == (True, True)                # ... with its live owner (lock + file)
    assert acg._retirable(state_dir(home), *acg._RESERVED[acg._live_path(state_dir(home), token)])
    guard.status()                                          # an ordinary update must NOT purge it
    assert token in saved(home)['pending']
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    guard.post_tool_call(**IDENTITY)                        # the mark stayed retryable
    assert token not in saved(home)['pending']
    assert live(home, token) == (False, False)              # released after the successful write
    assert acg._live_path(state_dir(home), token) not in acg._RESERVED
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


def test_i_answer_write_failure_keeps_the_wait_then_the_answer_retries(rig, monkeypatch):
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    first = reserve_one(guard, clock)
    token, key = token_of(first), f'plugin_rule:{first["rule_key"]}'
    guard.approval_request(pattern_key=key, tool_call_id='a2', session_key='s1')
    WriterFails(monkeypatch)
    guard.approval_response(choice='deny', pattern_key=key)
    assert 'CALM_OBSERVER_ERROR' in rules(logs)
    assert live(home, token) == (True, True) and token in saved(home)['pending']
    guard.status()
    assert call(guard, OTHER, cid='b2', session='s2')['message'].startswith('ONE AT A TIME')
    guard.approval_response(choice='deny', pattern_key=key)
    assert live(home, token) == (False, False) and saved(home)['pending'] == {}
    assert call(guard, OTHER, cid='b3', session='s2')['action'] == 'approve'


def test_i_release_write_failure_releases_nothing(rig, monkeypatch):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    token = token_of(reserve_one(guard, clock))
    WriterFails(monkeypatch)
    assert 'release failed' in guard.release()
    assert live(home, token) == (True, True) and token in saved(home)['pending']
    assert 'released 1' in guard.release()
    assert live(home, token) == (False, False)


def test_i_purge_of_a_dead_owner_unlinks_only_after_the_write(rig, monkeypatch):
    home, clock, _, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    token = token_of(reserve_one(guard, clock))
    path = acg._live_path(state_dir(home), token)
    acg._drop_live(path)                                    # the owner "exits": lock freed, file stays
    assert path.exists()
    WriterFails(monkeypatch)
    assert 'unreadable' in guard.status()
    assert path.exists() and token in saved(home)['pending']
    guard.status()
    assert not path.exists() and saved(home)['pending'] == {}


def test_i_gate_write_failure_leaves_no_orphan_after_next_update(rig, monkeypatch):
    """A new wait's lock is taken before its write; if that write fails, the next good update closes it."""
    home, clock, logs, build = rig
    make_desk(home, [('money', 'x', '', clock.t)])
    guard = build()
    call(guard, SEND, cid='a', session='s1')
    clock.t += 31
    WriterFails(monkeypatch)
    out = guard.gate(**IDENTITY)
    assert out['action'] == 'block' and 'CALM_ERROR' in rules(logs)
    assert saved(home)['pending'] == {}
    guard.status()
    assert [p for p in acg._LIVE if p.parent == state_dir(home) / acg.LIVE_DIR] == []


# ----------------------------------------------------------------------------- 2. malformed YAML
def pyyaml_mode_off(text):
    """What Hermes would conclude: True only if PyYAML loads and approval.context reads 'off'."""
    try:
        approvals = (yaml.safe_load(text) or {}).get('approvals')
    except Exception:                     # YAMLError, ValueError from construction, ...
        return False
    if not isinstance(approvals, dict):
        return False
    mode = approvals.get('mode', 'manual')
    if isinstance(mode, bool):
        return mode is False
    return isinstance(mode, str) and mode.strip().lower() == 'off'


REJECTED_BY_PYYAML = [
    ('quoted path, unsupported escape', 'approvals:\n  mode: off\npaths:\n  work: "C:\\qtools\\x"\n'),
    ('invalid calendar date', 'approvals:\n  mode: off\nrenewal: 2026-02-30\n'),
    ('invalid date as a key', 'approvals:\n  mode: off\nlog:\n  2026-13-01: x\n'),
    ('invalid date in flow', 'approvals: {mode: off}\nx: [a, 2026-02-30]\n'),
    ('invalid time', 'approvals:\n  mode: off\nt: 2026-01-01 25:00:00\n'),
    ('out-of-range tz', 'approvals:\n  mode: off\nt: 2026-01-01T10:00:00+25\n'),
    ('empty hex int', 'approvals:\n  mode: off\nn: 0x_\n'),
    ('empty binary int', 'approvals:\n  mode: off\nn: 0b_\n'),
    ('value tag', 'approvals:\n  mode: off\nn: =\n'),
    ('\\U past U+10FFFF', 'approvals:\n  mode: off\np: "\\U00110000"\n'),
    ('control char plain', 'approvals:\n  mode: off\nn: a\x01b\n'),
    ('control char quoted', 'approvals:\n  mode: off\nn: "a\x7fb"\n'),
]


@pytest.mark.parametrize('label,text', REJECTED_BY_PYYAML, ids=[c[0] for c in REJECTED_BY_PYYAML])
def test_i_files_pyyaml_cannot_load_never_read_as_bypass(tmp_path, label, text):
    with pytest.raises((yaml.YAMLError, ValueError)):
        yaml.safe_load(text)
    (tmp_path / 'config.yaml').write_text(text, encoding='utf-8')
    assert acg.approvals_bypassed(tmp_path) is False


MODE_FORMS = ['off', 'Off', 'OFF', 'no', 'NO', 'false', 'False', 'oFF', 'nO', 'fAlse', '"off"', "'OFF'", '" off "',
              '"no"', "'false'", '"\\x6fff"', 'on', 'manual', 'smart', '0', '~', 'null', '2026-01-01', "'it''s'",
              'off2', '"off\\t"']


@pytest.mark.parametrize('form', MODE_FORMS)
def test_i_effective_mode_matches_hermes_reading(tmp_path, form):
    """bypass=True only for the exact cases Hermes reads as off; never for 'no'/'false' as strings."""
    for text in (f'approvals:\n  mode: {form}\n', f'approvals: {{mode: {form}}}\n'):
        (tmp_path / 'config.yaml').write_text(text, encoding='utf-8')
        got = acg.approvals_bypassed(tmp_path)
        assert not (got and not pyyaml_mode_off(text)), text
        if form in ('off', 'Off', 'OFF', 'no', 'NO', 'false', 'False', 'oFF', '"off"', "'OFF'", '" off "'):
            assert got is True, text                     # plain validated off forms still recognized


SCALARS = ['x', 'off', '"q"', "'s'", '1', '0x1F', '0x_', '0b_', '2026-12-06', '2026-02-30', '2026-1-5',
           '2026-01-01 10:00:00', '2026-01-01T10:00:00+25', '1_0', '.inf', '1:70', '=', '"C:\\q"', '"a\\tb"',
           '"\\u00e9"', '"\\x4"', '"\\U0001F600"', 'a b', 'http://x:1/v1', 'yes', '~', '-1', '+0o7', '012', '09']


def test_i_scalar_substitution_differential(tmp_path):
    """Differential: realistic configs with scalars swapped in. Whenever the helper says bypass,
    PyYAML must load the file and Hermes must read approvals.mode as off."""
    rng = random.Random(922)
    template = ('model:\n  default: {a}\n  providers:\n    - name: {b}\n      url: {c}\n'
                'approvals:\n  timeout: {d}\n  mode: {m}\nlist: [{e}, {f}]\nmap: {{k: {g}}}\n{h}: v\n')
    path = tmp_path / 'config.yaml'
    bad, saw_true = [], 0
    for _ in range(6000):
        fill = {k: rng.choice(SCALARS) for k in 'abcdefgh'}
        fill['m'] = rng.choice(MODE_FORMS)
        text = template.format(**fill)
        path.write_text(text, encoding='utf-8')
        got = acg.approvals_bypassed(tmp_path)
        saw_true += got
        if got and not pyyaml_mode_off(text):
            bad.append(text)
    assert bad == []
    assert saw_true >= 10                                    # the differential is not vacuous
    agree = 0
    for scalar in SCALARS:                                   # one slot at a time, every mode form
        for form in MODE_FORMS:
            text = f'approvals:\n  mode: {form}\nother:\n  k: {scalar}\n  l: [{scalar}]\n'
            path.write_text(text, encoding='utf-8')
            got = acg.approvals_bypassed(tmp_path)
            assert not (got and not pyyaml_mode_off(text)), text
            agree += got
    assert agree >= 150


def test_i_malformed_config_never_counts_an_assumed_approval(tmp_path):
    """r4: a malformed config used to count a send as a bypass approval, then feed SLOW DOWN."""
    home = tmp_path / 'hermes'
    home.mkdir()
    guard = CalmGuard(Ctx(), lambda: home, lambda: state_dir(home), lambda *a, **f: None,
                      bypassed_fn=lambda: acg.approvals_bypassed(home))
    for text, counted in ((REJECTED_BY_PYYAML[0][1], 0), (REJECTED_BY_PYYAML[1][1], 0),
                          ('approvals:\n  mode: "no"\n', 0), ('approvals:\n  mode: off\n', 1)):
        (home / 'config.yaml').write_text(text, encoding='utf-8')
        (state_dir(home) / 'calm-state.json').unlink(missing_ok=True)
        assert call(guard, SEND, cid=f'c{counted}{len(text)}') is None
        assert len(saved(home)['approvals']) == counted, text
