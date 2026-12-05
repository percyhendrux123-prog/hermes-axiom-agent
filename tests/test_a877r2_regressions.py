"""A877r2 regressions (t_80f638e5): each test pins one finding. Fixtures are fake and synthetic."""
import json
import threading
import time

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.axiom_secret_guard import UnsafeRedaction, redact_v4a, scan
from axiom_agent.enforce.common import ConfigError, MALFORMED_WRAPPER, effect, inner_calls

from tests.test_doctrine_enforcers import make, records, session_store  # noqa: F401

SHA = 'a' * 8 + '0123456789abcdef0123456789abcdef'   # 40 lowercase hex, fake


# ---------------------------------------------------------------- F9 paired controls
def test_git_ids_pass_but_the_same_hex_under_a_credential_word_is_found():
    assert not scan(SHA, field='commit_sha')
    assert not scan(f'merged commit {SHA} into main')
    for text, field in ((f'auth token: {SHA}', ''), (f'api_key={SHA}', ''), (SHA, 'api_key'),
                        (f'commit {SHA} password {SHA}', '')):
        assert scan(text, field=field), (text, field)


# ---------------------------------------------------------------- F3 action effects
@pytest.mark.parametrize('tool,args,want', [
    ('todo', {}, common.READ), ('todo', {'merge': True}, common.READ),
    ('todo_list', {'todos': []}, common.WRITE),
    ('cronjob_manage', {'action': 'list'}, common.READ),
    ('cronjob', {'action': ' Pause '}, common.WRITE),
    ('cronjob', {'action': 'remove'}, common.WRITE),
    ('cronjob_manage', {'action': 'create'}, common.EXTERNAL),
    ('cronjob_manage', {}, common.EXTERNAL),
    ('cronjob_manage', {'action': 7}, common.EXTERNAL),
    ('mystery_tool', {}, common.EXTERNAL),
])
def test_actions_decide_the_effect(tool, args, want):
    assert effect(tool, args) == want


def test_malformed_wrapper_is_one_refusable_entry():
    assert inner_calls('tool_call', {'calls': 'not a list'}) == [(MALFORMED_WRAPPER, {})]
    assert inner_calls('tool_call', {'calls': [{'name': 'read_file', 'arguments': {'path': 'x'}}]}) == \
        [('read_file', {'path': 'x'})]


# ---------------------------------------------------------------- F5 V4A safety
PATCH = '*** Begin Patch\n*** Update File: notes.md\n@@\n {ctx}\n-{old}\n+{new}\n*** End Patch\n'
KEY = 'sk_' + 'test_' + 'FakeFake' * 3


def test_v4a_rewrites_added_lines_only():
    text = PATCH.format(ctx='hello', old='bye', new=f'key {KEY}')
    out, found = redact_v4a(text)
    assert found and KEY not in out and ' hello\n-bye\n' in out


@pytest.mark.parametrize('where', ['ctx', 'old'])
def test_v4a_secret_in_context_or_removed_line_is_unsafe(where):
    parts = {'ctx': 'hello', 'old': 'bye', 'new': 'fine'}
    parts[where] = f'key {KEY}'
    with pytest.raises(UnsafeRedaction):
        redact_v4a(PATCH.format(**parts))


def test_v4a_clean_patch_is_untouched():
    text = PATCH.format(ctx='a', old='b', new='c')
    assert redact_v4a(text) == (text, [])


# ---------------------------------------------------------------- F7 callback budget
def test_callback_budget_caps_lock_waits(tmp_path):
    state = tmp_path / 'axiom'
    state.mkdir()
    hold, release = threading.Event(), threading.Event()

    def holder():
        with common.locked(state, 'counts-log'):
            hold.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    hold.wait(5)
    try:
        start = time.monotonic()
        with common.callback_budget(0.2):
            with pytest.raises(ConfigError, match='lock busy'):
                with common.locked(state, 'counts-log', wait=5):
                    pass
        assert time.monotonic() - start < 1.5
    finally:
        release.set()
        thread.join()


def test_nested_budget_keeps_the_earliest_deadline():
    with common.callback_budget(0.1):
        outer = common._BUDGET.deadline
        with common.callback_budget(10):
            assert common._BUDGET.deadline == outer
    assert getattr(common._BUDGET, 'deadline', None) is None


# ---------------------------------------------------------------- F7 quotas
def test_owner_and_unbound_calls_leave_no_quota_row(tmp_path):
    home = tmp_path / 'home'
    enforcer = make(home)
    enforcer.gate('read_file', {'path': 'x'}, session_id='percy-chat', turn_id='t')
    enforcer.gate('read_file', {'path': 'x'}, session_id='nobody-known', turn_id='t')
    counts = home / 'axiom' / 'counts-enforce.json'
    assert not counts.exists() or json.loads(counts.read_text()) == {}


def test_quota_rows_prune_only_after_expiry(tmp_path, monkeypatch):
    from axiom_agent.enforce import runtime
    home = tmp_path / 'home'
    enforcer = make(home)
    shared = home / 'axiom'
    shared.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(runtime, 'MAX_COUNTS', 2)
    now = time.time()
    (shared / 'counts-log.json').write_text(json.dumps({'old': [3, now - runtime.SCOPE_TTL - 10],
                                                        'live': [1, now]}))
    assert enforcer._charge(shared, 'new', 'log', 1) == 0
    data = json.loads((shared / 'counts-log.json').read_text())
    assert 'old' not in data and data['live'][0] == 1 and data['new'][0] == 1
    (shared / 'counts-log.json').write_text(json.dumps({'a': [1, now], 'b': [1, now]}))
    with pytest.raises(ConfigError, match='full'):
        enforcer._charge(shared, 'c', 'log', 1)
    assert enforcer._charge(shared, 'a', 'log', 2) == 1     # an existing scope keeps its count
    for bad in ('[]', '{"a": [true, 1]}', 'not json'):
        (shared / 'counts-log.json').write_text(bad)
        with pytest.raises(ConfigError, match='malformed'):
            enforcer._charge(shared, 'a', 'log', 1)
