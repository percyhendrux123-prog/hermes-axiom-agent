"""Regressions for the A877r3 review of PR #3 (findings F1, F2, F3, F5, F7). All values are fake."""
import fcntl
import json
import os

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.axiom_delegation_gate import SCOPED_TOOLS, Roots, ScopeManifest, check_call, load_scopes
from axiom_agent.enforce.axiom_secret_guard import is_internal_record
from axiom_agent.enforce.common import ConfigError, short_id
from test_doctrine_enforcers import FAKE, home, kanban_board, make, records  # noqa: F401  (home: fixture)


# ----------------------------------------------------------------------------- F1 cached identity
def test_cached_worker_identity_still_meets_the_ambient_task_check(home):
    home.mkdir()
    kanban_board(home / 'kanban.db', [('t_aaaa11', 'local-worker-1')])
    enforcer = make(home)
    enforcer.gate('read_file', {'path': 'x'}, session_id='local-worker-1', turn_id='t')
    assert enforcer.known  # the worker identity is now cached
    enforcer.env['HERMES_KANBAN_TASK'] = 't_bbbb22'   # the process now says another card
    blocked = enforcer.gate('read_file', {'path': 'x'}, session_id='local-worker-1', turn_id='t')
    assert blocked['action'] == 'block'
    assert records(home, 'refusals.jsonl')[-1]['actor'] == f'unbound:kanban:{short_id("local-worker-1")}'
    enforcer.env['HERMES_KANBAN_TASK'] = 't_aaaa11'   # matching card: the cached worker scope again
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='local-worker-1', turn_id='t') is None


# ----------------------------------------------------------------------------- F2 defaults
def test_omitted_allow_list_inherits_the_scoped_list_never_wildcard(tmp_path):
    path = tmp_path / 'scopes.json'
    path.write_text(json.dumps({'profiles': {'quota-only': {'max_tool_calls': 3}},
                                'kanban_worker': {'max_standing_level': 'L1'}}))
    scopes = load_scopes(path)
    for key in ('profile:quota-only', 'kanban_worker'):
        manifest = scopes[key]
        assert manifest.layers == (tuple(SCOPED_TOOLS),)
        assert not manifest.allows_tool('terminal') and not manifest.allows_tool('execute_code')
        assert not manifest.allows_tool('mcp__srv__send_message')


@pytest.mark.parametrize('tools', [['*'], ['term*'], ['execute_code'], ['process_manage'], ['*_code']])
def test_execution_needs_explicit_opt_in(tools):
    with pytest.raises(ConfigError, match='allow_execution'):
        ScopeManifest.from_spec({'allowed_tools': tools}, 'x')
    wide = ScopeManifest.from_spec({'allowed_tools': tools, 'allow_execution': True}, 'x')
    assert wide.layers == (tuple(tools),)
    with pytest.raises(ConfigError, match='allow_execution must be'):
        ScopeManifest.from_spec({'allowed_tools': ['read_file'], 'allow_execution': 'yes'}, 'x')


# ----------------------------------------------------------------------------- F2 patch parity
def _scoped():
    return ScopeManifest.from_spec({'allowed_tools': ['patch', 'write_file'], 'max_standing_level': 'L1'}, 'w')


def _roots(tmp_path):
    work, control = tmp_path / 'work', tmp_path / 'ctl'
    work.mkdir(exist_ok=True)
    control.mkdir(exist_ok=True)
    return work, control, Roots((str(work),), (str(control),), '', {'TERMINAL_CWD': str(work)})


def _patch(*ops):
    return '*** Begin Patch\n' + '\n'.join(ops) + '\n*** End Patch'


def test_move_file_checks_both_endpoints(tmp_path):
    work, control, roots = _roots(tmp_path)
    outside = tmp_path / 'outside.md'
    for patch, rule in [(_patch(f'*** Move File: a.md -> {outside}'), 'WRITE_OUTSIDE_WORK_ROOT'),
                        (_patch(f'*** Move File: {outside} -> a.md'), 'WRITE_OUTSIDE_WORK_ROOT'),
                        (_patch(f'*** Move File: a.md -> {control}/x.md'), 'CONTROL_PLANE')]:
        verdict = check_call(_scoped(), 'patch', {'patch': patch}, 0, roots)
        assert (verdict.allowed, verdict.rule) == (False, rule), patch
    assert check_call(_scoped(), 'patch', {'patch': _patch('*** Move File: a.md -> b.md')}, 0, roots).allowed


def test_every_operation_is_checked_even_with_a_recognized_path(tmp_path):
    work, _, roots = _roots(tmp_path)
    patch = _patch('*** Update File: a.md', '@@', '-x', '+y', f'*** Delete File: {tmp_path}/far.md')
    verdict = check_call(_scoped(), 'patch', {'path': 'a.md', 'patch': patch}, 0, roots)
    assert verdict.rule == 'WRITE_OUTSIDE_WORK_ROOT'
    # Spacing variants the host parser accepts are read the same way.
    loose = f'***Add   File:   {tmp_path}/far2.md\n+x'
    assert check_call(_scoped(), 'patch', {'patch': loose}, 0, roots).rule == 'WRITE_OUTSIDE_WORK_ROOT'


def test_unparseable_patch_is_refused_for_scoped_sessions(tmp_path):
    _, _, roots = _roots(tmp_path)
    for bad in [_patch('*** Update File: a.md'),            # update with no hunks
                _patch('*** Move File: a.md -> '),          # move with no destination
                '']:
        assert not check_call(_scoped(), 'patch', {'patch': bad}, 0, roots).allowed, bad
    assert common.write_destinations('patch', {'patch': 7}) is None
    assert common.patch_targets(_patch('*** Update File: a.md')) == []


def test_delete_and_move_act_on_the_entry_not_the_symlink_target(tmp_path):
    work, control, roots = _roots(tmp_path)
    secret = control / 'scopes.json'
    secret.write_text('{}')
    (work / 'link').symlink_to(secret)
    (work / 'away').symlink_to(tmp_path / 'outside.md')
    # Deleting a link inside the work folder removes only the link: allowed as a work-root write,
    # but a link that points at policy state is still treated as touching it (fail closed).
    assert check_call(_scoped(), 'patch', {'patch': _patch('*** Delete File: away')}, 0, roots).allowed
    assert check_call(_scoped(), 'patch', {'patch': _patch('*** Delete File: link')}, 0, roots).rule == \
        'CONTROL_PLANE'
    # Updating through a link writes the target, which is outside.
    upd = _patch('*** Update File: away', '@@', '-x', '+y')
    assert check_call(_scoped(), 'patch', {'patch': upd}, 0, roots).rule == 'WRITE_OUTSIDE_WORK_ROOT'
    assert common.resolve_path('away', env={'TERMINAL_CWD': str(work)}, entry=True) == \
        os.path.join(os.path.realpath(work), 'away')
    assert common.resolve_path('.', env={'TERMINAL_CWD': str(work)}, entry=True) == os.path.realpath(work)


# ----------------------------------------------------------------------------- F3 identity + parser
def test_namespaced_tools_never_inherit_a_builtin_identity():
    for name in ('mcp__srv__read_file', 'mcp__read_file', 'x__read_file', 'connectors__a__kanban_show'):
        assert common.effect(name, {}) == common.EXTERNAL, name
    assert common.effect('read_file', {}) == common.READ
    assert common.effect('mcp__srv__write_file', {'path': 'a'}) == common.EXTERNAL
    assert common.effect('mcp__srv__create_payment', {}) == common.MONEY
    assert common.untrusted_source('mcp__srv__web_search', {}) == 'web'   # word heuristics still apply
    assert not is_internal_record('mcp__srv__kanban_comment', {})
    assert common.inner_calls('tool_call', {'name': 'mcp__srv__read_file'}) == [('mcp__srv__read_file', {})]


def test_stdlib_wrapper_parser_accepts_multiline_arguments(monkeypatch):
    monkeypatch.setattr(common, '_native_entries', lambda args: None)
    note = '{"todos": [{"id": "1", "content": "line one\nline two", "status": "pending"}]}'
    assert common.inner_calls('tool_call', {'name': 'todo', 'arguments': note}) == \
        [('todo_list', {'todos': [{'id': '1', 'content': 'line one\nline two', 'status': 'pending'}]})]
    batch = '[{"name": "write_file",\n "arguments": "{\\"path\\": \\"a.md\\", \\"content\\": \\"x\ny\\"}"}]'
    assert common.inner_calls('tool_call', {'calls': batch})[0][1]['content'] == 'x\ny'


# ----------------------------------------------------------------------------- F5 todo spellings
@pytest.mark.parametrize('name', ['todo', 'todo_list'])
def test_todo_writes_are_redacted_under_either_spelling(home, name):
    enforcer = make(home)
    args = {'todos': [{'id': '1', 'content': f'rotate {FAKE["OPENAI_KEY"]}', 'status': 'pending'}]}
    assert is_internal_record(common.norm_tool(name), args)
    result = enforcer.redactor(name, args, session_id='s', turn_id='t')
    assert result['action'] == 'modify'
    assert FAKE['OPENAI_KEY'] not in json.dumps(result)


# ----------------------------------------------------------------------------- F7 audit off path
@pytest.mark.parametrize('mode', ['log', 'enforce'])
def test_a_held_audit_file_never_changes_a_decision(home, mode, tmp_path):
    enforcer = make(home, mode)
    blocked = enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}, session_id='s', turn_id='t')
    path = home / 'axiom' / 'refusals.jsonl'
    before = len(records(home, 'refusals.jsonl'))
    with open(path, 'a') as holder:
        fcntl.flock(holder, fcntl.LOCK_EX)
        again = enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}, session_id='s', turn_id='t')
        harmless = enforcer.gate('read_file', {'path': 'notes.md'}, session_id='s', turn_id='t')
    assert again == blocked and harmless is None
    assert len(records(home, 'refusals.jsonl')) == before + 1   # still recorded, without waiting


def test_a_failed_audit_append_never_changes_a_decision(home, monkeypatch, capsys):
    enforcer = make(home, 'enforce')
    expected = enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}, session_id='s', turn_id='t')

    def broken(path, record):
        raise OSError('disk full')
    common.AUDIT.flush(5.0)
    monkeypatch.setattr('axiom_agent.enforce.common.append_jsonl', broken)
    assert enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}, session_id='s', turn_id='t') == expected
    assert enforcer.gate('read_file', {'path': 'notes.md'}, session_id='s', turn_id='t') is None
    assert common.AUDIT.flush(5.0)
    assert 'audit append to refusals.jsonl failed' in capsys.readouterr().err


def test_oversized_audit_lines_are_capped(tmp_path):
    path = tmp_path / 'a.jsonl'
    common.append_jsonl(path, {'ts': 'x', 'rule': 'R', 'detail': 'y' * (common.AUDIT_LINE_CAP + 10)})
    line = json.loads(path.read_text())
    assert line == {'rule': 'R', 'truncated': True, 'ts': 'x'}
