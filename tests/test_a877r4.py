"""Regressions for the A877r4 review of PR #3 (findings F2, F3, F5, F7). All values are fake."""
import json
import threading
import time

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.axiom_delegation_gate import (STORED_VERSION, UNBOUND, ScopeManifest, child_manifest_for_card,
                                                       load_scopes, load_worker_manifest, manifest_path)
from axiom_agent.enforce.axiom_secret_guard import UnsafeRedaction, redact_v4a
from axiom_agent.enforce.common import EXTERNAL, READ, ConfigError, effect, norm_tool, untrusted_source
from test_doctrine_enforcers import FAKE, home, kanban_board, make, records  # noqa: F401  (home: fixture)

# The exact record 9021eef (the pre-opt-in version) wrote for an ordinary owner-made card.
LEGACY_9021EEF = ('{"can_send_external": false, "label": "kanban:unassigned", "layers": [["*"]], '
                  '"max_standing_level": "L1", "max_tool_calls": 25}')


# ----------------------------------------------------------------------------- F2 stored opt-in
def test_a_legacy_binding_without_the_opt_in_is_refused(tmp_path):
    with pytest.raises(ConfigError, match='predates'):
        ScopeManifest.from_json(json.loads(LEGACY_9021EEF))
    scopes = load_scopes(tmp_path / 'absent.json')
    path = manifest_path(tmp_path, 't_abc123')
    path.parent.mkdir()
    path.write_text(LEGACY_9021EEF)
    for delegated in (False, True):
        with pytest.raises(ConfigError):
            load_worker_manifest(tmp_path, 't_abc123', scopes, delegated)


def test_a_legacy_card_binding_blocks_the_worker_through_the_runtime(home):
    home.mkdir()
    kanban_board(home / 'kanban.db', [('t_aaaa11', 'local-worker-1')])
    enforcer = make(home, env={'HERMES_KANBAN_TASK': 't_aaaa11'})
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='local-worker-1', turn_id='t') is None
    shared = home   # kanban.db lives in home, so the shared root is home/axiom
    stored = manifest_path(shared / 'axiom', 't_aaaa11')
    stored.parent.mkdir(parents=True, exist_ok=True)
    stored.write_text(LEGACY_9021EEF)
    fresh = make(home, env={'HERMES_KANBAN_TASK': 't_aaaa11'})
    for tool, args in (('terminal', {'command': 'ls'}), ('read_file', {'path': 'x'})):
        verdict = fresh.gate(tool, args, session_id='local-worker-1', turn_id='t')
        assert verdict['action'] == 'block' and 'predates the execution opt-in' in verdict['message']


def test_stored_version_and_flag_are_validated_exactly():
    good = ScopeManifest.from_spec({'allowed_tools': ['read_file']}, 'p').to_json()
    assert good['v'] == STORED_VERSION and good['allow_execution'] is False
    for bad in (dict(good, v=1), dict(good, v=True), dict(good, v=2.0), dict(good, allow_execution='yes')):
        with pytest.raises(ConfigError):
            ScopeManifest.from_json(bad)


def test_the_opt_in_is_preserved_on_new_bindings_and_only_narrows():
    runner = ScopeManifest.from_spec({'allowed_tools': ['terminal', 'read_file'], 'allow_execution': True}, 'r')
    stored = ScopeManifest.from_json(json.loads(json.dumps(runner.to_json() | {'label': 'kanban:r'})))
    assert stored.allow_execution and stored.allows_tool('terminal')
    plain = ScopeManifest.from_spec({'allowed_tools': ['read_file', 'terminal*'], 'allow_execution': False}
                                    | {'allowed_tools': ['read_file']}, 'p')
    narrowed = runner.narrow(plain, 'kanban:x')
    assert narrowed.allow_execution is False and not narrowed.allows_tool('terminal')
    # A parent without the opt-in can never give it to a child, whatever the child's spec says.
    child = plain.narrow(runner, 'kanban:y')
    assert child.allow_execution is False and not child.allows_tool('terminal')
    reloaded = ScopeManifest.from_json(child.to_json())
    assert reloaded == child and not reloaded.allows_tool('terminal')
    scopes = {'kanban_worker': runner}
    assert child_manifest_for_card(ScopeManifest.owner(), scopes, None).allow_execution is True
    assert child_manifest_for_card(plain, scopes, None).allow_execution is False
    assert UNBOUND.allow_execution is False
    # A pattern differing only in case still needs the opt-in.
    with pytest.raises(ConfigError, match='allow_execution'):
        ScopeManifest.from_spec({'allowed_tools': ['TERMINAL']}, 'p')


# ----------------------------------------------------------------------------- F3 literal identity
def test_distinct_registry_keys_never_share_scope_or_effect():
    scope = ScopeManifest.from_spec({'allowed_tools': ['read_file', 'todo_list']}, 'p')
    assert scope.allows_tool('read_file') and not scope.allows_tool('Read_File')
    assert not scope.allows_tool('READ_FILE') and not scope.allows_tool(' read_file')
    assert effect('read_file', {}) == READ and effect('Read_File', {}) == EXTERNAL
    assert norm_tool('todo') == 'todo_list' and norm_tool('Todo') == 'Todo'   # host aliases are case-exact
    assert scope.allows_tool('todo') and not scope.allows_tool('TODO')
    mixed = ScopeManifest.from_spec({'allowed_tools': ['Read_File']}, 'p')
    assert mixed.allows_tool('Read_File') and not mixed.allows_tool('read_file')


def test_word_heuristics_still_fold_case_for_taint_and_outbound():
    assert untrusted_source('Web_Search', {}) == 'web'
    assert effect('Send_Message', {}) == EXTERNAL and effect('Stripe_Refund', {}) == common.MONEY
    assert common.is_browserish('Browser_Navigate')


# ----------------------------------------------------------------------------- F5 consumer lines
@pytest.mark.parametrize('sep', ['\x0b', '\x0c', '\x1c', '\x85', '\u2028', '\u2029', '\r'])
def test_v4a_lines_are_the_consumers_lines(sep):
    # Python's splitlines() would start a new '+' line at sep; Hermes reads one context line.
    text = f'*** Begin Patch\n*** Update File: a.md\n context{sep}+key={FAKE["OPENAI_KEY"]}\n+new\n*** End Patch\n'
    with pytest.raises(UnsafeRedaction):
        redact_v4a(text)


def test_v4a_crlf_added_line_is_redacted_in_place():
    text = f'*** Begin Patch\r\n*** Add File: a.md\r\n+key={FAKE["OPENAI_KEY"]}\r\n*** End Patch\r\n'
    out, found = redact_v4a(text)
    assert found and FAKE['OPENAI_KEY'] not in out and out.count('\r\n') == 4
    assert '+key=[REDACTED:ARTICLE_IX:' in out


# ----------------------------------------------------------------------------- F7 async audit
@pytest.mark.parametrize('mode', ['log', 'enforce'])
def test_a_slow_audit_write_never_delays_or_changes_a_decision(home, monkeypatch, mode):
    enforcer = make(home, mode)
    real = common.append_jsonl
    release = threading.Event()

    def slow(path, record):
        release.wait(5)
        real(path, record)
    monkeypatch.setattr(common, 'append_jsonl', slow)
    started = time.monotonic()
    verdict = enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}, session_id='s', turn_id='t')
    follow = enforcer.gate('read_file', {'path': 'notes.md'}, session_id='s', turn_id='t')
    elapsed = time.monotonic() - started
    assert elapsed < 0.1, elapsed
    assert (verdict or {}).get('action') == ('block' if mode == 'enforce' else None) and follow is None
    release.set()
    assert records(home, 'refusals.jsonl')[-1]['verdict'] == ('BLOCK' if mode == 'enforce' else 'WOULD_BLOCK')


def test_a_saturated_writer_drops_and_counts_without_waiting(tmp_path, monkeypatch, capsys):
    writer = common.AuditWriter(maxsize=1)
    gate = threading.Event()
    calls = []

    def stuck(path, record):
        calls.append(record)
        gate.wait(5)
        raise OSError('disk gone')
    monkeypatch.setattr(common, 'append_jsonl', stuck)
    assert writer.submit(tmp_path / 'a.jsonl', {'n': 1})
    deadline = time.monotonic() + 2
    while not calls and time.monotonic() < deadline:
        time.sleep(0.002)
    assert writer.submit(tmp_path / 'a.jsonl', {'n': 2})          # fills the one slot
    started = time.monotonic()
    assert writer.submit(tmp_path / 'a.jsonl', {'n': 3}) is False  # full: dropped at once
    assert time.monotonic() - started < 0.05 and writer.dropped == 1
    assert writer.flush(0.01) is False and writer.pending() == 2
    gate.set()
    assert writer.flush(5)
    assert writer.failed == 2 and 'audit append to a.jsonl failed' in capsys.readouterr().err


def test_the_writer_restarts_in_a_forked_child(monkeypatch, tmp_path):
    writer = common.AuditWriter()
    assert writer.submit(tmp_path / 'a.jsonl', {'n': 1}) and writer.flush(2)
    monkeypatch.setattr(writer, '_pid', -1)   # as if this process were a fork of another
    assert writer.submit(tmp_path / 'a.jsonl', {'n': 2}) and writer.flush(2)
    assert [json.loads(x)['n'] for x in (tmp_path / 'a.jsonl').read_text().splitlines()] == [1, 2]
