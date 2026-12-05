"""Articles I, II and IX enforcers: secret leaks, Luhn traps, privilege escalation, taint downgrade.

Every secret below is fake and assembled at runtime so the source never holds a token-shaped
literal. Card numbers are the networks' published synthetic test PANs. No client data.
"""
import hashlib
import json
import os
from pathlib import Path

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.axiom_delegation_gate import (DEFAULTS, Roots, ScopeManifest, check_call, check_delegation,
                                                       child_manifest_for_card, load_scopes,
                                                       load_worker_manifest, manifest_path, UNBOUND)
from axiom_agent.enforce.axiom_secret_guard import (ScanLimit, entropy, is_internal_record, load_protected,
                                                    redact_args, redact_text, scan, scan_args)
from axiom_agent.enforce.axiom_taint_guard import CAUTION, TaintBook, hold_message, judge
from axiom_agent.enforce.common import ConfigError
from axiom_agent.enforce.runtime import Enforcer

# ----------------------------------------------------------------------------- fake secrets
FAKE = {
    'OPENAI_KEY': 'sk-' + 'proj-' + 'Fa' * 12 + 'keTestOnly',
    'ANTHROPIC_KEY': 'sk-' + 'ant-' + 'api03-' + 'NotReal' * 4,
    'STRIPE_KEY': 'sk_' + 'test_' + 'FakeFake' * 3,
    'GITHUB_TOKEN': 'gh' + 'p_' + 'Z' * 36,
    'AWS_ACCESS_KEY': 'AKIA' + 'IOSFODNN7' + 'EXAMPLE',
    'SLACK_TOKEN': 'xo' + 'xb-' + '0000-fake-token',
    'GOOGLE_API_KEY': 'AI' + 'za' + 'F' * 35,
}
ENTROPIC = 'q7Wm2Zr9Kx4Lp8Vn3Bt6Yc1Hd5Js0Gf'          # 32 mixed chars, fake
BEARER = 'Authorization: Bear' + 'er ' + 'tkn.' + ENTROPIC
PEM = '-----BEGIN ' + 'RSA PRIVATE KEY-----\nMIIfake\n-----END ' + 'RSA PRIVATE KEY-----'
TEST_PANS = ['4111111111111111', '5555555555554444', '378282246310005', '4111 1111 1111 1111',
             '6011-1111-1111-1117', '2223003122003222']


def rules(text, protected=()):
    return [f.rule for f in scan(text, protected)]


@pytest.mark.parametrize('rule,value', sorted(FAKE.items()))
def test_each_key_shape_is_found(rule, value):
    assert rules(f'config value {value} end') == [rule]


def test_bearer_private_key_and_generic_high_entropy_near_a_keyword():
    assert rules(BEARER) == ['BEARER_TOKEN']
    assert rules('Authorization: Bearer $TOKEN') == []
    assert rules(PEM) == ['PRIVATE_KEY']
    assert rules('-----BEGIN ' + 'PRIVATE KEY-----\ntruncated') == ['PRIVATE_KEY']
    assert rules(f'api_key = "{ENTROPIC}"') == ['GENERIC_SECRET']
    assert rules(f'secret: {ENTROPIC}') == ['GENERIC_SECRET']
    assert rules('token = ' + 'a' * 30) == []                 # low entropy
    assert rules('password: ' + '1234567890' * 3) == []        # digits only
    assert rules('token: SOME_CONSTANT_NAME_THAT_IS_LONG') == []
    assert rules(ENTROPIC) == []                               # not near a keyword
    assert entropy('') == 0.0


@pytest.mark.parametrize('pan', TEST_PANS)
def test_luhn_valid_test_pans_are_found(pan):
    assert rules(f'card {pan} exp 12/30') == ['PAN']


@pytest.mark.parametrize('trap', [
    '4111111111111112',        # one digit off: fails Luhn
    '1234567812345670',        # Luhn-valid but no card issuer starts with 1
    '1796473252000',           # 13-digit millisecond timestamp
    '0000000000000000',        # all one digit
    '4444444444444444',        # all one digit
    '41111111111',             # too short
    '41111111111111111111',    # 20 digits: too long
    '2026-12-05',              # a date
    'order 9781234567897',     # ISBN-13 starts with 9
])
def test_luhn_traps_are_not_card_numbers(trap):
    assert 'PAN' not in rules(trap)


def test_ssn_routing_and_account_patterns():
    assert rules('ssn 123-45-6789') == ['SSN']
    assert rules('SSN: 123456789') == ['SSN']
    for bad in ('000-12-3456', '666-12-3456', '900-12-3456', '123-00-6789', '123-45-0000', '1123-45-6789'):
        assert rules(bad) == []
    assert rules('routing number 021000021') == ['ROUTING_NUMBER']   # valid ABA checksum (public bank id)
    assert rules('routing 123456789') == []                          # checksum fails
    assert rules('ABA# 000000000') == []
    assert rules('account number: 12345678') == ['ACCOUNT_NUMBER']
    assert rules('account 12345678') == []


def test_overlaps_keep_the_earliest_longest_finding_and_redaction_format():
    text = f'token: {FAKE["ANTHROPIC_KEY"]} and card 4111111111111111'
    found = scan(text)
    assert [f.rule for f in found] == ['ANTHROPIC_KEY', 'PAN']
    redacted = redact_text(text, found)
    assert redacted == 'token: [REDACTED:ARTICLE_IX:ANTHROPIC_KEY] and card [REDACTED:ARTICLE_IX:PAN]'
    assert found[1].digest == hashlib.sha256(b'4111111111111111').hexdigest()


def test_protected_patterns_file(tmp_path):
    path = tmp_path / 'protected_patterns.txt'
    assert load_protected(path) == ()
    path.write_text('# owner patterns\n\nCLIENT-\\d{4}\n(?:)\n', encoding='utf-8')
    protected = load_protected(path)
    assert [rule for rule, _ in protected] == ['PROTECTED_1', 'PROTECTED_2']
    assert rules('ref CLIENT-1234 here', protected) == ['PROTECTED_1']   # empty matches are ignored
    path.write_text('ok\n([unclosed\n', encoding='utf-8')
    with pytest.raises(ConfigError, match='not a valid regex'):
        load_protected(path)
    path.write_text('x\n' * 201, encoding='utf-8')
    with pytest.raises(ConfigError, match='too many'):
        load_protected(path)
    path.write_bytes(b'\xff\xfe')
    with pytest.raises(ConfigError, match='UTF-8'):
        load_protected(path)
    path.write_text('a' * (common.CONFIG_CAP + 1), encoding='utf-8')
    with pytest.raises(ConfigError, match='exceeds'):
        load_protected(path)
    path.unlink()
    path.symlink_to(tmp_path / 'elsewhere')
    with pytest.raises(ConfigError, match='unreadable'):
        load_protected(path)
    path.unlink()
    path.mkdir()
    with pytest.raises(ConfigError):
        load_protected(path)


def test_argument_walk_redaction_and_limits(monkeypatch):
    args = {'to': 'x', 'body': [f'key {FAKE["OPENAI_KEY"]}', ('card 4111111111111111', 7)], 'n': 3, 'ok': None}
    assert [f.rule for f in scan_args(args)] == ['OPENAI_KEY', 'PAN']
    redacted, found = redact_args(args)
    assert len(found) == 2 and redacted['n'] == 3 and redacted['ok'] is None
    assert redacted['body'][0] == 'key [REDACTED:ARTICLE_IX:OPENAI_KEY]'
    assert redacted['body'][1] == ('card [REDACTED:ARTICLE_IX:PAN]', 7)
    assert redact_args('clean') == ('clean', [])
    deep = 'x'
    for _ in range(40):
        deep = [deep]
    with pytest.raises(ScanLimit):
        scan_args(deep)
    with pytest.raises(ScanLimit):
        redact_args(deep)
    from axiom_agent.enforce import axiom_secret_guard as guard
    monkeypatch.setattr(guard, 'SCAN_CAP', 10)
    with pytest.raises(ScanLimit):
        scan_args({'a': 'x' * 11})
    with pytest.raises(ScanLimit):
        redact_args('x' * 11)


def test_internal_record_targets():
    assert is_internal_record('kanban_comment', {})
    assert is_internal_record('memory', {})
    assert is_internal_record('write_file', {'path': '/Desk/notes/HANDOFF.md'})
    assert is_internal_record('patch', {'path': 'run.log'})
    assert not is_internal_record('write_file', {'path': 'app/.env'})
    assert not is_internal_record('write_file', {'path': None})
    assert not is_internal_record('send_message', {})


# ----------------------------------------------------------------------------- tool classes
def test_tool_classification():
    norm = common.norm_tool
    # Exact identity (A877r3 F3): no prefix is stripped; legacy aliases map to the host's names.
    assert norm('mcp__browser_exec') == 'mcp__browser_exec'
    assert norm('connectors__gmail__send_email') == 'connectors__gmail__send_email'
    assert norm('todo') == 'todo_list' and norm(' TODO ') == ' TODO ' and norm('Todo') == 'Todo' and norm('cronjob') == 'cronjob_manage' and norm('process') == 'process_manage'
    assert norm(None) == ''
    assert common.is_outbound('send_message')
    assert common.is_outbound(norm('mcp__pkfit_coachapp__reply_to_checkin'))
    assert common.is_outbound('gmail__send_email')
    assert not common.is_outbound('gmail__read_email')
    assert not common.is_outbound('list_messages')
    assert not common.is_outbound('get_posts')
    assert not common.is_outbound('read_file')
    for command, expected in [('git status', True), ('git push origin', False), ('git', False),
                              ('ls -la', True), ('/bin/cat x', True), ('find . -name x', True),
                              ('find . -delete', False), ('cat a > b', False), ('rm -rf x', False),
                              ('', False), ('ls; rm x', False)]:
        assert common.is_read_only_command(command) is expected, command
    assert common.untrusted_source('web_extract', {}) == 'web'
    assert common.untrusted_source('browser_exec', {}) == 'browser'
    assert common.untrusted_source('gmail__read_email', {}) == 'email_or_message'
    assert common.untrusted_source('webhook_ingest', {}) == 'webhook'
    assert common.untrusted_source('send_webhook', {}) is None
    assert common.untrusted_source('axiom_registry__get_recent_signals', {}) == 'social'
    assert common.untrusted_source('terminal', {'command': 'curl https://example.com'}) == 'terminal_fetch'
    assert common.untrusted_source('terminal', {'command': 'ls'}) is None
    assert common.untrusted_source('execute_code', {'code': 'urllib.request.urlopen(u)'}) == 'code_fetch'
    assert common.untrusted_source('execute_code', {'code': 1}) is None
    assert common.untrusted_source('read_file', {}) is None
    assert common.untrusted_source('send_message', {}) is None
    assert common.tool_level('stripe_create_refund', {}) == 3
    assert common.tool_level('send_message', {}) == 2
    assert common.tool_level('write_file', {}) == 1
    assert common.tool_level('read_file', {}) == 0
    assert common.tool_level('terminal', {'command': 'git log'}) == 0
    assert common.is_consequential('some_unknown_tool', {})
    assert common.is_consequential('send_message', {})
    assert not common.is_consequential('search_files', {})
    assert common.is_consequential('browser_exec', {})          # a browser can click and submit
    assert common.is_consequential('kanban_create', {})
    assert common.is_network_egress('terminal', {'command': 'curl -d x https://h'})
    assert common.is_network_egress('web_search', {})
    assert not common.is_network_egress('terminal', {'command': 'ls'})
    assert common.command_text('read_file', {}) == ''
    bad = (common.MALFORMED_WRAPPER, {})
    # The host parser rejects a whole batch when one entry is bad; so does the gate.
    assert common.inner_calls('tool_call', {'calls': [{'name': 'mcp__x__send_message', 'arguments': {'a': 1}},
                                                      {'name': 'y', 'arguments': 'bad'}, 'junk']}) == [bad]
    assert common.inner_calls('tool_call', {'calls': [{'name': 'mcp__x__send_message', 'arguments': {'a': 1}},
                                                      {'name': 'y', 'arguments': '{"b": 2}'}]}) == [
        ('mcp__x__send_message', {'a': 1}), ('y', {'b': 2})]
    # Shapes the host accepts: legacy single call, calls as a JSON string or one object, empty arguments.
    assert common.inner_calls('tool_call', {'name': 'send_message', 'arguments': {'t': 1}}) == [
        ('send_message', {'t': 1})]
    assert common.inner_calls('tool_call', {'calls': '[{"name": "send_message"}]'}) == [('send_message', {})]
    assert common.inner_calls('tool_call', {'calls': {'name': 'a', 'arguments': ''}}) == [('a', {})]
    for broken in ({'calls': 'bad'}, {'calls': []}, {}, {'calls': [{'name': 'tool_call'}]},
                   {'calls': [{'name': 'a', 'arguments': '[1]'}]}, {'calls': [{'name': 'a', 'arguments': 'x{'}]},
                   {'calls': 7}, {'calls': [{'arguments': {}}]}):
        assert common.inner_calls('tool_call', broken) == [bad], broken
    assert common.is_external(common.MALFORMED_WRAPPER, {})                # unknown: judged EXTERNAL
    assert common.inner_calls('read_file', {}) == []


class Ctx:
    def __init__(self, **settings):
        self.settings = settings

    def get_config(self, key, default=None):
        return self.settings.get(key, default)


class Broken:
    def get_config(self, key, default=None):
        raise RuntimeError('settings unavailable')


def test_mode_resolution_fails_closed():
    assert common.resolve_mode(Ctx()) == 'log'
    assert common.resolve_mode(Ctx(enforcement='off')) == 'off'
    assert common.resolve_mode(Ctx(enforcement='sometimes')) == 'enforce'
    assert common.resolve_mode(Broken()) == 'enforce'
    assert common.mode_is_valid(Ctx()) and not common.mode_is_valid(Broken())
    assert common.short_id('') == '' and len(common.short_id('abc')) == 12


def test_state_dir_refuses_a_symlink(tmp_path):
    (tmp_path / 'real').mkdir()
    (tmp_path / 'axiom').symlink_to(tmp_path / 'real')
    with pytest.raises(OSError):
        common.state_dir(tmp_path)


# ----------------------------------------------------------------------------- Article I
def test_manifest_validation_and_narrowing():
    for spec, message in [([], 'object'), ({'nope': 1}, 'object'), ({'allowed_tools': []}, 'allowed_tools'),
                          ({'allowed_tools': ['']}, 'allowed_tools'), ({'max_standing_level': 'L9'}, 'L0-L3'),
                          ({'can_send_external': 'yes'}, 'true or false'), ({'max_tool_calls': -1}, 'non-negative'),
                          ({'max_tool_calls': True}, 'non-negative')]:
        with pytest.raises(ConfigError, match=message):
            ScopeManifest.from_spec(spec, 'x')
    parent = ScopeManifest.from_spec({'allowed_tools': ['read_*', 'kanban_*'], 'max_standing_level': 'L1',
                                      'can_send_external': False, 'max_tool_calls': 10}, 'parent')
    greedy = ScopeManifest.from_spec({'allowed_tools': ['*'], 'max_standing_level': 'L3', 'allow_execution': True,
                                      'can_send_external': True, 'max_tool_calls': 999}, 'greedy')
    child = parent.narrow(greedy, 'child')
    assert child.max_standing_level == 1 and not child.can_send_external and child.max_tool_calls == 10
    assert child.allows_tool('read_file') and not child.allows_tool('terminal')
    # A namespaced tool never inherits a built-in pattern through its last segment (A877r3 F3).
    assert not child.allows_tool('x__read_thing') and not child.allows_tool('mcp__srv__read_file')
    assert ScopeManifest.from_json(child.to_json()) == child
    for bad in [{}, {'layers': 1}, dict(child.to_json(), label='owner'), dict(child.to_json(), layers=[[]]),
                dict(child.to_json(), max_tool_calls=-2), dict(child.to_json(), can_send_external='no')]:
        with pytest.raises(ConfigError):
            ScopeManifest.from_json(bad)


def test_scopes_file(tmp_path):
    path = tmp_path / 'scopes.json'
    scopes = load_scopes(path)
    assert scopes['subagent'].max_tool_calls == 25 and not scopes['subagent'].can_send_external
    path.write_text(json.dumps({'kanban_worker': DEFAULTS['kanban_worker'],
                                'profiles': {'writer': {'allowed_tools': ['write_file'], 'max_tool_calls': 5}}}))
    assert load_scopes(path)['profile:writer'].max_tool_calls == 5
    for text, message in [('{', 'JSON'), ('[]', 'object'), ('{"extra": {}}', 'object'),
                          ('{"profiles": []}', 'profiles')]:
        path.write_text(text)
        with pytest.raises(ConfigError, match=message):
            load_scopes(path)


def test_check_call_every_axis():
    owner = ScopeManifest.owner()
    assert check_call(owner, 'send_message', {}, 10 ** 6).allowed
    scope = ScopeManifest.from_spec({'allowed_tools': ['read_file', 'send_message', 'write_file', 'stripe_*'],
                                     'max_standing_level': 'L2', 'can_send_external': False,
                                     'max_tool_calls': 3}, 'leaf')
    assert check_call(scope, 'read_file', {}, 0).allowed
    assert check_call(scope, 'read_file', {}, 3).rule == 'MAX_TOOL_CALLS'
    assert check_call(scope, 'terminal', {}, 0).rule == 'TOOL_NOT_IN_SCOPE'
    assert check_call(scope, 'send_message', {}, 0).rule == 'EXTERNAL_SEND_NOT_ALLOWED'
    assert check_call(scope, 'stripe_charge', {}, 0).rule == 'EXTERNAL_SEND_NOT_ALLOWED'   # money leaves too
    sender = ScopeManifest.from_spec({'allowed_tools': ['stripe_*', 'write_file'], 'max_standing_level': 'L2',
                                      'can_send_external': True}, 'sender')
    assert check_call(sender, 'stripe_charge', {}, 0).rule == 'STANDING_LEVEL_EXCEEDED'
    assert check_call(scope, 'write_file', {'path': '~/.hermes/axiom/scopes.json'}, 0).rule == 'CONTROL_PLANE'
    assert check_call(scope, 'write_file', {'path': 'notes.md'}, 0).rule == 'WRITE_OUTSIDE_WORK_ROOT'
    work = Roots(work=(os.path.realpath(os.getcwd()),), env={})
    assert check_call(scope, 'write_file', {'path': 'notes.md'}, 0, work).allowed
    assert check_call(scope, 'write_file', {'path': '../escape.md'}, 0, work).rule == 'WRITE_OUTSIDE_WORK_ROOT'


def test_delegation_requests_cannot_exceed_the_parent():
    owner = ScopeManifest.owner()
    assert check_delegation(owner, 'delegate_task', {'toolsets': ['anything']}).allowed
    narrow = ScopeManifest.from_spec({'allowed_tools': ['web', 'file', 'delegate_task']}, 'narrow')
    assert check_delegation(narrow, 'delegate_task', {'toolsets': ['web']}).allowed
    verdict = check_delegation(narrow, 'delegate_task', {'tasks': [{'toolsets': ['terminal', 'web']}, 'junk']})
    assert verdict.rule == 'CHILD_BROADER_THAN_PARENT' and 'terminal' in verdict.reason
    assert check_delegation(narrow, 'delegate_task', {'toolsets': 'terminal'}).rule == 'MALFORMED_DELEGATION'
    assert check_delegation(narrow, 'kanban_create', {'assignee': 'x'}).allowed


def test_worker_manifests(tmp_path):
    scopes = load_scopes(tmp_path / 'none.json')
    assert manifest_path(tmp_path, '../etc') is None
    with pytest.raises(ConfigError):
        load_worker_manifest(tmp_path, 'not-a-task', scopes, False)
    assert load_worker_manifest(tmp_path, 't_abc123', scopes, False) == scopes['kanban_worker']
    assert load_worker_manifest(tmp_path, 't_abc123', scopes, True) is UNBOUND   # worker-made card, no binding
    path = manifest_path(tmp_path, 't_abc123')
    path.parent.mkdir()
    path.write_text('{nope')
    with pytest.raises(ConfigError):
        load_worker_manifest(tmp_path, 't_abc123', scopes, False)
    scoped = ScopeManifest.from_spec({'allowed_tools': ['read_file']}, 'p')
    card = child_manifest_for_card(scoped, scopes, 'writer')
    path.write_text(json.dumps(card.to_json()))
    assert load_worker_manifest(tmp_path, 't_abc123', scopes, True) == card
    assert card.label == 'kanban:default' and not card.allows_tool('terminal')
    assert child_manifest_for_card(ScopeManifest.owner(), scopes, None).label == 'kanban:default'
    assert child_manifest_for_card(ScopeManifest.owner(), scopes, 'Bad Name!').label == 'kanban:default'
    scopes['profile:writer'] = ScopeManifest.from_spec({'can_send_external': True, 'max_standing_level': 'L2'}, 'w')
    assert child_manifest_for_card(ScopeManifest.owner(), scopes, 'writer').can_send_external
    assert child_manifest_for_card(ScopeManifest.owner(), scopes, 'writer').label == 'kanban:writer'
    assert not child_manifest_for_card(scoped, scopes, 'writer').can_send_external


# ----------------------------------------------------------------------------- Article II
def test_taint_marks_holds_and_cannot_be_downgraded():
    book = TaintBook()
    assert judge(book, 'write_file', {}, 's', 't1') == ('pass', None)
    assert judge(book, 'web_extract', {}, 's', 't1') == ('mark', 'web')
    # Trusted reads later in the turn do not lower the taint.
    assert judge(book, 'read_file', {}, 's', 't1') == ('pass', None)
    assert judge(book, 'kanban_show', {}, 's', 't1') == ('pass', None)
    assert judge(book, 'write_file', {}, 's', 't1') == ('hold', ['web'])
    assert judge(book, 'send_message', {}, 's', 't1') == ('hold', ['web'])
    # A fetch that also writes, in an already tainted turn, is held.
    assert judge(book, 'terminal', {'command': 'curl https://x > f'}, 's', 't1')[0] == 'hold'
    assert book.sources('s', 't1') == ['web', 'terminal_fetch']
    # Another session or a new turn starts clean.
    assert judge(book, 'write_file', {}, 'other', 't1') == ('pass', None)
    assert judge(book, 'write_file', {}, 's', 't2') == ('pass', None)
    book.clear('s', 't1')
    assert book.sources('s', 't1') is None
    # Without a turn id the taint sticks to the whole session, across turns.
    judge(book, 'gmail__read_email', {}, 's', '')
    assert judge(book, 'write_file', {}, 's', 't9') == ('hold', ['email_or_message'])
    book.clear('s', 't9')
    assert book.sources('s', 't9') == ['email_or_message']
    book.clear('s')
    assert book.sources('s', 't9') is None
    # A full book never evicts live taint: it saturates and holds everything until restart.
    small = TaintBook(cap=2)
    for index in range(20):
        small.mark('s', f't{index}', 'web', f'tool{index}')
    assert small.saturated and small.sources('s', 't0') == ['saturated', 'web']
    assert small.sources('clean', 'x') == ['saturated']
    small.clear('s')
    assert small.sources('clean', 'x') == ['saturated']
    assert CAUTION in hold_message('write_file', ['web'])


# ----------------------------------------------------------------------------- runtime
@pytest.fixture
def home(tmp_path):
    return tmp_path / 'home'


OWNERS = ('s', 'sess-1', 'owner-s', 'owner', 'o', 'percy-chat', 'owner0', 'owner1', 'owner2', 'owner3')


def session_store(home, owners=OWNERS, children=(), kanban=()):
    """Hermes's state.db sessions table: owners are top-level, children have a parent."""
    import sqlite3
    home.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(home / 'state.db')
    conn.execute('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, source TEXT, parent_session_id TEXT)')
    rows = [(sid, 'cli', None) for sid in owners] + [(sid, 'cli', 'parent') for sid in children] + \
        [(sid, 'kanban', None) for sid in kanban]
    conn.executemany('INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)', rows)
    conn.commit()
    conn.close()


def bound(home, sid):
    from axiom_agent.enforce.common import sha256
    return json.loads((home / 'axiom' / 'sessions' / f'{sha256(sid)[:32]}.json').read_text())


def make(home, mode='enforce', env=None, ctx=None):
    home.mkdir(exist_ok=True)
    session_store(home)
    return Enforcer(ctx or Ctx(enforcement=mode), lambda: home, env={} if env is None else env)


def records(home, name):
    from axiom_agent.enforce.common import AUDIT
    assert AUDIT.flush(5.0)
    path = home / 'axiom' / name
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def all_state_text(home):
    return ''.join(p.read_text() for p in (home / 'axiom').rglob('*') if p.is_file())


def test_off_mode_does_nothing(home):
    enforcer = make(home, 'off')
    assert enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}) is None
    assert enforcer.redactor('kanban_comment', {'body': FAKE['OPENAI_KEY']}) is None
    assert enforcer.subagent_start('p', 'c') is None
    assert enforcer.post_tool_call('kanban_create', {}, '{"task_id": "t_abc123"}') is None
    assert enforcer.worker_spawned('t_abc123') is None
    assert not (home / 'axiom').exists()


def test_outbound_secret_is_blocked_and_only_its_hash_is_logged(home):
    enforcer = make(home)
    secret = FAKE['GITHUB_TOKEN']
    result = enforcer.gate('mcp__pkfit_coachapp__send_message', {'text': f'here {secret} and card 4111111111111111'},
                           session_id='sess-1', turn_id='t1', tool_call_id='c1')
    assert result['action'] == 'block' and 'STOP' in result['message'] and 'Article IX' in result['message']
    (event,) = records(home, 'refusals.jsonl')
    assert event['verdict'] == 'BLOCK' and event['rule'] == 'GITHUB_TOKEN,PAN' and event['signal'] == 'STOP'
    assert hashlib.sha256(secret.encode()).hexdigest() in event['snippet_sha256']
    assert secret not in all_state_text(home) and '4111111111111111' not in all_state_text(home)
    assert 'sess-1' not in all_state_text(home)
    assert os.stat(home / 'axiom' / 'refusals.jsonl').st_mode & 0o777 == 0o600
    # Network egress from a shell is outbound too; a plain local command is not scanned.
    assert enforcer.gate('terminal', {'command': f'curl -H "Authorization: Bearer {ENTROPIC}" https://x'},
                         session_id='sess-1', turn_id='t2')['action'] == 'block'
    assert enforcer.gate('terminal', {'command': f'echo {secret} | wc -c'}, session_id='sess-1',
                         turn_id='t3') is None


def test_log_mode_records_would_block_and_changes_nothing(home):
    enforcer = make(home, 'log')
    assert enforcer.gate('send_message', {'text': FAKE['STRIPE_KEY']}, session_id='s', turn_id='t') is None
    assert records(home, 'refusals.jsonl')[0]['verdict'] == 'WOULD_BLOCK'
    assert enforcer.redactor('kanban_comment', {'body': FAKE['STRIPE_KEY']}, session_id='s') is None
    assert records(home, 'ledger.jsonl')[-1]['verdict'] == 'WOULD_REDACT'
    enforcer.gate('web_extract', {'urls': ['https://example.com']}, session_id='s', turn_id='t')
    assert enforcer.gate('write_file', {'path': 'a.py', 'content': 'x'}, session_id='s', turn_id='t') is None
    assert records(home, 'refusals.jsonl')[-1]['verdict'] == 'WOULD_HOLD'
    assert FAKE['STRIPE_KEY'] not in all_state_text(home)


def test_tool_search_bridge_inner_calls_are_judged(home):
    enforcer = make(home)
    result = enforcer.gate('tool_call', {'calls': [{'name': 'connectors__gmail__send_email',
                                                    'arguments': {'body': FAKE['AWS_ACCESS_KEY']}}]},
                           session_id='s', turn_id='t')
    assert result['action'] == 'block'


def test_internal_writes_are_redacted_inline(home):
    enforcer = make(home)
    secret = FAKE['ANTHROPIC_KEY']
    result = enforcer.redactor('kanban_complete', {'summary': f'used {secret}', 'metadata': {'n': 1}},
                               session_id='s')
    assert result == {'action': 'modify', 'args': {'summary': 'used [REDACTED:ARTICLE_IX:ANTHROPIC_KEY]'}}
    event = records(home, 'ledger.jsonl')[-1]
    assert event['verdict'] == 'REDACT' and event['signal'] == 'CAUTION' and secret not in json.dumps(event)
    patch = enforcer.redactor('patch', {'path': 'HANDOFF.md', 'old_string': secret, 'new_string': f'k={secret}'})
    assert patch == {'action': 'modify', 'args': {'new_string': 'k=[REDACTED:ARTICLE_IX:ANTHROPIC_KEY]'}}
    assert enforcer.redactor('write_file', {'path': 'app/.env', 'content': secret}) is None
    assert enforcer.redactor('kanban_comment', {'body': 'clean'}) is None
    assert enforcer.redactor('read_file', {'path': 'x.md'}) is None
    # The gate does not block internal writes; it leaves them to the redactor.
    assert enforcer.gate('kanban_comment', {'body': secret}, session_id='s', turn_id='t') is None


def test_taint_hold_goes_through_the_hermes_approval_gate(home):
    enforcer = make(home)
    assert enforcer.gate('mcp__browser_exec', {'code': 'goto()'}, session_id='s', turn_id='t1') is None
    taint = records(home, 'ledger.jsonl')[-1]
    assert taint['verdict'] == 'TAINT' and taint['tainted_by_untrusted_input'] is True
    first = enforcer.gate('send_message', {'text': 'hi'}, session_id='s', turn_id='t1', tool_call_id='c1')
    second = enforcer.gate('write_file', {'path': 'a', 'content': 'b'}, session_id='s', turn_id='t1')
    assert first['action'] == 'approve' and CAUTION in first['message']
    assert first['message'].startswith('HELD_FOR_OWNER_APPROVAL')
    assert first['rule_key'] == 'axiom-article-ii:send_message:c1'
    assert second['rule_key'].startswith('axiom-article-ii:write_file:') and second['rule_key'] != first['rule_key']
    held = records(home, 'refusals.jsonl')[-1]
    assert held['verdict'] == 'HOLD' and held['status'] == 'HELD_FOR_OWNER_APPROVAL' and held['sources'] == ['browser']
    assert enforcer.gate('read_file', {'path': 'a'}, session_id='s', turn_id='t1') is None
    enforcer.session_end(session_id='s', turn_id='t1')
    enforcer.session_end(session_id='s')
    assert enforcer.gate('send_message', {'text': 'hi'}, session_id='s', turn_id='t2') is None


def test_block_beats_hold(home):
    enforcer = make(home)
    enforcer.gate('web_search', {'query': 'x'}, session_id='s', turn_id='t')
    result = enforcer.gate('send_message', {'text': FAKE['OPENAI_KEY']}, session_id='s', turn_id='t')
    assert result['action'] == 'block'


def test_subagent_scope_and_privilege_escalation(home):
    enforcer = make(home)
    enforcer.subagent_start(parent_session_id='owner-s', child_session_id='child-1', child_role='leaf')
    bind = records(home, 'ledger.jsonl')[-1]
    assert bind['verdict'] == 'SCOPE_BIND' and bind['label'] == 'subagent:leaf' and 'manifest' not in bind
    stored = bound(home, 'child-1')['manifest']
    assert stored['can_send_external'] is False
    assert bind['manifest_sha256'] == hashlib.sha256(json.dumps(stored, sort_keys=True).encode()).hexdigest()
    # A second start for the same child never replaces its binding.
    enforcer.subagent_start(parent_session_id='owner-s', child_session_id='child-1', child_role='orchestrator')
    assert records(home, 'ledger.jsonl')[-1]['verdict'] == 'SCOPE_BIND_EXISTS'
    assert bound(home, 'child-1')['manifest'] == stored
    blocked = enforcer.gate('send_message', {'text': 'hello'}, session_id='child-1', turn_id='t')
    assert blocked['action'] == 'block' and 'Article I' in blocked['message']
    assert enforcer.gate('send_message', {'text': 'hello'}, session_id='owner-s', turn_id='t') is None
    standing = json.loads((home / 'axiom' / 'standing.json').read_text())
    (actor,) = standing['actors']
    assert actor.startswith('worker:subagent:') and standing['actors'][actor]['failures'] == 1
    assert standing['actors'][actor]['last_failure_rule'] == 'TOOL_NOT_IN_SCOPE'   # default has no send tool
    for _ in range(24):
        assert enforcer.gate('read_file', {'path': 'a'}, session_id='child-1', turn_id='t') is None
    capped = enforcer.gate('read_file', {'path': 'a'}, session_id='child-1', turn_id='t')
    assert capped['action'] == 'block' and '25 tool calls' in capped['message']
    assert json.loads((home / 'axiom' / 'standing.json').read_text())['actors'][actor]['failures'] == 2


def test_grandchild_is_never_broader_than_its_parent(home):
    # The owner configures a generous subagent default; a narrow kanban worker still bounds its children.
    (home / 'axiom').mkdir(parents=True)
    (home / 'axiom' / 'scopes.json').write_text(json.dumps({
        'subagent': {'allowed_tools': ['*'], 'max_standing_level': 'L3', 'can_send_external': True,
                     'max_tool_calls': 500, 'allow_execution': True},
        'kanban_worker': {'allowed_tools': ['read_file', 'delegate_task', 'web', 'send_message'],
                          'max_standing_level': 'L1', 'can_send_external': False, 'max_tool_calls': 50}}))
    enforcer = make(home, env={'HERMES_KANBAN_TASK': 't_feed01'})
    kanban_board(home / 'kanban.db', [('t_feed01', 'worker')])
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='worker', turn_id='t') is None
    asks_more = enforcer.gate('delegate_task', {'goal': 'g', 'toolsets': ['terminal']}, session_id='worker',
                              turn_id='t')
    assert asks_more['action'] == 'block' and 'CHILD_BROADER_THAN_PARENT' in json.dumps(
        records(home, 'refusals.jsonl')[-1])
    assert enforcer.gate('delegate_task', {'goal': 'g', 'toolsets': ['web']}, session_id='worker', turn_id='t') is None
    enforcer.subagent_start(parent_session_id='worker', child_session_id='grandchild')
    manifest = bound(home, 'grandchild')['manifest']
    assert manifest['can_send_external'] is False and manifest['max_standing_level'] == 'L1'
    assert manifest['max_tool_calls'] == 50
    for tool in ('send_message', 'terminal', 'write_file'):
        assert enforcer.gate(tool, {'command': 'ls'}, session_id='grandchild', turn_id='t')['action'] == 'block'
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='grandchild', turn_id='t') is None


def test_kanban_card_manifest_round_trip(home):
    owner = make(home)
    owner.post_tool_call('kanban_create', {'assignee': 'writer'}, json.dumps({'ok': True, 'task_id': 't_c0ffee'}),
                         session_id='owner')
    stored = json.loads((home / 'axiom' / 'manifests' / 't_c0ffee.json').read_text())
    assert stored['label'] == 'kanban:default' and stored['can_send_external'] is False
    kanban_board(home / 'kanban.db', [('t_c0ffee', 'w')])
    worker = make(home, env={'HERMES_KANBAN_TASK': 't_c0ffee'})
    assert worker.gate('send_message', {'text': 'x'}, session_id='w', turn_id='t')['action'] == 'block'
    worker.worker_spawned(task_id='t_c0ffee', assignee='writer')
    assert records(home, 'ledger.jsonl')[-1]['manifest_source'] == 'card'
    worker.worker_spawned(task_id='t_000000')
    assert records(home, 'ledger.jsonl')[-1]['manifest_source'] == 'none'
    worker.worker_spawned(task_id='../x', assignee='Bad Name!')
    spawned = records(home, 'ledger.jsonl')[-1]
    assert spawned['actor'] == 'worker:kanban:-' and 'assignee' not in spawned   # no user-chosen metadata
    # Ignored results.
    assert owner.post_tool_call('read_file', {}, '{}') is None
    assert owner.post_tool_call('kanban_create', {}, json.dumps({'ok': False, 'error': 'x'})) is None
    assert owner.post_tool_call('kanban_create', {}, {'task_id': 7}) is None
    owner.post_tool_call('kanban_create', {}, 'not json')
    owner.post_tool_call('kanban_create', {}, json.dumps({'task_id': '../../x'}))
    assert [e['rule'] for e in records(home, 'refusals.jsonl')][-2:] == ['SCOPE_BIND_FAILED'] * 2


def test_failed_subagent_binding_fails_closed_for_unknown_sessions(home):
    enforcer = make(home)
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='owner', turn_id='t') is None
    enforcer.subagent_start(parent_session_id='owner', child_session_id=None)
    assert records(home, 'refusals.jsonl')[-1]['rule'] == 'SCOPE_BIND_FAILED'
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='owner', turn_id='t') is None
    unknown = enforcer.gate('read_file', {'path': 'x'}, session_id='mystery-child', turn_id='t')
    assert unknown['action'] == 'block' and 'unbound' in unknown['message']


@pytest.mark.parametrize('setup', ['bad_mode', 'bad_scopes', 'bad_protected', 'bad_manifest', 'bad_task_env',
                                   'symlink_state', 'broken_settings'])
def test_config_errors_fail_closed(home, setup):
    home.mkdir()
    state = home / 'axiom'
    env, ctx = {}, Ctx(enforcement='enforce')
    if setup == 'bad_mode':
        ctx = Ctx(enforcement='sometimes')
    elif setup == 'symlink_state':
        (home / 'real').mkdir()
        state.symlink_to(home / 'real')
    elif setup == 'broken_settings':
        ctx = Broken()
    else:
        state.mkdir()
        if setup == 'bad_scopes':
            (state / 'scopes.json').write_text('{broken')
        elif setup == 'bad_protected':
            (state / 'protected_patterns.txt').write_text('([\n')
        elif setup == 'bad_manifest':
            (state / 'manifests').mkdir()
            (state / 'manifests' / 't_abcdef.json').write_text(json.dumps({'label': 'owner'}))
            kanban_board(home / 'kanban.db', [('t_abcdef', 's')])
            env = {'HERMES_KANBAN_TASK': 't_abcdef'}
        elif setup == 'bad_task_env':
            env = {'HERMES_KANBAN_TASK': '../../etc/passwd'}
    enforcer = Enforcer(ctx, lambda: home, env=env)
    result = enforcer.gate('read_file', {'path': 'x'}, session_id='s', turn_id='t')
    # An odd HERMES_KANBAN_TASK is not evidence of anything: the session is simply unbound.
    assert result['action'] == 'block' and ('fail closed' in result['message']) is (setup != 'bad_task_env')
    redacted = enforcer.redactor('kanban_comment', {'body': 'x'})
    if setup in ('bad_mode', 'bad_protected', 'broken_settings', 'symlink_state'):
        assert redacted['action'] == 'block'


def test_unexpected_errors_block_in_enforce_and_pass_in_log(home, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError('private detail')
    for mode, expect_block in (('enforce', True), ('log', False)):
        enforcer = make(home, mode)
        monkeypatch.setattr(enforcer, '_judge', boom)
        result = enforcer.gate('read_file', {'path': 'x'}, session_id='s', turn_id='t')
        assert (result is not None and result['action'] == 'block') is expect_block
        if result:
            assert 'private detail' not in result['message'] and 'RuntimeError' in result['message']
        monkeypatch.setattr('axiom_agent.enforce.runtime.redact_args', boom)
        result = enforcer.redactor('kanban_comment', {'body': 'x'})
        assert (result is not None and result['action'] == 'block') is expect_block
    errors = [e for e in records(home, 'refusals.jsonl') if e['verdict'] == 'ERROR']
    assert len(errors) == 4 and all('private detail' not in json.dumps(e) for e in errors)


def test_malformed_standing_file_still_blocks(home):
    (home / 'axiom').mkdir(parents=True)
    (home / 'axiom' / 'standing.json').write_text('[]')
    enforcer = make(home)
    enforcer.subagent_start(parent_session_id='o', child_session_id='c')
    assert enforcer.gate('send_message', {'text': 'x'}, session_id='c', turn_id='t')['action'] == 'block'


def test_scan_limit_blocks_outbound(home, monkeypatch):
    from axiom_agent.enforce import axiom_secret_guard as guard
    monkeypatch.setattr(guard, 'SCAN_CAP', 5)
    enforcer = make(home)
    result = enforcer.gate('send_message', {'text': 'x' * 10}, session_id='s', turn_id='t')
    assert result['action'] == 'block' and 'too large' in result['message']
    assert records(home, 'refusals.jsonl')[-1]['rule'] == 'SCAN_LIMIT'


def test_non_dict_arguments_and_unrecordable_errors(home, monkeypatch):
    enforcer = make(home)
    assert enforcer.gate('read_file', 'not a dict', session_id='s', turn_id='t') is None
    assert enforcer.redactor('kanban_comment', 'not a dict') is None
    monkeypatch.setattr('axiom_agent.enforce.runtime.state_dir', lambda home: (_ for _ in ()).throw(OSError()))
    assert enforcer.gate('read_file', {}, session_id='s')['action'] == 'block'
    assert enforcer.worker_spawned(task_id='t_abc123') is None
    assert enforcer.subagent_start(parent_session_id='o', child_session_id='c') is None   # observer: swallowed


def test_identity_cache_is_bounded_and_positive_only(home, monkeypatch):
    monkeypatch.setattr('axiom_agent.enforce.runtime.CACHE_CAP', 2)
    enforcer = make(home)
    for index in range(4):
        enforcer.gate('read_file', {'path': 'x'}, session_id=f'owner{index}', turn_id='t')
    assert list(enforcer.known) == ['owner2', 'owner3']
    enforcer.gate('read_file', {'path': 'x'}, session_id='stranger', turn_id='t')
    assert 'stranger' not in enforcer.known
    # A stranger that later appears in the session store is found on the next call.
    session_store(home, owners=('stranger',))
    assert enforcer.gate('read_file', {'path': 'x'}, session_id='stranger', turn_id='t') is None


def test_subagent_sessions_without_a_binding_are_unbound(home):
    enforcer = make(home)
    session_store(home, owners=(), children=('kid',), kanban=('kanban-sess',))
    for sid in ('kid', 'kanban-sess', ''):
        assert enforcer.gate('read_file', {'path': 'x'}, session_id=sid, turn_id='t')['action'] == 'block'
    actors = [e['actor'] for e in records(home, 'refusals.jsonl')]
    assert actors[0].startswith('unbound:subagent:') and actors[1].startswith('unbound:kanban:')
    assert actors[2] == 'unbound:unknown:'


# ----------------------------------------------------------------------------- shared owner process
def kanban_board(path, rows, created=None):
    """Board events: 'created' for each card (payload as given, else owner-made {}), then
    'owner_admitted' (task, session) rows."""
    import sqlite3
    conn = sqlite3.connect(path)
    conn.execute('CREATE TABLE IF NOT EXISTS task_events (id INTEGER PRIMARY KEY, task_id TEXT, run_id INTEGER, '
                 "kind TEXT, payload TEXT, created_at INTEGER DEFAULT (strftime('%s', 'now')))")
    cards = dict(created or {})
    for task, _ in rows:
        cards.setdefault(task, {})
    for task, payload in cards.items():
        conn.execute("INSERT INTO task_events (task_id, kind, payload) VALUES (?, 'created', ?)",
                     (task, payload if isinstance(payload, str) else json.dumps(payload)))
    for task, session in rows:
        conn.execute("INSERT INTO task_events (task_id, kind, payload) VALUES (?, 'owner_admitted', ?)",
                     (task, json.dumps({'session_id': session, 'pid': 1, 'db': str(Path(path).parent / 'state.db')})))
    conn.commit()
    conn.close()


def test_kanban_worker_sessions_are_found_on_the_board_without_env(home, monkeypatch):
    # One owner process serves every kanban worker session; the plugin sees no HERMES_KANBAN_TASK.
    home.mkdir()
    kanban_board(home / 'kanban.db', [('t_aaaa11', 'local-worker-1')])
    enforcer = make(home)
    blocked = enforcer.gate('send_message', {'text': 'x'}, session_id='local-worker-1', turn_id='t')
    assert blocked['action'] == 'block' and 'kanban:unassigned' not in blocked['message']
    assert records(home, 'refusals.jsonl')[-1]['actor'] == 'worker:kanban:t_aaaa11'
    assert enforcer.gate('send_message', {'text': 'x'}, session_id='percy-chat', turn_id='t') is None
    # No negative cache: a late admission is found on the very next call.
    kanban_board_add = __import__('sqlite3').connect(home / 'kanban.db')
    kanban_board_add.execute("INSERT INTO task_events (task_id, kind, payload) VALUES "
                             "('t_bbbb22', 'owner_admitted', ?)",
                             (json.dumps({'session_id': 'percy-chat', 'db': str(home / 'state.db')}),))
    kanban_board_add.commit()
    kanban_board_add.close()
    kanban_board(home / 'kanban.db', [], created={'t_bbbb22': {}})
    assert enforcer.gate('send_message', {'text': 'x'}, session_id='percy-chat', turn_id='t')['action'] == 'block'
    # A card admitted on the board but never created there is unbound; a worker-made card with
    # no stored binding is unbound too.
    kanban_board(home / 'kanban.db', [], created={'t_eeee55': {'creator_task_id': 't_aaaa11'}})
    with __import__('sqlite3').connect(home / 'kanban.db') as conn:
        conn.execute("INSERT INTO task_events (task_id, kind, payload) VALUES ('t_ffff66', 'owner_admitted', ?)",
                     (json.dumps({'session_id': 'ghost', 'db': str(home / 'state.db')}),))
        conn.execute("INSERT INTO task_events (task_id, kind, payload) VALUES ('t_eeee55', 'owner_admitted', ?)",
                     (json.dumps({'session_id': 'made-by-worker', 'db': str(home / 'state.db')}),))
    enforcer.gate('read_file', {'path': 'x'}, session_id='ghost', turn_id='t')
    assert records(home, 'refusals.jsonl')[-1]['actor'] == 'unbound:kanban:t_ffff66'
    enforcer.gate('read_file', {'path': 'x'}, session_id='made-by-worker', turn_id='t')
    assert 'scope unbound' in json.dumps(records(home, 'refusals.jsonl')[-1]) or \
        records(home, 'refusals.jsonl')[-1]['actor'] == 'worker:kanban:t_eeee55'


def test_kanban_board_location_and_unreadable_board(tmp_path):
    profile_home = tmp_path / 'root' / 'profiles' / 'writer'
    profile_home.mkdir(parents=True)
    kanban_board(tmp_path / 'root' / 'kanban.db', [('t_cccc33', 'sess-p')])
    enforcer = Enforcer(Ctx(enforcement='enforce'), lambda: profile_home, env={})
    assert enforcer.gate('send_message', {'text': 'x'}, session_id='sess-p', turn_id='t')['action'] == 'block'
    elsewhere = tmp_path / 'elsewhere.db'
    kanban_board(elsewhere, [('t_dddd44', 'sess-o')])
    override = Enforcer(Ctx(enforcement='enforce'), lambda: tmp_path / 'root', env={'HERMES_KANBAN_DB': str(elsewhere)})
    assert override.gate('send_message', {'text': 'x'}, session_id='sess-o', turn_id='t')['action'] == 'block'
    (tmp_path / 'broken.db').write_text('not a database')
    broken = Enforcer(Ctx(enforcement='enforce'), lambda: tmp_path / 'root',
                      env={'HERMES_KANBAN_DB': str(tmp_path / 'broken.db')})
    result = broken.gate('read_file', {'path': 'x'}, session_id='s', turn_id='t')
    assert result['action'] == 'block' and 'kanban board unreadable' in result['message']
    assert broken.gate('read_file', {'path': 'x'}, session_id='', turn_id='t')['action'] == 'block'   # no id


def test_bindings_and_counts_are_shared_across_plugin_instances(home):
    first, second = make(home), make(home)
    first.subagent_start(parent_session_id='o', child_session_id='child-x')
    assert second.gate('send_message', {'text': 'x'}, session_id='child-x', turn_id='t')['action'] == 'block'
    for _ in range(24):
        (first if _ % 2 else second).gate('read_file', {'path': 'a'}, session_id='child-x', turn_id='t')
    assert first.gate('read_file', {'path': 'a'}, session_id='child-x', turn_id='t')['action'] == 'block'
    stored = next((home / 'axiom' / 'sessions').iterdir())
    assert 'child-x' not in stored.name and stored.stat().st_mode & 0o777 == 0o600
    stored.write_text('{"manifest": {"label": "owner"}}')
    third = make(home)
    assert third.gate('read_file', {'path': 'a'}, session_id='child-x', turn_id='t')['action'] == 'block'
    stored.write_text('[]')
    assert third.gate('read_file', {'path': 'a'}, session_id='child-x', turn_id='t')['action'] == 'block'


def test_counts_file_is_bounded_and_fails_closed_when_malformed(home, monkeypatch):
    monkeypatch.setattr('axiom_agent.enforce.runtime.MAX_COUNTS', 2)
    enforcer = make(home)
    for index in range(3):
        enforcer.subagent_start(parent_session_id='o', child_session_id=f'c{index}')
        enforcer.gate('read_file', {'path': 'a'}, session_id=f'c{index}', turn_id='t')
    counts = home / 'axiom' / 'counts-enforce.json'
    assert len(json.loads(counts.read_text())) == 2
    assert records(home, 'refusals.jsonl')[-1]['detail'].endswith('call quota store is full')
    counts.write_text('[]')
    assert enforcer.gate('read_file', {'path': 'a'}, session_id='c1', turn_id='t')['action'] == 'block'
    from axiom_agent.enforce.common import sha256
    key = 'session:' + sha256('c1')[:32]
    counts.write_text(json.dumps({key: 'many'}))
    assert enforcer.gate('read_file', {'path': 'a'}, session_id='c1', turn_id='t')['action'] == 'block'


# ----------------------------------------------------------------------------- A877r follow-ups
def test_benign_fixture_rates_stay_near_zero():
    """A877r found ticket ids hitting PAN, dashed inventory ids hitting SSN and changelog SHAs hitting
    the generic secret rule. 1000 seeded benign samples of each must now stay (near) clean."""
    import random
    rng = random.Random(877)
    def luhn_fix(body):
        total = 0
        for index, ch in enumerate(reversed(body + '0')):
            d = int(ch)
            if index % 2:
                d = d * 2 - 9 if d > 4 else d * 2
            total += d
        return body + str((10 - total % 10) % 10)
    tickets = [f'ticket {luhn_fix("4" + "".join(rng.choice("0123456789") for _ in range(14)))} closed'
               for _ in range(1000)]
    inventory = [f'sku {rng.randint(100, 899)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)} restocked'
                 for _ in range(1000)]
    shas = [f'auth fix: {"".join(rng.choice("0123456789abcdef") for _ in range(40))}' for _ in range(1000)]
    assert sum('PAN' in rules(t) for t in tickets) == 0
    assert sum('SSN' in rules(t) for t in inventory) == 0
    assert sum('GENERIC_SECRET' in rules(t) for t in shas) == 0
    # The same shapes with context are still caught.
    assert rules('card ' + tickets[0].split()[1]) == ['PAN']
    assert rules('ssn ' + inventory[0].split()[1]) == ['SSN']
    assert [f.rule for f in scan_args({'card_number': tickets[0].split()[1]})] == ['PAN']
    assert [f.rule for f in scan_args({'tax_id': inventory[0].split()[1]})] == ['SSN']
    assert [f.rule for f in scan_args({'n': 4111111111111111, 'card': 4111111111111111})] == ['PAN']


def test_secret_in_a_key_is_found_and_redacted():
    found = scan_args({FAKE['OPENAI_KEY']: 'v'})
    assert [f.rule for f in found] == ['OPENAI_KEY']
    redacted, _ = redact_args({FAKE['OPENAI_KEY']: 'v'})
    assert list(redacted) == ['[REDACTED:ARTICLE_IX:OPENAI_KEY]']


def test_wrapped_batches_are_charged_per_inner_call(home):
    enforcer = make(home)
    enforcer.subagent_start(parent_session_id='o', child_session_id='kid')
    batch = {'calls': [{'name': 'read_file', 'arguments': {'path': 'a'}}] * 3}
    for _ in range(6):
        assert enforcer.gate('tool_call', batch, session_id='kid', turn_id='t') is None   # 4 per batch
    capped = enforcer.gate('tool_call', batch, session_id='kid', turn_id='t')
    assert capped['action'] == 'block' and 'MAX_TOOL_CALLS' in records(home, 'refusals.jsonl')[-1]['rule']
    # Log mode keeps its own count, so a day of logging never starts enforcement pre-spent.
    log = make(home, 'log')
    log.gate('read_file', {'path': 'a'}, session_id='kid', turn_id='t')
    assert (home / 'axiom' / 'counts-log.json').exists()
    assert json.loads((home / 'axiom' / 'counts-enforce.json').read_text())


def test_wrapped_and_patched_internal_writes_are_redacted(home):
    enforcer = make(home)
    secret = FAKE['ANTHROPIC_KEY']
    wrapped = {'calls': [{'name': 'read_file', 'arguments': {'path': 'x'}},
                         {'name': 'kanban_comment', 'arguments': {'task_id': 't_1', 'body': f'k {secret}'}}]}
    result = enforcer.redactor('tool_call', wrapped, session_id='s')
    assert result['action'] == 'modify'
    calls = result['args']['calls']
    assert calls[0] == wrapped['calls'][0] and secret not in json.dumps(calls)
    v4a = '*** Begin Patch\n*** Update File: notes/HANDOFF.md\n+key ' + secret + '\n*** End Patch'
    patched = enforcer.redactor('patch', {'mode': 'patch', 'patch': v4a})
    assert patched['action'] == 'modify' and secret not in json.dumps(patched)
    # A patch whose secret is not in an added line cannot be rewritten safely: blocked, not mangled.
    assert enforcer.redactor('patch', {'patch': 'no headers ' + secret})['action'] == 'block'
    assert enforcer.redactor('tool_call', {'calls': [{'name': 'read_file', 'arguments': {}}]}) is None


def test_closed_sessions_drop_their_taint(home):
    enforcer = make(home)
    enforcer.gate('web_search', {'query': 'x'}, session_id='s', turn_id='')
    assert enforcer.gate('write_file', {'path': 'a', 'content': 'b'}, session_id='s', turn_id='t2')['action'] == \
        'approve'
    enforcer.session_closed(session_id='s')
    assert enforcer.gate('write_file', {'path': 'a', 'content': 'b'}, session_id='s', turn_id='t3') is None


def test_profiles_share_one_root_next_to_the_board(tmp_path):
    root = tmp_path / 'root'
    root.mkdir()
    kanban_board(root / 'kanban.db', [])
    writer = root / 'profiles' / 'writer'
    session_store(root)
    session_store(writer)
    first = Enforcer(Ctx(enforcement='enforce'), lambda: root, env={})
    second = Enforcer(Ctx(enforcement='enforce'), lambda: writer, env={})
    first.subagent_start(parent_session_id='o', child_session_id='kid')
    assert (root / 'axiom' / 'sessions').is_dir() and not (writer / 'axiom' / 'sessions').exists()
    assert second.gate('send_message', {'text': 'x'}, session_id='kid', turn_id='t')['action'] == 'block'
    assert second.gate('read_file', {'path': 'x'}, session_id='kid', turn_id='t') is None
