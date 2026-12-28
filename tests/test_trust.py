"""trust.json: what the owner trusts. Nothing is built in; a bad file never loosens a check."""
import fcntl
import json
import os
import time

import pytest

from axiom_agent.enforce import axiom_egress_guard as eg, common, trust
from axiom_agent.enforce.axiom_write_guard import persist_target
from test_doctrine_enforcers import Ctx, make, records


@pytest.fixture
def home(tmp_path, monkeypatch):
    base = tmp_path / 'u'
    (base / '.hermes' / 'axiom').mkdir(parents=True)
    monkeypatch.setenv('HOME', str(base))
    monkeypatch.setenv('HERMES_HOME', str(base / '.hermes'))
    monkeypatch.setattr(trust, '_EMPTY', {key: () for key in trust.KEYS})
    return base


def write(home, value):
    path = home / '.hermes' / 'axiom' / 'trust.json'
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    return path


def test_no_file_trusts_no_site_and_no_server(home):
    assert not eg.is_owned('example.net') and trust.check()['owned_hosts'] == ()
    assert common.external_mcp_server('notes__search') == 'notes'
    assert common.external_mcp_server('kanban__show') is None


def test_owned_hosts_cover_the_site_its_subdomains_and_named_previews_only(home):
    write(home, {'owned_hosts': ['example.net', '*--mysite.netlify.app']})
    for host in ('example.net', 'book.example.net', 'pr-7--mysite.netlify.app'):
        assert eg.is_owned(host), host
    for host in ('example.net.evil.test', 'notexample.net', 'mysite.netlify.app.evil.test', 'evil.netlify.app',
                 'pr-7--mysite.evil.test', 'x.pr-7--mysite.netlify.app'):
        assert not eg.is_owned(host), host


@pytest.mark.parametrize('bad', [
    '{not json', '[]', {'owned_host': ['example.net']}, {'owned_hosts': 'example.net'}, {'owned_hosts': ['com']},
    {'owned_hosts': ['*.example.net']}, {'owned_hosts': ['https://example.net']}, {'owned_hosts': ['netlify.app']},
    {'owned_hosts': ['*--netlify.app']}, {'owned_hosts': ['github.io']}, {'owned_hosts': [7]},
    {'trusted_mcp_servers': ['*']}, {'untrusted_roots': ['/etc']}, {'rule_paths': ['']}])
def test_bad_file_trusts_nothing_and_enforce_blocks(home, bad):
    write(home, bad)
    with pytest.raises(trust.TrustError):
        trust.check()
    assert not eg.is_owned('example.net') and not eg.is_owned('netlify.app')
    assert make(home / 'eh', ctx=Ctx(enforcement='enforce')).gate('read_file', {'path': 'a'})['action'] == 'block'
    assert make(home / 'lh', ctx=Ctx(enforcement='log')).gate('read_file', {'path': 'a'}) is None
    assert records(home / 'lh', 'refusals.jsonl')[-1]['rule'] == 'GATE_ERROR'


def test_symlink_fifo_and_oversize_files_are_refused_without_waiting(home):
    path = write(home, {'owned_hosts': ['example.net']})
    other = path.with_name('other.json')
    path.rename(other)
    path.symlink_to(other)
    assert not eg.is_owned('example.net')
    path.unlink()
    os.mkfifo(path)
    start = time.monotonic()
    assert not eg.is_owned('example.net') and time.monotonic() - start < 1
    path.unlink()
    path.write_text(' ' * (trust.CAP + 1))
    with pytest.raises(trust.TrustError):
        trust.check()


def test_an_edit_takes_effect_on_the_next_call(home):
    write(home, {'owned_hosts': ['example.net']})
    assert eg.is_owned('example.net')
    write(home, {'owned_hosts': []})
    assert not eg.is_owned('example.net')


def test_owner_rule_handoff_and_untrusted_paths_tighten(home):
    rules = ('write_file', {'path': '/w/TEAM-RULES.md', 'content': 'x'})
    assert common.hold_category(*rules) != 'rules' and persist_target(*rules) is None
    write(home, {'rule_paths': ['TEAM-RULES.md'], 'handoff_paths': ['/journal.md'], 'untrusted_roots': ['~/Clients']})
    assert common.hold_category(*rules) == 'rules' and persist_target(*rules)[0] == 'rules_file'
    code = {'code': 'open("/w/TEAM-RULES.md", "w").write("x")'}
    assert persist_target('execute_code', code)[0] == 'rules_file'
    assert persist_target('write_file', {'path': '/w/journal.md', 'content': 'x'})[0] == 'handoff'
    assert common.untrusted_source('read_file', {'path': str(home / 'Clients/a.md')}) == 'file_untrusted'


def test_trust_file_itself_is_a_rules_path(home):
    assert common.hold_category('write_file', {'path': str(home / '.hermes/axiom/trust.json'), 'content': '{}'}) == 'rules'


@pytest.mark.parametrize('lock', ['.counts.lock', '.standing.lock'])
def test_a_stuck_state_lock_blocks_in_enforce_instead_of_hanging(home, lock):
    """The lock wait is bounded: the gate answers itself instead of running into the host's hook limit."""
    e = make(home / 'eh', ctx=Ctx(enforcement='enforce'))
    e.subagent_start(parent_session_id='p', child_session_id='c')
    fd = os.open(home / 'eh' / 'axiom' / lock, os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        start = time.monotonic()
        out = e.gate('send_message', {'text': 'x'}, session_id='c', turn_id='t')
        assert out['action'] == 'block' and time.monotonic() - start < 5
    finally:
        os.close(fd)
