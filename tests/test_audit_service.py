"""/axiom command and approval-hook observers (synthetic data, fake Hermes context)."""
import hashlib
import json

import pytest

from axiom_agent.audit_chain import AuditChain
from axiom_agent.audit_service import USAGE, AuditService, action_id_for
from axiom_agent.bridge import Bridge

PAYLOAD = hashlib.sha256(b'demo payload').hexdigest()
REQUEST = dict(command='rm -rf /tmp/demo-synthetic', description='demo', pattern_key='rm-recursive',
               pattern_keys=['rm-recursive'], session_key='demo-session', surface='cli',
               turn_id='t1', tool_call_id='c1')


class Ctx:
    def __init__(self, settings=None, broken=False):
        self.settings = settings or {}
        self.broken = broken

    def get_config(self, name, default=None):
        if self.broken:
            raise RuntimeError('settings unavailable')
        return self.settings.get(name, default)


class Inline:
    """Runs each job at once; records what was submitted."""

    def __init__(self, runs, accept=True):
        self.runs, self.accept = runs, accept

    def submit(self, job):
        if not self.accept:
            return False
        self.runs.append(job)
        try:
            job()
        except Exception:
            pass
        return True


def service(tmp_path, env=None, ctx=None, spawned=None, accept=True):
    runs = spawned if spawned is not None else []
    return AuditService(ctx or Ctx(), lambda: tmp_path, environ=env or {},
                        notifier=Inline(runs, accept))


def entries(tmp_path):
    return list(AuditChain(tmp_path).entries())


def test_request_and_response_share_an_action_id_and_hide_the_command(tmp_path):
    svc = service(tmp_path)
    svc.on_approval_request(**REQUEST)
    svc.on_approval_response(**REQUEST, choice='once')
    first, second = entries(tmp_path)
    action = action_id_for(REQUEST)
    assert first['action_type'] == 'approval.requested' and first['article_checks'] == {'III': 'HELD'}
    assert first['actor'] == 'operator'
    assert first['evidence_ref'].startswith(f'action:{action};payload:')
    assert second['evidence_ref'] == f'action:{action};choice:once'
    assert second['actor'] == 'owner' and second['article_checks'] == {'III': 'APPROVED'}
    raw = (tmp_path / 'axiom' / 'audit_chain.jsonl').read_text()
    assert 'rm -rf' not in raw and '/tmp/demo-synthetic' not in raw
    assert AuditChain(tmp_path).verify().ok


@pytest.mark.parametrize('extra, actor, result', [
    ({'choice': 'deny'}, 'owner', 'REJECTED'),
    ({'choice': 'timeout'}, 'operator', 'REJECTED'),
    ({'choice': 'cancelled'}, 'operator', 'REJECTED'),
    ({'choice': 'smart_approve', 'decided_by': 'aux_llm'}, 'operator', 'APPROVED'),
    ({'choice': None}, 'owner', 'REJECTED'),
])
def test_response_mapping(tmp_path, extra, actor, result):
    service(tmp_path).on_approval_response(**REQUEST, **extra)
    entry = entries(tmp_path)[0]
    assert (entry['actor'], entry['article_checks']['III']) == (actor, result)


def test_kanban_worker_actor_uses_profile_name(tmp_path):
    home = tmp_path / 'profiles' / 'demo worker'
    home.mkdir(parents=True)
    home.chmod(0o700)
    service(home, env={'HERMES_KANBAN_TASK': 't_demo'}).on_approval_request(**REQUEST)
    assert entries(home)[0]['actor'] == 'worker:demo-worker'
    service(tmp_path, env={'HERMES_KANBAN_TASK': 't_demo'}).on_approval_request(**REQUEST)
    assert entries(tmp_path)[0]['actor'] == 'worker:default'


def test_disabled_or_unreadable_settings_record_nothing(tmp_path):
    for ctx in (Ctx({'audit_approvals': False}), Ctx(broken=True)):
        svc = service(tmp_path, ctx=ctx)
        assert svc.on_approval_request(**REQUEST) is None
        assert svc.on_approval_response(**REQUEST, choice='once') is None
    assert not (tmp_path / 'axiom').exists()


def test_unwritable_chain_is_quiet_and_sends_nothing(tmp_path):
    (tmp_path / 'axiom').write_text('not a directory')
    runs = []
    svc = service(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'},
                  spawned=runs)
    assert svc.on_approval_request(**REQUEST) is None
    assert svc.on_approval_response(**REQUEST, choice='once') is None
    assert runs == []


def test_held_request_goes_to_the_bridge_when_configured(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(Bridge, 'notify_held', lambda self, *a: sent.append(a))
    runs = []
    service(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'},
            spawned=runs).on_approval_request(**REQUEST)
    assert len(runs) == 1
    action, payload, label = sent[0]
    assert action == action_id_for(REQUEST) and label == 'cli:rm-recursive'
    assert payload == hashlib.sha256(REQUEST['command'].encode()).hexdigest()


def test_bridge_not_called_without_or_with_bad_webhook(tmp_path):
    for env in ({}, {'AXIOM_APPROVAL_WEBHOOK_URL': 'http://hooks.example.test/'}):
        runs = []
        service(tmp_path, env=env, spawned=runs).on_approval_request(**REQUEST)
        assert runs == []


def test_notify_failure_in_background_is_swallowed(tmp_path):
    # Webhook configured but no bridge key: notify_held raises BridgeError inside the thread.
    service(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'}) \
        .on_approval_request(**REQUEST)
    assert [e['action_type'] for e in entries(tmp_path)] == ['approval.requested']


def test_notifier_is_one_bounded_worker_that_survives_errors():
    import threading
    from axiom_agent.audit_service import Notifier
    started, gate, done = threading.Event(), threading.Event(), threading.Event()
    notifier = Notifier(size=2)
    before = {t.ident for t in threading.enumerate()}

    def first():
        started.set()
        gate.wait(2)

    def boom():
        raise RuntimeError('job failed')
    assert notifier.submit(first)
    assert started.wait(2)                         # the worker holds job 1; queue is empty
    assert notifier.submit(boom)
    assert notifier.submit(done.set)
    assert not notifier.submit(done.set)          # queue full: dropped, caller is told
    workers = [t for t in threading.enumerate()
               if t.ident not in before and t.name == 'axiom-bridge-notify']
    assert len(workers) == 1                       # still one worker while it is blocked
    gate.set()
    assert done.wait(2)                            # survived the failing job
    notifier.jobs.join()
    assert notifier.submit(lambda: None)
    notifier.jobs.join()
    assert len([t for t in threading.enumerate()
                if t.ident not in before and t.name == 'axiom-bridge-notify']) == 1


def test_full_queue_is_recorded_not_sent(tmp_path):
    runs = []
    service(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'},
            spawned=runs, accept=False).on_approval_request(**REQUEST)
    assert runs == []
    assert entries(tmp_path)[-1]['evidence_ref'].endswith('outcome:dropped-queue-full')


def test_full_queue_record_failure_is_quiet(tmp_path, monkeypatch):
    calls = []
    real = AuditChain.append

    def second_fails(self, *a, **k):
        calls.append(a)
        if len(calls) > 1:
            from axiom_agent.audit_chain import AuditError
            raise AuditError('disk full')
        return real(self, *a, **k)
    monkeypatch.setattr(AuditChain, 'append', second_fails)
    svc = service(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'},
                  accept=False)
    assert svc.on_approval_request(**REQUEST) is None
    assert len(entries(tmp_path)) == 1


def test_command_verify_and_usage(tmp_path):
    svc = service(tmp_path)
    assert svc.command('') == USAGE
    assert svc.command(None) == USAGE
    assert svc.command('"unterminated') == USAGE
    assert svc.command('nonsense') == USAGE
    assert svc.command('verify').startswith('VALID (0 records verified)\nHead hash: ' + '0' * 64)
    svc.on_approval_request(**REQUEST)
    assert svc.command('verify').startswith('VALID (1 records verified)')
    path = tmp_path / 'axiom' / 'audit_chain.jsonl'
    path.write_bytes(path.read_bytes().replace(b'HELD', b'HELX'))
    assert svc.command('verify').startswith('TAMPERED at seq 1')


def test_command_export(tmp_path):
    svc = service(tmp_path)
    svc.on_approval_request(**REQUEST)
    out = svc.command('export --format csv --verify')
    assert out.startswith('VALID (1 records verified)\nExported 1 records to ')
    assert 'Head hash: ' in out
    assert svc.command('export --format=html').startswith('Exported 1 records to ')
    for bad in ('export', 'export --format', 'export --format pdf', 'export --bogus'):
        assert svc.command(bad) == USAGE
    path = tmp_path / 'axiom' / 'audit_chain.jsonl'
    path.write_bytes(path.read_bytes().replace(b'HELD', b'HELX'))
    assert svc.command('export --format jsonl --verify') == (
        'TAMPERED at seq 1: entry_hash does not match contents\n'
        'Export not written: the chain did not verify.')
    assert 'Warning: TAMPERED at seq 1' in svc.command('export --format jsonl')


def test_command_bridge_flow_never_prints_the_key(tmp_path):
    svc = service(tmp_path)
    status = svc.command('bridge')
    assert 'Key: missing' in status and 'Webhook (AXIOM_APPROVAL_WEBHOOK_URL): not set' in status
    assert svc.command('bridge init') == 'bridge key created (0600)'
    key = (tmp_path / 'axiom' / 'bridge.key').read_bytes()
    issued = svc.command(f'bridge issue demo-1 {PAYLOAD}')
    token = issued.splitlines()[1]
    assert issued.startswith('Token for demo-1 (expires ')
    assert svc.command(f'bridge decide {token} approve {PAYLOAD}').startswith(
        'Recorded APPROVED as audit seq 1 (action:demo-1)')
    assert svc.command(f'bridge decide {token} approve') == 'Refused: token already used (replay)'
    assert svc.command('bridge issue bad! x').startswith('Refused: action_id')
    assert svc.command('bridge frobnicate') == USAGE
    token2 = svc.command(f'bridge issue demo-2 {PAYLOAD}').splitlines()[1]
    assert 'REJECTED' in svc.command(f'bridge decide {token2} reject')
    outputs = [svc.command(c) for c in ('bridge status', 'verify', 'export --format jsonl')]
    assert all(key.hex() not in out for out in outputs)
    assert key.hex() not in json.dumps(entries(tmp_path))


def test_hooks_never_raise_on_a_chain_holding_non_finite_numbers(tmp_path):
    svc = service(tmp_path)
    svc.on_approval_request(**REQUEST)
    svc.on_approval_request(**dict(REQUEST, tool_call_id='c2'))
    path = tmp_path / 'axiom' / 'audit_chain.jsonl'
    path.write_bytes(path.read_bytes().replace(b'"seq":1', b'"seq":NaN', 1))
    assert svc.on_approval_request(**REQUEST) is None
    assert svc.on_approval_response(**REQUEST, choice='once') is None
    assert svc.command('verify').startswith('TAMPERED at seq 1: not valid JSON')
