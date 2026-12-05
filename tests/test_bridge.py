"""Approval bridge: key custody, token checks, replay/expiry refusal, callbacks, webhook (synthetic)."""
import base64
import hashlib
import hmac
import io
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import urllib.error

import pytest

from axiom_agent import bridge as bridge_mod
from axiom_agent.audit_chain import AuditChain, AuditError, canonical
from axiom_agent.bridge import Bridge, BridgeError, TTL_SECONDS

PAYLOAD = hashlib.sha256(b'demo payload').hexdigest()


class Clock:
    def __init__(self, now=1_800_000_000):
        self.now = now

    def __call__(self):
        return self.now


def make(tmp_path, env=None, clock=None):
    b = Bridge(tmp_path, clock=clock or Clock(), environ=env or {})
    b.init_key()
    return b


def last(b):
    return list(b.chain.entries())[-1]


def forge(b, claims, key=None):
    body = base64.urlsafe_b64encode(canonical(claims)).rstrip(b'=').decode()
    key = key or (b.key_path.read_bytes())
    return body + '.' + hmac.new(key, b'axiom-bridge-v1.' + body.encode(), hashlib.sha256).hexdigest()


def test_key_is_created_0600_and_never_returned(tmp_path, capsys):
    b = Bridge(tmp_path)
    assert b.key_status().startswith('missing')
    message = b.init_key()
    key = b.key_path.read_bytes()
    assert message == 'bridge key created (0600)'
    assert len(key) == 32 and key.hex() not in message
    assert stat.S_IMODE(os.stat(b.key_path).st_mode) == 0o600
    assert b.init_key() == 'bridge key already present (0600)'
    assert b.key_path.read_bytes() == key
    captured = capsys.readouterr()
    assert key.hex() not in captured.out + captured.err


@pytest.mark.parametrize('setup, reason', [
    (lambda p: os.chmod(p, 0o644), 'mode 0600'),
    (lambda p: p.write_bytes(b'short'), 'wrong length'),
])
def test_unsafe_keys_are_refused(tmp_path, setup, reason):
    b = make(tmp_path)
    setup(b.key_path)
    assert reason in b.key_status()
    with pytest.raises(BridgeError, match=reason):
        b.issue('demo-1', PAYLOAD)


def test_missing_key_refuses_issue(tmp_path):
    with pytest.raises(BridgeError, match='missing'):
        Bridge(tmp_path).issue('demo-1', PAYLOAD)


def test_issue_validates_inputs(tmp_path):
    b = make(tmp_path)
    with pytest.raises(BridgeError, match='action_id'):
        b.issue('bad id!', PAYLOAD)
    with pytest.raises(BridgeError, match='payload_hash'):
        b.issue('demo-1', 'ABC')


def test_round_trip_approve_is_recorded_once(tmp_path):
    clock = Clock()
    b = make(tmp_path, clock=clock)
    token, claims = b.issue('demo-1', PAYLOAD)
    assert claims.exp == clock.now + TTL_SECONDS
    entry = b.decide(token, 'approve', payload_hash=PAYLOAD)
    assert entry['action_type'] == 'bridge.decision' and entry['actor'] == 'owner'
    assert entry['article_checks'] == {'III': 'APPROVED'}
    assert entry['evidence_ref'].startswith(f'action:demo-1;payload:{PAYLOAD};nonce:')
    assert claims.nonce not in entry['evidence_ref']
    assert b.decision_for('demo-1') == 'APPROVED'
    assert b.decision_for('demo-2') is None
    with pytest.raises(BridgeError, match='replay'):
        b.decide(token, 'reject')
    assert last(b)['action_type'] == 'bridge.refused'
    assert last(b)['evidence_ref'].endswith('reason:token-already-used-replay')
    assert b.decision_for('demo-1') == 'APPROVED'
    assert b.chain.verify().ok


def test_reject_is_recorded(tmp_path):
    b = make(tmp_path)
    token, _ = b.issue('demo-2', PAYLOAD)
    assert b.decide(token, 'reject')['article_checks'] == {'III': 'REJECTED'}
    assert b.decision_for('demo-2') == 'REJECTED'


def test_expired_token_is_refused(tmp_path):
    clock = Clock()
    b = make(tmp_path, clock=clock)
    token, _ = b.issue('demo-1', PAYLOAD)
    clock.now += TTL_SECONDS
    with pytest.raises(BridgeError, match='expired'):
        b.decide(token, 'approve')
    assert b.decision_for('demo-1') is None


def test_expiry_beyond_ttl_is_refused(tmp_path):
    clock = Clock()
    b = make(tmp_path, clock=clock)
    token = forge(b, {'v': 1, 'action_id': 'demo-1', 'payload_hash': PAYLOAD,
                      'exp': clock.now + TTL_SECONDS + 60, 'nonce': 'A' * 22})
    with pytest.raises(BridgeError, match='beyond'):
        b.check(token)


@pytest.mark.parametrize('claims', [
    {'v': 2, 'action_id': 'demo-1', 'payload_hash': PAYLOAD, 'exp': 1_800_000_100, 'nonce': 'A' * 22},
    {'v': 1, 'action_id': 'demo-1', 'payload_hash': PAYLOAD, 'exp': '1800000100', 'nonce': 'A' * 22},
    {'v': 1, 'action_id': 'bad id', 'payload_hash': PAYLOAD, 'exp': 1_800_000_100, 'nonce': 'A' * 22},
    {'v': 1, 'action_id': 'demo-1', 'payload_hash': 'x', 'exp': 1_800_000_100, 'nonce': 'A' * 22},
    {'v': 1, 'action_id': 'demo-1', 'payload_hash': PAYLOAD, 'exp': 1_800_000_100, 'nonce': 'short'},
    {'v': 1, 'action_id': 'demo-1', 'payload_hash': PAYLOAD, 'exp': 1_800_000_100},
    ['not', 'a', 'dict'],
])
def test_signed_but_malformed_claims_are_refused(tmp_path, claims):
    b = make(tmp_path)
    with pytest.raises(BridgeError, match='claims are malformed'):
        b.check(forge(b, claims))


def test_signed_non_json_body_is_refused(tmp_path):
    b = make(tmp_path)
    body = base64.urlsafe_b64encode(b'\xff not json').rstrip(b'=').decode()
    sig = hmac.new(b.key_path.read_bytes(), b'axiom-bridge-v1.' + body.encode(), hashlib.sha256).hexdigest()
    with pytest.raises(BridgeError, match='body is malformed'):
        b.check(f'{body}.{sig}')


@pytest.mark.parametrize('mangle', [
    lambda t: t[:-1] + ('0' if t[-1] != '0' else '1'),           # one hex digit of the signature
    lambda t: ('B' if t[0] != 'B' else 'C') + t[1:],             # one byte of the body
    lambda t: t.replace('.', ''),                                # no separator
    lambda t: 'x' * 600 + t,                                     # oversized
])
def test_tampered_tokens_fail_signature_or_shape(tmp_path, mangle):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)
    with pytest.raises(BridgeError, match='signature|malformed'):
        b.decide(mangle(token), 'approve')
    assert b.decision_for('demo-1') is None


def test_token_from_another_key_is_refused(tmp_path):
    (tmp_path / 'a').mkdir()
    (tmp_path / 'b').mkdir()
    a, b = make(tmp_path / 'a'), make(tmp_path / 'b')
    token, _ = a.issue('demo-1', PAYLOAD)
    with pytest.raises(BridgeError, match='signature'):
        b.decide(token, 'approve')


def test_bad_decision_and_changed_payload_are_refused(tmp_path):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)
    with pytest.raises(BridgeError, match='approve or reject'):
        b.decide(token, 'maybe')
    with pytest.raises(BridgeError, match='payload changed'):
        b.decide(token, 'approve', payload_hash='0' * 64)
    # Neither refusal consumed the token.
    assert b.decide(token, 'approve')['article_checks'] == {'III': 'APPROVED'}
    with pytest.raises(BridgeError, match='malformed'):
        b.decide(None, 'approve')


def test_one_decision_per_action_and_none_after_a_local_answer(tmp_path):
    b = make(tmp_path)
    first, _ = b.issue('demo-1', PAYLOAD)
    second, _ = b.issue('demo-1', PAYLOAD)
    b.decide(first, 'approve')
    with pytest.raises(BridgeError, match='already decided'):
        b.decide(second, 'reject')
    b.chain.append('owner', 'approval.response', {'III': 'REJECTED'}, 'action:demo-9;choice:deny')
    token, _ = b.issue('demo-9', PAYLOAD)
    with pytest.raises(BridgeError, match='already decided'):
        b.decide(token, 'approve')
    assert b.decision_for('demo-1') == 'APPROVED' and b.decision_for('demo-9') is None


def test_decide_refuses_when_chain_is_tampered(tmp_path):
    b = make(tmp_path)
    b.chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    b.chain.path.write_bytes(b.chain.path.read_bytes().replace(b'PASS', b'PASX'))
    token, _ = b.issue('demo-1', PAYLOAD)
    with pytest.raises(BridgeError, match='does not verify'):
        b.decide(token, 'approve')


def test_decision_lookup_refuses_a_tampered_chain(tmp_path):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)
    b.decide(token, 'approve')
    path = b.chain.path
    path.write_bytes(path.read_bytes().replace(b'APPROVED', b'APPROVEX'))
    assert b.decision_for('demo-1') is None


def test_callbacks(tmp_path):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)
    body = json.dumps({'token': token, 'decision': 'approve', 'payload_hash': PAYLOAD}).encode()
    assert b.handle_callback(body)['article_checks'] == {'III': 'APPROVED'}
    with pytest.raises(BridgeError, match='replay'):
        b.handle_callback(body)
    for bad, reason in ((b'x' * 5000, 'too large'), ('str', 'too large'), (b'{nope', 'not JSON'),
                        (b'[]', 'fields'), (b'{"token":"t","decision":"approve","extra":1}', 'fields')):
        with pytest.raises(BridgeError, match=reason):
            b.handle_callback(bad)


@pytest.mark.parametrize('url, status', [
    ('', 'not set'),
    ('https://hooks.example.test/approve', 'set (https)'),
    ('http://127.0.0.1:9/approve', 'set (http)'),
    ('http://hooks.example.test/approve', 'refused: webhook URL must be https (http only for loopback)'),
    ('https://user:pw@hooks.example.test/', 'refused: webhook URL must not embed credentials'),
    ('ftp://hooks.example.test/', 'refused: webhook URL must be https (http only for loopback)'),
])
def test_webhook_url_policy(tmp_path, url, status):
    b = Bridge(tmp_path, environ={'AXIOM_APPROVAL_WEBHOOK_URL': url} if url else {})
    assert b.webhook_status() == status


class Recorder(BaseHTTPRequestHandler):
    bodies = []
    status = 200

    def do_POST(self):
        Recorder.bodies.append(self.rfile.read(int(self.headers['Content-Length'])))
        self.send_response(Recorder.status)
        if Recorder.status == 302:
            self.send_header('Location', 'https://elsewhere.example.test/steal')
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = HTTPServer(('127.0.0.1', 0), Recorder)
    Recorder.bodies, Recorder.status = [], 200
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f'http://127.0.0.1:{httpd.server_port}/hook'
    httpd.shutdown()
    httpd.server_close()


def test_held_summary_is_posted_without_raw_payload(tmp_path, server):
    b = make(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': server})
    entry = b.notify_held('demo-held-1', PAYLOAD, 'cli:demo-pattern <b>"secret"</b>')
    body = json.loads(Recorder.bodies[0])
    assert set(body) == {'type', 'action_id', 'label', 'payload_hash', 'expires_at', 'token',
                         'decisions', 'chain'}
    assert body['type'] == 'axiom.held' and body['decisions'] == ['approve', 'reject']
    assert body['label'] == 'cli:demo-pattern bsecret/b'
    assert body['chain']['valid'] is True
    assert entry['action_type'] == 'bridge.notify' and entry['evidence_ref'].endswith('outcome:sent')
    assert b.key_path.read_bytes().hex() not in Recorder.bodies[0].decode()
    # The token in the summary is the one that decides the action.
    callback = json.dumps({'token': body['token'], 'decision': 'reject'}).encode()
    assert b.handle_callback(callback)['article_checks'] == {'III': 'REJECTED'}


@pytest.mark.parametrize('status', [500, 302])
def test_webhook_error_and_redirect_are_refused_and_logged(tmp_path, server, status):
    Recorder.status = status
    b = make(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': server})
    with pytest.raises(BridgeError, match=f'HTTP {status}'):
        b.notify_held('demo-held-1', PAYLOAD, 'cli:x')
    assert last(b)['evidence_ref'].endswith(f'outcome:http-{status}')


def test_unreachable_and_unset_webhook(tmp_path):
    b = make(tmp_path)
    with pytest.raises(BridgeError, match='not set'):
        b.notify_held('demo-1', PAYLOAD, 'x')

    class Down:
        def open(self, request, timeout):
            raise urllib.error.URLError('down')
    b.environ = {'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'}
    with pytest.raises(BridgeError, match='unreachable'):
        b.notify_held('demo-1', PAYLOAD, 'x', opener=Down())
    assert last(b)['evidence_ref'].endswith('outcome:error-urlerror')


def test_notify_log_failure_is_quiet(tmp_path, monkeypatch):
    b = make(tmp_path)

    class Ok:
        status = 204

        def open(self, request, timeout):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    b.environ = {'AXIOM_APPROVAL_WEBHOOK_URL': 'https://hooks.example.test/'}

    def broken(*a, **k):
        raise AuditError('disk full')
    monkeypatch.setattr(b.chain, 'append', broken)
    assert b.notify_held('demo-1', PAYLOAD, 'x', opener=Ok()) is None


def test_symlinked_or_directory_key_is_refused(tmp_path):
    b = make(tmp_path)
    real = tmp_path / 'elsewhere.key'
    os.rename(b.key_path, real)
    b.key_path.symlink_to(real)
    assert 'symlink' in b.key_status()
    b.key_path.unlink()
    b.key_path.mkdir(mode=0o700)
    assert 'private regular file' in b.key_status()


def test_key_in_a_symlinked_or_shared_state_dir_is_refused(tmp_path):
    (tmp_path / 'real').mkdir()
    make(tmp_path / 'real')
    home = tmp_path / 'home'
    home.mkdir()
    (home / 'axiom').symlink_to(tmp_path / 'real' / 'axiom')
    assert 'symlink' in Bridge(home).key_status()
    with pytest.raises(BridgeError, match='symlink'):
        Bridge(home).init_key()
    (tmp_path / 'real' / 'axiom').chmod(0o755)
    assert 'private directory' in Bridge(tmp_path / 'real').key_status()


def test_key_publication_is_atomic_and_leaves_no_temp(tmp_path, monkeypatch):
    b = make(tmp_path)
    assert sorted(p.name for p in (tmp_path / 'axiom').iterdir()) == ['bridge.key']
    assert b.init_key() == 'bridge key already present (0600)'
    assert sorted(p.name for p in (tmp_path / 'axiom').iterdir()) == ['bridge.key']
    other = tmp_path / 'other'
    other.mkdir()

    def broken(fd):
        raise OSError('injected fsync failure')
    monkeypatch.setattr(bridge_mod.os, 'fsync', broken)
    with pytest.raises(OSError):
        Bridge(other).init_key()
    monkeypatch.undo()
    assert list((other / 'axiom').iterdir()) == []      # no key, no temp: nothing half-written


def test_concurrent_decisions_for_one_action_record_exactly_one(tmp_path):
    import threading
    b = make(tmp_path)
    tokens = [b.issue('demo-race', PAYLOAD)[0] for _ in range(8)]
    outcomes = []

    def run(token, decision):
        try:
            outcomes.append(b.decide(token, decision)['article_checks']['III'])
        except BridgeError as exc:
            outcomes.append(str(exc))
    threads = [threading.Thread(target=run, args=(t, 'approve' if i % 2 else 'reject'))
               for i, t in enumerate(tokens)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    decided = [o for o in outcomes if o in ('APPROVED', 'REJECTED')]
    assert len(decided) == 1 and outcomes.count('action already decided') == 7
    assert [e['action_type'] for e in b.chain.entries()].count('bridge.decision') == 1
    assert b.chain.verify().ok


def test_expiry_is_rechecked_inside_the_lock(tmp_path, monkeypatch):
    clock = Clock()
    b = make(tmp_path, clock=clock)
    token, _ = b.issue('demo-1', PAYLOAD)
    real = b.check

    def slow_check(t):
        claims = real(t)
        clock.now += TTL_SECONDS          # expires while waiting for the lock
        return claims
    monkeypatch.setattr(b, 'check', slow_check)
    with pytest.raises(BridgeError, match='expired'):
        b.decide(token, 'approve')
    assert b.decision_for('demo-1') is None


def test_failed_record_is_not_a_decision_and_token_stays_unused(tmp_path, monkeypatch):
    from axiom_agent import audit_chain as ac
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)

    def broken(fd):
        raise OSError('injected fsync failure')
    monkeypatch.setattr(ac.os, 'fsync', broken)
    with pytest.raises(BridgeError, match='not recorded'):
        b.decide(token, 'approve')
    monkeypatch.undo()
    assert b.decision_for('demo-1') is None
    assert b.chain.verify().ok
    assert b.decide(token, 'approve')['article_checks'] == {'III': 'APPROVED'}
    with pytest.raises(BridgeError, match='replay'):
        b.decide(token, 'approve')


def test_unrecordable_refusal_still_refuses(tmp_path, monkeypatch):
    b = make(tmp_path)

    def broken(*a, **k):
        raise AuditError('disk full')
    monkeypatch.setattr(b.chain, 'append', broken)
    with pytest.raises(BridgeError, match='malformed'):
        b.decide('junk', 'approve')


@pytest.mark.parametrize('decision, payload_hash, reason', [
    (['approve'], None, 'approve or reject'),
    ({'x': 1}, None, 'approve or reject'),
    ('approve', 'é' * 64, 'payload_hash must be'),
    ('approve', 123, 'payload_hash must be'),
])
def test_wrong_types_are_refused_and_recorded_not_crashing(tmp_path, decision, payload_hash, reason):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)
    with pytest.raises(BridgeError, match=reason):
        b.decide(token, decision, payload_hash=payload_hash)
    assert last(b)['action_type'] == 'bridge.refused'
    body = json.dumps({'token': token, 'decision': decision, 'payload_hash': payload_hash}).encode()
    with pytest.raises(BridgeError, match=reason):
        b.handle_callback(body)


def test_every_callback_refusal_is_recorded(tmp_path):
    b = make(tmp_path)
    for bad in (b'x' * 5000, 'str', b'{nope', b'[]', b'{"token":"t","decision":"approve","extra":1}'):
        before = len(b.chain.entries())
        with pytest.raises(BridgeError):
            b.handle_callback(bad)
        assert len(b.chain.entries()) == before + 1
        assert last(b)['action_type'] == 'bridge.refused'


def test_no_token_is_sent_when_the_chain_does_not_verify(tmp_path, server):
    b = make(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': server})
    b.chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    b.chain.path.write_bytes(b.chain.path.read_bytes().replace(b'PASS', b'PASX'))
    with pytest.raises(BridgeError, match='no token is sent'):
        b.notify_held('demo-1', PAYLOAD, 'cli:x')
    assert Recorder.bodies == []


def test_environment_proxies_are_ignored(tmp_path, server, monkeypatch):
    for name in ('http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'):
        monkeypatch.setenv(name, 'http://127.0.0.1:9')     # a proxy that would capture the token
    monkeypatch.delenv('no_proxy', raising=False)
    monkeypatch.delenv('NO_PROXY', raising=False)
    b = make(tmp_path, env={'AXIOM_APPROVAL_WEBHOOK_URL': server})
    assert b.notify_held('demo-1', PAYLOAD, 'cli:x')['evidence_ref'].endswith('outcome:sent')
    assert len(Recorder.bodies) == 1


def test_decision_lookup_in_an_unsafe_state_dir_is_none(tmp_path):
    (tmp_path / 'real').mkdir()
    b = make(tmp_path / 'real')
    token, _ = b.issue('demo-1', PAYLOAD)
    b.decide(token, 'approve')
    home = tmp_path / 'home'
    home.mkdir()
    (home / 'axiom').symlink_to(tmp_path / 'real' / 'axiom')
    assert Bridge(home).decision_for('demo-1') is None


def test_deeply_nested_callback_is_refused_and_recorded(tmp_path, monkeypatch):
    b = make(tmp_path)
    with pytest.raises(BridgeError, match='not JSON'):
        b.handle_callback(b'[' * 4000)
    assert last(b)['evidence_ref'].endswith('reason:callback-is-not-json')

    class Deep:
        @staticmethod
        def loads(*a, **k):
            raise RecursionError('maximum recursion depth exceeded')
    monkeypatch.setattr(bridge_mod, 'json', Deep)   # decoder recursion, as fault-injected in review
    with pytest.raises(BridgeError, match='not JSON'):
        b.handle_callback(b'[[[]]]')
    token, _ = b.issue('demo-1', PAYLOAD)
    with pytest.raises(BridgeError, match='body is malformed'):
        b.decide(token, 'approve')
    monkeypatch.undo()
    assert last(b)['evidence_ref'].endswith('reason:token-body-is-malformed')


def test_rollback_failure_during_a_decision_is_never_read_as_approved(tmp_path, monkeypatch):
    from axiom_agent import audit_chain as ac
    b = make(tmp_path)
    b.chain.append('owner', 'demo.seed', {'I': 'PASS'}, 'demo:seed')
    token, _ = b.issue('demo-1', PAYLOAD)
    ino = os.stat(b.chain.path).st_ino
    for name in ('fsync', 'ftruncate'):
        real = getattr(ac.os, name)

        def flaky(fd, *a, _real=real, **k):
            if os.fstat(fd).st_ino == ino:
                raise OSError(5, 'injected EIO')
            return _real(fd, *a, **k)
        monkeypatch.setattr(ac.os, name, flaky)
    with pytest.raises(BridgeError, match='not recorded'):
        b.decide(token, 'approve')
    assert b.decision_for('demo-1') is None          # VOID marker; cut fails: reader refuses
    monkeypatch.undo()
    assert b.decision_for('demo-1') is None          # next lock holder cuts the voided bytes
    assert b.chain.verify().ok


def test_uncertain_decision_says_so_and_the_chain_decides(tmp_path, monkeypatch):
    from axiom_agent import audit_chain as ac
    b = make(tmp_path)
    b.chain.append('owner', 'demo.seed', {'I': 'PASS'}, 'demo:seed')
    token, _ = b.issue('demo-1', PAYLOAD)

    def uncertain(*a, **k):
        raise ac.AuditUncertain('write failed and could not be voided')
    monkeypatch.setattr(ac.Transaction, 'append', uncertain)
    with pytest.raises(BridgeError, match='outcome uncertain.*decision_for'):
        b.decide(token, 'approve')
