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


def test_symlinked_or_directory_key_is_refused(tmp_path):
    b = make(tmp_path)
    real = tmp_path / 'elsewhere.key'
    os.rename(b.key_path, real)
    b.key_path.symlink_to(real)
    assert 'unreadable' in b.key_status()
    b.key_path.unlink()
    b.key_path.mkdir()
    assert 'regular file' in b.key_status()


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


def test_corrupt_or_unsafe_nonce_store_refuses_all(tmp_path):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)
    store = tmp_path / 'axiom' / 'bridge_nonces.json'
    store.write_text('{"x": "not-int"}')
    with pytest.raises(BridgeError, match='corrupt'):
        b.decide(token, 'approve')
    store.write_text('not json')
    with pytest.raises(BridgeError, match='corrupt'):
        b.decide(token, 'approve')
    store.unlink()
    store.symlink_to(tmp_path / 'target')
    with pytest.raises(BridgeError, match='unavailable'):
        b.decide(token, 'approve')
    store.unlink()
    os.mkfifo(store)
    with pytest.raises(BridgeError, match='regular file'):
        b.decide(token, 'approve')


def test_expired_nonces_are_pruned_and_store_is_bounded(tmp_path, monkeypatch):
    clock = Clock()
    b = make(tmp_path, clock=clock)
    old, _ = b.issue('demo-old', PAYLOAD)
    b.decide(old, 'approve')
    clock.now += TTL_SECONDS + 1
    fresh, claims = b.issue('demo-new', PAYLOAD)
    b.decide(fresh, 'approve')
    store = json.loads((tmp_path / 'axiom' / 'bridge_nonces.json').read_text())
    assert list(store) == [claims.nonce]
    monkeypatch.setattr(bridge_mod, 'MAX_NONCES', 1)
    third, _ = b.issue('demo-3', PAYLOAD)
    with pytest.raises(BridgeError, match='too many'):
        b.decide(third, 'approve')


def test_unrecordable_decision_is_not_approved(tmp_path, monkeypatch):
    b = make(tmp_path)
    token, _ = b.issue('demo-1', PAYLOAD)

    def broken(*a, **k):
        raise AuditError('disk full')
    monkeypatch.setattr(b.chain, 'append', broken)
    with pytest.raises(BridgeError, match='not recorded'):
        b.decide(token, 'approve')
    with pytest.raises(BridgeError, match='replay'):   # refusal logging also fails quietly
        b.decide(token, 'approve')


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
