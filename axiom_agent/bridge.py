"""Approval bridge: single-use HMAC-SHA256 bearer tokens for held actions.

Token = base64url(canonical claims) + "." + hex HMAC-SHA256(key, "axiom-bridge-v1." + body).
Claims: v, action_id, payload_hash, exp (unix seconds), nonce. TTL is 15 minutes.
The HMAC proves this host issued the token for that action and payload; it does not
prove who answered. Whoever holds an unexpired, unused token can decide that action
once: it is a bearer capability, so the webhook that receives it must be the owner's.

The key is 32 random bytes at <home>/axiom/bridge.key, published 0600 only after a
complete, durable write, and never printed. A key that is not a 0600 regular file owned
by this user, or has the wrong length, is refused (fail closed).

Decisions are checked and recorded inside the audit chain's exclusive lock, the same
lock the approval hooks write under, so expiry, replay (a nonce already recorded) and
"action already decided" are evaluated against the exact chain the decision extends.
"""
import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from .audit_chain import (AuditChain, AuditError, AuditUncertain, canonical, entries_from, open_private,
                          open_state_dir, read_all, verify_bytes, write_all)

TTL_SECONDS = 15 * 60
KEY_BYTES = 32
KEY_FILE = 'bridge.key'
WEBHOOK_ENV = 'AXIOM_APPROVAL_WEBHOOK_URL'
DECISIONS = {'approve': 'APPROVED', 'reject': 'REJECTED'}
_DOMAIN = b'axiom-bridge-v1.'
_ACTION_ID = re.compile(r'[A-Za-z0-9_.:-]{1,64}\Z')
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_NONCE = re.compile(r'[A-Za-z0-9_-]{22}\Z')
_TOKEN = re.compile(r'([A-Za-z0-9_-]{1,512})\.([0-9a-f]{64})\Z')
_LOOPBACK = {'127.0.0.1', '::1', 'localhost'}
MAX_CALLBACK = 4096


class BridgeError(Exception):
    """A token, key, callback or webhook failed a check; nothing was approved."""


@dataclass(frozen=True)
class Claims:
    action_id: str
    payload_hash: str
    exp: int
    nonce: str

    @property
    def nonce_ref(self) -> str:
        return hashlib.sha256(self.nonce.encode('ascii')).hexdigest()[:32]


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _ref(text) -> str:
    raw = text.encode('utf-8', 'replace') if isinstance(text, str) else repr(type(text)).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


class Bridge:
    def __init__(self, home, *, chain: AuditChain | None = None, clock=time.time, environ=None):
        self.home = home
        self.chain = chain or AuditChain(home)
        self.clock = clock
        self.environ = os.environ if environ is None else environ

    @property
    def key_path(self) -> Path:
        return Path(self.home) / 'axiom' / KEY_FILE

    # ---- key ------------------------------------------------------------------------

    def key_status(self) -> str:
        try:
            self._key()
        except BridgeError as exc:
            return f'missing (run /axiom bridge init)' if 'missing' in str(exc) else f'refused: {exc}'
        return 'present (0600)'

    def init_key(self) -> str:
        """Create the key if absent. Returns a status line; never the key."""
        try:
            dir_fd = open_state_dir(self.home, create=True)
        except AuditError as exc:
            raise BridgeError(str(exc)) from None
        try:
            tmp = f'.bridge.key.{secrets.token_hex(8)}'
            fd = open_private(dir_fd, tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            try:
                try:
                    write_all(fd, secrets.token_bytes(KEY_BYTES))
                    os.fsync(fd)
                finally:
                    os.close(fd)
                # Publish atomically: the key name only ever points at a complete file.
                os.link(tmp, KEY_FILE, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.fsync(dir_fd)
            except FileExistsError:
                return f'bridge key already {self.key_status()}'
            finally:
                os.unlink(tmp, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        return 'bridge key created (0600)'

    def _key(self) -> bytes:
        try:
            dir_fd = open_state_dir(self.home, create=False)
            if dir_fd is None:
                raise BridgeError('bridge key missing (run /axiom bridge init)')
            try:
                fd = open_private(dir_fd, KEY_FILE, os.O_RDONLY, exact=0o600)
            finally:
                os.close(dir_fd)
        except AuditError as exc:
            raise BridgeError(f'bridge key refused: {exc}') from None
        if fd is None:
            raise BridgeError('bridge key missing (run /axiom bridge init)')
        try:
            key = os.read(fd, KEY_BYTES + 1)
        finally:
            os.close(fd)
        if len(key) != KEY_BYTES:
            raise BridgeError('bridge key has the wrong length')
        return key

    # ---- tokens ---------------------------------------------------------------------

    def issue(self, action_id: str, payload_hash: str) -> tuple[str, Claims]:
        if not isinstance(action_id, str) or not _ACTION_ID.match(action_id):
            raise BridgeError('action_id is invalid')
        if not isinstance(payload_hash, str) or not _HEX64.match(payload_hash):
            raise BridgeError('payload_hash must be a lowercase SHA-256 hex digest')
        key = self._key()
        claims = Claims(action_id, payload_hash, int(self.clock()) + TTL_SECONDS,
                        _b64(secrets.token_bytes(16)))
        body = _b64(canonical({'v': 1, 'action_id': claims.action_id,
                               'payload_hash': claims.payload_hash, 'exp': claims.exp,
                               'nonce': claims.nonce}))
        sig = hmac.new(key, _DOMAIN + body.encode('ascii'), hashlib.sha256).hexdigest()
        return f'{body}.{sig}', claims

    def _not_expired(self, claims: Claims) -> None:
        now = int(self.clock())
        if claims.exp <= now:
            raise BridgeError('token expired')
        if claims.exp > now + TTL_SECONDS:
            raise BridgeError('token expiry is beyond the 15-minute TTL')

    def check(self, token) -> Claims:
        """Signature, shape and expiry. Does not decide anything."""
        match = _TOKEN.match(token) if isinstance(token, str) else None
        if not match:
            raise BridgeError('token is malformed')
        body, sig = match.groups()
        expected = hmac.new(self._key(), _DOMAIN + body.encode('ascii'), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise BridgeError('signature is invalid')
        try:
            data = json.loads(_unb64(body))
        except (ValueError, RecursionError):
            raise BridgeError('token body is malformed') from None
        if (not isinstance(data, dict) or set(data) != {'v', 'action_id', 'payload_hash', 'exp', 'nonce'}
                or data['v'] != 1 or type(data['exp']) is not int
                or not isinstance(data['action_id'], str) or not _ACTION_ID.match(data['action_id'])
                or not isinstance(data['payload_hash'], str) or not _HEX64.match(data['payload_hash'])
                or not isinstance(data['nonce'], str) or not _NONCE.match(data['nonce'])):
            raise BridgeError('token claims are malformed')
        claims = Claims(data['action_id'], data['payload_hash'], data['exp'], data['nonce'])
        self._not_expired(claims)
        return claims

    def _decide(self, token, decision, payload_hash, actor) -> dict:
        if not isinstance(decision, str) or decision not in DECISIONS:
            raise BridgeError('decision must be approve or reject')
        if payload_hash is not None and (not isinstance(payload_hash, str)
                                         or not _HEX64.match(payload_hash)):
            raise BridgeError('payload_hash must be a lowercase SHA-256 hex digest')
        claims = self.check(token)
        if payload_hash is not None and not hmac.compare_digest(payload_hash, claims.payload_hash):
            raise BridgeError('payload changed since the token was issued')
        try:
            with self.chain.transaction() as tx:
                self._not_expired(claims)  # again, inside the lock
                if not tx.result.ok:
                    raise BridgeError('audit chain does not verify; refusing all decisions')
                prefix = f'action:{claims.action_id};'
                marker = f';nonce:{claims.nonce_ref}'
                for entry in tx.entries():
                    ref = entry['evidence_ref']
                    if entry['action_type'] == 'bridge.decision' and ref.endswith(marker):
                        raise BridgeError('token already used (replay)')
                    if entry['action_type'] in ('bridge.decision', 'approval.response') \
                            and ref.startswith(prefix):
                        raise BridgeError('action already decided')
                return tx.append(actor, 'bridge.decision', {'III': DECISIONS[decision]},
                                 f'action:{claims.action_id};payload:{claims.payload_hash}{marker}')
        except AuditUncertain as exc:
            raise BridgeError(f'decision outcome uncertain ({exc}); read decision_for() '
                              'before acting') from None
        except AuditError as exc:
            raise BridgeError(f'decision not recorded ({exc}); treat as not approved') from None

    def decide(self, token, decision, *, payload_hash=None, actor='owner') -> dict:
        """Verify and record a decision. Every refusal is recorded too, then raised."""
        try:
            return self._decide(token, decision, payload_hash, actor)
        except BridgeError as exc:
            self._record_refusal(token, str(exc))
            raise

    def handle_callback(self, body) -> dict:
        """Verify a JSON callback {token, decision[, payload_hash]} from the approval channel."""
        try:
            if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_CALLBACK:
                raise BridgeError('callback body is missing or too large')
            try:
                data = json.loads(bytes(body))
            except (ValueError, RecursionError):
                raise BridgeError('callback is not JSON') from None
            if not isinstance(data, dict) or not set(data) <= {'token', 'decision', 'payload_hash'}:
                raise BridgeError('callback fields are invalid')
        except BridgeError as exc:
            self._record_refusal(body if isinstance(body, str) else '', str(exc))
            raise
        return self.decide(data.get('token'), data.get('decision'),
                           payload_hash=data.get('payload_hash'))

    def _record_refusal(self, token, reason: str) -> None:
        slug = re.sub(r'[^a-z0-9]+', '-', reason.lower()).strip('-')[:80] or 'unknown'
        try:
            self.chain.append('operator', 'bridge.refused', {'III': 'REFUSED'},
                              f'token:{_ref(token)};reason:{slug}')
        except AuditError:
            pass  # The refusal stands either way; the caller still gets BridgeError.

    def decision_for(self, action_id: str) -> str | None:
        """APPROVED / REJECTED from a bridge decision, read from one verified snapshot."""
        try:
            data = self.chain.snapshot()
        except AuditError:
            return None
        if not verify_bytes(data).ok:
            return None
        prefix = f'action:{action_id};'
        for entry in entries_from(data):
            if entry['action_type'] == 'bridge.decision' and entry['evidence_ref'].startswith(prefix):
                return entry['article_checks']['III']
        return None

    # ---- webhook --------------------------------------------------------------------

    def webhook_url(self) -> str | None:
        url = self.environ.get(WEBHOOK_ENV, '')
        if not url:
            return None
        parts = urllib.parse.urlsplit(url)
        if parts.username or parts.password:
            raise BridgeError('webhook URL must not embed credentials')
        if parts.scheme == 'https' and parts.hostname:
            return url
        if parts.scheme == 'http' and parts.hostname in _LOOPBACK:
            return url
        raise BridgeError('webhook URL must be https (http only for loopback)')

    def webhook_status(self) -> str:
        try:
            url = self.webhook_url()
        except BridgeError as exc:
            return f'refused: {exc}'
        return 'not set' if url is None else f'set ({urllib.parse.urlsplit(url).scheme})'

    def notify_held(self, action_id: str, payload_hash: str, label: str, *, opener=None) -> dict | None:
        """Issue a token for a held action and POST a compact summary. Records the outcome."""
        url = self.webhook_url()
        if url is None:
            raise BridgeError(f'{WEBHOOK_ENV} is not set')
        head = self.chain.verify()
        if not head.ok:
            raise BridgeError('audit chain does not verify; no token is sent')
        token, claims = self.issue(action_id, payload_hash)
        summary = {'type': 'axiom.held', 'action_id': claims.action_id,
                   'label': re.sub(r'[^A-Za-z0-9 _.:/-]', '', str(label))[:80],
                   'payload_hash': claims.payload_hash, 'expires_at': claims.exp,
                   'token': token, 'decisions': sorted(DECISIONS),
                   'chain': {'valid': head.ok, 'records': head.count, 'head': head.head}}
        request = urllib.request.Request(url, data=canonical(summary), method='POST',
                                         headers={'Content-Type': 'application/json',
                                                  'User-Agent': 'hermes-axiom-agent-bridge/1'})
        # No environment proxies (the token must go only where the owner pointed it) and
        # no redirects.
        opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        try:
            with opener.open(request, timeout=5) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self._log_notify(claims, f'error-{exc.__class__.__name__.lower()}')
            raise BridgeError(f'webhook unreachable ({exc.__class__.__name__})') from None
        if not 200 <= status < 300:
            self._log_notify(claims, f'http-{status}')
            raise BridgeError(f'webhook answered HTTP {status}')
        return self._log_notify(claims, 'sent')

    def _log_notify(self, claims: Claims, outcome: str):
        try:
            return self.chain.append('operator', 'bridge.notify', {'III': 'HELD'},
                                     f'action:{claims.action_id};payload:{claims.payload_hash};'
                                     f'exp:{claims.exp};outcome:{outcome}')
        except AuditError:
            return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could send the token somewhere the owner did not configure; refuse it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
