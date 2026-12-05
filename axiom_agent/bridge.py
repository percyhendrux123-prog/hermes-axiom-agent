"""Signed approval bridge: single-use HMAC-SHA256 tokens for held actions.

Token = base64url(canonical claims) + "." + hex HMAC-SHA256(key, "axiom-bridge-v1." + body).
Claims: v, action_id, payload_hash, exp (unix seconds), nonce. TTL is 15 minutes.
The key is 32 random bytes at <home>/axiom/bridge.key, created 0600 and never printed.
A key file that is not a 0600 regular file owned by this user is refused (fail closed).

On a held action the bridge POSTs a compact summary (no raw payload) to
AXIOM_APPROVAL_WEBHOOK_URL. A decision comes back as a token plus approve/reject;
it is accepted once, only before expiry, only with a valid signature, and is
recorded in the audit chain before it is reported as accepted.
"""
import base64
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
import urllib.error
import urllib.parse
import urllib.request

from .audit_chain import AuditChain, AuditError, canonical, state_dir

TTL_SECONDS = 15 * 60
KEY_BYTES = 32
WEBHOOK_ENV = 'AXIOM_APPROVAL_WEBHOOK_URL'
DECISIONS = {'approve': 'APPROVED', 'reject': 'REJECTED'}
_DOMAIN = b'axiom-bridge-v1.'
_ACTION_ID = re.compile(r'[A-Za-z0-9_.:-]{1,64}\Z')
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_NONCE = re.compile(r'[A-Za-z0-9_-]{22}\Z')
_TOKEN = re.compile(r'([A-Za-z0-9_-]{1,512})\.([0-9a-f]{64})\Z')
_LOOPBACK = {'127.0.0.1', '::1', 'localhost'}
MAX_CALLBACK = 4096
MAX_NONCES = 10000


class BridgeError(Exception):
    """A token, key, callback or webhook failed a check; nothing was approved."""


@dataclass(frozen=True)
class Claims:
    action_id: str
    payload_hash: str
    exp: int
    nonce: str


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class Bridge:
    def __init__(self, home, *, chain: AuditChain | None = None, clock=time.time, environ=None):
        self.home = home
        self.chain = chain or AuditChain(home)
        self.clock = clock
        self.environ = os.environ if environ is None else environ

    @property
    def key_path(self) -> Path:
        return Path(self.home) / 'axiom' / 'bridge.key'

    # ---- key ------------------------------------------------------------------------

    def key_status(self) -> str:
        try:
            self._load_key()
        except FileNotFoundError:
            return 'missing (run /axiom bridge init)'
        except BridgeError as exc:
            return f'refused: {exc}'
        return 'present (0600)'

    def init_key(self) -> str:
        """Create the key if absent. Returns a status line; never the key."""
        directory = state_dir(self.home)
        try:
            fd = os.open(directory / 'bridge.key',
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            return f'bridge key already {self.key_status()}'
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, secrets.token_bytes(KEY_BYTES))
            os.fsync(fd)
        finally:
            os.close(fd)
        return 'bridge key created (0600)'

    def _load_key(self) -> bytes:
        try:
            fd = os.open(self.key_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise BridgeError(f'bridge key unreadable ({exc.__class__.__name__})') from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise BridgeError('bridge key is not a regular file')
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise BridgeError('bridge key must be mode 0600 and owned by this user')
            key = os.read(fd, KEY_BYTES + 1)
        finally:
            os.close(fd)
        if len(key) != KEY_BYTES:
            raise BridgeError('bridge key has the wrong length')
        return key

    def _key(self) -> bytes:
        try:
            return self._load_key()
        except FileNotFoundError:
            raise BridgeError('bridge key missing (run /axiom bridge init)') from None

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

    def check(self, token: str) -> Claims:
        """Signature, shape and expiry. Does not consume the nonce."""
        match = _TOKEN.match(token) if isinstance(token, str) else None
        if not match:
            raise BridgeError('token is malformed')
        body, sig = match.groups()
        expected = hmac.new(self._key(), _DOMAIN + body.encode('ascii'), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise BridgeError('signature is invalid')
        try:
            data = json.loads(_unb64(body))
        except ValueError:
            raise BridgeError('token body is malformed') from None
        if (not isinstance(data, dict) or set(data) != {'v', 'action_id', 'payload_hash', 'exp', 'nonce'}
                or data['v'] != 1 or type(data['exp']) is not int
                or not isinstance(data['action_id'], str) or not _ACTION_ID.match(data['action_id'])
                or not isinstance(data['payload_hash'], str) or not _HEX64.match(data['payload_hash'])
                or not isinstance(data['nonce'], str) or not _NONCE.match(data['nonce'])):
            raise BridgeError('token claims are malformed')
        now = int(self.clock())
        if data['exp'] <= now:
            raise BridgeError('token expired')
        if data['exp'] > now + TTL_SECONDS:
            raise BridgeError('token expiry is beyond the 15-minute TTL')
        return Claims(data['action_id'], data['payload_hash'], data['exp'], data['nonce'])

    def _consume(self, claims: Claims) -> None:
        """Record the nonce as used; a second use is a replay. Locked across processes."""
        directory = state_dir(self.home)
        try:
            fd = os.open(directory / 'bridge_nonces.json',
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        except OSError as exc:
            raise BridgeError(f'nonce store unavailable ({exc.__class__.__name__})') from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise BridgeError('nonce store is not a regular file')
            fcntl.flock(fd, fcntl.LOCK_EX)
            raw = b''
            while chunk := os.read(fd, 65536):
                raw += chunk
            try:
                used = json.loads(raw) if raw else {}
            except ValueError:
                used = None
            if not isinstance(used, dict) or not all(
                    isinstance(k, str) and type(v) is int for k, v in used.items()):
                raise BridgeError('nonce store is corrupt; refusing all decisions')
            if claims.nonce in used:
                raise BridgeError('token already used (replay)')
            now = int(self.clock())
            used = {nonce: exp for nonce, exp in used.items() if exp > now}
            if len(used) >= MAX_NONCES:
                raise BridgeError('too many live tokens; refusing')
            used[claims.nonce] = claims.exp
            data = canonical(used)
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    def decide(self, token, decision, *, payload_hash=None,
               actor: str = 'owner') -> dict:
        """Verify and record a decision. Every refusal is recorded too, then raised."""
        try:
            if decision not in DECISIONS:
                raise BridgeError('decision must be approve or reject')
            claims = self.check(token)
            if payload_hash is not None and not hmac.compare_digest(
                    str(payload_hash), claims.payload_hash):
                raise BridgeError('payload changed since the token was issued')
            self._consume(claims)
            if not self.chain.verify().ok:
                raise BridgeError('audit chain does not verify; refusing all decisions')
            prefix = f'action:{claims.action_id};'
            if any(entry['action_type'] in ('bridge.decision', 'approval.response')
                   and entry['evidence_ref'].startswith(prefix) for entry in self.chain.entries()):
                raise BridgeError('action already decided')
        except BridgeError as exc:
            self._record_refusal(token, str(exc))
            raise
        try:
            return self.chain.append(
                actor, 'bridge.decision', {'III': DECISIONS[decision]},
                f'action:{claims.action_id};payload:{claims.payload_hash};'
                f'nonce:{hashlib.sha256(claims.nonce.encode()).hexdigest()[:16]}')
        except AuditError as exc:
            raise BridgeError(f'decision not recorded ({exc}); treat as not approved') from None

    def _record_refusal(self, token, reason: str) -> None:
        digest = hashlib.sha256(token.encode('utf-8', 'replace') if isinstance(token, str)
                                else b'').hexdigest()[:16]
        slug = re.sub(r'[^a-z0-9]+', '-', reason.lower()).strip('-')[:80] or 'unknown'
        try:
            self.chain.append('operator', 'bridge.refused', {'III': 'REFUSED'},
                              f'token:{digest};reason:{slug}')
        except AuditError:
            pass  # The refusal stands either way; the caller still gets BridgeError.

    def handle_callback(self, body: bytes) -> dict:
        """Verify a JSON callback {token, decision[, payload_hash]} from the approval channel."""
        if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_CALLBACK:
            raise BridgeError('callback body is missing or too large')
        try:
            data = json.loads(bytes(body))
        except ValueError:
            raise BridgeError('callback is not JSON') from None
        if not isinstance(data, dict) or not set(data) <= {'token', 'decision', 'payload_hash'}:
            raise BridgeError('callback fields are invalid')
        return self.decide(data.get('token'), data.get('decision'),
                           payload_hash=data.get('payload_hash'))

    def decision_for(self, action_id: str) -> str | None:
        """APPROVED / REJECTED from a bridge decision, only if the chain verifies; else None."""
        if not self.chain.verify().ok:
            return None
        found = None
        prefix = f'action:{action_id};'
        for entry in self.chain.entries():
            if entry['action_type'] == 'bridge.decision' and entry['evidence_ref'].startswith(prefix):
                found = entry['article_checks']['III']
        return found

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
        token, claims = self.issue(action_id, payload_hash)
        head = self.chain.verify()
        summary = {'type': 'axiom.held', 'action_id': claims.action_id,
                   'label': re.sub(r'[^A-Za-z0-9 _.:/-]', '', str(label))[:80],
                   'payload_hash': claims.payload_hash, 'expires_at': claims.exp,
                   'token': token, 'decisions': sorted(DECISIONS),
                   'chain': {'valid': head.ok, 'records': head.count, 'head': head.head}}
        request = urllib.request.Request(url, data=canonical(summary), method='POST',
                                         headers={'Content-Type': 'application/json',
                                                  'User-Agent': 'hermes-axiom-agent-bridge/1'})
        opener = opener or urllib.request.build_opener(_NoRedirect)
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
