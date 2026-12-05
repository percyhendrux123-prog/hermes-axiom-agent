"""Hash-chained, append-only audit log (audit_chain.jsonl).

Each line is one JSON entry. ``entry_hash`` is SHA-256 over the canonical JSON of the
entry without ``entry_hash``; ``prev_hash`` links to the previous entry ("0" * 64 for
the genesis entry). Any edit, insertion, deletion or reorder breaks the walk from
genesis. Truncating the newest entries can only be caught against a head hash kept
somewhere else, so every verify reports the head hash for the auditor to record.

Fail closed: invalid input, a chain that does not verify, an unsafe state path or a
failed write raises AuditError, and nothing (or nothing partial) is left recorded.
All state is reached through one pinned, owner-checked 0700 directory descriptor;
every file is checked for type, owner and private mode on the opened descriptor.
"""
from contextlib import contextmanager
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import stat

GENESIS = '0' * 64
FIELDS = ('seq', 'timestamp_utc', 'actor', 'action_type', 'article_checks',
          'evidence_ref', 'prev_hash', 'entry_hash')
ARTICLES = ('I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII', 'IX')
_ACTOR = re.compile(r'(owner|operator|worker:[A-Za-z0-9_.-]{1,64})\Z')
_ACTION = re.compile(r'[a-z][a-z0-9_.:-]{0,63}\Z')
_RESULT = re.compile(r'[A-Z][A-Z_]{0,23}\Z')
_EVIDENCE = re.compile(r'[\x21-\x7e]{1,256}\Z')
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_TIME = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z')
MAX_LINE = 4096
CHAIN_FILE = 'audit_chain.jsonl'
LOCK_FILE = 'audit_chain.lock'
PENDING_FILE = 'audit_chain.pending'
_OPEN = os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)


class AuditError(Exception):
    """The chain could not be written or read safely; nothing was recorded."""


class AuditUncertain(AuditError):
    """A write failed and could not be rolled back or voided: the chain, as read under the
    lock, is the only authority on whether the record exists."""


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int
    bad_seq: int | None = None
    reason: str = ''
    head: str = GENESIS

    def line(self) -> str:
        if self.ok:
            return f'VALID ({self.count} records verified)'
        return f'TAMPERED at seq {self.bad_seq}: {self.reason}'


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def compute_hash(entry: dict) -> str:
    body = {key: value for key, value in entry.items() if key != 'entry_hash'}
    return hashlib.sha256(canonical(body)).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


# ---- private state directory and files -----------------------------------------------

def _private(fd: int, what: str, *, directory=False, exact=None) -> int:
    info = os.fstat(fd)
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    mode = stat.S_IMODE(info.st_mode)
    if (not kind or info.st_uid != os.getuid() or mode & 0o077
            or (exact is not None and mode != exact)):
        os.close(fd)
        shape = 'directory' if directory else 'regular file'
        need = f'mode {exact:04o}' if exact is not None else 'no group or other access'
        raise AuditError(f'{what} must be a private {shape} owned by this user ({need})')
    return fd


def open_state_dir(home, *, create: bool) -> int | None:
    """Pinned descriptor for <home>/axiom (0700, owned, not a symlink); None if absent."""
    path = Path(home) / 'axiom'
    if create:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise AuditError(f'state directory unavailable ({exc.__class__.__name__})') from None
    try:
        return open_dir(path, 'state directory')
    except FileNotFoundError:
        if create:
            raise AuditError('state directory unavailable (FileNotFoundError)') from None
        return None


def open_dir(name, what: str, dir_fd=None) -> int:
    """Open a private directory without following a symlink. The lstat before and the
    fstat after must name the same inode, so a link or swap is refused even on kernels
    whose O_NOFOLLOW|O_DIRECTORY follows links. Raises FileNotFoundError if absent."""
    try:
        before = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISLNK(before.st_mode):
            raise AuditError(f'{what} unavailable or a symlink (symlink)')
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _OPEN, dir_fd=dir_fd)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise AuditError(f'{what} unavailable or a symlink ({exc.__class__.__name__})') from None
    after = os.fstat(fd)
    if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
        os.close(fd)
        raise AuditError(f'{what} changed while it was opened')
    return _private(fd, what, directory=True)


def open_private(dir_fd: int, name: str, flags: int, *, exact=None) -> int | None:
    """Open a file inside the state directory; None if absent and not created."""
    for attempt in range(5):
        try:
            fd = os.open(name, flags | _OPEN, 0o600, dir_fd=dir_fd)
            break
        except FileNotFoundError:
            # A concurrent O_CREAT of the same name can report ENOENT on macOS; retry.
            if not flags & os.O_CREAT:
                return None
        except OSError as exc:
            raise AuditError(f'{name} unavailable or a symlink ({exc.__class__.__name__})') from None
    else:
        raise AuditError(f'{name} could not be created')
    return _private(fd, name, exact=exact)


def read_all(fd: int) -> bytes:
    chunks = []
    while chunk := os.read(fd, 1 << 16):
        chunks.append(chunk)
    return b''.join(chunks)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError('short write')
        view = view[written:]


# ---- verification ---------------------------------------------------------------------

def _validate(actor, action_type, article_checks, evidence_ref):
    if not isinstance(actor, str) or not _ACTOR.match(actor):
        raise AuditError('actor must be owner, operator or worker:<name>')
    if not isinstance(action_type, str) or not _ACTION.match(action_type):
        raise AuditError('action_type is invalid')
    if not isinstance(article_checks, dict) or not article_checks:
        raise AuditError('article_checks must name at least one article')
    for article, result in article_checks.items():
        if article not in ARTICLES or not isinstance(result, str) or not _RESULT.match(result):
            raise AuditError('article_checks entry is invalid')
    if not isinstance(evidence_ref, str) or not _EVIDENCE.match(evidence_ref):
        raise AuditError('evidence_ref must be 1-256 printable characters without spaces')


def _check_entry(entry, expected_seq, prev_hash):
    """Return a reason string when the entry does not belong at this position."""
    if not isinstance(entry, dict) or tuple(sorted(entry)) != tuple(sorted(FIELDS)):
        return 'fields differ from the audit schema'
    if type(entry['seq']) is not int or entry['seq'] != expected_seq:
        return 'sequence break'
    if entry['prev_hash'] != prev_hash:
        return 'prev_hash does not link to the previous entry'
    if not isinstance(entry['entry_hash'], str) or not _HEX64.match(entry['entry_hash']):
        return 'entry_hash is malformed'
    if compute_hash(entry) != entry['entry_hash']:  # parsed JSON is always encodable
        return 'entry_hash does not match contents'
    if not isinstance(entry['timestamp_utc'], str) or not _TIME.match(entry['timestamp_utc']):
        return 'timestamp_utc is malformed'
    try:
        _validate(entry['actor'], entry['action_type'], entry['article_checks'], entry['evidence_ref'])
    except AuditError as exc:
        return str(exc)
    return ''


def _no_constants(name):
    raise ValueError(f'non-finite number {name}')


def _parse(line: bytes):
    try:
        # The schema has no floats; any float (including 1e999 -> inf) makes the line invalid.
        return json.loads(line.decode('ascii'), parse_constant=_no_constants,
                          parse_float=_no_constants)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def verify_bytes(data: bytes) -> VerifyResult:
    """Walk a chain snapshot from genesis; stop at the first entry that does not link."""
    prev, count = GENESIS, 0
    for raw in data.splitlines(keepends=True):
        seq = count + 1
        if not raw.endswith(b'\n') or len(raw) > MAX_LINE:
            return VerifyResult(False, count, seq, 'incomplete or oversized line', prev)
        entry = _parse(raw[:-1])
        reason = 'not valid JSON' if entry is None else _check_entry(entry, seq, prev)
        if reason:
            return VerifyResult(False, count, seq, reason, prev)
        if canonical(entry) + b'\n' != raw:
            return VerifyResult(False, count, seq, 'line is not in canonical form', prev)
        prev, count = entry['entry_hash'], seq
    return VerifyResult(True, count, None, '', prev)


def entries_from(data: bytes) -> list:
    """Parsed entries of a snapshot, in order; stops at the first unparsable line."""
    out = []
    for raw in data.splitlines():
        entry = _parse(raw)
        if not isinstance(entry, dict):
            break
        out.append(entry)
    return out


def verify(path) -> VerifyResult:
    """Verify a chain file anywhere (for example an exported copy)."""
    try:
        fd = os.open(path, os.O_RDONLY | _OPEN)
    except FileNotFoundError:
        return VerifyResult(True, 0)
    except OSError as exc:
        return VerifyResult(False, 0, 1, f'unreadable ({exc.__class__.__name__})')
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return VerifyResult(False, 0, 1, 'not a regular file')
        return verify_bytes(read_all(fd))
    finally:
        os.close(fd)


# ---- the chain ------------------------------------------------------------------------

class Transaction:
    """A locked, verified snapshot of the chain that only the lock holder may extend."""

    def __init__(self, dir_fd: int, data: bytes):
        self.dir_fd = dir_fd
        self.data = data
        self.result = verify_bytes(data)

    def entries(self) -> list:
        return entries_from(self.data)

    def append(self, actor, action_type, article_checks, evidence_ref, *, timestamp=None) -> dict:
        _validate(actor, action_type, article_checks, evidence_ref)
        if not self.result.ok:
            raise AuditError(f'chain does not verify ({self.result.line()}); refusing to extend it')
        entry = {'seq': self.result.count + 1, 'timestamp_utc': timestamp or utc_now(),
                 'actor': actor, 'action_type': action_type,
                 'article_checks': dict(article_checks), 'evidence_ref': evidence_ref,
                 'prev_hash': self.result.head}
        entry['entry_hash'] = compute_hash(entry)
        line = canonical(entry) + b'\n'
        if len(line) > MAX_LINE:
            raise AuditError('entry is too large')
        fd = open_private(self.dir_fd, CHAIN_FILE, os.O_RDWR | os.O_APPEND | os.O_CREAT)
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            if read_all(fd) != self.data:
                raise AuditError('chain changed outside the lock; refusing')
            size = len(self.data)
            digest = hashlib.sha256(line).hexdigest()
            try:
                _publish_marker(self.dir_fd, b'PENDING', size, digest)
            except OSError as exc:
                raise AuditError(f'could not mark the write ({exc.__class__.__name__}); nothing recorded') from None
            try:
                write_all(fd, line)
                os.fsync(fd)  # commit point
            except OSError as exc:
                _undo(self.dir_fd, fd, size, digest, exc)
            try:
                _clear_marker(self.dir_fd)
            except OSError:
                pass  # Committed; recovery keeps a complete line that matches a PENDING marker.
        finally:
            os.close(fd)
        self.data += line
        self.result = VerifyResult(True, entry['seq'], None, '', entry['entry_hash'])
        return entry


_MARKER = re.compile(rb'(PENDING|VOID) (\d{1,19}) ([0-9a-f]{64})\n\Z')


def _publish_marker(dir_fd: int, state: bytes, size: int, digest: str) -> None:
    """Write the marker under a temporary name, sync it, then rename it into place, so the
    marker is either absent or complete; a torn marker can never be read."""
    tmp = f'.pending.{os.getpid()}.{os.urandom(4).hex()}'
    fd = open_private(dir_fd, tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        try:
            write_all(fd, b'%s %d %s\n' % (state, size, digest.encode('ascii')))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, PENDING_FILE, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except OSError:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _clear_marker(dir_fd: int) -> None:
    try:
        os.unlink(PENDING_FILE, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    os.fsync(dir_fd)


def _undo(dir_fd: int, fd: int, size: int, digest: str, exc: OSError):
    """The record's write failed before its commit point. Cut it off; if that fails, publish
    VOID so every lock holder cuts it off first; if even that fails, say so."""
    name = exc.__class__.__name__
    try:
        os.ftruncate(fd, size)
        os.fsync(fd)
    except OSError:
        try:
            _publish_marker(dir_fd, b'VOID', size, digest)
        except OSError:
            raise AuditUncertain(f'write failed ({name}) and could not be voided; outcome '
                                 'uncertain, the chain is authoritative') from None
        raise AuditError(f'write failed ({name}); nothing recorded (rollback pending)') from None
    try:
        _clear_marker(dir_fd)
    except OSError:
        pass  # PENDING with nothing after `size`: recovery just clears it.
    raise AuditError(f'write failed ({name}); nothing recorded') from None


def _recover(dir_fd: int) -> None:
    """Resolve a marker left by an interrupted write, before anything reads the chain.
    PENDING + one complete line matching the marker's hash: committed, keep it.
    VOID, or a single torn line: cut the chain back to the marked size.
    Anything else (corrupt marker, shorter chain, foreign bytes): refuse; truncate nothing."""
    try:
        fd = open_private(dir_fd, PENDING_FILE, os.O_RDONLY)
        if fd is None:
            return
        try:
            raw = read_all(fd)
        finally:
            os.close(fd)
        match = _MARKER.match(raw)
        if not match:
            raise AuditError('pending-write marker is corrupt; refusing')
        state, size, digest = match.group(1), int(match.group(2)), match.group(3).decode('ascii')
        chain = open_private(dir_fd, CHAIN_FILE, os.O_RDWR | os.O_CREAT)
        try:
            os.lseek(chain, 0, os.SEEK_SET)
            data = read_all(chain)
            if len(data) < size:
                raise AuditError('chain is shorter than before the pending write; refusing')
            tail = data[size:]
            complete = tail.endswith(b'\n') and tail.count(b'\n') == 1
            matches = complete and hashlib.sha256(tail).hexdigest() == digest
            if tail and complete and not matches:
                raise AuditError('bytes after the pending write are not the marked record; refusing')
            if b'\n' in tail[:-1] or len(tail) > MAX_LINE:
                raise AuditError('more than one record after the pending write; refusing')
            if tail and (state == b'VOID' or not matches):
                os.ftruncate(chain, size)
                os.fsync(chain)
        finally:
            os.close(chain)
        _clear_marker(dir_fd)
    except OSError as exc:
        raise AuditError(f'pending write could not be resolved ({exc.__class__.__name__}); '
                         'refusing') from None


class AuditChain:
    def __init__(self, home):
        self.home = home

    @property
    def path(self) -> Path:
        return Path(self.home) / 'axiom' / CHAIN_FILE

    @contextmanager
    def transaction(self, *, create=True):
        """Exclusive lock shared by every writer (hooks and bridge), with a verified snapshot.
        Yields None when create is False and no state directory exists yet."""
        dir_fd = open_state_dir(self.home, create=create)
        if dir_fd is None:
            yield None
            return
        try:
            lock_fd = open_private(dir_fd, LOCK_FILE, os.O_RDWR | os.O_CREAT)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                _recover(dir_fd)
                fd = open_private(dir_fd, CHAIN_FILE, os.O_RDONLY)
                data = b''
                if fd is not None:
                    try:
                        data = read_all(fd)
                    finally:
                        os.close(fd)
                yield Transaction(dir_fd, data)
            finally:
                os.close(lock_fd)
        finally:
            os.close(dir_fd)

    def append(self, actor, action_type, article_checks, evidence_ref, *, timestamp=None) -> dict:
        _validate(actor, action_type, article_checks, evidence_ref)
        with self.transaction() as tx:
            return tx.append(actor, action_type, article_checks, evidence_ref, timestamp=timestamp)

    def snapshot(self) -> bytes:
        """One consistent read of the chain, taken under the writers' lock."""
        with self.transaction(create=False) as tx:
            return b'' if tx is None else tx.data

    def entries(self) -> list:
        return entries_from(self.snapshot())

    def verify(self) -> VerifyResult:
        try:
            return verify_bytes(self.snapshot())
        except AuditError as exc:
            return VerifyResult(False, 0, 1, str(exc))


# ---- exports -------------------------------------------------------------------------

def _cell(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    if isinstance(value, dict):
        text = ';'.join(f'{key}={value[key]}' for key in sorted(value))
    # Spreadsheet formula guard: a leading = + - @ tab or CR is neutralised.
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def render(data: bytes, fmt: str, result: VerifyResult) -> str:
    if fmt == 'jsonl':
        return data.decode('ascii', 'replace')
    entries = entries_from(data)
    if fmt == 'csv':
        out = io.StringIO()
        writer = csv.writer(out, lineterminator='\n')
        writer.writerow(FIELDS)
        for entry in entries:
            writer.writerow([_cell(entry.get(field, '')) for field in FIELDS])
        return out.getvalue()
    if fmt == 'html':
        rows = ''.join('<tr>' + ''.join(f'<td>{html.escape(_cell(entry.get(f, "")))}</td>'
                                         for f in FIELDS) + '</tr>\n' for entry in entries)
        status = 'ok' if result.ok else 'bad'
        return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
                '<title>Axiom audit chain export</title><style>'
                'body{font:13px ui-monospace,Menlo,monospace;margin:24px;color:#111}'
                'table{border-collapse:collapse;font-variant-numeric:tabular-nums}'
                'td,th{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}'
                'td:nth-child(6){word-break:break-all;max-width:48ch}'
                'td:nth-child(7),td:nth-child(8){word-break:break-all;max-width:16ch;font-size:11px}'
                '.ok{color:#15803D}.bad{color:#D9381E}</style></head><body>\n'
                '<h1>Axiom audit chain</h1>\n'
                f'<p class="{status}">{html.escape(result.line())}</p>\n'
                f'<p>Head hash: {html.escape(result.head)}</p>\n'
                '<table><thead><tr>' + ''.join(f'<th>{f}</th>' for f in FIELDS) +
                '</tr></thead><tbody>\n' + rows + '</tbody></table></body></html>\n')
    raise AuditError('format must be jsonl, csv or html')


def export(chain: AuditChain, fmt: str, *, require_valid: bool, now=None) -> tuple[Path | None, VerifyResult]:
    """Verify and render one snapshot into <home>/axiom/exports. With require_valid a
    chain that does not verify writes nothing."""
    if fmt not in ('jsonl', 'csv', 'html'):
        raise AuditError('format must be jsonl, csv or html')
    data = chain.snapshot()
    result = verify_bytes(data)
    if require_valid and not result.ok:
        return None, result
    text = render(data, fmt, result)
    dir_fd = open_state_dir(chain.home, create=True)
    try:
        try:
            os.mkdir('exports', 0o700, dir_fd=dir_fd)
        except FileExistsError:
            pass
        out_fd = open_dir('exports', 'exports directory', dir_fd)
        try:
            stamp = (now or datetime.now(timezone.utc)).strftime('%Y%m%dT%H%M%S%fZ')
            name = f'audit-{stamp}.{fmt}'
            fd = open_private(out_fd, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            try:
                write_all(fd, text.encode('utf-8'))
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(out_fd)
    finally:
        os.close(dir_fd)
    return Path(chain.home) / 'axiom' / 'exports' / name, result
