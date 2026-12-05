"""Hash-chained, append-only audit log (audit_chain.jsonl).

Each line is one JSON entry. ``entry_hash`` is SHA-256 over the canonical JSON of the
entry without ``entry_hash``; ``prev_hash`` links to the previous entry ("0" * 64 for
the genesis entry). Any edit, insertion, deletion or reorder breaks the walk from
genesis. Truncating the newest entries can only be caught against a head hash kept
somewhere else, so every verify reports the head hash for the auditor to record.

Fail closed: invalid input, a corrupt chain head or an unsafe state path raises
AuditError and nothing is written.
"""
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


class AuditError(Exception):
    """The chain could not be written or read safely; nothing was recorded."""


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


def state_dir(home) -> Path:
    """Return ``<home>/axiom``, creating it 0700. A symlinked or foreign dir is refused."""
    path = Path(home) / 'axiom'
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise AuditError(f'state directory unavailable ({exc.__class__.__name__})') from None
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise AuditError('state directory is not a directory owned by this user')
    return path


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
    if compute_hash(entry) != entry['entry_hash']:
        return 'entry_hash does not match contents'
    if not isinstance(entry['timestamp_utc'], str) or not _TIME.match(entry['timestamp_utc']):
        return 'timestamp_utc is malformed'
    try:
        _validate(entry['actor'], entry['action_type'], entry['article_checks'], entry['evidence_ref'])
    except AuditError as exc:
        return str(exc)
    return ''


def _parse(line: bytes):
    try:
        return json.loads(line.decode('ascii'))
    except (UnicodeDecodeError, ValueError):
        return None


def _open_read(path: Path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AuditError(f'audit chain unreadable ({exc.__class__.__name__})') from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise AuditError('audit chain is not a regular file')
    return os.fdopen(fd, 'rb')


def iter_lines(path: Path):
    handle = _open_read(path)
    if handle is None:
        return
    with handle:
        for raw in handle:
            yield raw


def verify(path) -> VerifyResult:
    """Walk the chain from genesis; stop at the first entry that does not link."""
    prev, count = GENESIS, 0
    try:
        for raw in iter_lines(Path(path)):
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
    except AuditError as exc:
        return VerifyResult(False, count, count + 1, str(exc), prev)
    return VerifyResult(True, count, None, '', prev)


def _read_head(path: Path):
    """Return (seq, hash) of the last entry after checking that entry's own hash."""
    handle = _open_read(path)
    if handle is None:
        return 0, GENESIS
    with handle:
        size = handle.seek(0, os.SEEK_END)
        if size == 0:
            return 0, GENESIS
        start = max(0, size - MAX_LINE - 1)
        handle.seek(start)
        tail = handle.read()
    if not tail.endswith(b'\n'):
        raise AuditError('chain head is incomplete; run /axiom verify')
    lines = tail[:-1].split(b'\n')
    if start and len(lines) < 2:
        raise AuditError('chain head is oversized; run /axiom verify')
    entry = _parse(lines[-1])
    if (entry is None or tuple(sorted(entry)) != tuple(sorted(FIELDS))
            or type(entry['seq']) is not int or entry['seq'] < 1
            or compute_hash(entry) != entry['entry_hash']):
        raise AuditError('chain head is corrupt; run /axiom verify')
    return entry['seq'], entry['entry_hash']


class AuditChain:
    def __init__(self, home):
        self.home = home

    @property
    def path(self) -> Path:
        return Path(self.home) / 'axiom' / CHAIN_FILE

    def append(self, actor, action_type, article_checks, evidence_ref, *, timestamp=None) -> dict:
        _validate(actor, action_type, article_checks, evidence_ref)
        directory = state_dir(self.home)
        try:
            lock_fd = os.open(directory / 'audit_chain.lock',
                              os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        except OSError as exc:
            raise AuditError(f'audit lock unavailable ({exc.__class__.__name__})') from None
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            seq, prev = _read_head(directory / CHAIN_FILE)
            entry = {'seq': seq + 1, 'timestamp_utc': timestamp or utc_now(), 'actor': actor,
                     'action_type': action_type, 'article_checks': dict(article_checks),
                     'evidence_ref': evidence_ref, 'prev_hash': prev}
            entry['entry_hash'] = compute_hash(entry)
            line = canonical(entry) + b'\n'
            if len(line) > MAX_LINE:
                raise AuditError('entry is too large')
            try:
                fd = os.open(directory / CHAIN_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT
                             | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            except OSError as exc:
                raise AuditError(f'audit chain unwritable ({exc.__class__.__name__})') from None
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise AuditError('audit chain is not a regular file')
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            return entry
        finally:
            os.close(lock_fd)

    def entries(self):
        """Parsed entries in file order; stops at the first unparsable line."""
        for raw in iter_lines(self.path):
            entry = _parse(raw.rstrip(b'\n'))
            if not isinstance(entry, dict):
                return
            yield entry

    def verify(self) -> VerifyResult:
        return verify(self.path)


# ---- exports -------------------------------------------------------------------------

def _cell(value) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    if isinstance(value, dict):
        text = ';'.join(f'{key}={value[key]}' for key in sorted(value))
    # Spreadsheet formula guard: a leading = + - @ tab or CR is neutralised.
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def render(entries, fmt: str, result: VerifyResult) -> str:
    if fmt == 'jsonl':
        return ''.join(canonical(entry).decode('ascii') + '\n' for entry in entries)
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
                'td:nth-child(7),td:nth-child(8){word-break:break-all;max-width:18ch}'
                '.ok{color:#15803D}.bad{color:#D9381E}</style></head><body>\n'
                '<h1>Axiom audit chain</h1>\n'
                f'<p class="{status}">{html.escape(result.line())}</p>\n'
                f'<p>Head hash: {html.escape(result.head)}</p>\n'
                '<table><thead><tr>' + ''.join(f'<th>{f}</th>' for f in FIELDS) +
                '</tr></thead><tbody>\n' + rows + '</tbody></table></body></html>\n')
    raise AuditError('format must be jsonl, csv or html')


def export(chain: AuditChain, fmt: str, *, require_valid: bool, now=None) -> tuple[Path | None, VerifyResult]:
    """Write an export under <home>/axiom/exports. With require_valid a broken chain writes nothing."""
    if fmt not in ('jsonl', 'csv', 'html'):
        raise AuditError('format must be jsonl, csv or html')
    result = chain.verify()
    if require_valid and not result.ok:
        return None, result
    text = render(list(chain.entries()), fmt, result)
    out_dir = state_dir(chain.home) / 'exports'
    try:
        os.mkdir(out_dir, 0o700)
    except FileExistsError:
        pass
    if not stat.S_ISDIR(os.lstat(out_dir).st_mode):
        raise AuditError('exports path is not a directory')
    stamp = (now or datetime.now(timezone.utc)).strftime('%Y%m%dT%H%M%S%fZ')
    target = out_dir / f'audit-{stamp}.{fmt}'
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(text)
    return target, result
