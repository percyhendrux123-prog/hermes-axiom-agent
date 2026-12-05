"""Audit chain: linking, tamper detection, fail-closed writes and auditor exports (synthetic data)."""
import csv
from datetime import datetime, timezone
import io
import json
import os
import stat

import pytest

from axiom_agent import audit_chain as ac
from axiom_agent.audit_chain import AuditChain, AuditError, GENESIS, export, render, verify


def fill(home, n=3):
    chain = AuditChain(home)
    for i in range(n):
        chain.append('worker:demo-worker' if i % 2 else 'operator', 'demo.action',
                     {'III': 'PASS', 'IX': 'PASS'}, f'demo:ref-{i}')
    return chain


def test_genesis_links_and_hashes(tmp_path):
    chain = fill(tmp_path)
    entries = list(chain.entries())
    assert [e['seq'] for e in entries] == [1, 2, 3]
    assert entries[0]['prev_hash'] == GENESIS
    assert all(b['prev_hash'] == a['entry_hash'] for a, b in zip(entries, entries[1:]))
    assert all(ac.compute_hash(e) == e['entry_hash'] for e in entries)
    assert list(entries[0]) == list(ac.FIELDS) or set(entries[0]) == set(ac.FIELDS)
    result = chain.verify()
    assert result.ok and result.line() == 'VALID (3 records verified)'
    assert result.head == entries[-1]['entry_hash']


def test_state_files_are_private(tmp_path):
    chain = fill(tmp_path, 1)
    assert stat.S_IMODE(os.stat(tmp_path / 'axiom').st_mode) == 0o700
    assert stat.S_IMODE(os.stat(chain.path).st_mode) == 0o600


@pytest.mark.parametrize('position', range(0, 400, 7))
def test_any_single_byte_tamper_fails_verification(tmp_path, position):
    chain = fill(tmp_path, 3)
    data = bytearray(chain.path.read_bytes())
    position %= len(data)
    data[position] = data[position] ^ 0x01
    chain.path.write_bytes(bytes(data))
    result = chain.verify()
    assert not result.ok
    assert result.line().startswith('TAMPERED at seq ')
    first_line_end = data.index(b'\n') + 1
    second_line_end = data.index(b'\n', first_line_end) + 1
    expected = 1 if position < first_line_end else 2 if position < second_line_end else 3
    # A flipped newline merges/splits lines; it is caught at that line or the next.
    assert result.bad_seq in (expected, expected + 1)


def test_one_byte_tamper_in_middle_record_names_its_seq(tmp_path):
    chain = fill(tmp_path, 3)
    lines = chain.path.read_bytes().split(b'\n')
    lines[1] = lines[1].replace(b'demo:ref-1', b'demo:ref-X')
    chain.path.write_bytes(b'\n'.join(lines))
    assert chain.verify().line() == 'TAMPERED at seq 2: entry_hash does not match contents'


def test_rehashed_edit_breaks_the_next_link(tmp_path):
    chain = fill(tmp_path, 3)
    entries = list(chain.entries())
    entries[1]['evidence_ref'] = 'demo:forged'
    entries[1]['entry_hash'] = ac.compute_hash(entries[1])
    chain.path.write_bytes(b''.join(ac.canonical(e) + b'\n' for e in entries))
    assert chain.verify().line() == 'TAMPERED at seq 3: prev_hash does not link to the previous entry'


def test_deleted_and_reordered_entries_are_caught(tmp_path):
    chain = fill(tmp_path, 3)
    lines = chain.path.read_bytes().splitlines(keepends=True)
    chain.path.write_bytes(lines[0] + lines[2])
    assert chain.verify().reason == 'sequence break'
    chain.path.write_bytes(lines[1] + lines[0])
    assert chain.verify().bad_seq == 1


@pytest.mark.parametrize('mutate, reason', [
    (lambda e: e.pop('actor'), 'fields differ from the audit schema'),
    (lambda e: e.update(seq='1'), 'sequence break'),
    (lambda e: e.update(entry_hash='XYZ'), 'entry_hash is malformed'),
])
def test_schema_breaks_are_named(tmp_path, mutate, reason):
    chain = fill(tmp_path, 1)
    entry = chain.entries()[0]
    mutate(entry)
    chain.path.write_bytes(ac.canonical(entry) + b'\n')
    assert chain.verify().reason == reason


@pytest.mark.parametrize('field, value, reason', [
    ('timestamp_utc', 'yesterday', 'timestamp_utc is malformed'),
    ('actor', 'root', 'actor must be owner, operator or worker:<name>'),
])
def test_rehashed_invalid_values_are_named(tmp_path, field, value, reason):
    chain = fill(tmp_path, 1)
    entry = chain.entries()[0]
    entry[field] = value
    entry['entry_hash'] = ac.compute_hash(entry)
    chain.path.write_bytes(ac.canonical(entry) + b'\n')
    assert chain.verify().reason == reason


def test_noncanonical_incomplete_and_garbage_lines(tmp_path):
    chain = fill(tmp_path, 1)
    entry = chain.entries()[0]
    chain.path.write_text(json.dumps(entry) + '\n')
    assert chain.verify().reason == 'line is not in canonical form'
    chain.path.write_bytes(ac.canonical(entry))
    assert chain.verify().reason == 'incomplete or oversized line'
    chain.path.write_bytes(b'\xff\xfe\n')
    assert chain.verify().reason == 'not valid JSON'


@pytest.mark.parametrize('args', [
    ('root', 'demo.x', {'I': 'PASS'}, 'demo:x'),
    ('worker:', 'demo.x', {'I': 'PASS'}, 'demo:x'),
    ('owner', 'Demo X', {'I': 'PASS'}, 'demo:x'),
    ('owner', 'demo.x', {}, 'demo:x'),
    ('owner', 'demo.x', ['I'], 'demo:x'),
    ('owner', 'demo.x', {'X': 'PASS'}, 'demo:x'),
    ('owner', 'demo.x', {'I': 'pass'}, 'demo:x'),
    ('owner', 'demo.x', {'I': 'PASS'}, 'has space'),
    ('owner', 'demo.x', {'I': 'PASS'}, ''),
    ('owner', 'demo.x', {'I': 'PASS'}, 'x' * 257),
    ('owner', 'demo.x', {'I': 'PASS'}, None),
])
def test_invalid_input_writes_nothing(tmp_path, args):
    with pytest.raises(AuditError):
        AuditChain(tmp_path).append(*args)
    assert not (tmp_path / 'axiom').exists()


def test_oversized_entry_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(ac, 'MAX_LINE', 100)
    with pytest.raises(AuditError, match='too large'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_entries_stop_at_garbage(tmp_path):
    chain = fill(tmp_path, 2)
    chain.path.write_bytes(chain.path.read_bytes() + b'garbage\n')
    assert len(list(chain.entries())) == 2


def test_csv_export_is_auditor_ready_and_formula_safe(tmp_path):
    chain = AuditChain(tmp_path)
    chain.append('owner', 'demo.x', {'III': 'APPROVED', 'IX': 'PASS'}, '=HYPERLINK("x")')
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    path, result = export(chain, 'csv', require_valid=True, now=now)
    assert result.ok and path.name == 'audit-20260102T030405000000Z.csv'
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    rows = list(csv.reader(io.StringIO(path.read_text())))
    assert rows[0] == list(ac.FIELDS)
    assert rows[1][4] == 'III=APPROVED;IX=PASS'
    assert rows[1][5].startswith("'=")
    assert rows[1][0] == '1'


def test_jsonl_export_round_trips_and_verifies(tmp_path):
    chain = fill(tmp_path, 3)
    path, result = export(chain, 'jsonl', require_valid=True)
    assert path.read_bytes() == chain.path.read_bytes()
    assert verify(path).line() == 'VALID (3 records verified)'


def test_html_export_escapes_and_shows_status(tmp_path):
    chain = AuditChain(tmp_path)
    chain.append('owner', 'demo.x', {'I': 'PASS'}, '<script>alert(1)</script>')
    path, _ = export(chain, 'html', require_valid=False)
    text = path.read_text()
    assert '<script>alert' not in text and '&lt;script&gt;' in text
    assert 'class="ok">VALID (1 records verified)' in text


def test_export_with_verify_refuses_a_tampered_chain(tmp_path):
    chain = fill(tmp_path, 2)
    chain.path.write_bytes(chain.path.read_bytes().replace(b'ref-0', b'ref-9'))
    path, result = export(chain, 'csv', require_valid=True)
    assert path is None and result.bad_seq == 1
    assert not (tmp_path / 'axiom' / 'exports').exists()
    path, result = export(chain, 'html', require_valid=False)
    assert 'class="bad">TAMPERED at seq 1' in path.read_text()


def test_concurrent_appenders_keep_one_chain(tmp_path):
    import threading
    chain = AuditChain(tmp_path)

    def work(i):
        for j in range(10):
            chain.append(f'worker:w{i}', 'demo.concurrent', {'VI': 'PASS'}, f'demo:{i}-{j}')

    threads = [threading.Thread(target=work, args=(i,)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert chain.verify().line() == 'VALID (40 records verified)'


def write_private(path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)


def test_empty_and_missing_chain_verify_as_zero(tmp_path):
    assert verify(tmp_path / 'nope.jsonl').line() == 'VALID (0 records verified)'
    assert AuditChain(tmp_path).verify().line() == 'VALID (0 records verified)'
    assert not (tmp_path / 'axiom').exists()          # reading creates nothing
    (tmp_path / 'axiom').mkdir(mode=0o700)
    write_private(tmp_path / 'axiom' / 'audit_chain.jsonl', b'')
    assert AuditChain(tmp_path).verify().count == 0
    assert AuditChain(tmp_path).append('owner', 'demo.first', {'I': 'PASS'}, 'demo:x')['seq'] == 1


@pytest.mark.parametrize('suffix', [
    b'{"seq":3}\n',                         # corrupt head
    None,                                   # incomplete head (newline removed)
    b'x' * (ac.MAX_LINE + 10) + b'\n',      # oversized head
])
def test_append_refuses_to_extend_a_chain_that_does_not_verify(tmp_path, suffix):
    chain = fill(tmp_path, 2)
    good = chain.path.read_bytes()
    chain.path.write_bytes(good[:-1] if suffix is None else good + suffix)
    with pytest.raises(AuditError, match='does not verify'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    chain.path.write_bytes(good)
    assert chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')['seq'] == 3


def test_noncanonical_head_is_not_extended(tmp_path):
    chain = fill(tmp_path, 2)
    lines = chain.path.read_bytes().splitlines(keepends=True)
    entry = json.loads(lines[1])
    chain.path.write_bytes(lines[0] + json.dumps(entry).encode() + b'\n')
    with pytest.raises(AuditError, match='canonical'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_symlinked_or_shared_state_directory_is_refused_for_read_and_write(tmp_path):
    real = tmp_path / 'real'
    real.mkdir()
    fill(real, 1)
    home = tmp_path / 'home'
    home.mkdir()
    (home / 'axiom').symlink_to(real / 'axiom')
    chain = AuditChain(home)
    with pytest.raises(AuditError, match='symlink'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert not chain.verify().ok and 'symlink' in chain.verify().reason
    other = tmp_path / 'other'
    (other / 'axiom').mkdir(parents=True, mode=0o700)
    (other / 'axiom').chmod(0o750)
    with pytest.raises(AuditError, match='private directory'):
        AuditChain(other).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    with pytest.raises(AuditError, match='unavailable'):
        AuditChain(tmp_path / 'missing' / 'deeper').append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_group_readable_chain_and_non_regular_files_are_refused(tmp_path):
    chain = fill(tmp_path, 1)
    chain.path.chmod(0o640)
    with pytest.raises(AuditError, match='private regular file'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert not chain.verify().ok
    chain.path.unlink()
    os.mkfifo(chain.path, 0o600)
    with pytest.raises(AuditError, match='private regular file'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert verify(chain.path).reason == 'not a regular file'


def test_symlinked_chain_and_lock_are_refused(tmp_path):
    (tmp_path / 'other').mkdir()
    fill(tmp_path / 'other', 1)
    (tmp_path / 'axiom').mkdir(mode=0o700)
    (tmp_path / 'axiom' / 'audit_chain.jsonl').symlink_to(tmp_path / 'other' / 'axiom' / 'audit_chain.jsonl')
    chain = AuditChain(tmp_path)
    assert not chain.verify().ok
    with pytest.raises(AuditError, match='symlink'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    (tmp_path / 'axiom' / 'audit_chain.jsonl').unlink()
    (tmp_path / 'axiom' / 'audit_chain.lock').unlink()
    (tmp_path / 'axiom' / 'audit_chain.lock').symlink_to(tmp_path / 'target')
    with pytest.raises(AuditError, match='lock unavailable'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert not (tmp_path / 'target').exists()
    assert verify(tmp_path / 'axiom' / 'audit_chain.lock').reason.startswith('unreadable')


def test_short_writes_are_completed_and_zero_writes_roll_back(tmp_path, monkeypatch):
    chain = fill(tmp_path, 1)
    real = os.write
    monkeypatch.setattr(ac.os, 'write', lambda fd, data: real(fd, bytes(data[:7])))
    chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:short')
    assert chain.verify().line() == 'VALID (2 records verified)'
    before = chain.path.read_bytes()
    monkeypatch.setattr(ac.os, 'write', lambda fd, data: 0)
    with pytest.raises(AuditError, match='nothing recorded'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:zero')
    monkeypatch.undo()
    assert chain.path.read_bytes() == before


def test_change_outside_the_lock_is_refused(tmp_path):
    chain = fill(tmp_path, 1)
    with chain.transaction() as tx:
        with open(chain.path, 'ab') as handle:
            handle.write(b'sneaked\n')
        with pytest.raises(AuditError, match='outside the lock'):
            tx.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_transaction_without_state_dir_yields_none(tmp_path):
    with AuditChain(tmp_path).transaction(create=False) as tx:
        assert tx is None
    assert AuditChain(tmp_path).entries() == []


def test_export_reads_one_snapshot(tmp_path, monkeypatch):
    chain = fill(tmp_path, 2)
    calls = []
    real = chain.snapshot

    def counted():
        calls.append(1)
        return real()
    monkeypatch.setattr(chain, 'snapshot', counted)
    path, result = export(chain, 'csv', require_valid=True)
    assert calls == [1] and result.count == 2
    assert len(path.read_text().splitlines()) == 3


def test_export_rejects_unknown_format_and_bad_dir(tmp_path):
    chain = fill(tmp_path, 1)
    with pytest.raises(AuditError):
        export(chain, 'xlsx', require_valid=False)
    with pytest.raises(AuditError):
        render(b'', 'pdf', chain.verify())
    write_private(tmp_path / 'axiom' / 'exports', b'not a dir')
    with pytest.raises(AuditError, match='exports directory unavailable'):
        export(chain, 'csv', require_valid=False)
    (tmp_path / 'axiom' / 'exports').unlink()
    (tmp_path / 'axiom' / 'exports').mkdir(mode=0o755)
    with pytest.raises(AuditError, match='exports directory must be a private'):
        export(chain, 'csv', require_valid=False)


def test_create_that_keeps_reporting_enoent_fails_closed(tmp_path, monkeypatch):
    (tmp_path / 'axiom').mkdir(mode=0o700)
    real = os.open

    def flaky(path, flags, *args, **kwargs):
        if flags & os.O_CREAT and kwargs.get('dir_fd') is not None:
            raise FileNotFoundError(path)
        return real(path, flags, *args, **kwargs)
    monkeypatch.setattr(ac.os, 'open', flaky)
    with pytest.raises(AuditError, match='could not be created'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_state_dir_removed_between_mkdir_and_open_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(ac.os, 'mkdir', lambda path, mode=0o777, **k: None)
    with pytest.raises(AuditError, match='unavailable'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_directory_swapped_while_opening_is_refused(tmp_path, monkeypatch):
    fill(tmp_path, 1)
    decoy = os.stat(tmp_path)
    real = os.stat

    def swapped(path, *a, **k):
        return decoy if k.get('follow_symlinks') is False else real(path, *a, **k)
    monkeypatch.setattr(ac.os, 'stat', swapped)
    with pytest.raises(AuditError, match='changed while it was opened'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_exports_symlink_is_refused(tmp_path):
    chain = fill(tmp_path, 1)
    (tmp_path / 'elsewhere').mkdir(mode=0o700)
    (tmp_path / 'axiom' / 'exports').symlink_to(tmp_path / 'elsewhere')
    with pytest.raises(AuditError, match='symlink'):
        export(chain, 'csv', require_valid=False)
    assert list((tmp_path / 'elsewhere').iterdir()) == []


def _fail(*a, **k):
    raise OSError('injected EIO')


def fail_after(monkeypatch, module, name, ok_calls, only_once=False):
    real, count = getattr(module, name), [0]

    def flaky(*a, **k):
        count[0] += 1
        if count[0] > ok_calls and not (only_once and count[0] > ok_calls + 1):
            raise OSError('injected EIO')
        return real(*a, **k)
    monkeypatch.setattr(module, name, flaky)


def test_same_length_change_after_snapshot_is_refused(tmp_path):
    chain = fill(tmp_path, 1)
    with chain.transaction() as tx:
        chain.path.write_bytes(chain.path.read_bytes().replace(b'ref-0', b'ref-9'))
        with pytest.raises(AuditError, match='outside the lock'):
            tx.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


@pytest.mark.parametrize('swap, reason', [('symlink', 'symlink'), ('fifo', 'private regular file')])
def test_chain_swapped_after_snapshot_is_refused(tmp_path, swap, reason):
    chain = fill(tmp_path, 1)
    (tmp_path / 'decoy').write_bytes(chain.path.read_bytes())
    with chain.transaction() as tx:
        chain.path.unlink()
        if swap == 'symlink':
            chain.path.symlink_to(tmp_path / 'decoy')
        else:
            os.mkfifo(chain.path, 0o600)
        with pytest.raises(AuditError, match=reason):
            tx.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert (tmp_path / 'decoy').read_bytes().count(b'\n') == 1


def test_non_finite_and_deeply_nested_lines_are_invalid_not_crashes(tmp_path):
    chain = fill(tmp_path, 2)
    data = chain.path.read_bytes()
    chain.path.write_bytes(data.replace(b'"seq":1', b'"seq":Infinity', 1))
    assert chain.verify().line() == 'TAMPERED at seq 1: not valid JSON'
    with pytest.raises(AuditError, match='does not verify'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    chain.path.write_bytes(b'[' * 3000 + b'\n')
    assert chain.verify().reason == 'not valid JSON'


# ---- interrupted writes: marker, rollback, void, uncertain -----------------------------

def on_file(monkeypatch, name, path, times=None):
    """Make os.<name> raise EIO only for descriptors of `path` (by inode), `times` times."""
    real, ino, left = getattr(ac.os, name), os.stat(path).st_ino, [times]

    def flaky(fd, *a, **k):
        if isinstance(fd, int) and os.fstat(fd).st_ino == ino and (left[0] is None or left[0] > 0):
            if left[0] is not None:
                left[0] -= 1
            raise OSError(5, 'injected EIO')
        return real(fd, *a, **k)
    monkeypatch.setattr(ac.os, name, flaky)


def marker(tmp_path):
    path = tmp_path / 'axiom' / ac.PENDING_FILE
    return path.read_bytes() if path.exists() else None


def leftovers(tmp_path):
    return sorted(p.name for p in (tmp_path / 'axiom').iterdir() if p.name.startswith('.pending'))


def test_failed_commit_is_rolled_back_and_nothing_is_recorded(tmp_path, monkeypatch):
    chain = fill(tmp_path, 2)
    before = chain.path.read_bytes()
    on_file(monkeypatch, 'fsync', chain.path, times=1)          # the record's fsync fails once
    with pytest.raises(AuditError, match='write failed .*nothing recorded$'):
        chain.append('owner', 'demo.approve', {'III': 'APPROVED'}, 'demo:x')
    assert chain.path.read_bytes() == before and marker(tmp_path) is None
    assert leftovers(tmp_path) == []


def test_failed_rollback_publishes_void_and_readers_refuse_until_cut(tmp_path, monkeypatch):
    chain = fill(tmp_path, 2)
    on_file(monkeypatch, 'fsync', chain.path)
    on_file(monkeypatch, 'ftruncate', chain.path)
    with pytest.raises(AuditError, match='rollback pending') as caught:
        chain.append('owner', 'bridge.decision', {'III': 'APPROVED'}, 'action:demo-1;payload:x')
    assert not isinstance(caught.value, ac.AuditUncertain)
    assert marker(tmp_path).startswith(b'VOID ')
    assert chain.path.read_bytes().count(b'\n') == 3            # the voided bytes are on disk
    assert not chain.verify().ok                                 # cannot cut yet: refuse
    monkeypatch.undo()
    assert chain.verify().line() == 'VALID (2 records verified)'  # next lock holder cuts it
    assert marker(tmp_path) is None


def test_unvoidable_failure_is_reported_uncertain_and_the_chain_decides(tmp_path, monkeypatch):
    chain = fill(tmp_path, 2)
    on_file(monkeypatch, 'fsync', chain.path)
    on_file(monkeypatch, 'ftruncate', chain.path)
    real = ac._publish_marker
    calls = []

    def second_fails(*a):
        calls.append(a[1])
        if len(calls) > 1:
            raise OSError(5, 'injected EIO')
        return real(*a)
    monkeypatch.setattr(ac, '_publish_marker', second_fails)
    with pytest.raises(ac.AuditUncertain, match='uncertain'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert calls == [b'PENDING', b'VOID']
    monkeypatch.undo()
    # The complete record matches its PENDING marker, so it is kept: the caller was told the
    # outcome is uncertain and that the chain decides.
    assert chain.verify().line() == 'VALID (3 records verified)'
    assert marker(tmp_path) is None


def test_marker_clear_failure_after_commit_keeps_the_record(tmp_path, monkeypatch):
    chain = fill(tmp_path, 1)

    def broken(dir_fd):
        raise OSError(5, 'injected EIO')
    monkeypatch.setattr(ac, '_clear_marker', broken)
    entry = chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')   # committed: success
    assert marker(tmp_path).startswith(b'PENDING ')
    monkeypatch.undo()
    assert chain.verify().line() == 'VALID (2 records verified)'
    assert chain.entries()[-1] == entry and marker(tmp_path) is None


def test_clear_failure_after_a_clean_rollback_is_harmless(tmp_path, monkeypatch):
    chain = fill(tmp_path, 1)
    before = chain.path.read_bytes()
    on_file(monkeypatch, 'fsync', chain.path, times=1)
    monkeypatch.setattr(ac, '_clear_marker', _fail)
    with pytest.raises(AuditError, match='nothing recorded$'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    monkeypatch.undo()
    assert marker(tmp_path).startswith(b'PENDING ')
    assert chain.verify().line() == 'VALID (1 records verified)'
    assert chain.path.read_bytes() == before and marker(tmp_path) is None


def test_write_is_not_attempted_when_it_cannot_be_marked(tmp_path, monkeypatch):
    chain = fill(tmp_path, 1)
    before = chain.path.read_bytes()
    monkeypatch.setattr(ac.os, 'replace', _fail)
    with pytest.raises(AuditError, match='could not mark'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    monkeypatch.undo()
    assert chain.path.read_bytes() == before
    assert marker(tmp_path) is None and leftovers(tmp_path) == []


def test_marker_publish_failure_and_temp_cleanup_failure_still_refuse(tmp_path, monkeypatch):
    chain = fill(tmp_path, 1)
    monkeypatch.setattr(ac.os, 'replace', _fail)
    monkeypatch.setattr(ac.os, 'unlink', _fail)
    with pytest.raises(AuditError, match='could not mark'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_torn_record_after_pending_marker_is_cut(tmp_path):
    chain = fill(tmp_path, 1)
    before = chain.path.read_bytes()
    with open(chain.path, 'ab') as handle:
        handle.write(b'{"seq":2,"timest')                         # crash mid-write
    dir_fd = os.open(tmp_path / 'axiom', os.O_RDONLY)
    try:
        ac._publish_marker(dir_fd, b'PENDING', len(before), '0' * 64)
        ac._clear_marker(dir_fd)
        ac._clear_marker(dir_fd)                                 # clearing twice is a no-op
        ac._publish_marker(dir_fd, b'PENDING', len(before), '0' * 64)
    finally:
        os.close(dir_fd)
    assert chain.verify().line() == 'VALID (1 records verified)'
    assert chain.path.read_bytes() == before


@pytest.mark.parametrize('content, extra, reason', [
    (b'PENDING 12', b'', 'marker is corrupt'),
    (b'PENDING 999999 ' + b'0' * 64 + b'\n', b'', 'shorter'),
    (None, b'{"foreign":1}\n', 'not the marked record'),
    (None, b'a\nb\n', 'more than one record'),
])
def test_bad_markers_or_foreign_bytes_refuse_and_truncate_nothing(tmp_path, content, extra, reason):
    chain = fill(tmp_path, 1)
    size = len(chain.path.read_bytes())
    with open(chain.path, 'ab') as handle:
        handle.write(extra)
    before = chain.path.read_bytes()
    write_private(tmp_path / 'axiom' / ac.PENDING_FILE,
                  content or b'PENDING %d %s\n' % (size, b'0' * 64))
    with pytest.raises(AuditError, match=reason):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert not chain.verify().ok
    assert chain.path.read_bytes() == before


def test_unreadable_marker_makes_readers_refuse_not_crash(tmp_path, monkeypatch):
    chain = fill(tmp_path, 1)
    write_private(tmp_path / 'axiom' / ac.PENDING_FILE, b'PENDING 0 ' + b'0' * 64 + b'\n')
    on_file(monkeypatch, 'read', tmp_path / 'axiom' / ac.PENDING_FILE)
    result = chain.verify()
    assert not result.ok and 'could not be resolved' in result.reason
    from axiom_agent.bridge import Bridge
    assert Bridge(tmp_path, chain=chain).decision_for('demo-1') is None


def test_floats_and_overflowing_numbers_are_invalid_lines(tmp_path):
    chain = fill(tmp_path, 2)
    data = chain.path.read_bytes()
    for literal in (b'1e999', b'1.5', b'-1e999'):
        chain.path.write_bytes(data.replace(b'"seq":1', b'"seq":' + literal, 1))
        assert chain.verify().line() == 'TAMPERED at seq 1: not valid JSON'
