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


def test_empty_and_missing_chain_verify_as_zero(tmp_path):
    assert verify(tmp_path / 'nope.jsonl').line() == 'VALID (0 records verified)'
    (tmp_path / 'axiom').mkdir()
    (tmp_path / 'axiom' / 'audit_chain.jsonl').write_bytes(b'')
    assert AuditChain(tmp_path).verify().count == 0
    assert AuditChain(tmp_path).append('owner', 'demo.first', {'I': 'PASS'}, 'demo:x')['seq'] == 1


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
    entry = next(chain.entries())
    mutate(entry)
    chain.path.write_bytes(ac.canonical(entry) + b'\n')
    assert chain.verify().reason == reason


@pytest.mark.parametrize('field, value, reason', [
    ('timestamp_utc', 'yesterday', 'timestamp_utc is malformed'),
    ('actor', 'root', 'actor must be owner, operator or worker:<name>'),
])
def test_rehashed_invalid_values_are_named(tmp_path, field, value, reason):
    chain = fill(tmp_path, 1)
    entry = next(chain.entries())
    entry[field] = value
    entry['entry_hash'] = ac.compute_hash(entry)
    chain.path.write_bytes(ac.canonical(entry) + b'\n')
    assert chain.verify().reason == reason


def test_noncanonical_incomplete_and_garbage_lines(tmp_path):
    chain = fill(tmp_path, 1)
    entry = next(chain.entries())
    chain.path.write_text(json.dumps(entry) + '\n')
    assert chain.verify().reason == 'line is not in canonical form'
    chain.path.write_bytes(ac.canonical(entry))
    assert chain.verify().reason == 'incomplete or oversized line'
    chain.path.write_bytes(b'\xff\xfe\n')
    assert chain.verify().reason == 'not valid JSON'


def test_append_refuses_a_corrupt_or_incomplete_head(tmp_path):
    chain = fill(tmp_path, 2)
    good = chain.path.read_bytes()
    chain.path.write_bytes(good + b'{"seq":3}\n')
    with pytest.raises(AuditError, match='corrupt'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    chain.path.write_bytes(good[:-1])
    with pytest.raises(AuditError, match='incomplete'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    chain.path.write_bytes(good + b'x' * (ac.MAX_LINE + 10) + b'\n')
    with pytest.raises(AuditError, match='oversized'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    chain.path.write_bytes(good)
    assert chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')['seq'] == 3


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


def test_unsafe_state_paths_fail_closed(tmp_path):
    (tmp_path / 'real').mkdir()
    (tmp_path / 'axiom').symlink_to(tmp_path / 'real')
    with pytest.raises(AuditError, match='not a directory owned'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    with pytest.raises(AuditError, match='unavailable'):
        AuditChain(tmp_path / 'missing' / 'deeper').append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_non_regular_chain_file_fails_closed(tmp_path):
    (tmp_path / 'axiom').mkdir()
    os.mkfifo(tmp_path / 'axiom' / 'audit_chain.jsonl')
    chain = AuditChain(tmp_path)
    with pytest.raises(AuditError, match='regular file'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert chain.verify().reason == 'audit chain is not a regular file'


def test_symlinked_chain_file_is_refused(tmp_path):
    (tmp_path / 'other').mkdir()
    fill(tmp_path / 'other', 1)
    (tmp_path / 'axiom').mkdir()
    (tmp_path / 'axiom' / 'audit_chain.jsonl').symlink_to(tmp_path / 'other' / 'axiom' / 'audit_chain.jsonl')
    chain = AuditChain(tmp_path)
    assert not chain.verify().ok
    with pytest.raises(AuditError, match='unreadable'):
        chain.append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_append_refuses_symlinked_chain_when_head_is_empty(tmp_path, monkeypatch):
    (tmp_path / 'axiom').mkdir()
    monkeypatch.setattr(ac, '_read_head', lambda path: (0, GENESIS))
    (tmp_path / 'axiom' / 'audit_chain.jsonl').symlink_to(tmp_path / 'target')
    with pytest.raises(AuditError, match='unwritable'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    assert not (tmp_path / 'target').exists()


def test_symlinked_lock_is_refused(tmp_path):
    (tmp_path / 'axiom').mkdir()
    (tmp_path / 'axiom' / 'audit_chain.lock').symlink_to(tmp_path / 'target')
    with pytest.raises(AuditError, match='lock unavailable'):
        AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')


def test_append_refuses_fifo_after_head_check(tmp_path, monkeypatch):
    (tmp_path / 'axiom').mkdir()
    monkeypatch.setattr(ac, '_read_head', lambda path: (0, GENESIS))
    path = tmp_path / 'axiom' / 'audit_chain.jsonl'
    os.mkfifo(path)
    reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(AuditError, match='regular file'):
            AuditChain(tmp_path).append('owner', 'demo.x', {'I': 'PASS'}, 'demo:x')
    finally:
        os.close(reader)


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


def test_export_rejects_unknown_format_and_bad_dir(tmp_path):
    chain = fill(tmp_path, 1)
    with pytest.raises(AuditError):
        export(chain, 'xlsx', require_valid=False)
    with pytest.raises(AuditError):
        render([], 'pdf', chain.verify())
    (tmp_path / 'axiom' / 'exports').write_text('not a dir')
    with pytest.raises(AuditError, match='exports path'):
        export(chain, 'csv', require_valid=False)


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
