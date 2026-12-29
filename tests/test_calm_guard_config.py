"""Calm guard: ``approvals.mode`` is read with yaml.safe_load, never a hand-written parser.

- Any load error, a non-mapping document, a missing approvals block or mode, or a mode that is not
  bool/str is UNREADABLE: no approval is counted and CALM_CONFIG_UNREADABLE is recorded.
- Only a loaded mode Hermes reads as off (bool False, or a string with strip().lower() == 'off')
  counts the call itself as the yes.
- safe_load runs only when the file's bytes change (content-digest cache).

Fake data only: 555 numbers, a throwaway Hermes home under tmp_path.
"""
import ast
import json
import os
from pathlib import Path

import pytest
import yaml

from axiom_agent.enforce import axiom_calm_guard as acg
from axiom_agent.enforce.axiom_calm_guard import MODE_OFF, MODE_ON, MODE_UNREADABLE, CalmGuard
from axiom_agent.enforce.common import state_dir

from test_calm_guard_locks import REJECTED_BY_PYYAML, pyyaml_mode_off, saved
from test_calm_guard_review import SEND, Ctx, call

ROOT = Path(__file__).resolve().parents[1]

# r5's pair: a block scalar whose leading blank line is indented deeper (4) than its first text (2).
R5_MALFORMED = 'approvals:\n  mode: off\ndescription: |\n    \n  text\n'
R5_VALID = 'approvals:\n  mode: off\ndescription: |\n  \n  text\n'


def guard_for(home, notes):
    def record(name, **fields):
        notes.append(fields)
    return CalmGuard(Ctx(), lambda: home, lambda: state_dir(home), record,
                     bypassed_fn=lambda: acg.approvals_bypassed(home),
                     config_state_fn=lambda: acg.approvals_state(home))


@pytest.fixture
def home(tmp_path):
    path = tmp_path / 'hermes'
    path.mkdir()
    return path


def counted_after_one_send(home, text, cid):
    notes = []
    (home / 'config.yaml').write_text(text, encoding='utf-8')
    (state_dir(home) / 'calm-state.json').unlink(missing_ok=True)
    assert call(guard_for(home, notes), SEND, cid=cid) is None
    return len(saved(home)['approvals']), [n for n in notes if n.get('rule') == 'CALM_CONFIG_UNREADABLE']


# ----------------------------------------------------------------------------- r5 pair
def test_j_r5_pair_matches_pyyaml():
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load(R5_MALFORMED)
    assert yaml.safe_load(R5_VALID)['approvals']['mode'] is False


def test_j_r5_malformed_block_scalar_counts_nothing_and_is_noted(home):
    count, notes = counted_after_one_send(home, R5_MALFORMED, 'r5bad')
    assert count == 0
    assert len(notes) == 1 and notes[0]['detail'] == 'load error: ParserError'
    assert notes[0]['verdict'] == 'NOTE' and notes[0]['article'] == 'III'


def test_j_r5_valid_block_scalar_counts_one_and_is_not_noted(home):
    count, notes = counted_after_one_send(home, R5_VALID, 'r5ok')
    assert count == 1 and notes == []


@pytest.mark.parametrize('label,text', REJECTED_BY_PYYAML + [('r5 block scalar', R5_MALFORMED)],
                         ids=[c[0] for c in REJECTED_BY_PYYAML] + ['r5 block scalar'])
def test_j_every_rejected_file_counts_nothing_and_is_noted(home, label, text):
    assert acg.approvals_state(home.parent / 'nowhere')[0] == MODE_UNREADABLE
    count, notes = counted_after_one_send(home, text, f'rej{len(text)}')
    assert count == 0 and len(notes) == 1, label
    assert notes[0]['detail'].startswith('load error: ')


# ----------------------------------------------------------------------------- types
@pytest.mark.parametrize('text,state', [
    ('', MODE_UNREADABLE),                                     # document is None
    ('- a\n- b\n', MODE_UNREADABLE),                           # document is a list
    ('just a string\n', MODE_UNREADABLE),
    ('other: 1\n', MODE_UNREADABLE),                           # approvals missing
    ('approvals: off\n', MODE_UNREADABLE),                     # approvals is a bool
    ('approvals: [mode, off]\n', MODE_UNREADABLE),
    ('approvals:\n  timeout: 5\n', MODE_UNREADABLE),           # mode missing
    ('approvals:\n  mode:\n', MODE_UNREADABLE),                # null
    ('approvals:\n  mode: 0\n', MODE_UNREADABLE),              # int
    ('approvals:\n  mode: 0.0\n', MODE_UNREADABLE),
    ('approvals:\n  mode: [off]\n', MODE_UNREADABLE),
    ('approvals:\n  mode: {off: 1}\n', MODE_UNREADABLE),
    ('approvals:\n  mode: 2026-01-01\n', MODE_UNREADABLE),     # date
    ('approvals:\n  mode: !!binary b2Zm\n', MODE_UNREADABLE),  # bytes
    ('approvals:\n  mode: off\n', MODE_OFF),
    ('approvals:\n  mode: false\n', MODE_OFF),
    ('approvals:\n  mode: " OFF "\n', MODE_OFF),
    ("approvals:\n  mode: 'off'\n", MODE_OFF),
    ('approvals: {mode: no}\n', MODE_OFF),
    ('approvals:\n  mode: "no"\n', MODE_ON),                    # string 'no' is not off for Hermes
    ('approvals:\n  mode: manual\n', MODE_ON),
    ('approvals:\n  mode: smart\n', MODE_ON),
    ('approvals:\n  mode: on\n', MODE_ON),                      # bool True -> manual
    ('approvals:\n  mode: auto\n', MODE_ON),                    # unknown string -> manual
    ('approvals:\n  mode: off\n  mode: manual\n', MODE_ON),     # duplicate key: last wins, as Hermes
    ('base: &b {mode: off}\napprovals: *b\n', MODE_OFF),        # alias: valid YAML, Hermes reads off
    ('approvals: {mode: off}\nx: ' + '[' * 5000 + ']' * 5000 + '\n', MODE_UNREADABLE),  # RecursionError
])
def test_j_state_follows_safe_load_and_hermes_normalization(home, text, state):
    (home / 'config.yaml').write_text(text, encoding='utf-8')
    got, detail = acg.approvals_state(home)
    assert got == state, (text[:60], detail)
    assert (got == MODE_OFF) == acg.approvals_bypassed(home)
    if got != MODE_UNREADABLE:
        assert (got == MODE_OFF) == pyyaml_mode_off(text)


def test_j_missing_symlinked_oversized_and_non_utf8_files_are_unreadable(home, tmp_path):
    assert acg.approvals_state(home) == (MODE_UNREADABLE, 'config.yaml missing')
    target = tmp_path / 'elsewhere.yaml'
    target.write_text('approvals: {mode: off}\n')
    (home / 'config.yaml').symlink_to(target)
    assert acg.approvals_state(home)[0] == MODE_UNREADABLE
    (home / 'config.yaml').unlink()
    (home / 'config.yaml').write_bytes(b'approvals: {mode: off}\n# ' + b'x' * 1_000_001 + b'\n')
    assert acg.approvals_state(home)[0] == MODE_UNREADABLE
    (home / 'config.yaml').write_bytes(b'approvals: {mode: off}\nx: \xff\n')
    assert acg.approvals_state(home)[0] == MODE_UNREADABLE


def test_j_detail_never_carries_file_content(home):
    (home / 'config.yaml').write_text('approvals:\n  mode: off\nsecret: "C:\\qSECRET-VALUE-XYZ"\n')
    state, detail = acg.approvals_state(home)
    assert state == MODE_UNREADABLE and 'SECRET' not in detail


def test_j_unreadable_note_only_for_send_and_spend(home):
    notes = []
    (home / 'config.yaml').write_text(R5_MALFORMED, encoding='utf-8')
    guard = guard_for(home, notes)
    assert call(guard, ('read_file', {'path': 'x'}), cid='r') is None
    assert [n for n in notes if n.get('rule') == 'CALM_CONFIG_UNREADABLE'] == []


def test_j_unreadable_note_once_per_change_not_per_call(home):
    notes = []
    (home / 'config.yaml').write_text(R5_MALFORMED, encoding='utf-8')
    guard = guard_for(home, notes)
    unreadable = lambda: [n['detail'] for n in notes if n.get('rule') == 'CALM_CONFIG_UNREADABLE']
    for i in range(3):
        assert call(guard, SEND, cid=f'a{i}') is None
    assert unreadable() == ['load error: ParserError']
    (home / 'config.yaml').write_text('other: 1\n', encoding='utf-8')
    assert call(guard, SEND, cid='b') is None
    assert unreadable() == ['load error: ParserError', 'approvals missing']
    (home / 'config.yaml').write_text(R5_VALID, encoding='utf-8')
    assert call(guard, SEND, cid='c') is None
    (home / 'config.yaml').write_text('other: 1\n', encoding='utf-8')
    assert call(guard, SEND, cid='d') is None             # readable in between: noted again
    assert unreadable() == ['load error: ParserError', 'approvals missing', 'approvals missing']
    assert len(saved(home)['approvals']) == 1              # only the valid-off send counted


def test_j_legacy_bypassed_fn_only_counts_a_strict_true(home):
    """Without config_state_fn, only ``True`` itself is a bypass (a truthy string is not)."""
    guard = CalmGuard(Ctx(), lambda: home, lambda: state_dir(home), lambda *a, **f: None,
                      bypassed_fn=lambda: MODE_UNREADABLE)
    assert call(guard, SEND, cid='legacy') is None
    assert saved(home)['approvals'] == []


# ----------------------------------------------------------------------------- differential
def test_j_differential_over_mutations_agrees_with_pyyaml_both_ways(home):
    """safe_load is the reader now, so agreement is exact: bypass iff PyYAML+Hermes read off."""
    import random
    rng = random.Random(9220)
    base = ('model:\n  default: x\n  providers:\n    - name: a\n      url: http://h:1/v1\napprovals:\n'
            '  timeout: 30\n  mode: off\nnote: |\n  line one\n  line two\nlist: [a, b]\n')
    alphabet = [' ', '  ', '\n', '\n    \n', ':', '- ', '"', "'", '|', '>', '[', ']', '{', '}', '#', '\\q',
                '2026-02-30', '0x_', '=', '&a', '*a', '!!str ', '\t', 'manual', 'no', 'off']
    path = home / 'config.yaml'
    offs = 0
    for _ in range(3000):
        chars = list(base)
        for _ in range(rng.randint(1, 3)):
            chars.insert(rng.randrange(len(chars) + 1), rng.choice(alphabet))
        text = ''.join(chars)
        path.write_text(text, encoding='utf-8')
        got = acg.approvals_bypassed(home)
        assert got == pyyaml_mode_off(text), text
        offs += got
    assert offs >= 300                                       # not vacuous


def test_j_cache_reparses_on_same_size_rewrite_and_skips_unchanged(home, monkeypatch):
    calls = []
    real = acg._parse_approvals
    monkeypatch.setattr(acg, '_parse_approvals', lambda text: calls.append(1) or real(text))
    path = home / 'config.yaml'
    path.write_text('approvals: {mode: off}\n')
    stat = os.stat(path)
    assert acg.approvals_state(home)[0] == MODE_OFF
    assert acg.approvals_state(home)[0] == MODE_OFF
    assert len(calls) == 1                                   # unchanged bytes: no second parse
    path.write_text('approvals: {mode: on_}\n')              # same size, same mtime forced below
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert os.stat(path).st_size == stat.st_size
    assert acg.approvals_state(home)[0] == MODE_ON
    assert len(calls) == 2


def test_j_hand_parser_is_gone():
    tree = ast.parse((ROOT / 'axiom_agent' / 'enforce' / 'axiom_calm_guard.py').read_text(encoding='utf-8'))
    names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    for gone in ('_block_structure_ok', '_value_kind', '_flow_end', '_plain_ok', '_mode_is_off',
                 '_line_has_closed_syntax', '_construct_timestamp'):
        assert gone not in names
    calls = {getattr(n.func, 'attr', '') for n in ast.walk(tree) if isinstance(n, ast.Call)}
    assert 'safe_load' in calls and 'load' not in calls     # never yaml.load / unsafe loaders


def test_j_registered_hook_uses_the_state_reader(tmp_path, monkeypatch):
    from test_registration import load_plugin
    (tmp_path / 'config.yaml').write_text(R5_MALFORMED, encoding='utf-8')
    ctx = load_plugin(monkeypatch, lambda: tmp_path)
    guard = ctx.hooks['pre_tool_call'][-1].__self__
    assert guard.config_state_fn() == (MODE_UNREADABLE, 'load error: ParserError')
    assert guard.bypassed_fn() is False
    (tmp_path / 'config.yaml').write_text(R5_VALID, encoding='utf-8')
    assert guard.config_state_fn() == (MODE_OFF, '')


def test_j_saved_state_has_no_trace_of_config(home):
    count, _ = counted_after_one_send(home, R5_VALID, 'trace')
    assert count == 1
    assert 'description' not in json.dumps(saved(home))
