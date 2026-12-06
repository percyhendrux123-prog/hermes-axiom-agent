"""A877r5 regressions: fork-safe audit writer (F7), canonical scope keys (F3), runner exit codes."""
import os
import signal
import stat
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.axiom_delegation_gate import ScopeManifest
from axiom_agent.enforce.common import AuditWriter, ConfigError

ROOT = Path(__file__).resolve().parents[1]


# ---- F7: fork while the startup mutex is held ----------------------------------------------

@pytest.mark.skipif(not hasattr(os, 'fork'), reason='needs fork')
def test_fork_with_start_mutex_held_does_not_deadlock_child(tmp_path):
    writer = AuditWriter()
    target = tmp_path / 'audit.jsonl'
    writer._start.acquire()                      # another thread is mid-_ensure at fork time
    try:
        pid = os.fork()
        if pid == 0:                             # child: must get its own lock, queue and thread
            code = 1
            try:
                signal.alarm(5)
                writer.submit(target, {'ts': 1, 'verdict': 'log'})
                code = 0 if writer.flush(3.0) else 2
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
    finally:
        writer._start.release()
    assert os.WIFEXITED(status), f'child did not exit normally: {status}'
    assert os.WEXITSTATUS(status) == 0
    assert target.read_text().count('\n') == 1


def test_pid_change_without_hook_rebuilds_without_parent_lock(tmp_path):
    writer = AuditWriter()
    old_lock = writer._start
    old_lock.acquire()                           # simulate the parent's held lock
    try:
        writer._pid = -1                         # as if forked without the at-fork hook
        result = []
        worker = threading.Thread(target=lambda: result.append(writer.submit(tmp_path / 'a.jsonl', {'ts': 1})),
                                  daemon=True)
        worker.start()
        worker.join(3.0)                         # bounded: a regression fails instead of hanging
        assert result == [True]
        assert writer._start is not old_lock
        assert writer.flush(2.0)
    finally:
        old_lock.release()


def test_after_fork_hook_survives_collected_writer():
    AuditWriter()                                # registers a weak hook, then is freed
    pid = os.fork() if hasattr(os, 'fork') else None
    if pid == 0:
        os._exit(0)
    if pid:
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


# ---- F3: padded or whitespace-bearing scope keys are refused, never trimmed ----------------

@pytest.mark.parametrize('entry', [' write_file', 'write_file ', 'read_file\t', 'web search', 'a\x00b',
                                   '\u00a0read_file'])
def test_padded_allowed_tools_entry_is_config_error(entry):
    with pytest.raises(ConfigError):
        ScopeManifest.from_spec({'allowed_tools': ['read_file', entry]}, 'profile #1')


def test_canonical_entries_stored_verbatim():
    scope = ScopeManifest.from_spec({'allowed_tools': ['read_file', 'mcp__x__*']}, 'profile #1')
    assert scope.layers == (('read_file', 'mcp__x__*'),)
    assert scope.allows_tool('read_file') and not scope.allows_tool('write_file')


def test_stored_layer_with_whitespace_is_rejected():
    data = ScopeManifest.from_spec({'allowed_tools': ['read_file']}, 'kanban_worker').to_json()
    data['label'] = 'kanban_worker'
    ScopeManifest.from_json(data)                # control: canonical record loads
    data['layers'] = [['read file']]
    with pytest.raises(ConfigError):
        ScopeManifest.from_json(data)


# ---- A877r7 F3: every non-printable code point is refused, fresh and stored --------------

_NON_PRINTABLE = ['\u0080', '\u0085', '\u009f', '\u200b', '\u200e', '\u202e', '\u2028', '\u2029',
                  '\ufeff', '\u3000', '\ue000', '\U000e0001']


@pytest.mark.parametrize('ch', _NON_PRINTABLE)
def test_unicode_control_or_format_in_fresh_scope_is_config_error(ch):
    for entry in (f'write{ch}file', f'{ch}read_file', f'read_file{ch}'):
        with pytest.raises(ConfigError):
            ScopeManifest.from_spec({'allowed_tools': ['read_file', entry]}, 'profile #1')


@pytest.mark.parametrize('ch', _NON_PRINTABLE)
def test_unicode_control_or_format_in_stored_layer_is_rejected(ch):
    data = ScopeManifest.from_spec({'allowed_tools': ['read_file']}, 'kanban_worker').to_json()
    data['label'] = 'kanban_worker'
    ScopeManifest.from_json(data)                # control: canonical record loads
    data['layers'] = [[f'read{ch}file']]
    with pytest.raises(ConfigError):
        ScopeManifest.from_json(data)


def test_printable_non_ascii_name_is_still_accepted():
    # Positive control: the rule targets non-printable code points, not non-ASCII names.
    scope = ScopeManifest.from_spec({'allowed_tools': ['read_file', 'mcp__caf\u00e9__*']}, 'profile #1')
    assert scope.allows_tool('mcp__caf\u00e9__read')


# ---- runner: a nonzero subprocess exit fails the run even if the log looks green ----------

def _stub_bin(tmp_path, hermes_rc):
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    counts = {'owner': 34, 'worker': 10, 'contention': 15}
    hermes = textwrap.dedent(f'''\
        #!/bin/sh
        cat > /dev/null
        case "$AXIOM_CHECK_PART" in owner) n={counts['owner']};; worker) n={counts['worker']};; *) n={counts['contention']};; esac
        i=0; while [ $i -lt $n ]; do i=$((i+1)); echo "PASS stub $i"; done
        echo "$n/$n passed"
        echo "exit=0"
        exit {hermes_rc}
        ''')
    (bin_dir / 'hermes').write_text(hermes)
    (bin_dir / 'python3').write_text('#!/bin/sh\nexit 0\n')
    for f in bin_dir.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return bin_dir


@pytest.mark.parametrize('rc,expect', [(7, 1), (0, 0)])
def test_runner_uses_real_exit_codes(tmp_path, rc, expect):
    bin_dir = _stub_bin(tmp_path, rc)
    env = dict(os.environ, PATH=f'{bin_dir}{os.pathsep}{os.environ["PATH"]}')
    out = subprocess.run(['sh', str(ROOT / 'tests' / 'run_native_checks.sh'), str(tmp_path / 'logs')],
                         env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == expect, out.stdout + out.stderr
    assert ('result: FAIL' if expect else 'result: PASS') in out.stdout
    if expect:
        assert 'run exit 7' in out.stdout
