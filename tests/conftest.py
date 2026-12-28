"""Fixtures and the relay parity harness.

Every test runs with one made-up owner site (``example.net``) and one made-up rules folder.

Set AXIOM_RELAY_PARITY to run the base suites with runtime.Enforcer swapped for RelayEnforcer at
relay_guard=log. Every base decision must be unchanged whatever the relay storage does.
  clean  real relay store
  fault  every store read/update raises StoreUnknown, board raises OSError
  raise  every RelayGuard method raises RuntimeError
  slow   every store op sleeps 0.5 s (past the 0.2 s relay wall)
Unset (default): no effect.
"""
import os
import time

import pytest

from axiom_agent.enforce import trust

OWNER = {'owned_hosts': ('example.net', '*--oursite.netlify.app', 'oursite.netlify.app'),
         'trusted_mcp_servers': ('codebase_memory', 'axiom_registry', 'crm'), 'rule_paths': ('/TEAM-RULES/',)}


@pytest.fixture(autouse=True)
def owner_trust(monkeypatch):
    """No test reads the real home's trust.json; tests that write their own file are read normally."""
    real, home = trust._path, os.path.expanduser('~')
    monkeypatch.setattr(trust, '_path', lambda: None if os.path.expanduser('~') == home else real())
    monkeypatch.setattr(trust, '_EMPTY', {**trust._EMPTY, **OWNER})


MODE = os.environ.get('AXIOM_RELAY_PARITY', '')

if MODE:
    from axiom_agent.enforce import axiom_relay_guard as rg
    from axiom_agent.enforce import relay_hooks, runtime

    class ParityEnforcer(relay_hooks.RelayEnforcer):
        def _read_relay_setting(self):
            setting, _ = super()._read_relay_setting()
            return ('off' if setting == 'off' and self.mode() == 'off' else 'log'), None

    runtime.Enforcer = ParityEnforcer

    if MODE == 'fault':
        def _unknown(*_a, **_k):
            raise rg.StoreUnknown('parity fault')

        def _board(*_a, **_k):
            raise OSError('parity fault')
        rg.RelayStore.read = _unknown
        rg.RelayStore.update = _unknown
        for name in ('card', 'parents', 'task_of_session'):
            setattr(rg.Board, name, _board)
    elif MODE == 'raise':
        def _boom(*_a, **_k):
            raise RuntimeError('parity raise')
        for name, val in list(vars(rg.RelayGuard).items()):
            if callable(val) and not name.startswith('__'):
                setattr(rg.RelayGuard, name, _boom)
    elif MODE == 'slow':
        _read, _update = rg.RelayStore.read, rg.RelayStore.update

        def _slow_read(self, *a, **k):
            time.sleep(0.5)
            return _read(self, *a, **k)

        def _slow_update(self, *a, **k):
            time.sleep(0.5)
            return _update(self, *a, **k)
        rg.RelayStore.read = _slow_read
        rg.RelayStore.update = _slow_update
    elif MODE != 'clean':
        raise SystemExit(f'AXIOM_RELAY_PARITY={MODE!r} unknown')

    def pytest_report_header(config):
        return f'Relay parity: runtime.Enforcer -> RelayEnforcer(relay_guard=log), storage={MODE}'
