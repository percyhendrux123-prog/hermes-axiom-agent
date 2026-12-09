import importlib.util
from pathlib import Path
import sys
from types import ModuleType

import yaml

ROOT = Path(__file__).resolve().parents[1]


class Context:
    def __init__(self):
        self.hooks = {}
        self.commands = {}
        self.settings = {}
        self.active = set()

    def register_hook(self, name, callback):
        self.hooks.setdefault(name, []).append(callback)

    def register_command(self, name, handler, **metadata):
        self.commands[name] = handler

    def get_config(self, name, default=None):
        return self.settings.get(name, default)

    def has_plugin(self, name):
        return name in self.active


def load_plugin(monkeypatch, home):
    # Host shim lives in tests only; production always uses the canonical helper.
    constants = ModuleType('hermes_constants')
    constants.get_hermes_home = home
    monkeypatch.setitem(sys.modules, 'hermes_constants', constants)
    spec = importlib.util.spec_from_file_location('sample_plugin', ROOT / '__init__.py',
                                                 submodule_search_locations=[str(ROOT)])
    plugin = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, 'sample_plugin', plugin)
    spec.loader.exec_module(plugin)
    ctx = Context()
    plugin.register(ctx)
    return ctx


def hook(ctx, name):
    (callback,) = ctx.hooks[name]
    return callback


def test_register_declares_context_hook_gates_and_read_only_command(tmp_path, monkeypatch):
    ctx = load_plugin(monkeypatch, lambda: tmp_path)
    manifest = yaml.safe_load((ROOT / 'plugin.yaml').read_text(encoding='utf-8'))
    assert manifest['name'] == 'hermes-axiom-agent'
    assert manifest['title'] == 'Axiom Agent'
    assert manifest['version'] == '0.2.0'
    assert manifest['provides_tools'] == []
    assert manifest['provides_hooks'] == list(ctx.hooks) == [
        'pre_llm_call', 'pre_tool_call', 'post_tool_call', 'subagent_start', 'on_kanban_worker_spawned',
        'on_session_end', 'post_approval_response']
    assert len(ctx.hooks['pre_tool_call']) == 3  # gate (block/approve), redactor (modify), calm guard
    assert manifest['config_schema']['calm']['default'] == 'log'
    assert manifest['config_schema']['enforcement']['default'] == 'log'
    assert list(ctx.commands) == ['doctrine', 'calm']
    assert manifest['config_schema']['inject']['default'] is True
    assert manifest['config_schema']['form']['default'] == 'compact'
    assert set(hook(ctx, 'pre_llm_call')(future_field=True)) == {'context'}
    assert ctx.commands['doctrine']('', future_field=True).endswith('0 of 9 enforced on this install')
    # The doctrine surface writes nothing; only the gates write, and only under <home>/axiom/.
    assert list(tmp_path.iterdir()) == []
    for callback in ctx.hooks['pre_tool_call']:
        assert callback(tool_name='read_file', args={'path': 'x'}, session_id='s', turn_id='t') is None
    assert [p.name for p in tmp_path.iterdir()] == ['axiom']


def test_canonical_home_is_dynamic_and_not_an_environment_guess(tmp_path, monkeypatch):
    selected = [tmp_path / 'first']
    second = tmp_path / 'second'
    path = second / 'axiom-agent' / 'doctrine.local.md'
    path.parent.mkdir(parents=True)
    path.write_text('## X. Review\nOwner-added rule.\n', encoding='utf-8')
    monkeypatch.setenv('HERMES_HOME', str(tmp_path / 'unrelated'))
    ctx = load_plugin(monkeypatch, lambda: selected[0])
    assert 'Owner-added rule.' not in ctx.commands['doctrine']('show')
    selected[0] = second
    assert 'Owner-added rule.' in ctx.commands['doctrine']('show')
    assert 'Owner-added rule.' in hook(ctx, 'pre_llm_call')()['context']
    monkeypatch.delenv('HERMES_HOME')
    assert 'Owner-added rule.' in ctx.commands['doctrine']('show')


def test_public_runtime_state_is_refreshed_for_each_turn(tmp_path, monkeypatch):
    ctx = load_plugin(monkeypatch, lambda: tmp_path)
    assert 'ENFORCED (' not in hook(ctx, 'pre_llm_call')()['context']
    assert 'LOADED (axiom-agent: log-only)' in hook(ctx, 'pre_llm_call')()['context']
    ctx.active.add('hermes-standing')
    ctx.active.add('axl-gate')
    assert ctx.commands['doctrine']('').endswith('0 of 9 enforced on this install')
    assert '5 loaded' in ctx.commands['doctrine']('')
    assert 'LOADED (standing)' in hook(ctx, 'pre_llm_call')()['context']
    ctx.active.clear()
    assert ctx.commands['doctrine']('').endswith('0 of 9 enforced on this install')
