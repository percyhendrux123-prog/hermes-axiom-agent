"""Run the gates through the real Hermes hook dispatch (not test shims).

Usage (never against a real home; point HERMES_HOME at a new empty temporary folder):

    export HERMES_HOME=$(mktemp -d)          # AXIOM_CHECK_ISOLATION=host to run inside the plugin host
    echo "exec(open('tests/hermes_runtime_check.py').read())" | hermes --run-module code

It loads this checkout as a user plugin in a temporary HERMES_HOME with enforcement: enforce,
then drives Hermes's own pre_tool_call resolver and lifecycle hooks. Prints one line per check
and exits non-zero on the first failure. All secrets are fake.
"""
import json
import os
from pathlib import Path
import sys

REPO = Path(globals().get('__file__') or os.path.join(os.getcwd(), 'tests', 'x')).resolve().parents[1]


def main() -> int:
    home = Path(os.environ.get('HERMES_HOME', ''))
    real = Path.home() / '.hermes'
    if (not home.is_dir() or home.resolve() == real.resolve() or (home / 'config.yaml').exists()
            or (home / 'plugins').exists() or 'tmp' not in home.name):
        print('refusing: HERMES_HOME must be a new temporary folder with no config or plugins')
        return 2
    (home / 'plugins').mkdir()
    (home / 'plugins' / 'hermes-axiom-agent').symlink_to(REPO)
    isolation = os.environ.get('AXIOM_CHECK_ISOLATION', 'off')
    (home / 'config.yaml').write_text(
        f'plugins:\n  isolation: {isolation}\n  enabled:\n    - hermes-axiom-agent\n  entries:\n'
        '    hermes-axiom-agent:\n      settings:\n        enforcement: enforce\n        inject: false\n',
        encoding='utf-8')
    os.environ.pop('HERMES_KANBAN_TASK', None)

    from hermes_cli import plugins
    from hermes_cli.lifecycle import invoke_hook
    manager = plugins.get_plugin_manager()
    manager.discover_and_load()
    loaded = {name: p for name, p in getattr(manager, '_plugins', {}).items()}
    print('isolation:', os.environ.get('AXIOM_CHECK_ISOLATION', 'off'), '| hermes-axiom-agent loaded:',
          'hermes-axiom-agent' in loaded)

    # Positive identity: the owner and the subagent exist in Hermes's own session store.
    from hermes_state import SessionDB
    with SessionDB(home / 'state.db') as db:
        db.create_session('owner-1', 'cli')
        db.create_session('child-1', 'cli', parent_session_id='owner-1')
        db.create_session('child-2', 'cli', parent_session_id='owner-1')

    def directive(tool, args, **ids):
        details = plugins._get_pre_tool_call_directive_details(tool, args, **ids)
        return details.action, details.message, details.modified_args

    fake_key = 'sk-' + 'proj-' + 'Fa' * 12 + 'keTestOnly'
    checks = []

    action, message, _ = directive('send_message', {'text': f'key {fake_key}'}, session_id='owner-1', turn_id='t1')
    checks.append(('IX outbound secret -> block', action == 'block' and 'Article IX' in (message or '')))

    action, _, modified = directive('kanban_comment', {'task_id': 't_000001', 'body': f'used {fake_key}'},
                                    session_id='owner-1', turn_id='t1')
    checks.append(('IX internal record -> modify/redact',
                   modified is not None and '[REDACTED:ARTICLE_IX:OPENAI_KEY]' in modified.get('body', '')))

    directive('web_extract', {'urls': ['https://example.com']}, session_id='owner-1', turn_id='t2')
    action, message, _ = directive('write_file', {'path': '/tmp/x.py', 'content': 'x'}, session_id='owner-1',
                                   turn_id='t2', tool_call_id='c9')
    checks.append(('II tainted turn -> approve (held)',
                   action == 'approve' and 'HELD_FOR_OWNER_APPROVAL' in (message or '')))
    block = plugins._resolve_block_from_details(
        plugins._get_pre_tool_call_directive_details('write_file', {'path': '/tmp/x.py', 'content': 'x'},
                                                     session_id='owner-1', turn_id='t2', tool_call_id='c10'),
        'write_file', turn_id='t2', tool_call_id='c10', session_id='owner-1')
    checks.append(('II hold with no approver -> blocked by Hermes (fail closed)', bool(block)))

    # Interactive owner: Hermes's own prompt decides. Once -> runs; deny -> blocked.
    from tools import terminal_tool
    os.environ['HERMES_INTERACTIVE'] = '1'
    for answer, expect_block in (('once', False), ('deny', True)):
        terminal_tool.set_approval_callback(lambda *a, _answer=answer, **k: _answer)
        details = plugins._get_pre_tool_call_directive_details(
            'write_file', {'path': '/tmp/x.py', 'content': 'x'}, session_id='owner-1', turn_id='t2',
            tool_call_id=f'c-{answer}')
        block = plugins._resolve_block_from_details(details, 'write_file', turn_id='t2',
                                                    tool_call_id=f'c-{answer}', session_id='owner-1')
        checks.append((f'II interactive owner answers {answer} -> {"blocked" if expect_block else "runs"}',
                       details.action == 'approve' and bool(block) is expect_block))
    terminal_tool.set_approval_callback(None)
    os.environ.pop('HERMES_INTERACTIVE', None)

    # A held write that is also an internal record: approve and modify compose (redacted if approved).
    action, _, modified = directive('write_file', {'path': '/tmp/notes/HANDOFF.md', 'content': f'k {fake_key}'},
                                    session_id='owner-1', turn_id='t2', tool_call_id='c11')
    checks.append(('II+IX held handoff write -> approve with redacted args',
                   action == 'approve' and modified is not None
                   and '[REDACTED:ARTICLE_IX:OPENAI_KEY]' in modified.get('content', '')))

    invoke_hook('subagent_start', parent_session_id='owner-1', parent_turn_id='t3', parent_subagent_id=None,
                child_session_id='child-1', child_subagent_id='sa-1', child_role='leaf', child_goal='g')
    action, message, _ = directive('send_message', {'text': 'hello'}, session_id='child-1', turn_id='c-t1')
    checks.append(('I subagent external send -> block', action == 'block' and 'Article I' in (message or '')))
    action, _, _ = directive('read_file', {'path': '/tmp/x'}, session_id='child-1', turn_id='c-t1')
    checks.append(('I subagent read in scope -> allowed', action is None))

    action, _, _ = directive('read_file', {'path': '/tmp/x'}, session_id='child-2', turn_id='c-t1')
    checks.append(('I subagent with no binding -> block (unbound)', action == 'block'))
    action, _, _ = directive('read_file', {'path': '/tmp/x'}, session_id='nobody', turn_id='x')
    checks.append(('I unknown session -> block (unbound)', action == 'block'))
    action, _, _ = directive('tool_call', {'calls': [{'name': 'send_message', 'arguments': {'text': fake_key}}]},
                             session_id='owner-1', turn_id='t5')
    checks.append(('IX tool_call-wrapped outbound secret -> block', action == 'block'))

    refusals = (home / 'axiom' / 'refusals.jsonl').read_text(encoding='utf-8')
    checks.append(('records hold no raw secret', fake_key not in refusals and 'owner-1' not in refusals))
    print(json.dumps({'home': str(home)}))
    failed = 0
    for name, ok in checks:
        print(('PASS ' if ok else 'FAIL ') + name)
        failed += not ok
    return 1 if failed else 0


if __name__ in ('__main__', 'builtins') or __name__ == '__console__':
    sys.exit(main())
