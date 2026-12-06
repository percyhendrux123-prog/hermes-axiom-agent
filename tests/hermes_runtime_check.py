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
        '    hermes-axiom-agent:\n      settings:\n        enforcement: enforce\n        calm: enforce\n        inject: false\n',
        encoding='utf-8')
    os.environ.pop('HERMES_KANBAN_TASK', None)

    from hermes_cli import plugins
    from hermes_cli.lifecycle import invoke_hook
    manager = plugins.get_plugin_manager()
    manager.discover_and_load()
    loaded = {name: p for name, p in getattr(manager, '_plugins', {}).items()}
    print('isolation:', os.environ.get('AXIOM_CHECK_ISOLATION', 'off'), '| hermes-axiom-agent loaded:',
          'hermes-axiom-agent' in loaded)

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

    invoke_hook('subagent_start', parent_session_id='owner-1', parent_turn_id='t3', parent_subagent_id=None,
                child_session_id='child-1', child_subagent_id='sa-1', child_role='leaf', child_goal='g')
    action, message, _ = directive('send_message', {'text': 'hello'}, session_id='child-1', turn_id='c-t1')
    checks.append(('I subagent external send -> block', action == 'block' and 'Article I' in (message or '')))
    action, _, _ = directive('read_file', {'path': '/tmp/x'}, session_id='child-1', turn_id='c-t1')
    checks.append(('I subagent read in scope -> allowed', action is None))

    # Calm guard (A922): a fresh alert holds a send for cooling; three yeses pause the next delete.
    import time
    time.sleep(5.2)                                   # the alert feed caches its answer for 5 s
    with open(home / 'axiom' / 'alerts.jsonl', 'a', encoding='utf-8') as handle:
        handle.write(json.dumps({'ts_epoch': time.time() - 30, 'kind': 'drill'}) + '\n')
    action, message, _ = directive('send_message', {'target': 'sms:+15550100', 'text': 'hi'},
                                   session_id='owner-2', turn_id='o1', tool_call_id='k1')
    checks.append(('calm: send during an alert -> held for cooling',
                   action == 'block' and (message or '').startswith('COOLING') and 'drill' in message))
    for _ in range(3):
        invoke_hook('post_approval_response', command='x', description='x', pattern_key='plugin_rule:x',
                    pattern_keys=['plugin_rule:x'], session_key='s', surface='gateway', choice='once',
                    decided_by='user')
    action, message, _ = directive('terminal', {'command': 'rm -rf /tmp/fake-dir'}, session_id='owner-2',
                                   turn_id='o1', tool_call_id='k2')
    checks.append(('calm: fourth approval in 5 min -> slow down',
                   action == 'block' and (message or '').startswith('SLOW DOWN')))

    refusals = (home / 'axiom' / 'refusals.jsonl').read_text(encoding='utf-8')
    checks.append(('records hold no raw secret', fake_key not in refusals and 'owner-1' not in refusals))
    checks.append(('calm: holds logged without arguments',
                   'CALM_ALERT_COOL' in refusals and 'CALM_RATE' in refusals and '+15550100' not in refusals))
    print(json.dumps({'home': str(home)}))
    failed = 0
    for name, ok in checks:
        print(('PASS ' if ok else 'FAIL ') + name)
        failed += not ok
    return 1 if failed else 0


if __name__ in ('__main__', 'builtins') or __name__ == '__console__':
    sys.exit(main())
