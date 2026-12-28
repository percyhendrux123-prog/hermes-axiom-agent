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

    # Calm guard: a fresh alert holds a send for cooling; after cooling the owner gets one
    # prompt with a per-call rule key; a second identical call waits its turn; the native gateway
    # "/approve all" clears exactly that one prompt; three more yeses pause the next delete.
    import threading
    import time
    state = home / 'axiom'
    state.mkdir(mode=0o700, exist_ok=True)
    (state / 'calm.json').write_text(json.dumps({'cool_seconds': 1}), encoding='utf-8')
    with open(state / 'alerts.jsonl', 'a', encoding='utf-8') as handle:   # no cache: seen on the next call
        handle.write(json.dumps({'ts_epoch': time.time() - 30, 'kind': 'drill'}) + '\n')
    send = {'target': 'sms:+1555'+'0100', 'text': 'hi'}
    action, message, _ = directive('send_message', send, session_id='owner-2', turn_id='o1', tool_call_id='k1')
    checks.append(('calm: send during an alert -> held for cooling',
                   action == 'block' and (message or '').startswith('COOLING') and 'drill' in (message or '')))

    def pending():
        data = json.loads((state / 'calm-state.json').read_text(encoding='utf-8'))
        return data.get('pending', {})

    time.sleep(1.2)
    details = plugins._get_pre_tool_call_directive_details('send_message', send, session_id='owner-2',
                                                           turn_id='o1', tool_call_id='k1b')
    key = details.rule_key or ''
    waiting = pending()
    checks.append(('calm: after cooling -> one approve directive with a per-call rule key',
                   details.action == 'approve' and key.startswith('axiom-calm:send:') and len(key) > 20
                   and [e.get('key') for e in waiting.values()] == [f'plugin_rule:{key}']))
    # An identical second call starts its own cooling (the first call's hold was spent on its prompt);
    # once cooled it still cannot raise a second prompt while the first one waits.
    action, message, _ = directive('send_message', send, session_id='owner-2', turn_id='o1', tool_call_id='k1c')
    second_held = action == 'block' and (message or '').startswith('COOLING') and len(pending()) == 1
    time.sleep(1.2)
    action, message, _ = directive('send_message', send, session_id='owner-2', turn_id='o1', tool_call_id='k1d')
    checks.append(('calm: identical second call while one waits -> cooled, then ONE AT A TIME, still 1 waiting',
                   second_held and action == 'block' and (message or '').startswith('ONE AT A TIME')
                   and len(pending()) == 1))

    from approval.context import reset_current_session_key, set_current_session_key
    from approval.gate import register_gateway_notify, resolve_gateway_approval, unregister_gateway_notify
    session_key = 'calm-gateway-check'
    notified, outcome = [], {}
    register_gateway_notify(session_key, lambda d: notified.append(d))

    def agent():
        token = set_current_session_key(session_key)
        os.environ.update(HERMES_GATEWAY_SESSION='1', HERMES_EXEC_ASK='1', HERMES_SESSION_KEY=session_key)
        try:
            outcome['block'] = plugins._resolve_block_from_details(
                details, 'send_message', turn_id='o1', tool_call_id='k1b', session_id='owner-2')
        finally:
            for name in ('HERMES_GATEWAY_SESSION', 'HERMES_EXEC_ASK', 'HERMES_SESSION_KEY'):
                os.environ.pop(name, None)
            reset_current_session_key(token)

    worker = threading.Thread(target=agent, daemon=True)
    worker.start()
    deadline = time.time() + 10
    while not notified and time.time() < deadline:
        time.sleep(0.05)
    resolved = resolve_gateway_approval(session_key, 'once', resolve_all=True) if notified else 0
    worker.join(timeout=10)
    unregister_gateway_notify(session_key)
    checks.append(('calm: native gateway /approve all -> clears exactly the one calm prompt',
                   len(notified) == 1 and resolved == 1 and 'block' in outcome and outcome['block'] is None
                   and pending() == {}))
    for _ in range(3):
        invoke_hook('post_approval_response', command='x', description='x', pattern_key='plugin_rule:x',
                    pattern_keys=['plugin_rule:x'], session_key='s', surface='gateway', choice='once',
                    decided_by='user')
    action, message, _ = directive('terminal', {'command': 'rm -rf /tmp/fake-dir'}, session_id='owner-2',
                                   turn_id='o1', tool_call_id='k2')
    checks.append(('calm: fourth approval in 5 min -> slow down',
                   action == 'block' and (message or '').startswith('SLOW DOWN')))

    # B1 under real lock contention, through Hermes's own hook dispatch. The rate pause above
    # is lifted so the alert path is what these checks exercise.
    (state / 'calm.json').write_text(json.dumps({'cool_seconds': 1, 'rate_max': 50}), encoding='utf-8')
    import fcntl

    def cooled_approve(args, session, turn, cid):
        # Each scenario uses its own args, so its cooling starts fresh (a hold not spent on a prompt
        # carries over to the next identical call).
        directive('send_message', args, session_id=session, turn_id=turn, tool_call_id=cid + '-cool')
        time.sleep(1.2)
        return plugins._get_pre_tool_call_directive_details('send_message', args, session_id=session,
                                                            turn_id=turn, tool_call_id=cid)

    def native_answer(rule_key, choice, session='s'):
        invoke_hook('post_approval_response', command='x', description='x', pattern_key=f'plugin_rule:{rule_key}',
                    pattern_keys=[f'plugin_rule:{rule_key}'], session_key=session, surface='gateway',
                    choice=choice, decided_by='user')

    send3 = {'target': 'sms:+1555' + '0103', 'text': 'b1'}
    send4 = {'target': 'sms:+1555' + '0104', 'text': 'b1-other'}
    held = cooled_approve(send3, 'owner-3', 'o3', 'n1')
    lock_fd = os.open(state / '.calm.lock', os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        invoke_hook('pre_approval_request', command='x', description='x', pattern_key=f'plugin_rule:{held.rule_key}',
                    pattern_keys=[f'plugin_rule:{held.rule_key}'], session_key='owner-3', surface='gateway',
                    tool_call_id='n1', turn_id='o3', session_id='owner-3')
        dup_action, dup_message, _ = directive('send_message', send3, session_id='owner-3', turn_id='o3',
                                               tool_call_id='n1')
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
    invoke_hook('post_tool_call', tool_name='send_message', args=send3, result='{"error": "blocked"}',
                session_id='owner-3', tool_call_id='n1', turn_id='o3', task_id=None, api_request_id=None,
                duration_ms=0, status='error', error_type='tool_error', error_message='blocked')
    still = [e.get('key') for e in pending().values()]
    action, message, _ = directive('send_message', send4, session_id='owner-3', turn_id='o3', tool_call_id='n2-cool')
    time.sleep(1.2)
    action, message, _ = directive('send_message', send4, session_id='owner-3', turn_id='o3', tool_call_id='n2')
    checks.append(('calm B1: busy presentation + busy duplicate + completion -> wait kept, next is ONE AT A TIME',
                   held.action == 'approve' and dup_action == 'block' and 'busy' in (dup_message or '')
                   and still == [f'plugin_rule:{held.rule_key}'] and action == 'block'
                   and (message or '').startswith('ONE AT A TIME')))
    native_answer(held.rule_key, 'deny', 'owner-3')
    checks.append(('calm B1: the exact native answer still settles it', pending() == {}))

    send5 = {'target': 'sms:+1555' + '0105', 'text': 'b1-control'}
    free = cooled_approve(send5, 'owner-3', 'o4', 'n3')
    invoke_hook('post_tool_call', tool_name='send_message', args=send5, result='{}', session_id='owner-3',
                tool_call_id='n3', turn_id='o4', task_id=None, api_request_id=None, duration_ms=0, status='ok')
    checks.append(('calm B1 control: no prompt shown -> the call\'s own native completion retires it',
                   free.action == 'approve' and pending() == {}))

    # Reverse ordering: a calm prompt is waiting on the gateway, then a non-calm prompt (Article II hold)
    # arrives in the same session. The observer cannot veto it; it must be tracked, no second calm
    # prompt may open, and native /approve all clears exactly those two.
    rkey = 'calm-reverse-check'
    rnotified, routcome = [], {}
    register_gateway_notify(rkey, lambda d: rnotified.append(d))
    send6 = {'target': 'sms:+1555' + '0106', 'text': 'reverse-calm'}
    send7 = {'target': 'sms:+1555' + '0107', 'text': 'reverse-third'}
    calm_details = cooled_approve(send6, 'owner-4', 'r1', 'r-calm')
    directive('web_extract', {'urls': ['https://example.com']}, session_id='owner-4', turn_id='r1')
    hold_details = plugins._get_pre_tool_call_directive_details('write_file', {'path': '/tmp/r.py', 'content': 'x'},
                                                                session_id='owner-4', turn_id='r1',
                                                                tool_call_id='r-hold')

    def ragent(name, details, tool, cid):
        token = set_current_session_key(rkey)
        os.environ.update(HERMES_GATEWAY_SESSION='1', HERMES_EXEC_ASK='1', HERMES_SESSION_KEY=rkey)
        try:
            routcome[name] = plugins._resolve_block_from_details(details, tool, turn_id='r1', tool_call_id=cid,
                                                                 session_id='owner-4')
        finally:
            reset_current_session_key(token)

    workers = [threading.Thread(target=ragent, args=('calm', calm_details, 'send_message', 'r-calm'), daemon=True)]
    workers[0].start()
    deadline = time.time() + 10
    while len(rnotified) < 1 and time.time() < deadline:
        time.sleep(0.05)
    workers.append(threading.Thread(target=ragent, args=('hold', hold_details, 'write_file', 'r-hold'), daemon=True))
    workers[1].start()
    while len(rnotified) < 2 and time.time() < deadline:
        time.sleep(0.05)
    kinds = sorted(e.get('kind') for e in pending().values())
    action, message, _ = cooled_approve(send7, 'owner-4', 'r2', 'r-third').action, None, None
    third_blocked = action == 'block'
    resolved = resolve_gateway_approval(rkey, 'deny', resolve_all=True) if len(rnotified) == 2 else 0
    for worker in workers:
        worker.join(timeout=10)
    for name in ('HERMES_GATEWAY_SESSION', 'HERMES_EXEC_ASK', 'HERMES_SESSION_KEY'):
        os.environ.pop(name, None)
    unregister_gateway_notify(rkey)
    checks.append(('calm reverse order: calm prompt then non-calm prompt -> both tracked, no third prompt, '
                   'native /deny all clears both',
                   calm_details.action == 'approve' and hold_details.action == 'approve' and len(rnotified) == 2
                   and kinds == ['calm', 'other'] and third_blocked and resolved == 2 and pending() == {}))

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
