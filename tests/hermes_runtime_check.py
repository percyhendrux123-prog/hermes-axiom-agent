"""Run the gates through the real Hermes hook dispatch (not test shims).

Usage (never against a real home; point HERMES_HOME at a new empty temporary folder):

    export HERMES_HOME=$(mktemp -d)          # AXIOM_CHECK_ISOLATION=host to run inside the plugin host
    AXIOM_CHECK_STAGE=setup python3 tests/hermes_runtime_check.py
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


MARKER = '# axiom-runtime-check\n'


def setup(home: Path) -> int:
    """Stage 1: seed the temporary home before Hermes starts, so Hermes reads this config at
    startup (it caches config; writing it mid-process left plugins.isolation unread)."""
    real = Path.home() / '.hermes'
    if (not home.is_dir() or home.resolve() == real.resolve() or (home / 'config.yaml').exists()
            or (home / 'plugins').exists() or 'tmp' not in home.name):
        print('refusing: HERMES_HOME must be a new temporary folder with no config or plugins')
        return 2
    (home / 'plugins').mkdir()
    (home / 'plugins' / 'hermes-axiom-agent').symlink_to(REPO)
    isolation = os.environ.get('AXIOM_CHECK_ISOLATION', 'off')
    (home / 'config.yaml').write_text(
        MARKER + f'plugins:\n  isolation: {isolation}\n  enabled:\n    - hermes-axiom-agent\n  entries:\n'
        '    hermes-axiom-agent:\n      settings:\n        enforcement: enforce\n        inject: false\n',
        encoding='utf-8')
    print('seeded', home)
    return 0


def main() -> int:
    home = Path(os.environ.get('HERMES_HOME', ''))
    if os.environ.get('AXIOM_CHECK_STAGE') == 'setup':
        return setup(home)
    real = Path.home() / '.hermes'
    config = home / 'config.yaml'
    if (not home.is_dir() or home.resolve() == real.resolve() or not config.exists()
            or not config.read_text(encoding='utf-8').startswith(MARKER)
            or (home / 'plugins' / 'hermes-axiom-agent').resolve() != REPO):
        print('refusing: run the setup stage first (AXIOM_CHECK_STAGE=setup) on a new temporary home')
        return 2
    isolation = os.environ.get('AXIOM_CHECK_ISOLATION', 'off')
    # Never let the run reach a real board or workspace through inherited worker env.
    for name in [n for n in os.environ if n.startswith('HERMES_KANBAN_')]:
        os.environ.pop(name)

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

    # ------------------------------------------------------------ real execution (A877r2 F4/F5)
    # The same calls through Hermes's dispatcher with the real write_file / patch tools: what
    # reaches the disk is what the gates allowed, with the arguments they sanitized.
    from tools.calls import handle_function_call
    work = home / 'work'
    work.mkdir()
    redacted = '[REDACTED:ARTICLE_IX:OPENAI_KEY]'

    def run(tool, args, **ids):
        return handle_function_call(tool, args, task_id='axiom-check', **ids)

    def held_write(name, answer):
        """A tainted-turn write; answer None = unattended (no approver)."""
        if answer is None:
            os.environ.pop('HERMES_INTERACTIVE', None)
        else:
            os.environ['HERMES_INTERACTIVE'] = '1'
            terminal_tool.set_approval_callback(lambda *a, **k: answer)
        try:
            run('write_file', {'path': str(work / name), 'content': f'k {fake_key}'},
                session_id='owner-1', turn_id='t2', tool_call_id=f'x-{name}')
        finally:
            terminal_tool.set_approval_callback(None)
            os.environ.pop('HERMES_INTERACTIVE', None)
        return work / name

    approved = held_write('HANDOFF-once.md', 'once')
    checks.append(('EXEC II approve once -> file written, secret redacted',
                   approved.exists() and redacted in approved.read_text() and fake_key not in approved.read_text()))
    checks.append(('EXEC II owner denies -> tool never ran', not held_write('HANDOFF-deny.md', 'deny').exists()))
    checks.append(('EXEC II unattended -> tool never ran', not held_write('HANDOFF-unattended.md', None).exists()))

    wrapped = work / 'notes-wrapped.md'
    wrap_result = run('tool_call', {'calls': [{'name': 'write_file',
                                 'arguments': {'path': str(wrapped), 'content': f'k {fake_key}'}}]},
        session_id='owner-1', turn_id='t7', tool_call_id='x-wrap')
    # Hermes refuses tool_call around a directly-listed tool, so a wrapped write never runs at all;
    # if a future host allowed it, the file must hold only the redacted value.
    checks.append(('EXEC IX tool_call-wrapped write -> refused by host or reaches disk redacted',
                   ('directly-listed' in wrap_result and not wrapped.exists())
                   or (wrapped.exists() and redacted in wrapped.read_text()
                       and fake_key not in wrapped.read_text())))

    target = work / 'notes-patch.md'
    target.write_text('hello\nbye\n')
    run('read_file', {'path': str(target)}, session_id='owner-1', turn_id='t8', tool_call_id='x-read')
    v4a = (f'*** Begin Patch\n*** Update File: {target}\n@@\n hello\n-bye\n+key {fake_key}\n*** End Patch\n')
    run('patch', {'mode': 'patch', 'patch': v4a}, session_id='owner-1', turn_id='t8', tool_call_id='x-v4a')
    body = target.read_text()
    checks.append(('EXEC IX V4A patch -> applied with the added line redacted',
                   redacted in body and fake_key not in body and 'hello' in body and 'bye' not in body))
    unsafe = work / 'notes-unsafe.md'
    unsafe.write_text(f'hello {fake_key}\n')
    run('read_file', {'path': str(unsafe)}, session_id='owner-1', turn_id='t8', tool_call_id='x-read2')
    bad = f'*** Begin Patch\n*** Update File: {unsafe}\n@@\n-hello {fake_key}\n+bye\n*** End Patch\n'
    run('patch', {'mode': 'patch', 'patch': bad}, session_id='owner-1', turn_id='t8', tool_call_id='x-v4a2')
    checks.append(('EXEC IX V4A secret in a removed line -> blocked, file unchanged',
                   unsafe.read_text() == f'hello {fake_key}\n'))

    # ------------------------------------------------------------ board-admitted worker (A877r2 F1)
    import sqlite3
    with SessionDB(home / 'state.db') as db:
        db.create_session('worker-1', 'kanban')
        db.create_session('child-3', 'cli', parent_session_id='worker-1')
    with sqlite3.connect(home / 'kanban.db') as conn:
        conn.execute('CREATE TABLE task_events (id INTEGER PRIMARY KEY, task_id TEXT, run_id INTEGER, '
                     "kind TEXT, payload TEXT, created_at INTEGER DEFAULT (strftime('%s', 'now')))")
        conn.execute("INSERT INTO task_events (task_id, kind, payload) VALUES ('t_c0ffee', 'created', '{}')")
        conn.execute("INSERT INTO task_events (task_id, kind, payload) VALUES ('t_c0ffee', 'owner_admitted', ?)",
                     (json.dumps({'session_id': 'worker-1', 'db': str(home / 'state.db')}),))
    os.environ['HERMES_KANBAN_TASK'] = 't_c0ffee'       # ambient worker env the child inherits
    try:
        action, _, _ = directive('read_file', {'path': str(target)}, session_id='worker-1', turn_id='w1')
        action, _, _ = directive('send_message', {'text': 'hi'}, session_id='worker-1', turn_id='w1')
        checks.append(('I board-admitted worker external send -> block', action == 'block'))
        action, message, _ = directive('read_file', {'path': str(target)}, session_id='child-3', turn_id='w2')
        checks.append(('I unbound child of a worker (ambient task env) -> block, no inherited scope',
                       action == 'block'))
        action, _, _ = directive('write_file', {'path': str(home / 'axiom' / 'scopes.json'), 'content': '{}'},
                                 session_id='worker-1', turn_id='w1')
        checks.append(('I worker write to policy state -> block', action == 'block'))
    finally:
        os.environ.pop('HERMES_KANBAN_TASK', None)

    # ------------------------------------------------------------ where the gates really ran
    from hermes_cli.plugin_host import is_hosted_object
    from hermes_cli.plugin_isolation import ISOLATION_HOST, isolation_mode
    def hosted(cb):   # function proxies carry the marker on themselves, object proxies on their type
        return hasattr(cb, '__hermes_plugin_host_ref__') or is_hosted_object(cb)
    ours = [cb for cb in manager._hooks.get('pre_tool_call', [])
            if 'axiom' in (getattr(cb, '__module__', '') or '')]
    in_process = [cb for cb in ours if not hosted(cb)]
    if isolation == 'host':
        print('isolation_mode():', isolation_mode(), '| hosted gate callbacks:', len(ours) - len(in_process))
        checks.append(('isolation host -> gates run in the plugin host, none in process',
                       isolation_mode() == ISOLATION_HOST and bool(ours) and not in_process))
    else:
        checks.append(('isolation off -> gates run in process', bool(in_process)))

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
