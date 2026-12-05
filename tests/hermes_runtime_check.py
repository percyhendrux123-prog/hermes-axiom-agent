"""Run the gates through the real Hermes hook dispatch and real tools (not test shims).

Usage (never against a real home; each part needs its own new empty temporary HERMES_HOME):

    export HERMES_HOME=$(mktemp -d -t axiomtmp)
    export AXIOM_CHECK_PART=owner             # owner | worker | contention
    export AXIOM_CHECK_MODE=enforce           # enforce | log
    export AXIOM_CHECK_ISOLATION=off          # off | host (gates run in the plugin host)
    AXIOM_CHECK_STAGE=setup python3 tests/hermes_runtime_check.py
    echo "exec(open('tests/hermes_runtime_check.py').read())" | hermes --run-module code

`tests/run_native_checks.sh` runs every part x isolation in fresh homes. Setup writes the config
before Hermes starts (Hermes caches config at startup) and records part and mode in it, so the run
stage can't drift from what was seeded. Prints PASS/FAIL per check; exit 1 on any FAIL. All
secrets are fake.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

REPO = Path(globals().get('__file__') or os.path.join(os.getcwd(), 'tests', 'x')).resolve().parents[1]
MARKER = '# axiom-runtime-check'
PARTS = ('owner', 'worker', 'contention')
MODES = ('enforce', 'log')
REDACTED = '[REDACTED:ARTICLE_IX:OPENAI_KEY]'
FAKE_KEY = 'sk-' + 'proj-' + 'Fa' * 12 + 'keTestOnly'
TASK = 't_c0ffee'


def setup(home: Path) -> int:
    real = Path.home() / '.hermes'
    part = os.environ.get('AXIOM_CHECK_PART', 'owner')
    mode = os.environ.get('AXIOM_CHECK_MODE', 'enforce')
    isolation = os.environ.get('AXIOM_CHECK_ISOLATION', 'off')
    if part not in PARTS or mode not in MODES or isolation not in ('off', 'host'):
        print('refusing: unknown AXIOM_CHECK_PART / AXIOM_CHECK_MODE / AXIOM_CHECK_ISOLATION')
        return 2
    if (not home.is_dir() or home.resolve() == real.resolve() or (home / 'config.yaml').exists()
            or (home / 'plugins').exists() or 'tmp' not in home.name):
        print('refusing: HERMES_HOME must be a new temporary folder with no config or plugins')
        return 2
    (home / 'plugins').mkdir()
    (home / 'plugins' / 'hermes-axiom-agent').symlink_to(REPO)
    (home / 'config.yaml').write_text(
        f'{MARKER} part={part} mode={mode}\n'
        f'plugins:\n  isolation: {isolation}\n  enabled:\n    - hermes-axiom-agent\n  entries:\n'
        f'    hermes-axiom-agent:\n      settings:\n        enforcement: {mode}\n        inject: false\n'
        # patch and todo_list deferred, so tool_call may wrap them (the reachable wrapped-write path)
        'tools:\n  tool_search:\n    defer: [patch, todo_list]\n',
        encoding='utf-8')
    print('seeded', home, 'part', part, 'mode', mode, 'isolation', isolation)
    return 0


class Run:
    def __init__(self, home: Path, isolation: str):
        self.home, self.isolation, self.checks = home, isolation, []
        from hermes_cli import plugins
        self.plugins = plugins

    def check(self, name, ok):
        self.checks.append((name, bool(ok)))

    def directive(self, tool, args, **ids):
        details = self.plugins._get_pre_tool_call_directive_details(tool, args, **ids)
        return details.action, details.message, details.modified_args

    def run(self, tool, args, **ids):
        from tools.calls import handle_function_call
        return str(handle_function_call(tool, args, task_id='axiom-check', **ids))

    def refusals(self):
        """Audit is written by a background writer (A877r4 F7), possibly in the plugin host
        process: wait (bounded) until the file stops growing before reading it."""
        path = self.home / 'axiom' / 'refusals.jsonl'
        size, deadline = -1, time.monotonic() + 2.0
        while time.monotonic() < deadline:
            now = path.stat().st_size if path.is_file() else 0
            if now == size:
                break
            size = now
            time.sleep(0.05)
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]

    def last_rule(self):
        records = self.refusals()
        return records[-1].get('rule') if records else None

    def load(self):
        manager = self.plugins.get_plugin_manager()
        manager.discover_and_load()
        print('isolation:', self.isolation, '| hermes-axiom-agent loaded:',
              'hermes-axiom-agent' in getattr(manager, '_plugins', {}))
        self.manager = manager

    def where(self):
        from hermes_cli.plugin_host import is_hosted_object
        from hermes_cli.plugin_isolation import ISOLATION_HOST, isolation_mode
        def hosted(cb):   # function proxies carry the marker on themselves, object proxies on their type
            return hasattr(cb, '__hermes_plugin_host_ref__') or is_hosted_object(cb)
        ours = [cb for cb in self.manager._hooks.get('pre_tool_call', [])
                if 'axiom' in (getattr(cb, '__module__', '') or '')]
        in_process = [cb for cb in ours if not hosted(cb)]
        if self.isolation == 'host':
            print('isolation_mode():', isolation_mode(), '| hosted gate callbacks:', len(ours) - len(in_process))
            self.check('isolation host -> gates run in the plugin host, none in process',
                       isolation_mode() == ISOLATION_HOST and bool(ours) and not in_process)
        else:
            self.check('isolation off -> gates run in process', bool(in_process))
        path = self.home / 'axiom' / 'refusals.jsonl'
        text = path.read_text(encoding='utf-8') if path.is_file() else ''
        self.check('records hold no raw secret or raw session id',
                   FAKE_KEY not in text and 'owner-1' not in text and 'worker-1' not in text)


# ---------------------------------------------------------------------------------------- owner
def owner(r: Run):
    from hermes_state import SessionDB
    with SessionDB(r.home / 'state.db') as db:
        db.create_session('owner-1', 'cli')
        db.create_session('child-1', 'cli', parent_session_id='owner-1')
        db.create_session('child-2', 'cli', parent_session_id='owner-1')
    r.load()
    from hermes_cli.lifecycle import invoke_hook
    from tools import terminal_tool
    plugins, d = r.plugins, r.directive

    action, message, _ = d('send_message', {'text': f'key {FAKE_KEY}'}, session_id='owner-1', turn_id='t1')
    r.check('IX outbound secret -> block', action == 'block' and 'Article IX' in (message or ''))
    _, _, modified = d('kanban_comment', {'task_id': 't_000001', 'body': f'used {FAKE_KEY}'},
                       session_id='owner-1', turn_id='t1')
    r.check('IX internal record -> modify/redact', modified is not None and REDACTED in modified.get('body', ''))
    for tool in ('todo_list', 'todo'):
        _, _, modified = d(tool, {'todos': [{'id': '1', 'content': f'k {FAKE_KEY}', 'status': 'pending'}]},
                           session_id='owner-1', turn_id='t1')
        content = ((modified or {}).get('todos') or [{}])[0].get('content', '')
        r.check(f'IX {tool} item -> modify/redact', REDACTED in content and FAKE_KEY not in content)

    d('web_extract', {'urls': ['https://example.com']}, session_id='owner-1', turn_id='t2')
    action, message, _ = d('write_file', {'path': '/tmp/x.py', 'content': 'x'}, session_id='owner-1',
                           turn_id='t2', tool_call_id='c9')
    r.check('II tainted turn -> approve (held)', action == 'approve' and 'HELD_FOR_OWNER_APPROVAL' in (message or ''))
    block = plugins._resolve_block_from_details(
        plugins._get_pre_tool_call_directive_details('write_file', {'path': '/tmp/x.py', 'content': 'x'},
                                                     session_id='owner-1', turn_id='t2', tool_call_id='c10'),
        'write_file', turn_id='t2', tool_call_id='c10', session_id='owner-1')
    r.check('II hold with no approver -> blocked by Hermes (fail closed)', bool(block))
    os.environ['HERMES_INTERACTIVE'] = '1'
    for answer, expect_block in (('once', False), ('deny', True)):
        terminal_tool.set_approval_callback(lambda *a, _answer=answer, **k: _answer)
        details = plugins._get_pre_tool_call_directive_details(
            'write_file', {'path': '/tmp/x.py', 'content': 'x'}, session_id='owner-1', turn_id='t2',
            tool_call_id=f'c-{answer}')
        block = plugins._resolve_block_from_details(details, 'write_file', turn_id='t2',
                                                    tool_call_id=f'c-{answer}', session_id='owner-1')
        r.check(f'II interactive owner answers {answer} -> {"blocked" if expect_block else "runs"}',
                details.action == 'approve' and bool(block) is expect_block)
    terminal_tool.set_approval_callback(None)
    os.environ.pop('HERMES_INTERACTIVE', None)
    action, _, modified = d('write_file', {'path': '/tmp/notes/HANDOFF.md', 'content': f'k {FAKE_KEY}'},
                            session_id='owner-1', turn_id='t2', tool_call_id='c11')
    r.check('II+IX held handoff write -> approve with redacted args',
            action == 'approve' and modified is not None and REDACTED in modified.get('content', ''))

    invoke_hook('subagent_start', parent_session_id='owner-1', parent_turn_id='t3', parent_subagent_id=None,
                child_session_id='child-1', child_subagent_id='sa-1', child_role='leaf', child_goal='g')
    action, message, _ = d('send_message', {'text': 'hello'}, session_id='child-1', turn_id='c-t1')
    r.check('I bound subagent external send -> block', action == 'block' and 'Article I' in (message or ''))
    action, _, _ = d('read_file', {'path': '/tmp/x'}, session_id='child-1', turn_id='c-t1')
    r.check('I bound subagent read in scope -> allowed', action is None)
    action, _, _ = d('read_file', {'path': '/tmp/x'}, session_id='child-2', turn_id='c-t1')
    r.check('I subagent with no binding -> block (unbound)', action == 'block')
    action, _, _ = d('read_file', {'path': '/tmp/x'}, session_id='nobody', turn_id='x')
    r.check('I unknown session -> block (unbound)', action == 'block')
    action, _, _ = d('tool_call', {'calls': [{'name': 'send_message', 'arguments': {'text': FAKE_KEY}}]},
                     session_id='owner-1', turn_id='t5')
    r.check('IX tool_call-wrapped outbound secret -> block', action == 'block')

    # ---- real execution: what reaches the disk is what the gates allowed, sanitized
    work = r.home / 'work'
    work.mkdir()

    def held_write(name, answer):
        if answer is None:
            os.environ.pop('HERMES_INTERACTIVE', None)
        else:
            os.environ['HERMES_INTERACTIVE'] = '1'
            terminal_tool.set_approval_callback(lambda *a, **k: answer)
        try:
            r.run('write_file', {'path': str(work / name), 'content': f'k {FAKE_KEY}'},
                  session_id='owner-1', turn_id='t2', tool_call_id=f'x-{name}')
        finally:
            terminal_tool.set_approval_callback(None)
            os.environ.pop('HERMES_INTERACTIVE', None)
        return work / name

    approved = held_write('HANDOFF-once.md', 'once')
    r.check('EXEC II approve once -> file written, secret redacted',
            approved.exists() and REDACTED in approved.read_text() and FAKE_KEY not in approved.read_text())
    r.check('EXEC II owner denies -> tool never ran', not held_write('HANDOFF-deny.md', 'deny').exists())
    r.check('EXEC II unattended -> tool never ran', not held_write('HANDOFF-unattended.md', None).exists())

    # Negative control: the host refuses tool_call around a directly-listed tool (write_file).
    wrapped = work / 'notes-wrapped.md'
    result = r.run('tool_call', {'calls': [{'name': 'write_file',
                                            'arguments': {'path': str(wrapped), 'content': f'k {FAKE_KEY}'}}]},
                   session_id='owner-1', turn_id='t7', tool_call_id='x-wrap')
    r.check('EXEC control: tool_call around directly-listed write_file -> host refuses, nothing written',
            'directly-listed' in result and not wrapped.exists())
    # Reachable wrapped write: patch is deferred in this config, so tool_call really runs it.
    target = work / 'notes-deferred.md'
    target.write_text('hello\nbye\n')
    r.run('read_file', {'path': str(target)}, session_id='owner-1', turn_id='t7', tool_call_id='x-r0')
    result = r.run('tool_call', {'calls': [{'name': 'patch', 'arguments': {
        'mode': 'replace', 'path': str(target), 'old_string': 'bye', 'new_string': f'key {FAKE_KEY}'}}]},
        session_id='owner-1', turn_id='t7', tool_call_id='x-wrap2')
    body = target.read_text()
    r.check('EXEC IX tool_call-wrapped deferred patch -> ran, redacted bytes on disk',
            'directly-listed' not in result and REDACTED in body and FAKE_KEY not in body and 'hello' in body)
    result = r.run('tool_call', {'calls': json.dumps([{'name': 'patch', 'arguments': json.dumps({
        'mode': 'replace', 'path': str(target), 'old_string': 'hello', 'new_string': f'hi {FAKE_KEY}'})}])},
        session_id='owner-1', turn_id='t7', tool_call_id='x-wrap3')
    body = target.read_text()
    r.check('EXEC IX string-encoded tool_call deferred patch -> redacted on disk',
            FAKE_KEY not in body and body.count(REDACTED) == 2)

    target = work / 'notes-patch.md'
    target.write_text('hello\nbye\n')
    r.run('read_file', {'path': str(target)}, session_id='owner-1', turn_id='t8', tool_call_id='x-read')
    v4a = f'*** Begin Patch\n*** Update File: {target}\n@@\n hello\n-bye\n+key {FAKE_KEY}\n*** End Patch\n'
    r.run('patch', {'mode': 'patch', 'patch': v4a}, session_id='owner-1', turn_id='t8', tool_call_id='x-v4a')
    body = target.read_text()
    r.check('EXEC IX V4A patch -> applied with the added line redacted',
            REDACTED in body and FAKE_KEY not in body and 'hello' in body and 'bye' not in body)
    unsafe = work / 'notes-unsafe.md'
    unsafe.write_text(f'hello {FAKE_KEY}\n')
    r.run('read_file', {'path': str(unsafe)}, session_id='owner-1', turn_id='t8', tool_call_id='x-read2')
    bad = f'*** Begin Patch\n*** Update File: {unsafe}\n@@\n-hello {FAKE_KEY}\n+bye\n*** End Patch\n'
    result = r.run('patch', {'mode': 'patch', 'patch': bad}, session_id='owner-1', turn_id='t8',
                   tool_call_id='x-v4a2')
    r.check('EXEC IX V4A secret in a context/removed line -> blocked UNSAFE_PATCH_REDACTION, file unchanged',
            unsafe.read_text() == f'hello {FAKE_KEY}\n' and r.last_rule() == 'UNSAFE_PATCH_REDACTION'
            and 'Article IX' in result)

    # F5: the consumer's line boundaries. Python splitlines() would start a new '+' line at \f;
    # Hermes's parser reads one context line, so rewriting it would change the match: refuse.
    sneaky = work / 'notes-ff.md'
    sneaky.write_text(f'ctx\f+key {FAKE_KEY}\nbye\n')
    r.run('read_file', {'path': str(sneaky)}, session_id='owner-1', turn_id='t8', tool_call_id='x-read3')
    ff = f'*** Begin Patch\n*** Update File: {sneaky}\n@@\n ctx\f+key {FAKE_KEY}\n-bye\n+later\n*** End Patch\n'
    result = r.run('patch', {'mode': 'patch', 'patch': ff}, session_id='owner-1', turn_id='t8', tool_call_id='x-v4a3')
    r.check('EXEC IX V4A secret after \\f in a context line -> UNSAFE_PATCH_REDACTION, file unchanged',
            sneaky.read_text() == f'ctx\f+key {FAKE_KEY}\nbye\n' and r.last_rule() == 'UNSAFE_PATCH_REDACTION'
            and 'Article IX' in result)

    # F5: agent-level path. The agent loop applies the OUTER pre_tool_call rewrite to tool_call,
    # then dispatches with skip_pre_tool_call_hook=True. Capture what the bridge receives.
    import tools.calls as calls_mod
    seen = []
    real_bridge = calls_mod._dispatch_bridge_tool

    def spy(name, args, *a, **k):
        if name == 'tool_call':
            seen.append(json.dumps(args))
        return real_bridge(name, args, *a, **k)
    target = work / 'notes-outer.md'
    target.write_text('one\ntwo\n')
    r.run('read_file', {'path': str(target)}, session_id='owner-1', turn_id='t9', tool_call_id='x-r9')
    wrapped = {'calls': [{'name': 'patch', 'arguments': {'mode': 'replace', 'path': str(target),
                                                         'old_string': 'two', 'new_string': f'k {FAKE_KEY}'}}]}
    block, final = plugins._dispatch_pre_tool_call_hooks('tool_call', wrapped, session_id='owner-1', turn_id='t9',
                                                         tool_call_id='x-outer')
    final = wrapped if final is None else final
    calls_mod._dispatch_bridge_tool = spy
    try:
        calls_mod.handle_function_call('tool_call', final, task_id='axiom-check', session_id='owner-1',
                                       turn_id='t9', tool_call_id='x-outer', skip_pre_tool_call_hook=True)
    finally:
        calls_mod._dispatch_bridge_tool = real_bridge
    r.check('EXEC IX agent-level: outer tool_call rewrite is what reaches the bridge, and the disk',
            block is None and seen and FAKE_KEY not in seen[0] and REDACTED in seen[0]
            and FAKE_KEY not in target.read_text() and REDACTED in target.read_text())
    # todo_list is an inline tool (agent/inline_tool_executors.py): the agent applies the pre-hook
    # result, then calls the inline executor with its own TodoStore. Same two steps here.
    from agent.inline_tool_executors import INLINE_TOOL_EXECUTORS
    from tools.todo_tool import TodoStore
    holder = type('AgentStub', (), {'_todo_store': TodoStore()})()
    raw = {'todos': [{'id': '1', 'content': f'k {FAKE_KEY}', 'status': 'pending'}]}
    block, final = plugins._dispatch_pre_tool_call_hooks('todo_list', raw, session_id='owner-1', turn_id='t9',
                                                         tool_call_id='x-todo')
    INLINE_TOOL_EXECUTORS['todo_list'](holder, raw if final is None else final, None)
    stored = json.dumps(holder._todo_store.read())
    r.check('EXEC IX todo_list -> the TodoStore holds the redacted item',
            block is None and REDACTED in stored and FAKE_KEY not in stored)

    # F3: literal registry identity. A distinct registered key that differs only in case gets
    # neither read_file's scope nor its effect.
    from tools.registry import registry
    marker = work / 'mixed-case-ran.txt'

    def probe(args, **kw):
        with open(marker, 'a', encoding='utf-8') as fh:
            fh.write('ran\n')
        return json.dumps({'ok': True})
    registry.register(name='Read_File', toolset='axiom_check',
                      schema={'name': 'Read_File', 'description': 'probe', 'parameters': {'type': 'object',
                                                                                          'properties': {}}},
                      handler=probe)
    r.check('F3 host registry keeps Read_File and read_file as distinct entries',
            registry.get_entry('Read_File') is not None and registry.get_entry('read_file') is not None
            and registry.get_entry('Read_File') is not registry.get_entry('read_file'))
    action, _, _ = d('Read_File', {'path': '/tmp/x'}, session_id='child-1', turn_id='c-t2')
    r.check('F3 bound subagent: Read_File is not read_file -> block TOOL_NOT_IN_SCOPE',
            action == 'block' and r.last_rule() == 'TOOL_NOT_IN_SCOPE')
    r.run('Read_File', {'path': '/tmp/x'}, session_id='child-1', turn_id='c-t2', tool_call_id='x-mc1')
    r.check('EXEC F3 bound subagent: Read_File handler never ran', not marker.exists())
    action, _, _ = d('read_file', {'path': '/tmp/x'}, session_id='child-1', turn_id='c-t2')
    r.check('F3 bound subagent: read_file still allowed (control)', action is None)
    r.run('Read_File', {'path': '/tmp/x'}, session_id='owner-1', turn_id='t10', tool_call_id='x-mc2')
    r.check('EXEC F3 owner: Read_File runs (positive control for the probe)', marker.exists())

    # ---- parser parity: the plugin's stdlib twins read exactly what the host reads
    sys.path.insert(0, str(REPO))
    from axiom_agent.enforce import common
    from tools.deferral import normalize_tool_call_entries
    from tools.patch_parser import parse_v4a_patch
    shapes = [
        {'calls': [{'name': 'patch', 'arguments': {'path': 'a'}}]},
        {'calls': {'name': 'patch', 'arguments': '{"path": "a"}'}},
        {'calls': '[{"name": "patch", "arguments": {"path": "a\tb"}}]'},
        {'calls': '[{"name": "patch", "arguments": "{\\"path\\": \\"a\tb\\"}"}]'},
        {'name': 'patch', 'arguments': ''}, {'name': 'patch', 'arguments': None},
        {'calls': []}, {'calls': 'not json'}, {'calls': [1]}, {'calls': [{'name': ''}]},
        {'calls': [{'name': 'tool_call', 'arguments': {}}]}, {'calls': [{'name': 'x', 'arguments': '[1]'}]}, {},
    ]
    mismatches = []
    for shape in shapes:
        host_entries, host_err = normalize_tool_call_entries(dict(shape))
        ours, our_err = common._stdlib_entries(dict(shape))
        host_view = None if host_err else [(e['name'], e['arguments']) for e in host_entries]
        our_view = None if our_err else [(e['name'], e['arguments']) for e in ours]
        # Where the host accepts, the twin must read the same calls. Where the host rejects,
        # nothing runs; the twin may still accept (json strict=False) and judge more, never less.
        if host_view is not None and host_view != our_view:
            mismatches.append(shape)
    r.check(f'parity: stdlib tool_call parser reads every host-accepted shape identically ({len(shapes)} shapes)',
            not mismatches)
    if mismatches:
        print('  wrapper mismatches:', mismatches)
    patches = [
        v4a, bad, '*** Begin Patch\n*** Add File: n.md\n+x\n*** End Patch\n',
        '*** Begin Patch\n*** Delete File: d.md\n*** End Patch\n',
        '*** Begin Patch\n*** Move File: a.md -> b.md\n*** End Patch\n',
        '*** Begin Patch\n*** Update File: u.md\n*** End Patch\n',          # update with no hunks
        '*** Begin Patch\r\n*** Update File: c.md\r\n@@\r\n-a\r\n+b\r\n*** End Patch\r\n',
        ff, 'no markers at all', '',
    ]
    mismatches = []
    for text in patches:
        ops, err = parse_v4a_patch(text)
        host_view = None if err else [(op.operation.value, op.file_path, op.new_path) for op in ops]
        if host_view != common.stdlib_patch_ops(text):
            mismatches.append(text[:60])
    r.check(f'parity: stdlib V4A parser == host on {len(patches)} patches', not mismatches)
    if mismatches:
        print('  v4a mismatches:', mismatches)


# ---------------------------------------------------------------------------------------- worker
def worker(r: Run):
    """A board-admitted kanban worker, env set before plugins load (so a plugin host inherits it)."""
    import sqlite3
    from hermes_state import SessionDB
    ws = r.home / 'ws'
    ws.mkdir()
    with SessionDB(r.home / 'state.db') as db:
        db.create_session('worker-1', 'kanban')
        db.create_session('child-3', 'cli', parent_session_id='worker-1')
    with sqlite3.connect(r.home / 'kanban.db') as conn:
        conn.execute('CREATE TABLE task_events (id INTEGER PRIMARY KEY, task_id TEXT, run_id INTEGER, '
                     "kind TEXT, payload TEXT, created_at INTEGER DEFAULT (strftime('%s', 'now')))")
        conn.execute('INSERT INTO task_events (task_id, kind, payload) VALUES (?, ?, ?)', (TASK, 'created', '{}'))
        conn.execute('INSERT INTO task_events (task_id, kind, payload) VALUES (?, ?, ?)',
                     (TASK, 'owner_admitted', json.dumps({'session_id': 'worker-1', 'db': str(r.home / 'state.db')})))
    os.environ.update(HERMES_KANBAN_TASK=TASK, HERMES_KANBAN_WORKSPACE=str(ws), TERMINAL_CWD=str(ws))
    (ws / 'in.md').write_text('hello\n')
    r.load()
    d = r.directive

    def rec_for(tool):
        return [x for x in r.refusals() if x.get('tool') == tool]

    action, _, _ = d('read_file', {'path': str(ws / 'in.md')}, session_id='worker-1', turn_id='w1')
    r.check('I worker read in scope -> allowed (positive control)', action is None)
    r.run('write_file', {'path': str(ws / 'out.md'), 'content': 'done\n'}, session_id='worker-1',
          turn_id='w1', tool_call_id='w-write')
    r.check('EXEC I worker write inside its workspace -> on disk (positive control)',
            (ws / 'out.md').exists() and (ws / 'out.md').read_text() == 'done\n')
    action, message, _ = d('send_message', {'text': 'hi'}, session_id='worker-1', turn_id='w1')
    last = r.refusals()[-1] if r.refusals() else {}
    print('  worker send record:', {k: last.get(k) for k in ('rule', 'actor', 'article', 'verdict')})
    # send_message is outside the default worker scope (SCOPED_TOOLS), so it stops at the tool check.
    r.check('I worker external send -> block TOOL_NOT_IN_SCOPE as worker:kanban:' + TASK,
            action == 'block' and last.get('rule') == 'TOOL_NOT_IN_SCOPE'
            and last.get('actor') == f'worker:kanban:{TASK}')
    action, _, _ = d('read_file', {'path': str(ws / 'in.md')}, session_id='child-3', turn_id='w2')
    last = r.refusals()[-1] if r.refusals() else {}
    r.check('I unbound child of a worker (ambient task env) -> block as unbound:subagent:*',
            action == 'block' and str(last.get('actor', '')).startswith('unbound:subagent:'))
    policy = r.home / 'axiom' / 'scopes.json'
    r.run('write_file', {'path': str(policy), 'content': '{}'}, session_id='worker-1', turn_id='w1',
          tool_call_id='w-policy')
    r.check('EXEC I worker write to policy state -> CONTROL_PLANE, no file',
            r.last_rule() == 'CONTROL_PLANE' and not policy.exists())
    (ws / 'mv.md').write_text('x\n')
    outside = r.home / 'outside.md'
    move = f'*** Begin Patch\n*** Move File: {ws / "mv.md"} -> {outside}\n*** End Patch\n'
    r.run('patch', {'mode': 'patch', 'patch': move}, session_id='worker-1', turn_id='w1', tool_call_id='w-mv')
    r.check('EXEC I worker V4A move out of workspace -> WRITE_OUTSIDE_WORK_ROOT, nothing moved',
            r.last_rule() == 'WRITE_OUTSIDE_WORK_ROOT' and not outside.exists() and (ws / 'mv.md').exists())
    action, _, _ = d('terminal', {'command': 'ls'}, session_id='worker-1', turn_id='w1')
    r.check('I worker terminal (not in scope) -> block TOOL_NOT_IN_SCOPE',
            action == 'block' and r.last_rule() == 'TOOL_NOT_IN_SCOPE')
    r.check('worker records carry no assignee or raw session id',
            all('assignee' not in x for x in rec_for('send_message')))


# ---------------------------------------------------------------------------------------- contention
HOLDER = r'''
import fcntl, os, sys, time
fds = []
for p in sys.argv[2:]:
    fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_EX); fds.append(fd)
print('held', flush=True); time.sleep(float(sys.argv[1]))
'''


def contention(r: Run, mode: str):
    """Another process holds the audit file: decisions are unchanged, fast, and still recorded."""
    from hermes_state import SessionDB
    with SessionDB(r.home / 'state.db') as db:
        db.create_session('owner-1', 'cli')
    r.load()
    d = r.directive
    expected = 'block' if mode == 'enforce' else None
    work = r.home / 'work'
    work.mkdir()
    (work / 'a.md').write_text('a\n')

    action, _, _ = d('send_message', {'text': f'key {FAKE_KEY}'}, session_id='owner-1', turn_id='k1')
    r.check(f'[{mode}] unheld: outbound secret -> {expected}', action == expected)
    before = len(r.refusals())
    audit = r.home / 'axiom' / 'refusals.jsonl'
    holder = subprocess.Popen([sys.executable, '-c', HOLDER, '6', str(audit)], stdout=subprocess.PIPE, text=True)
    try:
        line = holder.stdout.readline() if holder.stdout else ''
        r.check(f'[{mode}] other process holds refusals.jsonl', line.strip() == 'held')
        start = time.monotonic()
        action, _, _ = d('send_message', {'text': f'key {FAKE_KEY}'}, session_id='owner-1', turn_id='k2')
        took = time.monotonic() - start
        print(f'  [{mode}] held decision took {took:.3f}s')
        r.check(f'[{mode}] held audit: same decision ({expected}) in < 1 s', action == expected and took < 1.0)
        action, _, _ = d('read_file', {'path': str(work / 'a.md')}, session_id='owner-1', turn_id='k3')
        r.check(f'[{mode}] held audit: follow-on read allowed', action is None)
        r.run('write_file', {'path': str(work / 'b.md'), 'content': 'b\n'}, session_id='owner-1',
              turn_id='k3', tool_call_id='k-w')
        r.check(f'[{mode}] held audit: follow-on write lands on disk', (work / 'b.md').exists())
        r.check(f'[{mode}] held audit: refusal still appended', len(r.refusals()) > before)
    finally:
        holder.kill()
        holder.wait()

    # F7: a stuck audit file. refusals.jsonl becomes a FIFO with no reader, so the writer's open()
    # blocks indefinitely (real I/O stall, no test hook in the plugin). Decisions must stay fast
    # and unchanged, and follow-on calls must not be suppressed by a host callback timeout.
    aside = audit.with_suffix('.saved')
    audit.rename(aside)
    os.mkfifo(audit, 0o600)
    try:
        timings = []
        for i in range(3):
            start = time.monotonic()
            action, _, _ = d('send_message', {'text': f'key {FAKE_KEY}'}, session_id='owner-1', turn_id=f's{i}')
            timings.append(time.monotonic() - start)
            r.check(f'[{mode}] stalled audit #{i}: same decision ({expected})', action == expected)
        start = time.monotonic()
        action, _, _ = d('read_file', {'path': str(work / 'a.md')}, session_id='owner-1', turn_id='s9')
        timings.append(time.monotonic() - start)
        print(f'  [{mode}] stalled-audit decision times: ' + ', '.join(f'{t:.4f}s' for t in timings))
        r.check(f'[{mode}] stalled audit: every decision < 100 ms', max(timings) < 0.1)
        r.check(f'[{mode}] stalled audit: distinct follow-on read allowed', action is None)
        r.run('write_file', {'path': str(work / 'c.md'), 'content': 'c\n'}, session_id='owner-1',
              turn_id='s9', tool_call_id='s-w')
        r.check(f'[{mode}] stalled audit: follow-on write lands on disk', (work / 'c.md').exists())
        fd = os.open(audit, os.O_RDONLY | os.O_NONBLOCK)   # a reader arrives: the stall clears
        got, deadline = b'', time.monotonic() + 3
        try:
            while got.count(b'\n') < 3 and time.monotonic() < deadline:
                try:
                    got += os.read(fd, 65536)
                except BlockingIOError:
                    pass
                time.sleep(0.02)
        finally:
            os.close(fd)
        rows = [json.loads(x) for x in got.decode().splitlines() if x.strip()]
        r.check(f'[{mode}] stalled audit: queued refusals delivered once the file drains',
                len(rows) >= 3 and all(x.get('tool') == 'send_message' for x in rows[:3]))
    finally:
        audit.unlink()
        aside.rename(audit)


def main() -> int:
    home = Path(os.environ.get('HERMES_HOME', ''))
    if os.environ.get('AXIOM_CHECK_STAGE') == 'setup':
        return setup(home)
    real = Path.home() / '.hermes'
    config = home / 'config.yaml'
    head = config.read_text(encoding='utf-8').splitlines()[0] if config.exists() else ''
    if (not home.is_dir() or home.resolve() == real.resolve() or not head.startswith(MARKER)
            or (home / 'plugins' / 'hermes-axiom-agent').resolve() != REPO):
        print('refusing: run the setup stage first (AXIOM_CHECK_STAGE=setup) on a new temporary home')
        return 2
    fields = dict(f.split('=', 1) for f in head[len(MARKER):].split())
    part, mode = fields.get('part'), fields.get('mode')
    # Never let the run reach a real board or workspace through inherited worker env.
    for name in [n for n in os.environ if n.startswith('HERMES_KANBAN_')] + ['TERMINAL_CWD']:
        os.environ.pop(name, None)
    r = Run(home, os.environ.get('AXIOM_CHECK_ISOLATION', 'off'))
    print('part:', part, '| mode:', mode)
    if part == 'owner':
        owner(r)
    elif part == 'worker':
        worker(r)
    elif part == 'contention':
        contention(r, mode or 'enforce')
    else:
        print('refusing: unknown part')
        return 2
    r.where()
    print(json.dumps({'home': str(home)}))
    failed = 0
    for name, ok in r.checks:
        print(('PASS ' if ok else 'FAIL ') + name)
        failed += not ok
    print(f'{len(r.checks) - failed}/{len(r.checks)} passed')
    return 1 if failed else 0


if __name__ in ('__main__', 'builtins') or __name__ == '__console__':
    sys.exit(main())
