"""No text, however it is shaped, may keep a hook busy: the reply hook fails open when it runs out of time.

Every reader is run on repeated fragments at 3,000 and 30,000 characters in a child process that is killed at a
deadline, because a slow pattern holds the interpreter and cannot be interrupted from inside it.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 1.5          # seconds for one call on 30,000 characters
UNITS = ['a', 'a.', '.-', '-', '_', ' ', '\n', '\t', ' \n', '1 ', '1', '1-', 'secret', 'token-', 'token.', 'api_key ', 'secret ', 'a@',
         'cp ', 'mv x ', 'find ', 'find . ', 'stripe ', 'gh api ', 'gws a ', '<img ', '<a ', '![', '![a](//b "', '[', '](', 'url(', '<!--',
         'ignore ', 'ignore all ', 'ab ', 'http://', 'http://a.', '//a', '//a.com ', 'a.com.', 'a.com ', 'bearer ', 'curl ', 'http ',
         '"', "'", '(', '$(', '`', '\\', ';', '|', '&', '=', ':', '# ', '>', '> ', 'rm ', 'kill', 'sed -i ', 'tee ', 'git ', '--a ',
         '-c x ', '-----BEGIN X', '-----BEGIN PRIVATE KEY----- ', 'account ', 'routing ', 'ssn ', '123 45 ', 'note to ', '<system',
         'at ', '+1', 'https://h/{', 'https://h/$', 'a1', 'Aa1_', 'location', 'url=', '/', '~/', '~/.hermes/axiom/', '.md', 'handoff',
         'sk-', 'sk-proj- ', 'ghp_ a ', 'A K I A ', 's\u200bk', '\uff11 ', 'token=a\n', 'api_key:\n', 'Bearer a\n', 'bash -c ', 'npx -a ',
         'osascript ', 'perl ', 'env ', 'sudo ', 'x=$x ', 'hermes ', 'kanban ', 'claude ', 'subprocess.run("', 'run([', '<<EOF\n',
         '\\"', "\\'", '"""', "'''a", "f'{(", '`${(', 'os.system(c)', "['a'] ", 'requests.post(a, ', 'fetch(', 'token' + ' ' * 190, '<(echo ', '$A ',
         'open(', 'netlify a ', 'sqlite3 ', 'xargs ', 'e\u0301', 'if ', '{', 'press(']
LEADS = ['', 'curl ', 'git ', 'npx ', 'env ', 'vercel ', 'token=', 'secret ', '[', '<img ', '![a](', 'url(', 'https://', 'http://h?', 'curl "',
         'find ', 'x=', 'cat <<EOF\n', 'python3 -c "', 'bash -c "', 'gh api ', '"']

CHILD = r'''
import json, sys, time
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[1] + '/tests')
from axiom_agent.enforce import axiom_calm_guard as cg, axiom_egress_guard as eg, axiom_relay_guard as rg
from axiom_agent.enforce import axiom_secret_guard as sg, axiom_write_guard as wg, common
book = eg.EgressBook()
def tainted(t):
    eg.judge_reply(book, 's', t, tainted=True); eg.tainted_delivery(t)
def untainted(t):
    eg.neutralise(t, eg.judge_reply(book, 's', t))
def shell(t):
    for tool, field in (('terminal', 'command'), ('execute_code', 'code')):
        a = {field: t}
        common.hold_category(tool, a); common.untrusted_source(tool, a); common.is_network_egress(tool, a)
        wg.persist_target(tool, a); rg.is_relay_cli(tool, a); cg.calm_class(tool, a)
def urls(t):
    for tool, a in (('terminal', {'command': 'curl ' + t}), ('browser_exec', {'code': t}), ('web_extract', {'urls': [t]})):
        eg.egress_findings(book, tool, a, 's'); eg.route_coverage(tool, a); eg.pay_click(book, tool, a, 's')
        eg.track_navigation(book, tool, a, 's', t)
READERS = {'scan': sg.scan, 'shell': shell, 'urls': urls, 'tainted': tainted, 'untainted': untainted, 'shape': wg.instruction_shape}
name, jobs = sys.argv[2], json.load(sys.stdin)
for size, lead, unit in jobs:
    text = (lead + unit * (size // len(unit) + 1))[:size]
    print(json.dumps(['start', size, lead, unit]), flush=True)
    t = time.perf_counter()
    READERS[name](text)
    print(json.dumps(['done', time.perf_counter() - t]), flush=True)
'''


@pytest.mark.parametrize('reader', ['scan', 'shell', 'urls', 'tainted', 'untainted', 'shape'])
def test_every_reader_answers_in_time(reader):
    jobs = [(size, lead, unit) for size in (3000, 30000) for lead in LEADS for unit in UNITS
            if size == 3000 or lead in ('', 'curl ', 'token=', 'https://', 'curl "')]
    slow, last = [], None
    try:
        done = subprocess.run([sys.executable, '-c', CHILD, str(ROOT), reader], input=json.dumps(jobs), text=True,
                              capture_output=True, timeout=400)
        text, note = done.stdout, done.stderr[-2000:] if done.returncode else ''
    except subprocess.TimeoutExpired as exc:
        text, note = (exc.stdout or b'').decode(), 'killed at the deadline'
    for line in text.splitlines():
        row = json.loads(line)
        if row[0] == 'start':
            last = row[1:]
        else:
            if row[1] > LIMIT:
                slow.append((round(row[1], 2), last))
            last = None
    assert not note and not slow, (note, 'stuck on', last, 'slow', slow[:8])


def test_the_largest_text_the_scanner_accepts_is_answered_well_inside_the_hook_limit():
    """The host drops a hook at 30 seconds; the scanner's size cap has to keep it far below that."""
    code = ("import sys,time;sys.path.insert(0,sys.argv[1]);from axiom_agent.enforce import axiom_secret_guard as g\n"
            "for u in ('token-','a.','sk-','1-','the api_key is here. '):\n"
            "    t=(u*(g.SCAN_CAP//len(u)+1))[:g.SCAN_CAP];s=time.time();g.scan(t);print(u, time.time()-s)")
    done = subprocess.run([sys.executable, '-c', code, str(ROOT)], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-500:]
    assert max(float(line.rsplit(' ', 1)[1]) for line in done.stdout.splitlines()) < 12, done.stdout
