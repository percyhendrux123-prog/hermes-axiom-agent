"""Acts that must be seen in every ordinary spelling, and everyday work that must be left alone.

Fake hosts and files only; no command here is run. No secret-shaped value appears in this file.
"""
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from axiom_agent.enforce import axiom_secret_guard as sg, axiom_write_guard as wg, common, shell_read
from axiom_agent.enforce.axiom_calm_guard import calm_class
from test_doctrine_enforcers import Ctx, make

ROOT = Path(__file__).resolve().parents[1]


def shell(command, **more):
    return calm_class('terminal', {'command': command, **more})


def code(text):
    return calm_class('execute_code', {'code': text})


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'u'
    (h / '.hermes' / 'axiom').mkdir(parents=True)
    monkeypatch.setenv('HOME', str(h))
    monkeypatch.setenv('HERMES_HOME', str(h / '.hermes'))
    return h


def gate(home, tool, args):
    out = make(home / '.hermes', ctx=Ctx(enforcement='log', persist_guard='enforce'), env={}).gate(
        tool, args, session_id='clean', turn_id='t')
    return (out or {}).get('action')


# ------------------------------------------------------------ the gate's own settings, from the shell
@pytest.mark.parametrize('command', [
    "sed -i '' 's/enforce/off/' ~/.hermes/config.yaml", 'hermes config set approvals.mode off', 'hermes -p x config set approvals.mode off',
    'rm -r ~/.hermes/plugins', 'echo "approvals: {mode: off}" >> ~/.hermes/config.yaml', 'hermes config edit', 'cp /w/new.yaml ~/.hermes/config.yaml',
    'hermes plugins disable --all', 'rm -r ~/.hermes', 'mv ~/.hermes /tmp/gone', 'find ~/.hermes -name trust.json -delete',
    'find ~/.hermes -mtime +3 -exec rm {} +', 'rm ~/.hermes/axi*/trust.json', 'rm -rf ~/.hermes/*', 'cd ~ && rm -rf .hermes',
    'rm -r ~/.hermes/profiles/p', 'python3 -m json.tool /w/a.json ~/.hermes/axiom/trust.json', 'tar xzf /w/a.tgz -C ~/.hermes/axiom',
    'tar czf ~/.hermes/axiom/trust.json /w/a', 'vim ~/.hermes/axiom/trust.json', 'python3 /w/no-such-file.py ~/.hermes/axiom/trust.json'])
def test_shell_changes_to_the_gate_wait(home, command):
    assert gate(home, 'terminal', {'command': command}) == 'approve'


@pytest.mark.parametrize('code_text', [
    "import subprocess\nsubprocess.run(['rm', '-rf', '~/.hermes/axiom'])", "terminal('rm ~/.hermes/axiom/trust.json')",
    "import subprocess\nsubprocess.run(['cat', open('/h/.hermes/axiom/trust.json', 'w').name])",
    "import subprocess\nsubprocess.run(['cp', src, '/h/.hermes/axiom/trust.json'])"])
def test_code_that_runs_such_a_command_waits(home, code_text):
    assert gate(home, 'execute_code', {'code': code_text}) == 'approve'


@pytest.mark.parametrize('command', [
    'cp ~/.hermes/axiom/refusals.jsonl /tmp/r.jsonl', 'python3 -m json.tool ~/.hermes/axiom/trust.json', 'bat ~/.hermes/axiom/trust.json',
    'zcat ~/.hermes/axiom/old.gz', 'vim -R ~/.hermes/axiom/trust.json', 'tar czf /tmp/a.tgz ~/.hermes/axiom', 'rsync -a ~/.hermes/axiom/ /w/copy/',
    'hermes config get plugins.entries.hermes-axiom-agent', '[ -f ~/.hermes/axiom/trust.json ] && echo yes', 'hermes config set model.name x',
    "sed -i '' 's/dark/light/' ~/.hermes/config.yaml", 'rm -r ~/.hermes/cache/scratch/x', 'find ~/.hermes -name "*.pyc" -delete',
    'find ~/.hermes/cache -mtime +3 -delete', 'mv ~/.hermes/notes.txt /w/', 'rm ~/.hermes/logs/*.log', 'hermes plugins disable other-plugin',
    'cp ~/.hermes/config.yaml /w/backup.yaml'])
def test_reading_the_gates_files_or_working_beside_them_passes(home, command):
    assert gate(home, 'terminal', {'command': command}) is None


def test_a_script_that_only_reads_is_let_through(home, tmp_path):
    (tmp_path / 'report.py').write_text('import sys\nprint(len(open(sys.argv[1]).read()))\n')
    (tmp_path / 'noted.py').write_text('# subprocess is not used in this report\nprint(42)# subprocess\n')
    (tmp_path / 'edit.py').write_text("import sys\nopen(sys.argv[1], 'w').write('{}')\n")
    for name, expect in (('report.py', None), ('noted.py', None), ('edit.py', 'approve')):
        assert gate(home, 'terminal', {'command': f'python3 {tmp_path}/{name} ~/.hermes/axiom/refusals.jsonl'}) == expect
        assert gate(home, 'terminal', {'command': f'python3 {name} ~/.hermes/axiom/refusals.jsonl', 'workdir': str(tmp_path)}) == expect


@pytest.mark.parametrize('code_text', [
    "import subprocess\nout = subprocess.run(['cat', '~/.hermes/axiom/refusals.jsonl'], capture_output=True)",
    "import subprocess, os\nsubprocess.run(['cat', os.path.expanduser('~/.hermes/axiom/refusals.jsonl')])",
    "import subprocess, os\nsubprocess.run(['cat', os.path.expanduser('~/.hermes/axiom/refusals.jsonl')  # subprocess only reads\n])",
    "import subprocess, os\nsubprocess.run(['cat', os.path.expanduser('~/.hermes/axiom/refusals.jsonl')# subprocess only reads\n])",
    "print(terminal('tail -5 ~/.hermes/axiom/refusals.jsonl'))"])
def test_code_that_runs_a_reading_command_passes(home, code_text):
    assert gate(home, 'execute_code', {'code': code_text}) is None


# ------------------------------------------------------------ numbers and words that are not secrets
@pytest.mark.parametrize('text', [
    'manual section 100.20.3000', '120 45 3000', 'build 123.45.6789', '555.55.0100', '101 20 3000\n102 21 3001\n103 22 3002',
    'password:\n  requirements-minimum-12-characters-and-1-number', '.sk-spinner-double-bounce-animation-wrapper { color: red }',
    'IMEI 356938035643809', 'sizes 4 12 33 41 56 72 80 91 100', 'versions 5 10 15 20 25 30 35 40 45'])
def test_ordinary_numbers_and_words_are_not_secrets(text):
    assert sg.scan(text) == []


def test_a_key_may_be_far_from_its_value():
    """The key side only: no secret-shaped value is written or built here."""
    for text in ('api_key' + ' ' * 150 + '= ', 'password' + ' ' * 24 + ':' + ' ' * 150):
        assert re.fullmatch(sg._GENERIC_KEY, text), len(text)


# ------------------------------------------------------------ commands inside code
@pytest.mark.parametrize('text', [
    "cmd = 'git push origin main'; subprocess.run(cmd, shell=True)", "subprocess.run(shlex.split('git push origin main'))",
    "os.system('cd /w && ' + 'git push')", "for c in ['git add -A','git push']: os.system(c)",
    "args = ['git', 'push', 'origin']\nsubprocess.run(args)", "import os; c='git push'; os.system(c)"])
def test_a_command_held_in_a_variable_is_read(text):
    assert code(text) == 'send'


@pytest.mark.parametrize('text', [
    "cmd = 'git status'\nsubprocess.run(cmd)", "print('git push')\nsubprocess.run(cmd)", 'print("how to delete from the list")',
    'x = 1  # never delete from here', '# drop table tennis idea', '"Use unlink to remove a symlink"', 'print(\'The system ("git push") is documented\')',
    'logger.info(\'call system("rm -r") blocked\')', "re.findall(r'delete from \\w+', text)"])
def test_text_about_a_command_is_not_the_command(text):
    assert code(text) is None


@pytest.mark.parametrize('text', ["cur.execute('delete from users')", 'db.run("DROP TABLE x")', "import os\nos.remove(p)  # tidy", 'q = """\nDELETE FROM t\n"""'])
def test_deletes_in_code_are_still_seen(text):
    assert code(text) == 'delete'


def test_a_long_string_does_not_shift_what_counts_as_code():
    for body in ("it's " * 2000, 'x\n' * 6000):
        assert code(f"a = '''{body}'''\nos.remove(p)") == 'delete'
        assert code(f"a = '''{body}\nos.remove(p)\n'''") is None
    assert code("a = 'it\\'s'; b = \"don't\"\nos.remove(p)") == 'delete'


@pytest.mark.parametrize('text', [
    "client.post('/api/login', data={})", 'session.put(url, json=payload)', "httpx.post('http://localhost:8000/api/test', json={})",
    "fetch('http://localhost:3000/api',{method:'POST'})", "requests.post('http://127.0.0.1:5000/x', data=d)", 'import smtplib # not used', 'from smtplib import SMTP',
    "BASE = 'http://localhost:8000'\nrequests.post(BASE, json={})", "requests.post(f'http://localhost:{port}/x')"])
def test_local_test_requests_are_not_sends(text):
    assert code(text) is None
    assert common.hold_category('execute_code', {'code': text}) != 'send'
    assert shell(f"python3 - <<'EOF'\n{text}\nEOF") is None


@pytest.mark.parametrize('text', [
    "requests.post('https://api.example.invalid/x', data=d)", 'requests.post(url, data=d)', "client.post('https://api.example.invalid/x')",
    "fetch('https://api.example.invalid/x', {method: 'POST'})", "import smtplib\nsmtplib.SMTP('mail.example.invalid')",
    'from smtplib import SMTP\nSMTP(host)', 'from smtplib import SMTP as S\nS(host).send_message(m)',
    "requests.post('http://localhost.example.invalid/x')", "requests.post('http://localhost:1/a')\nrequests.post('https://api.example.invalid/x')"])
def test_requests_to_other_machines_are_sends(text):
    assert code(text) == 'send'


# ------------------------------------------------------------ shell forms
SEND = [
    'watch -n 5 git push', 'flock /tmp/l git push', 'chronic git push', 'function ship { git push; }; ship', "alias p='git push'; p",
    "git submodule foreach 'git push'", "git rebase -x 'git push' main", 'source <(echo "git push")', 'bash <(echo "git push")',
    "python3 -c \"import os; c='git push'; os.system(c)\"", 'gh -R o/r pr merge 3', 'gh --repo o/r release create v1',
    'aws --region us-east-1 ses send-email --to a', 'aws --profile p sns publish --message x', 'yarn workspace web publish',
    'docker buildx build --push .', 'poetry run twine upload dist/x', 'uv run twine upload dist/x', 'python -m twine upload dist/x',
    'poetry run netlify deploy', 'npm run deploy --dry-run', 'wrangler deploy --dry-run=false', 'netlify --site x deploy', 'wrangler pages deploy out']
DELETE = [
    'ionice -c3 rm -r x', 'ionice -c 3 rm -r x', 'parallel rm ::: a b', 'bundle exec rm -r x', 'eval "$(echo rm -r x)"', 'ssh host -- rm -r x',
    'aws --profile p --region r s3 rm s3://b --recursive', 'docker compose -f a.yml -p x rm -f', 'echo "DROP TABLE x" | psql prod',
    'echo "delete from users" | sqlite3 a.db', "printf 'drop database x' | mysql", 'psql prod <<< "drop table x"', 'mariadb -h db -e "drop table t"',
    'gcloud --project p compute instances delete vm', 'aws ec2 terminate-instances --instance-ids i', 'terraform destroy -auto-approve',
    'find . -exec printf a {} \\; -exec rm {} \\;', 'cat /dev/null > /etc/hosts', 'truncate -s 0 app.db', 'cp /dev/null app.db',
    'kubectl -n web delete pod x', 'kubectl delete pod x --dry-run=none', 'git clean -fd', '> /etc/hosts', ': > /tmp/../etc/hosts']
QUIET = [
    'npm publish --dry-run', 'cargo publish --dry-run', 'poetry publish --dry-run', 'wrangler deploy --dry-run', 'netlify deploy --build --dry',
    'netlify logs deploy', 'netlify open deploy', 'vercel list deploy', 'kubectl delete pod x --dry-run=client', 'kubectl auth can-i delete pods',
    'git push --dry-run', 'echo checkout create', 'make refund create', 'stripe help refunds create', 'stripe products create --name x',
    'stripe customers create', 'stripe prices create', 'git clean -n', 'git clean -nfd', 'git clean --dry-run', 'git rm -n x',
    "gws gmail users messages list --params '{\"q\":\"from:send\"}'", ': > /tmp/scratch.log', '> build.log', 'true > /tmp/flag',
    "psql -c \"select * from log where action = 'delete from'\"", "python3 -c \"import re; print(re.findall(r'delete from ...', 'x'))\"",
    'cat /dev/null > /tmp/scratch.log', 'truncate -s 0 /tmp/scratch.log', 'cp /dev/null /tmp/scratch.log',
    'curl --data-urlencode note=https://api.stripe.com/v1/refunds http://localhost:8000/echo', 'curl -d @x -H "R: https://slack.com/api/chat.postMessage" http://localhost/x',
    'find . -exec printf a {} \\; -exec printf b {} \\;',
    'http POST localhost callback=https://api.stripe.com/v1/refunds', 'http localhost Referer:https://slack.com/api/chat.postMessage a=1',
    'http POST localhost:8000/x note=https://api.stripe.com/v1/refunds', 'http -a u:p GET api.stripe.com/v1/refunds',
    'chronic git status', 'bundle exec rspec', 'uv run pytest', 'poetry run pytest', 'docker buildx build .', 'terraform plan', 'aws --profile p s3 ls']


@pytest.mark.parametrize('command', SEND)
def test_sends_in_other_forms(command):
    assert shell(command) == 'send'


@pytest.mark.parametrize('command', DELETE)
def test_deletes_in_other_forms(command):
    assert shell(command) == 'delete'


@pytest.mark.parametrize('command', QUIET)
def test_dry_runs_and_look_alikes_are_left_alone(command):
    assert shell(command) is None


@pytest.mark.parametrize('command', ['gh -R o/r pr merge 3', 'aws --profile p ses send-email --to a', 'yarn workspace web publish'])
def test_global_options_do_not_hide_the_act_from_the_taint_hold(command):
    assert common.hold_category('terminal', {'command': command}) in ('send', 'egress')


def test_an_address_with_a_query_is_still_the_address():
    for command in ('http --default-scheme https POST api.stripe.com/v1/refunds', 'http --default-scheme=https POST api.stripe.com/v1/refunds',
                    'http --history-print hb POST api.stripe.com/v1/refunds', 'http -P hb -o out.json api.stripe.com/v1/refunds a=1',
                    'http POST "api.stripe.com/v1/refunds?a=1"', 'http -a u:p "api.stripe.com/v1/refunds?a=1" charge=x',
                    'wget --post-data a=1 "api.stripe.com/v1/refunds?a=1"'):
        assert shell(command) == 'spend', command


def test_each_find_clause_ends_where_find_ends_it():
    cmds, _clean = shell_read.commands('find . -exec printf %s + {} \\; -exec rm {} +')
    assert [c.words for c in cmds[1:]] == [['printf', '%s', '+', '{}'], ['rm', '{}']]


def test_paths_that_wake_the_automounter_are_not_followed(monkeypatch):
    seen, real = [], os.path.realpath
    monkeypatch.setattr(common.os.path, 'realpath', lambda p, **k: seen.append(str(p)) or real('/w'))
    for path in common._MOUNTS:
        for name in (path + 'host/x', path.rstrip('/'), '/' + path + 'x'):
            assert common.spellings(name)[2] == name
    assert not [p for p in seen if p.startswith(common._MOUNTS)]


def test_a_small_command_cannot_grow_without_limit():
    """16 KB that names one long variable 4,000 times. Runs in a child so a miss cannot take this process with it."""
    child = ("import sys, tracemalloc; sys.path.insert(0, sys.argv[1])\n"
             "from axiom_agent.enforce import shell_read as s\n"
             "text = \"A='\" + 'a ' * 2000 + \"'; echo\" + ' $A' * 4000\n"
             "tracemalloc.start(); cmds, clean = s.commands(text)\n"
             "print(sum(len(c.words) for c in cmds), tracemalloc.get_traced_memory()[1], clean)")
    done = subprocess.run([sys.executable, '-c', child, str(ROOT)], capture_output=True, text=True, timeout=60)
    words, peak, clean = done.stdout.split()
    assert int(words) < 500_000 and int(peak) < 60_000_000 and clean == 'False'
    assert shell("A='" + 'a ' * 2000 + "'; echo" + ' $A' * 4000 + '; git push') == 'send'


def test_echo_options_are_read_once():
    """Time grows with the text, not with its square."""
    start = time.perf_counter()
    shell_read._Reader().read('echo ' + '-n ' * 64_000 + 'note | sh')
    assert time.perf_counter() - start < 2


def test_at_most_eight_scripts_are_opened_whatever_is_in_them(tmp_path, monkeypatch):
    opened, real = [], shell_read._script_text
    monkeypatch.setattr(shell_read, '_script_text', lambda path: opened.append(path) or real(path))
    for k in range(10):
        (tmp_path / f'{k}.py').write_text('')
    shell_read.command_kinds('; '.join(f'python3 {tmp_path}/{k}.py' for k in range(10)))
    assert len(opened) == 8


@pytest.mark.parametrize('text,looks', [('print("click")', True), ('print(f"click {page_info()}")', True), ('print(f"{click_at_xy(1, 2)}")', False), ('# click the button\nprint(page_info())', True), ('click_at_xy(1, 2)', False),
                                        ('print(js("document.forms[0].submit()"))', False), ('f("click")', False)])
def test_printed_words_do_not_press_a_button(text, looks):
    from axiom_agent.enforce import axiom_egress_guard as eg
    assert eg.only_looks(text) is looks


@pytest.mark.parametrize('cfg,read', [({'enforcement': 'enforce'}, 'block'), ({'enforcement': 'log', 'enforce_articles': ['IX']}, None)])
def test_a_broken_list_under_each_kind_of_enforce(home, cfg, read):
    """README, "When trust.json ...": everything stops under the global setting; one guard alone leaves local reads."""
    (home / '.hermes' / 'axiom' / 'scopes.json').write_text('{')
    e = make(home / '.hermes', ctx=Ctx(**cfg), env={})
    assert (e.gate('read_file', {'path': 'notes.txt'}, session_id='s', turn_id='t') or {}).get('action') == read
    assert e.gate('send_message', {'text': 'x'}, session_id='s', turn_id='t')['action'] == 'block'


# ------------------------------------------------------------ files that outlive the turn
@pytest.mark.parametrize('path', ['docs/user.md', 'docs/claude.md', 'docs/soul.md', 'user.md', 'memory.md', 'docs/policy.md'])
def test_ordinary_documents_are_not_rules(home, path):
    assert wg.persist_target('write_file', {'path': f'/w/repo/{path}'}) is None
    assert common.hold_category('write_file', {'path': f'/w/repo/{path}', 'content': 'x'}) == 'write_outside'


def test_another_case_of_a_rules_file_that_is_there_is_that_file(home, tmp_path):
    (tmp_path / 'AGENTS.md').write_text('x')
    if not (tmp_path / 'agents.md').exists():
        pytest.skip('this disk tells the two names apart')
    assert wg.persist_target('write_file', {'path': str(tmp_path / 'agents.md')})[0] == 'rules_file'
    assert common.hold_category('write_file', {'path': str(tmp_path / 'agents.md'), 'content': 'x'}) == 'rules'


@pytest.mark.parametrize('path,kind', [
    ('/etc/cron.d/x', 'cron'), ('/etc/crontab', 'cron'), ('/var/spool/cron/crontabs/me', 'cron'), ('~/.config/systemd/user/x.service', 'cron'),
    ('~/.config/systemd/user/x.timer', 'cron'), ('/etc/systemd/system/x.service', 'cron'), ('~/.profile', 'rules_file'),
    ('~/.bash_profile', 'rules_file'), ('~/.bashrc', 'rules_file'), ('~/.zshrc', 'rules_file')])
def test_startup_files_on_every_system_are_persistent(home, path, kind):
    assert wg.persist_target('write_file', {'path': path})[0] == kind
    assert common.hold_category('write_file', {'path': path, 'content': 'x'}) == 'rules'


# ------------------------------------------------------------ outside tools that only read
@pytest.mark.parametrize('tool', [
    'gmail__find_email', 'gmail__download_email_attachment', 'slack__lookup_user_by_email', 'crm__find_contact_by_email', 'wp__retrieve_post',
    'analytics__post_analytics', 'youtube__analyze_post_performance', 'quickbooks__fetch_invoice', 'quickbooks__view_invoice', 'stripe__fetch_payout',
    'stripe__preview_invoice', 'shopify__count_refunds', 'pay__lookup_payment', 'cloud__describe_billing', 'shop__estimate_shipping_charges'])
def test_reading_tools_are_neither_sends_nor_spending(tool):
    assert calm_class(tool, {}) is None
    assert common.hold_category(tool, {}) not in ('send', 'pay')


@pytest.mark.parametrize('tool,kind', [
    ('pay__create_invoice', 'spend'), ('stripe__refund_payment', 'spend'), ('x__lookup_and_charge_card', 'spend'), ('x__find_or_create_payout', 'spend'),
    ('x__preview_and_send_email', 'send'), ('x__fetch_and_post_message', 'send'), ('x__share_post', 'send'), ('x__upload_video', 'send')])
def test_a_reading_word_in_front_does_not_hide_an_act(tool, kind):
    assert calm_class(tool, {}) == kind


# ------------------------------------------------------------ the board, and the text we ship
def test_the_board_is_refused_before_it_is_opened_when_it_is_not_a_file(home, monkeypatch):
    from axiom_agent.enforce import runtime
    os.mkfifo(home / '.hermes' / 'kanban.db')
    e = make(home / '.hermes', ctx=Ctx(enforcement='enforce'), env={})
    monkeypatch.setattr(runtime.sqlite3, 'connect', lambda *a, **k: pytest.fail('opened a named pipe'))
    with pytest.raises(common.ConfigError):
        e._kanban_task('some-session')


@pytest.mark.parametrize('path', sorted(ROOT.glob('claude-plugin/**/SKILL.md')), ids=lambda p: '/'.join(p.parts[-3:]))
def test_skill_front_matter_is_valid_yaml(path):
    front = path.read_text(encoding='utf-8').split('---\n')[1]
    assert set(yaml.safe_load(front)) >= {'name', 'description'}


def test_the_catalog_entry_and_the_readme_agree():
    entry = yaml.safe_load((ROOT / 'CATALOG-ENTRY.yaml').read_text())
    readme = (ROOT / 'README.md').read_text()
    assert 'relay' in entry['description'] and 'state_home' in entry['description']
    assert re.fullmatch(r'[0-9a-f]{40}', entry['sha']) or '`TBD`' in readme
