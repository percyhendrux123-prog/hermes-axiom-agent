"""Which shell commands the calm guard slows, and which ordinary ones it leaves alone. Fake values only."""
import base64
import random
import string

import pytest

from axiom_agent.enforce import common
from axiom_agent.enforce.axiom_calm_guard import calm_class
from axiom_agent.enforce.axiom_secret_guard import scan

S = 'https://api.' + 'stripe.com/v1/refunds'
SL = 'https://slack.com/api/chat.postMessage'

SPEND = [
    f'curl -d "note=use -X GET" {S}', f'curl -d "a -G b" {S}', f"curl -H 'X-Note: a --get b' -d a=1 {S}",
    f'curl -d a=1 2>&1 {S}', f'curl -d a=$(date | cut -c1) {S}', f"echo '{{}}' | http api.stripe.com/v1/refunds",
    f'wget --post-data a=1 {S}', f'wget --method=POST {S}', f'U={S}; curl -d a=1 "$U"', f'curl -d a=1 --url {S}',
    f'curl -sS -u k: -da=1 {S}', f'bash <<EOF\ncurl -d a=1 {S}\nEOF', f'xargs -I{{}} curl -d c={{}} {S} < ids',
    f'if true; then curl -d a=1 {S}; fi', 'stripe --api-key x refunds create --charge ch_x',
]
SEND = [
    'npx --yes netlify-cli deploy', 'timeout 60 netlify deploy', 'CI=1 netlify deploy', 'env CI=1 netlify deploy',
    'sudo -u x netlify deploy', 'if true; then netlify deploy; fi', 'for d in a b; do netlify deploy --dir $d; done',
    'netlify --auth "$T" deploy', 'wrangler --config "w.toml" deploy', 'vercel --token "$T" --prod', '{ netlify deploy; }',
    'npx netlify-cli@17 deploy', 'pnpm --filter site exec wrangler deploy', 'X=imsg; $X send --to a --text hi',
    "echo '" + base64.b64encode(b'imsg send --to a --text hi').decode() + "' | base64 -d | sh",
    'echo "git push" | bash', 'eval "git push origin main"', 'ssh host "imsg send --to a --text hi"', 'gh pr merge 3',
    'gh release create v1', 'docker push r/x', 'git \\\n  push', "sh -c 'cd x && git push'", 'find . -name x -exec git push \\;',
    f'curl -d text=hi {SL}', "cat > /w/x.sh <<'E'\ngit push\nE\nchmod +x /w/x.sh; /w/x.sh", "echo 'git push' > a.sh; bash a.sh",
    "ssh -o ConnectTimeout=5 me@host 'export A=1; imsg send --to a --text hi'",
    "cat > a.py <<'E'\nimport smtplib\nsmtplib.SMTP(h)\nE\npython3 a.py", "alias p='git push'; p", 'watch -n 5 git push', 'parallel git push ::: a',
    'script -q /dev/null git push', "tmux new -d 'git push'", 'launchctl submit -l x -- git push', "at now <<< 'git push'",
    'eval $(echo git push)', 'A=(git push); ${A[@]}', 'f(){ git push; }; f', 'npm run deploy', 'make release', 'yarn deploy:prod',
    'python3 -m twine upload dist/*', "su bob -c 'git push'", 'while read f; do git push; done < l', 'time git push', '! git push',
]
DELETE = ['git rm -r x', 'docker rm x', 'find . -name "*.o" -exec rm {} +', 'sudo rm -rf x', 'if [ -d x ]; then rm -r x; fi',
          'psql -c "DROP TABLE a"', 'adb -s X shell rm -f /sdcard/a.png', 'docker exec web rm -rf /x', 'cd x\nrm -rf $W; cp a b',
          "trap 'rm -rf x' EXIT", "$'rm' -rf x", '${X:-rm} -rf x', 'diff <(rm x) b', "bash -c -- 'rm x'", "sh <<< 'rm x'", 'r\\m x',
          'case a in a) rm x;; esac', '[[ -f a ]] && rm a', 'echo "a `rm x` b"', "ssh -p 22 host bash <<'E'\nrm -rf x\nE", '> notes.txt', ': > notes.txt', 'X=rm; $X -rf y', 'cd x && rm y', 'sqlite3 a.db <<EOF\nDELETE FROM t;\nEOF']
QUIET = [
    'netlify deploy --help', 'git commit -m "x; netlify deploy"', 'git log --grep="(netlify deploy)"',
    f'rg "curl -d .* {S}"', f'echo "curl -d a=1 {S}"', 'git commit -m "rm the old file"', 'echo rm x', 'grep -rn "rm -rf" docs/',
    "cat > notes.md <<'EOF'\nrun: git push && rm -rf build\nEOF", '# git push', 'ls  # rm x', 'git log origin/main..HEAD',
    'git push --help', 'git stash list', 'git remote -v', 'python3 -m pytest -q', 'npm run build', 'npm install', 'make test',
    'which netlify rm', 'man rm', 'brew list', 'gh pr view 3 --json title', 'gh pr checks 3', 'gh run list', 'gh release list',
    'docker ps', 'docker images', 'stripe refunds list', 'stripe listen', 'stripe --version', 'curl -sI https://example.com',
    f'curl -s {S} | jq .data', 'jq ".delete" a.json', 'sed -n 1,20p rm.txt', 'ls 2>/dev/null', 'ls > out.txt 2>&1',
    'awk "{print $1}" f > g', 'kubectl get pods', 'aws s3 ls', 'uv pip install x', 'node build.js', 'cp a b', 'mv a b', 'mkdir -p a/b',
    'python3 -c "print(1)"', '{ date; ls; } > out.txt', '(date; ls) > out.txt', 'for f in a b; do cat $f; done > all.txt',
    "cat > run.sh <<'E'\ngit push\nE", 'pgrep -fl "imsg send"', 'command -v rm', 'make test', 'npm run build', 'yarn install', 'watch -n 5 git status', 'alias ll="ls -la"',
    'echo $(date)', 'echo ${X:-none}', 'cat <<< hi', 'python3 -m http.server', 'tmux ls', 'npm run test:release-notes', 'tar czf a.tgz a', 'open .', 'launchctl list', 'crontab -l', 'ffmpeg -i a.mov b.mp4', "test -f a && echo y",
]


@pytest.mark.parametrize('command', SPEND)
def test_spend(command):
    assert calm_class('terminal', {'command': command}) == 'spend'


@pytest.mark.parametrize('command', SEND)
def test_send(command):
    assert calm_class('terminal', {'command': command}) == 'send'


@pytest.mark.parametrize('command', DELETE)
def test_delete(command):
    assert calm_class('terminal', {'command': command}) == 'delete'


@pytest.mark.parametrize('command', QUIET)
def test_ordinary_commands_are_left_alone(command):
    assert calm_class('terminal', {'command': command}) is None


CODE_SEND = ["import os\nos.system('git push')", "subprocess.run('imsg send --to a --text hi', shell=True)",
             "from hermes_tools import terminal\nterminal('netlify deploy --prod')", 'terminal(command="git push")',
             "subprocess.run(['netlify', 'deploy'])", 'execSync(`git push`)']
CODE_QUIET = ["print('git push')", "note = 'run rm -rf x'", "subprocess.run(['git', 'status'])", "terminal('ls -la')",
              "x = {'delete': 1}", "s.replace('rm ', '')", "re.compile(r'\\brm\\s')"]


@pytest.mark.parametrize('code', CODE_SEND)
def test_commands_run_from_code_are_read(code):
    assert calm_class('execute_code', {'code': code}) == 'send'


@pytest.mark.parametrize('code', CODE_QUIET)
def test_ordinary_code_is_left_alone(code):
    assert calm_class('execute_code', {'code': code}) is None


def test_a_message_sent_from_the_shell_is_a_send_in_the_hold_set():
    assert common.hold_category('terminal', {'command': 'imsg send --to a --text hi'}) == 'send'
    assert common.hold_category('terminal', {'command': 'git push'}) == 'egress'


# ---------------------------------------------------------------- secrets: disguises and look-alikes
def fake(prefix, n, seed=3):
    rng = random.Random(seed)
    return prefix + 'a7' + ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(n - 2))


STRIPE, GITHUB = fake('sk_' + 'live_', 30), fake('gh' + 'p_', 36)


@pytest.mark.parametrize('text', [
    'api' + '_key=\n' + fake('', 40), 'api' + '_key:\r\n    "' + fake('', 40) + '"', '\\"api' + '_key\\": \\"' + fake('', 40) + '\\"',
    STRIPE[:15] + '\\\n' + STRIPE[15:], STRIPE[:15] + '" "' + STRIPE[15:], STRIPE[:15] + "' + '" + STRIPE[15:],
    '\u034f'.join(GITHUB), '\ufe0f'.join(GITHUB)])
def test_disguised_secrets_are_found(text):
    assert scan(f'here: {text} end')


@pytest.mark.parametrize('text', [
    'the sk-' + 'proj- prefixandthenaverylongunbrokenwordfollows',
    'keys start with gh' + 'p_ internationalizationinternationalizationxx',
    'prefix sk_' + 'live_ configurationmanagementsystem', 'AK' + 'IA ABCDEFGHIJKLMNOP',
    'password:\nplease-reset-it-before-friday-thanks', 'token:\n  /Users/x/very/long/path/to/some/config.json',
    'token count: 1500 tokens per request and more words here', 'foo("sk", "live")',
])
def test_ordinary_words_after_a_key_prefix_are_not_secrets(text):
    assert scan(text) == []


def test_a_secret_used_as_a_field_name_is_found():
    from axiom_agent.enforce.axiom_secret_guard import scan_args
    assert scan_args({'data': {GITHUB: 1}})


def test_a_script_file_is_read_when_it_is_run(tmp_path):
    (tmp_path / 'ship.sh').write_text('set -e\nnetlify deploy --prod\n')
    (tmp_path / 'mail.py').write_text('import smtplib\nsmtplib.SMTP(h)\n')
    (tmp_path / 'clean.sh').write_text('rm -rf build\n')
    for command in (f'bash {tmp_path}/ship.sh', f'{tmp_path}/ship.sh', f'cd {tmp_path} && ./ship.sh', f'python3 {tmp_path}/mail.py x'):
        assert calm_class('terminal', {'command': command}) == 'send', command
    assert calm_class('terminal', {'command': 'bash ship.sh', 'workdir': str(tmp_path)}) == 'send'
    assert calm_class('terminal', {'command': f'bash {tmp_path}/clean.sh'}) is None      # most scripts tidy up after themselves
    assert calm_class('terminal', {'command': f'cat {tmp_path}/ship.sh'}) is None
