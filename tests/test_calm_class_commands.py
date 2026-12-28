"""calm_class names the send, spend and delete commands, and leaves reads and local writes alone. Fake values only.
"""
import pytest

from axiom_agent.enforce.axiom_calm_guard import calm_class

SEND = [
    "osascript /tmp/sendmsg.scpt +155****0100 hi",
    "curl -X POST https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json -d To=+155****0100 -d Body=hi",
    "python3 -c \"import subprocess;subprocess.run(['imsg','send','--to','+155****0100','--text','hi'])\"",
    "gh api repos/o/r/issues -f title=x",
    "git -C repo push origin main",
    "git --git-dir=.git push",
    "mail -s hi a@example.com < /dev/null",
    "mailx -s hi a@example.com < body.txt",
    "npx wrangler deploy",
    "netlify deploy --prod",
    "vercel --prod",
    "curl -s https://hooks.slack.com/services/T0/B0/X -d '{\"text\":\"hi\"}'",
    "http POST https://api.sendgrid.com/v3/mail/send personalizations:=[]",
    "gh api graphql -f query='mutation { addComment(input: {}) { clientMutationId } }'",
]
SEND_CODE = [
    "import requests; requests.post('https://hooks.example.com', data='hi')",
    "import smtplib; s = smtplib.SMTP('localhost'); s.sendmail('a@example.com', ['b@example.com'], 'hi')",
    "fetch('https://hooks.example.com', {method: 'POST', body: 'hi'})",
]
SPEND = [
    "stripe refunds create --charge ch_fake",
    "stripe payment_intents confirm pi_fake",
    "curl https://api.stripe.com/v1/refunds -u $SK: -d charge=ch_fake",
    "stripe post /v1/refunds -d charge=ch_fake",
    "python3 -c \"import stripe;stripe.Refund.create(charge='ch_fake')\"",
    "stripe transfers create --amount 100 --destination acct_x",
    "node -e \"stripe.refunds.create({charge: 'ch_fake'})\"",
]
SPEND_CODE = ["import stripe; stripe.Refund.create(charge='ch_fake')"]
DELETE = [
    "rm -rf ~/Team/work/fake",
    "find ~/Team/work -name '*.md' -delete",
    "python3 -c \"import shutil;shutil.rmtree('/tmp/x')\"",
    "mv ~/Team/work/fake ~/.Trash/",
    "perl -e 'unlink glob \"/tmp/x/*\"'",
    "truncate -s 0 ~/Team/work/fake.db",
    "sqlite3 desk.db 'DELETE FROM events'",
    "> ~/Team/work/fake.md",
    ": > ~/Team/work/fake.md",
    "cd /w && > fake.md",
    "xargs rm < list.txt",
    "command rm -r /tmp/x",
    "node -e \"require('fs').rmSync('/tmp/x', {recursive: true})\"",
]
DELETE_CODE = [
    "import os; os.remove('/tmp/x')",
    "from pathlib import Path; Path('/tmp/x').unlink()",
    "import shutil; shutil.rmtree('/tmp/x')",
]
# Ordinary read-only or local-write work must stay unclassified (no new friction).
NONE = [
    "git log --oneline -5", "git -C repo status", "git --no-pager diff", "gh api repos/o/r/issues",
    "gh api repos/o/r/pulls --jq '.[].title'", "curl -s https://api.stripe.com/v1/refunds -u $SK:",
    "curl -s https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json", "stripe refunds list --limit 3",
    "stripe get /v1/charges", "netlify status", "wrangler whoami", "vercel ls", "echo hi > out.txt",
    "ls 2> /dev/null", "cat a.txt >> b.txt", "mv a.txt b.txt", "osascript -e 'display notification \"hi\"'",
    "python3 -c \"import subprocess; subprocess.run(['hermes', 'status'])\"", "truncate -s 10M disk.img",
    "mail", "grep -r requests.post src/", "npm test",
    "gh api graphql -f query='{viewer{login}}'", "gh api -X GET search/issues -f q=x",
    "gh api user -q .login; gh repo view o/r", "netlify status 2>&1 | head -3; echo deploy",
    "vercel ls app --prod", "make build &>log", "cat x | sort > y",
]
NONE_CODE = [
    "if a >= b:\n    print(a)", "rows = (>= 1)", "x = '# Netlify Functions v2 deploy notes'",
    "import requests; print(requests.get('https://example.com').status_code)",
    "import os; print(os.listdir('.'))", "from pathlib import Path; print(Path('x').exists())",
]


@pytest.mark.parametrize('command', SEND)
def test_send_shapes(command):
    assert calm_class('terminal', {'command': command}) == 'send'


@pytest.mark.parametrize('code', SEND_CODE)
def test_send_code(code):
    assert calm_class('execute_code', {'code': code}) == 'send'


@pytest.mark.parametrize('command', SPEND)
def test_spend_shapes(command):
    assert calm_class('terminal', {'command': command}) == 'spend'


@pytest.mark.parametrize('code', SPEND_CODE)
def test_spend_code(code):
    assert calm_class('execute_code', {'code': code}) == 'spend'


@pytest.mark.parametrize('command', DELETE)
def test_delete_shapes(command):
    assert calm_class('terminal', {'command': command}) == 'delete'


@pytest.mark.parametrize('code', DELETE_CODE)
def test_delete_code(code):
    assert calm_class('execute_code', {'code': code}) == 'delete'


@pytest.mark.parametrize('command', NONE)
def test_read_only_and_local_writes_stay_unclassified(command):
    assert calm_class('terminal', {'command': command}) is None


@pytest.mark.parametrize('code', NONE_CODE)
def test_read_only_code_stays_unclassified(code):
    assert calm_class('execute_code', {'code': code}) is None
