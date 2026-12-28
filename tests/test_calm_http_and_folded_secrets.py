"""HTTP writes per invocation, and secrets split over lines. Fixtures are built at runtime (no literal keys or cards)."""
import random
import string

import pytest

from axiom_agent.enforce import axiom_secret_guard as guard
from axiom_agent.enforce.axiom_calm_guard import calm_class


def _random(length, alphabet=string.ascii_letters + string.digits, seed=5):
    rng = random.Random(seed)
    while True:
        value = ''.join(rng.choice(alphabet) for _ in range(length))
        if any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
            return value


def _luhn_pan(prefix='4', length=16, seed=7):
    rng = random.Random(seed)
    body = prefix + ''.join(rng.choice(string.digits) for _ in range(length - len(prefix) - 1))
    for check in string.digits:
        if guard._luhn(body + check):
            return body + check
    raise AssertionError('no check digit')


def _grouped(digits):
    return '-'.join(digits[i:i + 4] for i in range(0, len(digits), 4))


# ---------------------------------------------------------------- 1. GENERIC_SECRET under separator folding
SECRET_VALUE = _random(40)
KEY_WORD = 'api' + '_key'


def test_generic_secret_assignment_plain_still_blocks():
    assert [f.rule for f in guard.scan(f'{KEY_WORD} = "{SECRET_VALUE}"')] == ['GENERIC_SECRET']


@pytest.mark.parametrize('wrap', ['\n', '\r\n', '\n    ', '  \n\t'])
def test_generic_secret_soft_wrapped_mid_value_blocks(wrap):
    mid = len(SECRET_VALUE) // 2
    text = f'config {KEY_WORD} = "{SECRET_VALUE[:mid]}{wrap}{SECRET_VALUE[mid:]}" done'
    assert [f.rule for f in guard.scan_args({'message': text})] == ['GENERIC_SECRET']
    assert guard.redact_args(text)[0] == '[REDACTED:ARTICLE_IX:GENERIC_SECRET]'


@pytest.mark.parametrize('text', [
    # Non-secret shapes stay clean when a wrap is folded.
    KEY_WORD + ' = /Users/fake/projects/very/long/path/to\n/config/secrets.json',
    'secret' + '_module = axiom_agent.enforce.axiom\n_secret_guard.scan_args',
    'TOKEN' + '_NAME = ARTICLE_IX_SECRET_GUARD\n_FIXTURE_NAME_2026',
    # Prose: the secret word is not assigned, or the value is a word run.
    'The ' + 'token is described in the runbook,\nsection four, for the onboarding team.',
    'password' + ': see notes\nin the shared vault',
    KEY_WORD + ' = abcdefghijklmnop\nqrstuvwxyzabcdefgh',
])
def test_generic_secret_folding_keeps_the_negatives(text):
    assert guard.scan_args({'message': text}) == []


def _named_keys():
    return {
        'STRIPE_KEY': ('sk_' + 'live_', _random(24, seed=11)),
        'GITHUB_TOKEN': ('gh' + 'p_', _random(36, seed=12)),
        'ANTHROPIC_KEY': ('sk-' + 'ant-', _random(30, seed=13)),
        'AWS_ACCESS_KEY': ('AK' + 'IA', _random(16, string.ascii_uppercase + string.digits, seed=14)),
    }


@pytest.mark.parametrize('rule', sorted(_named_keys()))
def test_named_key_single_boundary_space_blocks(rule):
    prefix, body = _named_keys()[rule]
    text = f'here you go: {prefix} {body}'
    assert [f.rule for f in guard.scan_args({'message': text})] == [rule]


@pytest.mark.parametrize('text', [
    'The header is ASIA ANNUAL REPORT 2026.',
    'Use the ' + 'gh' + 'p_ prefix for classic tokens.',
    'Stripe secret keys start with ' + 'sk_' + 'live_ followed by random characters.',
])
def test_named_key_boundary_space_prose_negative(text):
    assert guard.scan_args({'message': text}) == []


# ---------------------------------------------------------------- 2. folded PAN keeps the ID boundary
PAN = _luhn_pan()


@pytest.mark.parametrize('lead', ['id=', 'record#', 'ref:', '/archive/', 'x.'])
def test_grouped_digits_as_an_id_are_allowed(lead):
    text = f'archive record {lead}{_grouped(PAN)} filed'
    assert guard.scan_args({'message': text}) == []
    assert guard.redact_args(text) == (text, [])


def test_grouped_digits_as_a_standalone_card_block():
    assert guard._pan_ok(PAN)
    text = f'card {_grouped(PAN)} please'
    assert [f.rule for f in guard.scan_args({'message': text})] == ['PAN']


def test_wrapped_card_still_blocks_after_a_space():
    text = f'card {PAN[:8]}\n{PAN[8:]} thanks'
    assert [f.rule for f in guard.scan_args({'message': text})] == ['PAN']


# ---------------------------------------------------------------- 3. HTTPie payment writes
STRIPE_REFUNDS = 'https://api.' + 'stripe.com/v1/refunds'


@pytest.mark.parametrize('command', [
    f'http POST {STRIPE_REFUNDS} charge=ch_fake',
    f'https POST {STRIPE_REFUNDS} charge=ch_fake',
    f'xh POST {STRIPE_REFUNDS} charge=ch_fake',
    f'http -a $SK: POST {STRIPE_REFUNDS} charge=ch_fake',
    f'http --form {STRIPE_REFUNDS} charge=ch_fake',
    f'http {STRIPE_REFUNDS} charge=ch_fake',
])
def test_httpie_stripe_write_is_spend(command):
    assert calm_class('terminal', {'command': command}) == 'spend'


@pytest.mark.parametrize('command', [
    f'http GET {STRIPE_REFUNDS} limit==3',
    f'xh {STRIPE_REFUNDS} limit==3',
    f'http -a $SK: {STRIPE_REFUNDS}',
])
def test_httpie_stripe_read_is_not_spend(command):
    assert calm_class('terminal', {'command': command}) is None


def test_httpie_send_host_write_is_send():
    assert calm_class('terminal', {'command': 'xh POST https://api.sendgrid.com/v3/mail/send a=b'}) == 'send'


# ---------------------------------------------------------------- 4. curl method decides, per invocation
@pytest.mark.parametrize('command', [
    f'curl -G {STRIPE_REFUNDS} -u $SK: --data-urlencode limit=3',
    f'curl --get {STRIPE_REFUNDS} -u $SK: -d limit=3',
    f'curl -sG {STRIPE_REFUNDS} -u $SK: -d limit=3',
    f'curl -X GET {STRIPE_REFUNDS} -u $SK: -d limit=3',
    'curl -X GET https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json -d PageSize=5',
    'curl --request GET https://hooks.slack.com/services/T0/B0/X -d x=1',
    # Method and URL in different invocations do not combine.
    f'curl -s {STRIPE_REFUNDS} -u $SK: ; curl -d x=1 https://example.com/form',
    'curl -s https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json && curl -X POST https://example.com',
])
def test_curl_reads_are_not_writes(command):
    assert calm_class('terminal', {'command': command}) is None


@pytest.mark.parametrize('command,expected', [
    (f'curl {STRIPE_REFUNDS} -u $SK: -d charge=ch_fake', 'spend'),
    (f'curl -G -X POST {STRIPE_REFUNDS} -u $SK: -d charge=ch_fake', 'spend'),
    (f'curl -sXPOST {STRIPE_REFUNDS} -u $SK:', 'spend'),
    (f'curl --request=POST {STRIPE_REFUNDS} -u $SK:', 'spend'),
    (f'echo ok; curl {STRIPE_REFUNDS} --data-urlencode charge=ch_fake', 'spend'),
    ('curl -X POST https://api.twilio.com/2010-04-01/Accounts/AC0/Messages.json -d Body=hi', 'send'),
    ('curl https://hooks.slack.com/services/T0/B0/X -F file=@a.txt', 'send'),
    ("curl https://hooks.slack.com/services/T0/B0/X -d 'a;b|c' ", 'send'),
])
def test_curl_writes_still_classified(command, expected):
    assert calm_class('terminal', {'command': command}) == expected


# ---------------------------------------------------------------- P3: deploy words in help and search terms
@pytest.mark.parametrize('command', [
    'netlify help deploy',
    "git log --grep='netlify deploy'",
    'git log --grep="vercel --prod"',
    'grep -rn "wrangler deploy" docs/',
])
def test_deploy_words_outside_a_deploy_invocation_are_not_send(command):
    assert calm_class('terminal', {'command': command}) is None


@pytest.mark.parametrize('command', [
    'netlify deploy --prod', 'npx wrangler deploy', 'npx --yes wrangler pages deploy dist',
    'cd site && netlify deploy --prod', 'firebase deploy', 'vercel --prod', 'vercel deploy --prod',
    'bash -c "netlify deploy --prod"', 'flyctl deploy', '/usr/local/bin/netlify deploy',
])
def test_deploy_invocations_stay_send(command):
    assert calm_class('terminal', {'command': command}) == 'send'
