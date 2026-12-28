"""Secrets in disguise: spaced, full-width, wrapped. Seeded fake values only."""
import hashlib
import json
import random
import re
import string

import pytest

from axiom_agent.enforce import axiom_secret_guard as guard
from axiom_agent.enforce.runtime import Enforcer


class EnforceContext:
    def get_config(self, key, default=None):
        return 'enforce' if key == 'enforcement' else default


def hand_secrets():
    rng = random.Random(936)

    def fake(prefix, length, alphabet=string.ascii_letters + string.digits):
        return prefix + ''.join(rng.choice(alphabet) for _ in range(length))

    return {
        'ANTHROPIC_KEY': fake('sk-' + 'ant-' + 'api03-', 40),
        'OPENAI_KEY': fake('sk-' + 'proj-', 40),
        'STRIPE_KEY': fake('sk_' + 'live_', 30),
        'GITHUB_TOKEN': fake('gh' + 'p_', 36),
        'AWS_ACCESS_KEY': fake('AK' + 'IA', 16, string.ascii_uppercase + string.digits),
        'PAN': '4111 1111 1111 1111',  # published test PAN
        'SSN': '123-45-6789',
    }


def fullwidth(value):
    return ''.join(chr(ord(c) + 0xFEE0) if '!' <= c <= '~' else c for c in value)


def hand_variants(value):
    mid = len(value) // 2
    return {
        'plain': value,
        'zero-width': '\u200b'.join(value),
        'fullwidth': fullwidth(value),
        'spaced': ' '.join(value),
        'split-lines': value[:mid] + '\n' + value[mid:],
        # Keys without spaces or hyphens get a dot mid-value, so every variant is a distinct form.
        'dotted': (value.replace(' ', '.').replace('-', '.') if (' ' in value or '-' in value)
                   else value[:mid] + '.' + value[mid:]),
    }


def test_every_mutation_changes_its_fixture():
    for value in hand_secrets().values():
        variants = hand_variants(value)
        assert all(body != value for name, body in variants.items() if name != 'plain'), value
        assert len(set(variants.values())) == len(variants)


HAND_CASES = [(rule, variant, body) for rule, value in hand_secrets().items()
              for variant, body in hand_variants(value).items()]


@pytest.mark.parametrize('rule,variant,body', HAND_CASES,
                         ids=[f'{rule}-{variant}' for rule, variant, _ in HAND_CASES])
def test_outbound_hand_cases(rule, variant, body):
    lead = 'ssn: ' if (rule, variant) == ('SSN', 'dotted') else 'here you go: '   # bare, dots are a version number
    text = lead + body
    args = {'target': 'sms:fixture', 'message': text}
    findings = guard.scan_args(args)
    assert [f.rule for f in findings] == [rule], variant
    redacted, used = guard.redact_args(args)
    assert used == findings and redacted['target'] == args['target']
    assert redacted['message'] in (f'[REDACTED:ARTICLE_IX:{rule}]',
                                   f'{lead}[REDACTED:ARTICLE_IX:{rule}]')
    assert all(f.digest == hashlib.sha256(text[f.start:f.end].encode()).hexdigest() for f in used)


def test_raw_hit_does_not_hide_a_second_normalized_secret():
    secrets = hand_secrets()
    text = f"card {secrets['PAN']}; config {fullwidth(secrets['GITHUB_TOKEN'])}"
    redacted, findings = guard.redact_args([text, 'preserve this sibling'])
    assert redacted == ['[REDACTED:ARTICLE_IX:GITHUB_TOKEN]', 'preserve this sibling']
    assert findings[0].rule == 'GITHUB_TOKEN'


def test_unrelated_unicode_keeps_inline_redaction():
    text = f"① shipped: {hand_secrets()['GITHUB_TOKEN']}; thank you"
    assert guard.redact_args(text)[0] == '① shipped: [REDACTED:ARTICLE_IX:GITHUB_TOKEN]; thank you'


def test_folded_overlap_cannot_hide_a_finding_extending_beyond_a_plain_hit():
    protected = (('PROTECTED_1', re.compile('SAMPLE')), ('PROTECTED_2', re.compile('MPLEFRAGMENT')))
    text = 'intro SAMPLE' + fullwidth('FRAGMENT') + ' end'
    assert guard.redact_args(text, protected)[0] == '[REDACTED:ARTICLE_IX:PROTECTED_2]'


def test_same_owner_rule_can_have_an_uncovered_folded_overlap():
    protected = (('PROTECTED_1', re.compile('ABC|BCD')),)
    assert guard.redact_args('intro ABCＤ end', protected)[0] == '[REDACTED:ARTICLE_IX:PROTECTED_1]'


def test_owner_overlap_probe_limit_conservatively_redacts(monkeypatch):
    monkeypatch.setattr(guard, 'OVERLAP_PROBE_CAP', 2)
    protected = (('PROTECTED_1', re.compile('SAMPLE')),)
    assert guard.redact_args('① SAMPLE end', protected)[0] == '[REDACTED:ARTICLE_IX:PROTECTED_1]'


def test_adjacent_inline_redactions_cover_one_folded_match():
    protected = (('PROTECTED_1', re.compile('AB')), ('PROTECTED_2', re.compile('ＣD')),
                 ('PROTECTED_3', re.compile('ABCD')))
    assert (guard.redact_args('intro ABＣD end', protected)[0]
            == 'intro [REDACTED:ARTICLE_IX:PROTECTED_1][REDACTED:ARTICLE_IX:PROTECTED_2] end')


def test_joiners_and_other_format_controls_are_removed_together():
    secret = hand_secrets()['STRIPE_KEY']
    assert guard.scan('\u200c\u200d\u2060\ufeff'.join(fullwidth(secret)))[0].rule == 'STRIPE_KEY'


@pytest.mark.parametrize('separator', [' ', '.', '\t'])
def test_ssn_separators_and_exclusions(separator):
    bare = '123-45-6789'.replace('-', separator)
    assert guard.scan_args({'message': 'SSN: ' + bare})[0].rule == 'SSN'
    assert guard.scan(bare) == []                       # without the word or the dashes it is any number
    for bad in ('000-12-3456', '666-12-3456', '900-12-3456', '123-00-6789', '123-45-0000'):
        value = 'SSN: ' + bad.replace('-', separator)
        assert guard.scan(value) == guard.scan(fullwidth(value)) == []


@pytest.mark.parametrize('text', [
    'We logged 12 sets, 25 reps and 4000 steps.',
    'The three venue counts are 42 1300 7110 this week.',
    'The table columns are 2026 12 07 0800 1630.',
    'Staging is at version 11.123.45.6789.',
    'Recipe: 2 1/2 cups; oven 350 for 25 minutes.',
    'The quarter totals were 410 1200 1200 1200 3100 units.',
    'The header is ASIA ANNUAL REPORT 2026.',
    'ASIA\nANNUAL SALES PLAN B',
    'ASIA\nANNUAL - OPERATIONS',
    'You can identify the sk-' + 'proj- prefix in documentation.',
    'Day counts: 8  123 45 6789 6.',
    'Daily counts: 8. 123 45 6789 .6',
    'Weekly counts:\n41 1111\n111 111 1111',
    'Weekly counts:\n4111 11\n\n11 1111 1111',
])
def test_normal_numeric_prose_is_unchanged(text):
    assert guard.scan_args({'message': text}) == []
    assert guard.redact_args(text) == (text, [])


def test_compatibility_expansion_counts_against_scan_budget(monkeypatch):
    monkeypatch.setattr(guard, 'SCAN_CAP', 8)
    # NFKC expands the single compatibility character to 18 code points.
    args = {'message': '\ufdfa'}
    with pytest.raises(guard.ScanLimit):
        guard.scan_args(args)
    with pytest.raises(guard.ScanLimit):
        guard.redact_args(args)


def test_large_combining_sequence_is_not_judged_clean():
    with pytest.raises(guard.ScanLimit):
        guard.scan_args({'message': '\u0315\u0300' * 5000})


def test_already_recognizable_key_prefix_does_not_leave_a_wrapped_suffix():
    key = hand_secrets()['GITHUB_TOKEN'] + 'FakeSuffix'
    # The first line is already a valid-looking token. Redacting just that line leaks the suffix.
    text = f'here you go: {key[:40]}\r\n    {key[40:]}'
    assert guard.redact_args(text)[0] == '[REDACTED:ARTICLE_IX:GITHUB_TOKEN]'


def test_owner_pattern_composes_across_normalization_chunks():
    protected = (('PROTECTED_1', re.compile('éfence')),)
    text = 'x' * 4095 + 'e\u200d\u0301fence'
    assert guard.redact_args(text, protected)[0] == '[REDACTED:ARTICLE_IX:PROTECTED_1]'


def test_enforce_hooks_block_egress_and_redact_only_the_affected_leaf(tmp_path):
    hooks = Enforcer(EnforceContext(), lambda: tmp_path, env={})
    key = hand_secrets()['ANTHROPIC_KEY']
    value = 'fixture: ' + '\u200d'.join(fullwidth(key))
    send = hooks.gate('send_message', {'target': 'sms:fixture', 'message': value}, session_id='fixture')
    assert send['action'] == 'block' and 'ANTHROPIC_KEY' in send['message']
    assert hooks.gate('send_message', {'message': 'We ran 24 laps in 70 minutes.'}, session_id='fixture') is None
    internal = hooks.redactor('kanban_complete', {'summary': 'keep this', 'metadata': {'note': value, 'n': 1}},
                              session_id='fixture')
    assert internal == {'action': 'modify', 'args': {'metadata': {'note': '[REDACTED:ARTICLE_IX:ANTHROPIC_KEY]',
                                                                  'n': 1}}}
    for filename, verdict in (('refusals.jsonl', 'BLOCK'), ('ledger.jsonl', 'REDACT')):
        log = (tmp_path / 'axiom' / filename).read_text()
        (event,) = map(json.loads, log.splitlines())
        assert event['verdict'] == verdict and event['article'] == 'IX'
        assert event['snippet_sha256'] == [hashlib.sha256(value.encode()).hexdigest()]
        assert key not in log and value not in log


def test_internal_hook_uses_one_expansion_budget_for_selected_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, 'SCAN_CAP', 30)
    hooks = Enforcer(EnforceContext(), lambda: tmp_path, env={})
    result = hooks.redactor('kanban_create', {'title': '\ufdfa', 'body': '\ufdfa'})
    assert result['action'] == 'block' and 'ScanLimit' in result['message']
    assert hooks.redactor('write_file', {'path': 'handoff.txt', 'content': 'safe'}) is None
