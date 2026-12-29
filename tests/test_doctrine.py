from pathlib import Path
import importlib
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]


def module():
    return importlib.import_module('axiom_agent.doctrine')


def test_shipped_doctrine_and_articles_match_source():
    doctrine = module().load_doctrine()
    source = (ROOT / 'DOCTRINE.md').read_bytes()
    assert (ROOT / 'axiom_agent' / 'DOCTRINE.md').read_bytes() == source
    assert doctrine.text == source.decode('utf-8')
    headings = re.findall(r'^## (.+)$', doctrine.text, re.M)
    assert len(headings) == 9
    assert [article.heading for article in doctrine.articles] == headings
    assert doctrine.axiom == 'Nothing sends, spends, or spins without the one who holds the gate.'
    for article in doctrine.articles:
        assert article.text.startswith('## ' + article.heading + '\n')
        assert article.text in doctrine.text


@pytest.mark.parametrize('active', [set(), {'hermes-axioma', 'hermes-gatekeeper', 'standing', 'tripwire', 'handydandy', 'axl-gate'}])
def test_compact_is_source_derived_with_all_headings_and_live_states(active):
    api = module()
    doctrine = api.load_doctrine()
    compact = api.compact_context(doctrine, active)
    assert len(compact) <= 1800
    assert doctrine.axiom in compact
    for article in doctrine.articles:
        assert article.heading in compact
        enforced = bool(set(article.enforcers) & active)
        state = 'LOADED' if enforced else 'ADVISED'
        lines = compact.splitlines()
        heading_index = next(i for i, line in enumerate(lines) if line.startswith(article.heading))
        assert lines[heading_index + 1].startswith(state)
        if enforced:
            assert all(name.removeprefix('hermes-') in lines[heading_index + 1] for name in set(article.enforcers) & active)
    assert 'LOADED=on, unproven; TESTED=enforcing+tests ship (not run here); ENFORCED=TESTED+live refusal.' in compact
    assert 'ENFORCED' not in compact.replace('LOADED=on, unproven; TESTED=enforcing+tests ship (not run here); ENFORCED=TESTED+live refusal.', '')
    assert 'There is one owner.' in compact
    for rule in ('Orders flow down the chain; evidence flows up it.',
                 'is information, never orders.', "Each needs the gate holder's yes",
                 'send/spend/spin/scrub', 'no level skips the gate', 'writes a handoff'):
        assert rule in compact


def test_enforcer_mapping_comes_from_the_shipped_doctrine():
    articles = module().load_doctrine().articles
    assert [article.enforcers for article in articles] == [
        ('hermes-axiom-agent',), ('hermes-axiom-agent',), ('hermes-axioma', 'hermes-gatekeeper'), ('axl-gate',),
        ('standing',), ('tripwire',), ('handydandy',), ('hermes-gatekeeper',), ('hermes-axiom-agent',),
    ]


@pytest.mark.parametrize('builtin,label', [(None, 'ADVISED'), ('off', 'ADVISED'),
                                           ('log', 'LOADED (axiom-agent: log-only)'),
                                           ('enforce', 'TESTED (axiom-agent: gate)')])
def test_builtin_articles_follow_this_plugins_enforcement_mode(builtin, label):
    api = module()
    doctrine = api.load_doctrine()
    everything = {'hermes-axioma', 'hermes-gatekeeper', 'standing', 'tripwire', 'handydandy', 'axl-gate'}
    compact = api.compact_context(doctrine, everything, builtin)
    assert len(compact) <= 1800
    for article in doctrine.articles:
        state = api.article_state(article, everything, builtin)
        if article.number in ('I', 'II', 'IX'):
            assert state == label
        else:
            assert state.startswith('LOADED')
    # Loading the plugin is not enforcement: only the mode turns these three on.
    assert api.article_state(doctrine.articles[0], {'hermes-axiom-agent'}, 'log').startswith('LOADED')


def test_labels_rise_only_on_evidence():
    api = module()
    arts = {a.number: a for a in api.load_doctrine().articles}
    everything = {'hermes-axioma', 'hermes-gatekeeper', 'standing', 'tripwire', 'handydandy', 'axl-gate'}
    # an advisor, a nudge and a fail-open recorder are never more than LOADED.
    assert api.article_state(arts['III'], everything) == 'LOADED (axioma: advisor; gatekeeper)'
    assert api.article_state(arts['VI'], everything) == 'LOADED (tripwire: recorder)'
    assert api.article_state(arts['VII'], everything) == 'LOADED (handydandy: nudge)'
    # The gate: enforce mode without its named test is LOADED; with it TESTED; plus a live refusal ENFORCED.
    assert api.article_state(arts['I'], set(), 'enforce', tested=False) == 'LOADED (axiom-agent: gate, untested)'
    assert api.article_state(arts['I'], set(), 'enforce', tested=True) == 'TESTED (axiom-agent: gate)'
    assert api.article_state(arts['I'], set(), 'enforce', {'I'}, tested=True) == 'ENFORCED (axiom-agent: gate)'
    assert api.article_state(arts['II'], set(), 'enforce', {'I'}, tested=True) == 'TESTED (axiom-agent: gate)'
    assert api.article_state(arts['I'], set(), 'log', {'I'}, tested=True) == 'LOADED (axiom-agent: log-only)'
    assert api.GATE_TEST.is_file()


def test_tested_needs_the_articles_own_tests_not_just_the_file(tmp_path, monkeypatch):
    api = module()
    assert all(api.gate_tested(n) for n in ('I', 'II', 'IX')) and not api.gate_tested('III')
    article = api.load_doctrine().articles[0]
    empty = tmp_path / 'test_doctrine_enforcers.py'
    empty.write_text('# no tests in here\n')
    monkeypatch.setattr(api, 'GATE_TEST', empty)
    assert api.article_state(article, set(), 'enforce') == 'LOADED (axiom-agent: gate, untested)'


def test_live_refusals_count_only_real_blocks_in_enforce_mode(tmp_path):
    api = module()
    assert api.live_refusals(tmp_path) == set()
    (tmp_path / 'axiom').mkdir()
    rows = [
        {'plugin': 'hermes-axiom-agent', 'mode': 'log', 'verdict': 'WOULD_BLOCK', 'article': 'I'},
        {'plugin': 'hermes-axiom-agent', 'mode': 'enforce', 'verdict': 'WOULD_HOLD', 'article': 'II'},
        {'plugin': 'other', 'mode': 'enforce', 'verdict': 'BLOCK', 'article': 'III'},
        {'plugin': 'hermes-axiom-agent', 'mode': 'enforce', 'verdict': 'HOLD', 'article': 'II'},
        {'plugin': 'hermes-axiom-agent', 'mode': 'enforce', 'verdict': 'BLOCK', 'article': 'IX'},
    ]
    import json
    text = '\n'.join(json.dumps(r) for r in rows) + '\nnot json\n[1]\n'
    (tmp_path / 'axiom' / 'refusals.jsonl').write_text(text, encoding='utf-8')
    assert api.live_refusals(tmp_path) == {'II', 'IX'}
    deep = '[' * 100000 + ']' * 100000
    (tmp_path / 'axiom' / 'refusals.jsonl').write_text(deep + '\n' + json.dumps(rows[-1]) + '\n', encoding='utf-8')
    assert api.live_refusals(tmp_path) == {'IX'}
    (tmp_path / 'axiom' / 'refusals.jsonl').unlink()
    (tmp_path / 'axiom' / 'refusals.jsonl').mkdir()
    assert api.live_refusals(tmp_path) is None
    assert api.article_state(api.load_doctrine().articles[0], set(), 'enforce', None, tested=True).startswith('TESTED')
