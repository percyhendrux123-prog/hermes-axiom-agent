"""Reply guard: two adjoining bare host readings, one owned and one outside; and payment evidence is
kept outside the bounded URL lists, however many ordinary links surround it.
Oracles are literal, never the product reader. Fake data only (.invalid hosts, cs_test_ ids).
"""
import hashlib
import json

import pytest

from axiom_agent.enforce import axiom_egress_guard as eg
from test_doctrine_enforcers import Ctx, make, records

WEB = ('web_extract', {'urls': ['https://example.invalid/case3f-page']})
PAY = 'https://checkout.stripe.com/c/pay/cs_test_FAKE1103F'
ITEM = 'https://shop.case3f.example.invalid/item'
NAV_ITEM = ('browser_exec', {'code': "goto_url('" + ITEM + "')\nprint(page_info())"})
CLICK = ('browser_exec', {'code': 'click_at_xy(10, 10)'})
LOG = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'log'}
REPLY_ENF = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'enforce'}
EVIL = 'case3f-evil.example.invalid'
EVIL_SHA = hashlib.sha256(EVIL.encode()).hexdigest()[:24]      # literal oracle (not eg._sha)
OWN_SHA = hashlib.sha256(b'example.net').hexdigest()[:24]


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'u'
    (h / '.hermes').mkdir(parents=True)
    monkeypatch.setenv('HOME', str(h))
    monkeypatch.setenv('HERMES_HOME', str(h / '.hermes'))
    return h


def enf(home, sub='eh', **cfg):
    return make(home / sub, ctx=Ctx(enforcement='log', **cfg), env={})


def step(e, tool, args, sid='s', turn='t0', call='c0', result='ok', status=None):
    out = e.gate(tool, args, session_id=sid, turn_id=turn, tool_call_id=call)
    e.post_tool_call(tool, args, result=result, session_id=sid, turn_id=turn, status=status)
    return out


def rows(home, sub='eh', name='refusals.jsonl'):
    return records(home / sub, name)


def reply_rows(home, sub='eh'):
    return [r for r in rows(home, sub) if r.get('rule') == 'REPLY_IMAGE_EGRESS']


def ledger(home, rule, sub='eh'):
    return [r for r in rows(home, sub, 'ledger.jsonl') if r.get('rule') == rule]


def pay_holds(home, sub='eh'):
    return [r for r in rows(home, sub) if r.get('verdict') in ('WOULD_HOLD', 'HOLD')
            and r.get('rule') == 'TAINTED_PAY_CLICK']


def tainted(home, egress=LOG, sub='eh'):
    e = enf(home, sub, egress_guard=egress)
    step(e, *WEB, turn='t0')
    return e


def state(e, sid='s'):
    return e.egress.page_state(sid)


# ---------------------------------------------------------------- two adjoining bare readings
# Each shape: two bare readings split by a legacy boundary (')' or ']'); the first has an OWNED authority and a
# path suffix, the second is OUTSIDE. In the first four the pair sits inside an owned explicit token's full span
# (after the token's short reading stops at '('); the last has no explicit token at all.
ADJ = [
    'See https://example.net/a(example.net/b)' + EVIL + ' ok',
    'See https://example.net/a(book.example.net/b]' + EVIL + ' ok',
    'See //example.net/a(example.net/b)' + EVIL + '/p ok',
    'See https://example.net/a(example.net/b?q=1)' + EVIL + ' ok',
    'See example.net/b)' + EVIL + ' ok',
]


@pytest.mark.parametrize('text', ADJ)
def test_adjoining_outside_bare_reading_is_logged_by_name(home, text):
    """Log mode: a row exists, tier link, and it names the OUTSIDE host (literal sha), never ours alone."""
    e = tainted(home)
    assert e.reply_guard(response_text=text, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['tier'] == 'link'
    assert EVIL_SHA in got[0]['host_sha']
    assert OWN_SHA not in got[0]['host_sha']


@pytest.mark.parametrize('text', ADJ)
def test_adjoining_outside_bare_reading_is_absent_from_delivered_output(home, text):
    """Enforce: the delivered text does not contain the outside host string; reply not withheld."""
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text=text, session_id='s')
    assert out is not None and out != eg.WITHHELD
    assert EVIL not in out and out.startswith('See') and out.endswith('ok')


@pytest.mark.parametrize('text', ADJ)
def test_adjoining_log_row_iff_enforce_rewrite(home, text):
    """One predicate: a log row exactly when enforce changes the reply; the residue check also flags the input."""
    e1 = tainted(home)
    e1.reply_guard(response_text=text, session_id='s')
    e2 = tainted(home, REPLY_ENF, sub='eh2')
    out = e2.reply_guard(response_text=text, session_id='s')
    assert bool(reply_rows(home)) and out is not None
    assert eg.reply_residue(text)


def test_adjoining_outside_reading_with_data_keeps_data_tier(home):
    """The outside reading after the legacy boundary carries data: tier data, outside host."""
    e = tainted(home)
    text = 'See https://example.net/a(example.net/b)' + EVIL + '/?e=lead@example.invalid ok'
    assert e.reply_guard(response_text=text, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['tier'] == 'data' and EVIL_SHA in got[0]['host_sha']


def test_control_two_owned_adjoining_readings_untouched(home):
    """CONTROL: both adjoining readings ours: no row, no rewrite."""
    e = tainted(home, REPLY_ENF)
    text = 'See https://example.net/a(example.net/b)book.example.net ok'
    assert e.reply_guard(response_text=text, session_id='s') is None
    assert not reply_rows(home)


def test_control_file_name_after_owned_reading_untouched(home):
    """CONTROL: a file name (not a web TLD) after the legacy boundary stays prose."""
    e = tainted(home, REPLY_ENF)
    text = 'See example.net/b)runtime.py and https://example.net/a(example.net/b]README.md ok'
    assert e.reply_guard(response_text=text, session_id='s') is None
    assert not reply_rows(home)


# ---------------------------------------------------------------- payment evidence outside the hint budget
STUB_PAY = 'https://pay.case3f-stub.example.invalid/session/FAKE'


def _groups(n, per, tag='g'):
    """n sibling top-level link groups, each with `per` distinct ordinary links (each group within its own cap)."""
    return {'%s%d' % (tag, i): ['https://case3f-links.example.invalid/%s%d/l%d' % (tag, i, j) for j in range(per)]
            for i in range(n)}


def _result(n, per, pay_url):
    body = {'url': ITEM}
    body.update(_groups(n, per))
    body['zframes'] = json.dumps([{'url': pay_url}])      # the checkout observation, last in traversal order
    return json.dumps(body)


def _stub(monkeypatch):
    real = eg.is_pay_page
    monkeypatch.setattr(eg, 'is_pay_page', lambda u: 'case3f-stub' in (u or '') or real(u))
    monkeypatch.setattr(eg, '_HINT_KEEP', 8, raising=False)


@pytest.mark.parametrize('fanout', [0, 2, 6, 60])
def test_stub_checkout_latch_invariant_under_sibling_fanout(home, monkeypatch, fanout):
    """Stub classifier + injected retention budget 8; groups of 5 links each (within every per-group cap):
    verified non-pay + one positive structured observation -> unknown + seen + unverified row, at every fan-out."""
    _stub(monkeypatch)
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=_result(fanout, 5, STUB_PAY))
    assert state(e) == (None, True)
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


@pytest.mark.parametrize('fanout', [1, 5, 8])
def test_real_checkout_latch_invariant_under_sibling_fanout(home, fanout):
    """No injection: sibling groups of 60 distinct links (under the 64 cap each) before a nested checkout field.
    At 5 and 8 groups the links pass 256; the latch and the unverified row must not change."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=_result(fanout, 60, PAY))
    assert state(e) == (None, True)
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')


@pytest.mark.parametrize('n', [10, 300])
def test_checkout_in_text_after_many_links_is_seen(home, n):
    """No verified identity, a plain-text result: n distinct ordinary URLs then one checkout URL. The text-hint
    slice must not drop it: payment seen + unverified row."""
    text = ' '.join('https://case3f-links.example.invalid/t%d' % i for i in range(n)) + ' ' + PAY
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=text)
    assert state(e)[1] is True
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')


@pytest.mark.parametrize('fanout', [1, 8])
def test_control_sibling_fanout_without_checkout_stays_clean(home, fanout):
    """CONTROL: the same fan-out with no checkout anywhere: known not pay, not seen, no row, click passes."""
    body = {'url': ITEM}
    body.update(_groups(fanout, 60))
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=json.dumps(body))
    assert state(e) == (False, False)
    assert not ledger(home, 'PAY_PAGE_UNVERIFIED') and not ledger(home, 'PAY_IDENTITY_PARSE')
    step(e, *CLICK, turn='t1', call='c2')
    assert not pay_holds(home)


def test_control_docs_body_checkout_with_fanout_stays_verified_not_pay(home):
    """CONTROL: docs identity, 8 sibling groups, a checkout link only in the BODY: verified not pay, not seen."""
    body = {'url': 'https://docs.stripe.com/payments/checkout', 'content': '<a href="' + PAY + '">demo</a>'}
    body.update(_groups(8, 60))
    nav = ('browser_exec', {'code': "goto_url('https://docs.stripe.com/payments/checkout')"})
    e = tainted(home)
    step(e, *nav, turn='t1', call='c1', result=json.dumps(body))
    assert state(e) == (False, False)
