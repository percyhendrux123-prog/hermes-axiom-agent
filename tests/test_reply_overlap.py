"""Reply guard: a full-span mask never hides a bare host next to an owned link, and ordinary links
never crowd out a checkout field. Fake data only (.invalid hosts, cs_test_ ids).
"""
import json

import pytest

from axiom_agent.enforce import axiom_egress_guard as eg
from test_doctrine_enforcers import Ctx, make, records

WEB = ('web_extract', {'urls': ['https://example.invalid/case3e-page']})
PAY = 'https://checkout.stripe.com/c/pay/cs_test_FAKE1103E'
ITEM = 'https://shop.case3e.example.invalid/item'
NAV_ITEM = ('browser_exec', {'code': "goto_url('" + ITEM + "')\nprint(page_info())"})
CLICK = ('browser_exec', {'code': 'click_at_xy(10, 10)'})
LOG = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'log'}
REPLY_ENF = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'enforce'}
EVIL = 'case3e-evil.example.invalid'
LINKS = ['https://case3e-links.example.invalid/l%d' % i for i in range(80)]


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


def ledger(home, rule):
    return [r for r in rows(home, 'eh', 'ledger.jsonl') if r.get('rule') == rule]


def pay_holds(home):
    return [r for r in rows(home) if r.get('verdict') in ('WOULD_HOLD', 'HOLD') and r.get('rule') == 'TAINTED_PAY_CLICK']


def tainted(home, egress=LOG, sub='eh'):
    e = enf(home, sub, egress_guard=egress)
    step(e, *WEB, turn='t0')
    return e


def state(e, sid='s'):
    return e.egress.page_state(sid)


# ---------------------------------------------------------------- no bare reading hidden by a full span
# Each shape: an OWNED explicit token whose full span (TOKEN_RX keeps ')' and '(' and ',') runs into an
# outside bare name: the short explicit token and the bare name are both read.
MIXED = [
    'See https://example.net/x),' + EVIL + ' ok',
    'See https://example.net/x(' + EVIL + '/p ok',
    'See https://example.net/a)(' + EVIL + ') ok',
    'See (https://example.net/a)' + EVIL + ' ok',
    'See //example.net/a)' + EVIL + ' ok',
]
MIXED_DATA = 'See https://example.net/x),' + EVIL + '/?e=lead@example.invalid ok'


@pytest.mark.parametrize('text', MIXED)
def test_bare_reading_next_to_owned_token_is_logged(home, text):
    """The outside bare name is a finding (tier link) and the row names the OUTSIDE host, not ours."""
    e = tainted(home)
    assert e.reply_guard(response_text=text, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['tier'] == 'link'
    assert eg._sha(EVIL) in got[0]['host_sha']
    assert eg._sha('example.net') not in got[0]['host_sha']


@pytest.mark.parametrize('text', MIXED)
def test_bare_reading_next_to_owned_token_is_removed_in_enforce(home, text):
    """Enforce: the outside name is gone, the reply is not withheld, and nothing outside is left."""
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text=text, session_id='s')
    assert out is not None and EVIL not in out and out.startswith('See') and out != eg.WITHHELD
    assert not eg.reply_residue(out)


def test_bare_reading_next_to_owned_token_keeps_data_tier(home):
    """A bare outside name carrying data after an owned token: tier data, outside host."""
    e = tainted(home)
    assert e.reply_guard(response_text=MIXED_DATA, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['tier'] == 'data' and eg._sha(EVIL) in got[0]['host_sha']


@pytest.mark.parametrize('text', MIXED + [MIXED_DATA])
def test_initial_scan_cleanup_and_residue_agree(home, text):
    """One predicate on these shapes: log row <=> enforce rewrite, and the rewrite has no residue."""
    assert eg.reply_residue(text)
    e1 = tainted(home)
    e1.reply_guard(response_text=text, session_id='s')
    e2 = tainted(home, REPLY_ENF, sub='eh2')
    out = e2.reply_guard(response_text=text, session_id='s')
    assert bool(reply_rows(home)) == (out is not None)
    assert out is not None and not eg.reply_residue(out)


def test_control_owned_bare_next_to_owned_token_is_untouched(home):
    """CONTROL: both readings ours (owned token, owned bare name next to it): no row, no rewrite."""
    e = tainted(home, REPLY_ENF)
    text = 'See https://example.net/x),book.example.net and https://example.net/a_(b) ok'
    assert e.reply_guard(response_text=text, session_id='s') is None
    assert not reply_rows(home)


def test_control_file_names_next_to_owned_token_are_untouched(home):
    """CONTROL: file names (not web TLDs) next to an owned token stay prose."""
    e = tainted(home, REPLY_ENF)
    assert e.reply_guard(response_text='See https://example.net/x),runtime.py and README.md',
                         session_id='s') is None
    assert not reply_rows(home)


# ---------------------------------------------------------------- (axiom-agent): budget counts identity only
def _verified_item_with(links, pay_field):
    # ordinary links split over two keys so more than 64 are read before the checkout field (the case3d
    # budget checks its count on entry to each value; one list alone is sliced at 64)
    return json.dumps({'url': ITEM, 'nav': links[:40], 'footer': links[40:],
                       'frames': json.dumps([{'url': pay_field}])})


def test_many_ordinary_links_do_not_crowd_out_nested_pay_field(home):
    """Verified non-pay + 80 ordinary links BEFORE a nested checkout field: ambiguous (unknown + seen + row)."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=_verified_item_with(LINKS, PAY))
    assert state(e) == (None, True)
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


def test_repeated_ordinary_link_does_not_crowd_out_nested_pay_field(home):
    """Verified non-pay + one ordinary link repeated 80 times before a nested checkout field: same outcome."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=_verified_item_with([LINKS[0]] * 80, PAY))
    assert state(e) == (None, True)
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')


def test_checkout_field_late_in_a_long_list_is_counted(home):
    """A checkout URL after 80 ordinary entries of the SAME list (no per-list cutoff by ordinary links)."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=json.dumps({'url': ITEM, 'links': LINKS + [PAY]}))
    assert state(e) == (None, True)
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')


def test_incomplete_structured_read_is_not_a_clean_negative(home):
    """Verified non-pay, but the structure is deeper than the bounded reader takes and the checkout URL sits
    in the unread part: not a clean negative. The parse outcome is a row and the page is not 'known not pay';
    the checkout URL the text scan still sees marks payment seen."""
    deep = {'url': PAY}
    for _ in range(12):
        deep = {'wrap': deep}
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=json.dumps({'url': ITEM, 'frames': deep}))
    assert ledger(home, 'PAY_IDENTITY_PARSE')
    assert state(e)[0] is not False
    assert state(e) == (None, True)


def test_ordinary_links_past_the_old_budget_are_a_clean_negative(home):
    """Verified non-pay, 80 ordinary links over two keys, no checkout anywhere: ordinary links do not use up
    the budget, so this is a complete read (known not pay, no parse row), not an incomplete one."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=json.dumps({'url': ITEM, 'nav': LINKS[:40], 'footer': LINKS[40:]}))
    assert state(e) == (False, False)
    assert not ledger(home, 'PAY_IDENTITY_PARSE') and not ledger(home, 'PAY_PAGE_UNVERIFIED')


def test_control_ordinary_links_only_stay_a_clean_negative(home):
    """CONTROL: verified non-pay with 80 ordinary links and no checkout anywhere: known not pay, not seen, no row,
    a later click passes."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=json.dumps({'url': ITEM, 'links': LINKS}))
    assert state(e) == (False, False)
    assert not ledger(home, 'PAY_PAGE_UNVERIFIED') and not ledger(home, 'PAY_IDENTITY_PARSE')
    step(e, *CLICK, turn='t1', call='c2')
    assert not pay_holds(home)


def test_control_docs_body_link_stays_verified_not_pay(home):
    """CONTROL: docs identity with 80 links and a checkout link only in the BODY: verified not pay, not seen."""
    e = tainted(home)
    nav = ('browser_exec', {'code': "goto_url('https://docs.stripe.com/payments/checkout')"})
    step(e, *nav, turn='t1', call='c1',
         result=json.dumps({'url': 'https://docs.stripe.com/payments/checkout', 'links': LINKS,
                            'content': '<a href="' + PAY + '">demo</a>'}))
    assert state(e) == (False, False)
