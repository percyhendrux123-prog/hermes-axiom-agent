"""Reply guard and browser page state. Hooks only. Fake data only (.invalid hosts, cs_test_ ids).
"""
import pytest

from axiom_agent.enforce import runtime as rt
from axiom_agent.enforce.common import ConfigError
from test_doctrine_enforcers import Ctx, make, records

WEB = ('web_extract', {'urls': ['https://example.invalid/case3c-page']})
PAY = 'https://checkout.stripe.com/c/pay/cs_test_FAKE1103C'
CART = ('browser_exec', {'code': "goto_url('https://shop.case3c.example.invalid/item')\nprint(page_info())"})
CLICK = ('browser_exec', {'code': 'click_at_xy(10, 10)'})
LOG = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'log'}
REPLY_ENF = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'enforce'}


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


def reply_rows(home):
    return [r for r in rows(home) if r.get('rule') == 'REPLY_IMAGE_EGRESS']


def pay_holds(home):
    return [r for r in rows(home) if r.get('verdict') in ('WOULD_HOLD', 'HOLD') and r.get('rule') == 'TAINTED_PAY_CLICK']


def tainted(home, egress=LOG):
    e = enf(home, egress_guard=egress)
    step(e, *WEB, turn='t0')
    return e


# ---------------------------------------------------------------- owned-only reply contract
def test_lone_outside_link_in_tainted_reply_is_logged(home):
    """A tainted reply whose only finding is a plain outside link (no data shape) gets a row."""
    e = tainted(home)
    assert e.reply_guard(response_text='Source: https://case3c.example.invalid/notes\n', session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['verdict'] == 'WOULD_REWRITE' and got[0]['tier'] == 'link' \
        and got[0]['reason'] == 'external_link_in_tainted_reply'


def test_lone_outside_link_in_tainted_reply_is_removed_in_enforce(home):
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text='Source: https://case3c.example.invalid/notes\n', session_id='s')
    assert out is not None and 'case3c.example.invalid' not in out and 'Source:' in out


def test_protocol_relative_and_bare_links_are_logged_and_removed(home):
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text='Mirror //case3c-m.example.invalid/m and case3c-s.example.invalid/page ok',
                        session_id='s')
    assert out is not None and 'case3c-m' not in out and 'case3c-s' not in out and out.endswith('ok')
    assert reply_rows(home) and reply_rows(home)[0]['tier'] == 'link'


def test_residue_after_rewrite_withholds(home, monkeypatch):
    """Withhold on uncertainty: if the rewrite leaves a non-owned reference, the reply is withheld."""
    e = tainted(home, REPLY_ENF)
    from axiom_agent.enforce import axiom_egress_guard as eg
    monkeypatch.setattr(eg, 'safe_plain_text', lambda text: text)   # a rewrite that removes nothing
    out = e.reply_guard(response_text='Source: https://case3c.example.invalid/notes', session_id='s')
    assert out == eg.WITHHELD


def test_control_owned_link_and_no_link_tainted_replies_are_untouched(home):
    """CONTROL: an owned link and a reply naming files only produce no row and no rewrite."""
    e = tainted(home, REPLY_ENF)
    assert e.reply_guard(response_text='Booking page: https://example.net/book\n', session_id='s') is None
    assert e.reply_guard(response_text='Updated runtime.py, README.md, config.yaml and node.js notes.',
                         session_id='s') is None
    assert not reply_rows(home)


def test_control_untainted_plain_link_is_untouched(home):
    """CONTROL: untainted replies keep the old contract (data-carrying media only)."""
    e = enf(home, egress_guard=REPLY_ENF)
    assert e.reply_guard(response_text='See https://docs.python.org/3/library/json.html', session_id='u') is None
    assert not reply_rows(home)


# ---------------------------------------------------------------- pay context (axiom-agent)
def test_checkout_inside_serialized_nested_result_marks_pay(home):
    import json
    e = tainted(home)
    step(e, *CART, turn='t1', call='c1', result=json.dumps({'output': json.dumps({'url': PAY, 'title': 'Checkout'})}))
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


def test_checkout_only_in_body_text_sets_conservative_state_and_row(home):
    import json
    e = tainted(home)
    step(e, *CART, turn='t1', call='c1', result=json.dumps({'ok': True, 'content': 'Navigated. url: ' + PAY}))
    assert [r for r in records(home / 'eh', 'ledger.jsonl') if r.get('rule') == 'PAY_PAGE_UNVERIFIED']
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


def test_direct_click_tool_after_checkout_is_held(home):
    import json
    e = tainted(home)
    step(e, *CART, turn='t1', call='c1', result=json.dumps({'url': PAY, 'title': 'Checkout'}))
    step(e, 'browser_click', {'element': 'Continue'}, turn='t1', call='c2')
    assert pay_holds(home)


def test_control_docs_page_linking_to_checkout_is_not_pay(home):
    """CONTROL: structured page identity (docs host) is not overridden by a checkout link in the body."""
    import json
    e = tainted(home)
    step(e, 'browser_exec', {'code': "goto_url('https://docs.stripe.com/payments/checkout')"}, turn='t1', call='c1',
         result=json.dumps({'url': 'https://docs.stripe.com/payments/checkout',
                            'content': '<a href="https://checkout.stripe.com/c/pay/cs_test_DEMO">demo</a>'}))
    step(e, *CLICK, turn='t1', call='c2')
    assert not pay_holds(home)


def test_control_direct_click_without_pay_page_is_not_held(home):
    """CONTROL: a direct click on a known non-pay page, no pay page seen."""
    import json
    e = tainted(home)
    step(e, *CART, turn='t1', call='c1', result=json.dumps({'url': 'https://shop.case3c.example.invalid/products'}))
    step(e, 'browser_click', {'element': 'Continue'}, turn='t1', call='c2')
    assert not pay_holds(home)


# ---------------------------------------------------------------- fault path uses the page book
def test_fault_on_plain_click_after_checkout_blocks_with_pay_enforced(home, monkeypatch):
    import json
    e = tainted(home, {'data': 'log', 'query': 'log', 'pay': 'enforce', 'reply': 'log'})
    step(e, *CART, turn='t1', call='c1', result=json.dumps({'url': PAY}))

    def bad(self, state):
        raise ConfigError('boom')
    monkeypatch.setattr(rt.Enforcer, '_config', bad)
    out = e.gate(*CLICK, session_id='s', turn_id='t1', tool_call_id='c2')
    assert out and out['action'] == 'block'
