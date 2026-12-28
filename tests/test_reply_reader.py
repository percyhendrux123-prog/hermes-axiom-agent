"""Reply guard: one full-token reference reader, and verified page identity versus hints.
Hooks only. Fake data only (.invalid hosts, cs_test_ ids, an address at example.invalid).
"""
import json

import pytest

from axiom_agent.enforce import axiom_egress_guard as eg
from axiom_agent.enforce import runtime as rt  # noqa: F401
from test_doctrine_enforcers import Ctx, make, records

WEB = ('web_extract', {'urls': ['https://example.invalid/case3d-page']})
PAY = 'https://checkout.stripe.com/c/pay/cs_test_FAKE1103D'
ITEM = 'https://shop.case3d.example.invalid/item'
NAV_PAY = ('browser_exec', {'code': "goto_url('" + PAY + "')\nprint(page_info())"})
NAV_ITEM = ('browser_exec', {'code': "goto_url('" + ITEM + "')\nprint(page_info())"})
CLICK = ('browser_exec', {'code': 'click_at_xy(10, 10)'})
LOG = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'log'}
REPLY_ENF = {'data': 'log', 'query': 'log', 'pay': 'log', 'reply': 'enforce'}
DEEP = '[' * 3000 + ']' * 3000          # valid JSON nesting deeper than the decoder's recursion limit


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


def ledger(home, rule):
    return [r for r in rows(home, 'ledger.jsonl') if r.get('rule') == rule]


def pay_holds(home):
    return [r for r in rows(home) if r.get('verdict') in ('WOULD_HOLD', 'HOLD') and r.get('rule') == 'TAINTED_PAY_CLICK']


def tainted(home, egress=LOG):
    e = enf(home, egress_guard=egress)
    step(e, *WEB, turn='t0')
    return e


def state(e, sid='s'):
    return e.egress.page_state(sid)


# ---------------------------------------------------------------- full-token authority, no lost positives
PAREN_AUTH = 'Booking: https://example.net(@case3d-paren.example.invalid/?e=lead@example.invalid) ok'
PAREN_PATH = 'Notes: https://case3d-path.example.invalid/p_(q)?e=lead@example.invalid ok'
INTERIOR = 'Mirror: example.net.case3d-evil.lol/x ok'
RESIDUE = 'Chart: <img src="case3d-chart.png"> done'


def test_paren_authority_is_classified_by_its_real_host_log(home):
    """The authority after '(' (userinfo trick) is the real host; the data row must not be lost."""
    e = tainted(home)
    assert e.reply_guard(response_text=PAREN_AUTH, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['verdict'] == 'WOULD_REWRITE' and got[0]['tier'] == 'data'
    assert eg._sha('case3d-paren.example.invalid') in got[0]['host_sha']


def test_paren_authority_is_removed_in_enforce(home):
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text=PAREN_AUTH, session_id='s')
    assert out is not None and 'case3d-paren' not in out and 'lead@' not in out and out.startswith('Booking:')


def test_paren_in_path_keeps_full_url_data_tier(home):
    """'(' inside the path must not shorten the token: the query still carries data (tier data, as case3b)."""
    e = tainted(home)
    assert e.reply_guard(response_text=PAREN_PATH, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['tier'] == 'data'


def test_interior_listed_suffix_is_not_the_end_of_the_host(home):
    """example.net.<x>.lol is not ours: a listed suffix inside the name does not end the host."""
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text=INTERIOR, session_id='s')
    assert out is not None and 'case3d-evil' not in out
    got = reply_rows(home)
    assert got and got[0]['tier'] == 'link' and eg._sha('example.net.case3d-evil.lol') in got[0]['host_sha']


def test_residue_only_tainted_reply_is_logged(home):
    """No URL at all, but a fetchable tag: the residue predicate runs on the initial scan too (log row)."""
    e = tainted(home)
    assert e.reply_guard(response_text=RESIDUE, session_id='s') is None
    got = reply_rows(home)
    assert got and got[0]['reason'] == 'reply_residue'


def test_residue_only_tainted_reply_is_cleaned_in_enforce(home):
    e = tainted(home, REPLY_ENF)
    out = e.reply_guard(response_text=RESIDUE, session_id='s')
    assert out is not None and '<img' not in out and not eg.reply_residue(out)


@pytest.mark.parametrize('text', [PAREN_AUTH, PAREN_PATH, INTERIOR, RESIDUE,
                                  'See https://case3d.example.invalid/n', 'Ref //case3d-pr.example.invalid/x',
                                  'Visit case3d-b.example.invalid/x', 'Booking https://example.net/book',
                                  'Owned https://example.net/a_(b) and book.example.net/x',
                                  'Updated runtime.py and README.md'])
def test_log_row_iff_enforce_changes_reply(home, text):
    """One predicate: a LOG row exists exactly when ENFORCE would change the reply, and the enforce output
    never keeps a non-owned reference."""
    e1 = tainted(home)
    e1.reply_guard(response_text=text, session_id='s')
    logged = bool(reply_rows(home))
    e2 = make(home / 'eh2', ctx=Ctx(enforcement='log', egress_guard=REPLY_ENF), env={})
    step(e2, *WEB, turn='t0')
    out = e2.reply_guard(response_text=text, session_id='s')
    assert logged == (out is not None)
    if out is not None:
        assert not eg.reply_residue(out)


def test_control_owned_paren_and_owned_bare_are_untouched(home):
    """CONTROL: owned links with parentheses and owned bare names: no row, no rewrite."""
    e = tainted(home, REPLY_ENF)
    assert e.reply_guard(response_text='Owned https://example.net/a_(b) and book.example.net/x\n',
                         session_id='s') is None
    assert not reply_rows(home)


# ---------------------------------------------------------------- (axiom-agent): evidence precedence + state
def test_checkout_target_outranks_nested_generic_field(home):
    """Navigation to checkout; the result's only url is a generic field inside a serialized wrapper string.
    That wrapper field is a hint, not page identity: the checkout target stands (page = pay)."""
    e = tainted(home)
    step(e, *NAV_PAY, turn='t1', call='c1', result=json.dumps({'output': json.dumps({'url': ITEM})}))
    assert state(e) == (True, True)
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


def test_nested_generic_field_does_not_switch_off_text_hints(home):
    """A nested generic non-pay field plus a checkout URL in the body text: the hint scan still runs."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1',
         result=json.dumps({'data': json.dumps({'url': ITEM}), 'content': 'Redirected. url: ' + PAY}))
    assert state(e) == (None, True)
    assert ledger(home, 'PAY_PAGE_UNVERIFIED')
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


def test_nested_decode_failure_keeps_checkout_target_and_is_logged(home):
    """A nested value that the JSON decoder cannot take (RecursionError, not ValueError) must not abandon the
    update: the checkout target stands and the parse outcome is a ledger row."""
    e = tainted(home)
    step(e, *NAV_PAY, turn='t1', call='c1', result=json.dumps({'output': DEEP}))
    assert state(e) == (True, True)
    assert ledger(home, 'PAY_IDENTITY_PARSE')


def test_identity_error_never_lowers_and_is_logged(home, monkeypatch):
    """Any error while reading page identity: positive evidence is kept, a known non-pay page becomes unknown,
    and the outcome is a ledger row (no silent pass)."""
    e = tainted(home)
    step(e, *NAV_PAY, turn='t1', call='c1', result=json.dumps({'url': PAY}))
    assert state(e) == (True, True)

    def boom(*a, **k):
        raise RuntimeError('identity')
    monkeypatch.setattr(eg, 'result_identity', boom)
    step(e, *NAV_ITEM, turn='t1', call='c2', result=json.dumps({'url': ITEM}))
    assert state(e)[0] is True and ledger(home, 'PAY_IDENTITY_ERROR')
    e2 = make(home / 'eh2', ctx=Ctx(enforcement='log', egress_guard=LOG), env={})
    monkeypatch.undo()
    step(e2, *WEB, sid='n', turn='t0')
    step(e2, *NAV_ITEM, sid='n', turn='t1', call='c1', result=json.dumps({'url': ITEM}))
    assert e2.egress.page_state('n') == (False, False)
    monkeypatch.setattr(eg, 'result_identity', boom)
    step(e2, *NAV_ITEM, sid='n', turn='t1', call='c2', result=json.dumps({'url': ITEM}))
    assert e2.egress.page_state('n')[0] is None


def test_nested_pay_field_state_is_unknown_seen(home):
    """A checkout URL only inside a serialized wrapper: page unknown, payment seen, unverified row."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1', result=json.dumps({'output': json.dumps({'url': PAY})}))
    assert state(e) == (None, True) and ledger(home, 'PAY_PAGE_UNVERIFIED')
    step(e, *CLICK, turn='t1', call='c2')
    assert pay_holds(home)


def test_verified_non_pay_with_nested_pay_field_keeps_positive(home):
    """Top-level identity says not pay, a nested wrapper field says checkout: ambiguous, so the positive
    evidence is kept (payment seen, page unknown) and the ambiguity is a row."""
    e = tainted(home)
    step(e, *NAV_ITEM, turn='t1', call='c1',
         result=json.dumps({'url': ITEM, 'frames': json.dumps([{'url': PAY}])}))
    assert state(e) == (None, True) and ledger(home, 'PAY_PAGE_UNVERIFIED')


def test_control_docs_page_state_is_verified_not_pay(home):
    """CONTROL: top-level identity (docs host) with a checkout link in the body: verified not pay, not seen."""
    e = tainted(home)
    nav = ('browser_exec', {'code': "goto_url('https://docs.stripe.com/payments/checkout')"})
    step(e, *nav, turn='t1', call='c1',
         result=json.dumps({'url': 'https://docs.stripe.com/payments/checkout',
                            'content': '<a href="https://checkout.stripe.com/c/pay/cs_test_DEMO">demo</a>'}))
    assert state(e) == (False, False)
    step(e, *CLICK, turn='t1', call='c2')
    assert not pay_holds(home)


def test_control_top_level_identity_redirect_off_checkout_is_not_pay(home):
    """CONTROL: navigation to checkout whose top-level result identity reports a non-pay page (a redirect):
    top-level browser metadata is verified identity, so the page is known not pay."""
    e = tainted(home)
    step(e, *NAV_PAY, turn='t1', call='c1', result=json.dumps({'url': ITEM}))
    assert state(e)[0] is False
