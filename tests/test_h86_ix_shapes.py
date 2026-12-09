"""H86: Article IX matches real secret shapes, not words near long values.

The 7-day replay (12-02 to 12-09) had 34 egress hits, all false positives: file paths, owner/repo
slugs, a noreply author email, dotted code names, URL ids, 'XXXX' bearer placeholders and
Facebook-style group ids. Each shape below is synthetic, modelled on those hits; no real values.
True positives stay found. Every fake secret is assembled at runtime.
"""
import pytest

from axiom_agent.enforce.axiom_secret_guard import scan

ENTROPIC = 'q7Wm2Zr9Kx4Lp8Vn3Bt6Yc1Hd5Js0Gf'            # fake, 32 mixed chars


def rules(text):
    return [f.rule for f in scan(text, ())]


@pytest.mark.parametrize('text', [
    # GENERIC_SECRET false positives: a secret word near a long non-secret value
    'secret_guard path: /Users/someone/dev/project/axiom_agent/enforce/secret_guard_v2.py',
    'token file ~/.config/tool/credentials_backup_2026.json',
    'credentials: ./scratch/run7/credentials_export_v2.json',
    'GIT_AUTHOR_EMAIL=270000001+someuser123-prog@users.noreply.github.com',
    'author: Example Person 12345678+exampleuser99@users.noreply.github.com',
    'auth-wall check for https://example.com/a/b/c9d8e7f6a5b4c3d2e1f0',
    'token = axiom_agent.enforce.axiom_secret_guard.scan_args_v2',
    'secret: someowner123/hermes-axiom-agent-h86-ix-shapes',
    'api_key = AXIOM_DEMO_PLACEHOLDER_KEY_NAME_2026',
    'password reset link https://accounts.example.com/reset/abc123def456ghi789jkl0',
    # BEARER placeholders
    'Authorization: ' + 'Bear' + 'er ' + 'X' * 40,
    'curl -H "Authorization: ' + 'Bear' + 'er ' + 'XXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"',
    'Authorization: ' + 'Bear' + 'er ' + 'abababababababababababab',
    # PAN inside id paths and hex runs
    'https://www.facebook.com/groups/4111111111111111/posts/1',
    'see /groups/5555555555554444/ for the thread',
    'trace id deadbeef4111111111111111cafe',
    'msg=4111111111111111&x=1',
])
def test_replay_false_positive_shapes_are_clean(text):
    assert rules(text) == []


@pytest.mark.parametrize('text,rule', [
    (f'api_key = "{ENTROPIC}"', 'GENERIC_SECRET'),
    (f'OPENAI_API_KEY={ENTROPIC}', 'GENERIC_SECRET'),
    (f'"client_secret": "{ENTROPIC}"', 'GENERIC_SECRET'),
    (f"-H 'X-Api-Key: {ENTROPIC}'", 'GENERIC_SECRET'),
    (f'password: {ENTROPIC}', 'GENERIC_SECRET'),
    (f'auth_token={ENTROPIC}', 'GENERIC_SECRET'),
    ('Authorization: ' + 'Bear' + 'er ' + 'tkn.' + ENTROPIC, 'BEARER_TOKEN'),
    ('card 4111111111111111 exp 12/30', 'PAN'),
    ('pay with 4111 1111 1111 1111 today', 'PAN'),
])
def test_true_positives_still_found(text, rule):
    assert rule in rules(text)


# ---- per-article flip: enforce IX alone while I and II stay log-only (H86 gate 6) -----------------
import json  # noqa: E402

from axiom_agent.enforce import common  # noqa: E402
from axiom_agent.enforce.runtime import Enforcer  # noqa: E402
from axiom_agent.doctrine import article_state, load_doctrine  # noqa: E402

GH = 'gh' + 'p_' + 'Z' * 36


class Ctx:
    def __init__(self, **settings):
        self.settings = settings

    def get_config(self, key, default=None):
        return self.settings.get(key, default)


def _rows(home, name):
    p = home / 'axiom' / name
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_h86_enforce_articles_setting_parses_strictly():
    assert common.enforced_articles(Ctx(enforce_articles=['IX'])) == frozenset({'IX'})
    assert common.enforced_articles(Ctx(enforce_articles='ix, II')) == frozenset({'IX', 'II'})
    assert common.enforced_articles(Ctx(enforce_articles=['X', 7, None])) == frozenset()
    assert common.enforced_articles(Ctx(enforce_articles={'IX': 1})) == frozenset()
    assert common.article_mode(Ctx(enforcement='log', enforce_articles=['IX']), 'IX') == 'enforce'
    assert common.article_mode(Ctx(enforcement='log', enforce_articles=['IX']), 'II') == 'log'
    assert common.article_mode(Ctx(enforcement='off', enforce_articles=['IX']), 'IX') == 'off'
    assert common.builtin_modes(Ctx(enforcement='log')) == 'log'
    assert common.builtin_modes(Ctx(enforcement='log', enforce_articles=['IX']))['IX'] == 'enforce'


def test_h86_ix_flipped_blocks_secrets_while_taint_stays_log_only(tmp_path):
    home = tmp_path / 'home'
    home.mkdir()
    e = Enforcer(Ctx(enforcement='log', enforce_articles=['IX']), lambda: home, env={})
    blocked = e.gate('send_message', {'text': f'here {GH}'}, session_id='s', turn_id='t1', tool_call_id='c1')
    assert blocked['action'] == 'block' and 'Article IX' in blocked['message']
    assert _rows(home, 'refusals.jsonl')[-1]['verdict'] == 'BLOCK'
    assert _rows(home, 'refusals.jsonl')[-1]['mode'] == 'enforce'
    # Article II in the same install: a tainted turn's write is only recorded, never held.
    e.gate('web_extract', {'urls': ['https://example.com']}, session_id='s', turn_id='t2')
    assert e.gate('write_file', {'path': 'a.py', 'content': 'x'}, session_id='s', turn_id='t2') is None
    assert _rows(home, 'refusals.jsonl')[-1]['verdict'] == 'WOULD_HOLD'
    # IX redaction of internal records is enforced too.
    red = e.redactor('kanban_comment', {'body': f'token {GH}'}, session_id='s')
    assert red['action'] == 'modify' and GH not in json.dumps(red)
    # The replay's false-positive shapes pass untouched.
    assert e.gate('terminal', {'command': 'curl -s https://www.facebook.com/groups/4111111111111111/posts/1'},
                  session_id='s', turn_id='t3') is None


def test_h86_status_labels_follow_the_per_article_mode():
    doctrine = load_doctrine()
    modes = common.builtin_modes(Ctx(enforcement='log', enforce_articles=['IX']))
    by_no = {a.number: a for a in doctrine.articles}
    active = {'hermes-axiom-agent'}
    assert 'log-only' not in article_state(by_no['IX'], active, modes, set(), tested=True)
    assert 'log-only' in article_state(by_no['II'], active, modes, set(), tested=True)


def test_h86f_ix_flipped_gate_error_fails_closed_on_egress(tmp_path, monkeypatch):
    """H86f: with enforcement=log + enforce_articles=[IX], a scanner crash on a network-egress call
    blocks (fail closed) and records mode=enforce; non-egress calls keep log behaviour."""
    from axiom_agent.enforce import runtime

    def boom(*_a, **_k):
        raise RuntimeError('injected')

    monkeypatch.setattr(runtime, 'scan_args', boom)
    home = tmp_path / 'home'
    home.mkdir()
    e = Enforcer(Ctx(enforcement='log', enforce_articles=['IX']), lambda: home, env={})
    blocked = e.gate('send_message', {'text': 'hello'}, session_id='s', turn_id='t1', tool_call_id='c1')
    assert blocked['action'] == 'block' and 'fail closed' in blocked['message']
    row = _rows(home, 'refusals.jsonl')[-1]
    assert row['rule'] == 'GATE_ERROR' and row['mode'] == 'enforce' and row['signal'] == 'STOP'
    # Non-egress call that still errors (inject into _judge) keeps today's log-only behaviour.
    monkeypatch.setattr(Enforcer, '_judge', lambda *a, **k: boom())
    assert e.gate('write_file', {'path': 'a.py', 'content': 'x'}, session_id='s', turn_id='t2') is None
    row = _rows(home, 'refusals.jsonl')[-1]
    assert row['rule'] == 'GATE_ERROR' and row['mode'] == 'log' and row['signal'] == 'WHISPER'
    # No article flipped: egress errors stay log-only too.
    e2 = Enforcer(Ctx(enforcement='log'), lambda: home, env={})
    assert e2.gate('send_message', {'text': 'hello'}, session_id='s', turn_id='t3') is None
