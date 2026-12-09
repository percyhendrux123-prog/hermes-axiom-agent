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
