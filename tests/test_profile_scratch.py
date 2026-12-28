"""A profile's own scratch directory is scratch, not rules.
"""
from axiom_agent.enforce.common import hold_category, is_rule_path

SCRATCH = '/Users/x/.hermes/profiles/helper/cache/scratch'


def test_profile_scratch_redirect_is_not_rules():
    cmd = f"cd ~/repo && mkdir -p {SCRATCH}/shots && cat > {SCRATCH}/shot.mjs <<'EOF'\nx\nEOF"
    assert hold_category('terminal', {'command': cmd}) is None


def test_profile_scratch_tilde_redirect_is_not_rules():
    cmd = "npm run test:browser > ~/.hermes/profiles/helper/cache/scratch/browser-all.txt 2>&1"
    assert hold_category('terminal', {'command': cmd}) is None


def test_profile_scratch_write_file_is_not_rules():
    assert hold_category('write_file', {'path': f'{SCRATCH}/a.txt', 'content': 'x'}) != 'rules'


def test_profile_config_still_rules():
    assert hold_category('terminal', {'command': 'echo x > ~/.hermes/profiles/helper/config.yaml'}) == 'rules'
    assert hold_category('write_file', {'path': '/Users/x/.hermes/profiles/helper/skills/a/SKILL.md'}) == 'rules'


def test_dotdot_escape_still_rules():
    cmd = 'echo x > ~/.hermes/profiles/helper/cache/scratch/../../config.yaml'
    assert hold_category('terminal', {'command': cmd}) == 'rules'
    assert is_rule_path('/u/.hermes/profiles/h/cache/scratch/../../SOUL.md')


def test_copy_into_profile_scratch_is_not_rules_but_onto_rules_is():
    assert hold_category('terminal', {'command': f'cp ~/.hermes/config.yaml {SCRATCH}/cfg.bak'}) is None
    assert hold_category('terminal', {'command': f'cp {SCRATCH}/x ~/.hermes/profiles/helper/config.yaml'}) == 'rules'


def test_other_profile_paths_still_rules():
    assert is_rule_path('/u/.hermes/profiles/helper/cache/other/x')
    assert is_rule_path('/u/.hermes/profiles/helper/memories/MEMORY.md')
