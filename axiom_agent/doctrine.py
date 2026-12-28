"""Read the shipped doctrine without maintaining a second wording source."""
from dataclasses import dataclass
from pathlib import Path
import json
import re

from .enforce.common import ConfigError, read_tail


@dataclass(frozen=True)
class Article:
    number: str
    title: str
    text: str

    @property
    def heading(self) -> str:
        return f'{self.number}. {self.title}'

    @property
    def enforcers(self) -> tuple[str, ...]:
        line = next(line for line in self.text.splitlines() if line.startswith('*Enforced by:'))
        return tuple(re.findall(r'hermes-[a-z-]+|axl-gate|standing|tripwire|handydandy', line))

    @property
    def excerpt(self) -> str:
        body = self.text.split('\n', 1)[1].split('*Enforced by:', 1)[0]
        body = ' '.join(body.split())
        sentences = re.split(r'(?<=\.)\s+', body)
        # Sentence positions select rules, not introductory observations. All wording
        # remains in the shipped source; only the gate's bold action labels are joined.
        selection = {'I': (0, 3), 'II': (1,), 'III': (1,), 'IV': (0,),
                     'V': (1, 2), 'VI': (0,), 'VII': (1,), 'VIII': (0, 1), 'IX': (0, 1)}
        excerpt = ' '.join(sentences[i] for i in selection[self.number])
        if self.number == 'III':
            excerpt = '/'.join(re.findall(r'\*\*(.+?)\*\*', body)) + '. ' + excerpt
        return excerpt


@dataclass(frozen=True)
class Doctrine:
    text: str
    axiom: str
    articles: tuple[Article, ...]


def load_doctrine() -> Doctrine:
    text = Path(__file__).with_name('DOCTRINE.md').read_text(encoding='utf-8')
    matches = list(re.finditer(r'^## ([IVX]+)\. (.+)$', text, re.M))
    articles = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else text.index('\n---', match.end())
        articles.append(Article(match[1], match[2], text[match.start():end].rstrip()))
    axiom = re.search(r'^> (.+)$', text, re.M)[1]
    return Doctrine(text, axiom, tuple(articles))


SELF = 'hermes-axiom-agent'
# What each enforcer can prove, from its own manifest. Only a 'gate' blocks a tool call; the
# others never refuse anything, so being loaded is the most they can show.
ROLES = {
    SELF: 'gate',                    # pre_tool_call gates for I, II, IX (enforcement setting)
    'hermes-axioma': 'advisor',      # manifest: "Advisor, not a gate."
    'handydandy': 'nudge',           # session-size notices; you start the next session yourself
    'tripwire': 'recorder',          # records refusals; fails open
    'axl-gate': 'gate',              # refuses kanban_complete without GREEN AXL/1 proof (IV); own log
    'standing': 'unproven',
    'hermes-gatekeeper': 'unproven',
}
# The tests that must ship with a gate before it may read TESTED. The label says they are here, not that this
# install ran them; CI runs them on every change.
GATE_TEST = Path(__file__).resolve().parents[1] / 'tests' / 'test_doctrine_enforcers.py'
GATE_TESTS = {'I': ('test_subagent_scope_and_privilege_escalation', 'test_grandchild_is_never_broader_than_its_parent'),
              'II': ('test_taint_hold_goes_through_the_hermes_approval_gate',),
              'IX': ('test_outbound_secret_is_blocked_and_only_its_hash_is_logged', 'test_internal_writes_are_redacted_inline')}
REFUSALS_TAIL = 1 << 20
FOOTER = 'LOADED=on, unproven; TESTED=enforcing+tests ship (not run here); ENFORCED=TESTED+live refusal.'
COMPACT_CAP = 1800
FULL_CAP = 4000
LEVELS = ('LOADED', 'TESTED', 'ENFORCED')


def short(name: str) -> str:
    """Display name inside a label: the 'hermes-' prefix is dropped to fit the context cap."""
    return name.removeprefix('hermes-')


def live_refusals(home) -> set[str] | None:
    """Articles with a real BLOCK or HOLD (enforce mode, not WOULD_*) in this plugin's own
    refusal record. Reads the last 1 MiB only. No file = empty set; an unreadable file = None
    (evidence unavailable). Either way nothing is proven."""
    try:
        # opened without waiting and only when it is a regular file: a named pipe here would hang the turn
        data, _cut = read_tail(Path(home) / 'axiom' / 'refusals.jsonl', REFUSALS_TAIL)
    except (ConfigError, OSError, TypeError, ValueError):
        return None
    if data is None:
        return set()
    found = set()
    for line in data.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if (isinstance(row, dict) and row.get('plugin') == SELF and row.get('mode') == 'enforce'
                and row.get('verdict') in ('BLOCK', 'HOLD') and isinstance(row.get('article'), str)):
            found.add(row['article'])
    return found


def gate_tested(number: str) -> bool:
    """The article's own tests are in the shipped test file. An article with no named test is never TESTED."""
    names = GATE_TESTS.get(number)
    try:
        text = GATE_TEST.read_text(encoding='utf-8') if names and GATE_TEST.is_file() else ''
    except (OSError, UnicodeError):
        return False
    return bool(names) and all(f'\ndef {name}(' in text for name in names)


def article_state(article: Article, active: set[str], builtin: str | None = None,
                  refused: set[str] | None = frozenset(), tested: bool | None = None) -> str:
    """LOADED / TESTED / ENFORCED from evidence, never from a plugin being loaded.

    LOADED: an enforcer is on, but it is not a gate, or the gate is only logging.
    TESTED: this plugin's gate is in enforce mode and the article's own tests ship with it.
    ENFORCED: TESTED plus a real BLOCK/HOLD for this article in its own refusal record.
    ADVISED: nothing is on."""
    if isinstance(builtin, dict):  # per-article modes
        builtin = builtin.get(article.number, 'log')
    if tested is None:
        tested = builtin == 'enforce' and gate_tested(article.number)
    refused = refused or set()
    parts, level = [], -1
    for name in article.enforcers:
        if name == SELF:
            if builtin == 'enforce':
                rank = 2 if tested and article.number in refused else 1 if tested else 0
                parts.append(f'{short(SELF)}: gate' if rank else f'{short(SELF)}: gate, untested')
            elif builtin == 'log':
                rank = 0
                parts.append(f'{short(SELF)}: log-only')
            else:
                continue
        elif name in active:
            rank = 0
            role = ROLES.get(name, 'unproven')
            # LOADED already says unproven; the role is named only when it caps the label.
            parts.append(short(name) if role == 'unproven' else f'{short(name)}: {role}')
        else:
            continue
        level = max(level, rank)
    if level < 0:
        return 'ADVISED'
    return f"{LEVELS[level]} ({'; '.join(parts)})"


def compact_context(doctrine: Doctrine, active: set[str], builtin: str | None = None,
                    refused: set[str] = frozenset()) -> str:
    lines = [doctrine.axiom]
    for article in doctrine.articles:
        lines.extend((f'{article.heading}: {article.excerpt}', article_state(article, active, builtin, refused)))
    lines.append(FOOTER)
    return '\n'.join(lines)
