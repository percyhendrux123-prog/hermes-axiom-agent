"""Read the shipped doctrine without maintaining a second wording source."""
from dataclasses import dataclass
from pathlib import Path
import json
import re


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
# others never refuse anything, so being loaded is the most they can show (H73).
ROLES = {
    SELF: 'gate',                    # pre_tool_call gates for I, II, IX (enforcement setting)
    'hermes-axioma': 'advisor',      # manifest: "Advisor, not a gate."
    'handydandy': 'nudge',           # session-size notices; you start the next session yourself
    'tripwire': 'recorder',          # records refusals; fails open
    'axl-gate': 'gate',              # refuses kanban_complete without GREEN AXL/1 proof (IV); own log
    'standing': 'unproven',
    'hermes-gatekeeper': 'unproven',
}
# The named test that must ship with a gate before it may read TESTED (it passed at release).
GATE_TEST = Path(__file__).resolve().parents[1] / 'tests' / 'test_doctrine_enforcers.py'
REFUSALS_TAIL = 1 << 20
FOOTER = 'LOADED=on, unproven; TESTED=gate+named test shipped; ENFORCED=TESTED+live refusal.'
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
        path = Path(home) / 'axiom' / 'refusals.jsonl'
        with open(path, 'rb') as handle:
            handle.seek(0, 2)
            size = handle.tell()
            handle.seek(max(0, size - REFUSALS_TAIL))
            data = handle.read(REFUSALS_TAIL).decode('utf-8', 'replace')
    except FileNotFoundError:
        return set()
    except (OSError, TypeError, ValueError):
        return None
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


def article_state(article: Article, active: set[str], builtin: str | None = None,
                  refused: set[str] | None = frozenset(), tested: bool | None = None) -> str:
    """LOADED / TESTED / ENFORCED from evidence, never from a plugin being loaded (H73).

    LOADED: an enforcer is on, but it is not a gate, or the gate is only logging.
    TESTED: this plugin's gate is in enforce mode and its named test ships with it.
    ENFORCED: TESTED plus a real BLOCK/HOLD for this article in its own refusal record.
    ADVISED: nothing is on."""
    if isinstance(builtin, dict):  # H86: per-article modes
        builtin = builtin.get(article.number, 'log')
    if tested is None:
        tested = GATE_TEST.is_file()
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
