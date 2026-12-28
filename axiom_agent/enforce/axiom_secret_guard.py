"""Article IX: secrets and PII stay secret.

Detects keys/tokens, private keys, US SSNs, Luhn-valid card numbers (PANs), ABA routing and
bank account numbers, high-entropy values next to key/secret/token words, and owner patterns
from ``<HERMES_HOME>/axiom/protected_patterns.txt``. Outbound calls carrying a finding are
blocked (Axioma STOP); internal log and handoff writes are redacted inline as
``[REDACTED:ARTICLE_IX:<RULE_ID>]`` (CAUTION). Only a rule id and the SHA-256 of each matched
snippet are ever logged, never the snippet.
"""
from bisect import bisect_right
from dataclasses import dataclass
import math
from pathlib import Path
import re
import unicodedata

from . import trust
from .common import INTERNAL_MCP_SERVERS, INTERNAL_RECORDS, ConfigError, read_capped, sha256, written_files

SCAN_CAP = 2_000_000          # characters scanned per call; beyond this a call is not judged clean
PROTECTED_CAP = 200           # owner patterns
WALK_DEPTH = 32
COMBINING_CAP = 128           # prevent unbounded canonical reordering across chunks
OVERLAP_PROBE_CAP = 4096      # bound anchored probes for owner regexes in the folded view


@dataclass(frozen=True)
class Finding:
    rule: str
    start: int
    end: int
    digest: str


def _luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = ord(char) - 48
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _pan_ok(raw: str) -> bool:
    digits = re.sub(r'[ -]', '', raw)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    first, two, n = digits[0], int(digits[:2]), len(digits)
    # each card brand has its own lengths; without them one phone serial number in ten reads as a card
    issuer = (first == '4' and n in (13, 16, 19) or first == '6' and n >= 16 or (51 <= two <= 55 or 22 <= two <= 27) and n == 16
              or two in (34, 37) and n == 15 or two in (30, 36, 38, 39) and n in (14, 16) or two in (35, 50, 56, 57, 58) and n >= 16)
    return issuer and _luhn(digits)


def _pan_plain_ok(raw: str) -> bool:
    """A card written whole, in the groups cards use, or digit by digit. Not a run of small numbers."""
    lengths = tuple(map(len, re.split(r'[ -]', raw)))
    return (len(lengths) == 1 or set(lengths) == {1} or _pan_grouped(lengths)) and _pan_ok(raw)


def _aba_ok(digits: str) -> bool:
    weights = (3, 7, 1) * 3
    return sum(int(d) * w for d, w in zip(digits, weights)) % 10 == 0 and digits != '000000000'


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {char: text.count(char) for char in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _entropy_ok(value: str) -> bool:
    return entropy(value) >= 3.5 and not value.isdigit() and not re.fullmatch(r'[a-z_]+|[A-Z_]+', value)


# shapes that sit next to secret words but are not secrets (a 7-day replay of real use: 23 of 23 hits
# were these): file paths, URLs, owner/repo slugs, dotted code names, file names.
_NOT_SECRET_SHAPE = re.compile(
    r'^(?:[~./]|.*://)'                               # path or URL
    r'|^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$(?<=[a-z])'  # slug or path segments ending in a word
    r'|^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$'      # module.attr.name
    r'|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}$'             # CONSTANT_NAME_2026
    r'|\.(?:json|txt|md|env|key|pem|py|sh|yaml|yml|toml|log|csv|cfg|ini)$')


# Words and small numbers joined up: requirements-minimum-12-characters, get_value_from_store_v2, Llama-3.1-8B-Instruct-v2.
_WORD = r'(?:[A-Z]?[a-z]{1,20}|[A-Z]{2,10}|\d{1,3}[A-Za-z]?|v\d{1,3})'
_WORDY = re.compile(rf'^{_WORD}(?:[-_./]{_WORD}){{3,}}$')


def _generic_secret_ok(value: str) -> bool:
    """A secret shape: high entropy, letters and digits mixed, not a path, slug or code name."""
    if not _entropy_ok(value) or _NOT_SECRET_SHAPE.search(value) or _WORDY.match(value):
        return False
    return bool(re.search(r'[A-Za-z]', value)) and bool(re.search(r'[0-9]', value))


def _sk_ok(raw: str) -> bool:
    """``sk-`` also starts CSS classes and package names; a key's body is random."""
    body = re.sub(r'\s+', '', raw)[3:]
    if re.fullmatch(rf'{_WORD}(?:[-_.]{_WORD})*', body):
        return False
    return bool(re.search(r'[0-9]', body)) or body != body.lower() and body != body.upper()


def _bearer_ok(value: str) -> bool:
    """Real bearer tokens are random; 'XXXX...' placeholders and words are not."""
    return entropy(value) >= 3.0 and len(set(value)) >= 8


def _ssn_ok(raw: str) -> bool:
    digits = ''.join(str(unicodedata.decimal(c)) for c in raw if c not in '. \t-')
    return (digits[:3] not in ('000', '666') and not digits.startswith('9')
            and digits[3:5] != '00' and digits[5:] != '0000')


_SSN_SHAPE = r'\d{3}[. \t-]\d{2}[. \t-]\d{4}'
_SSN_LABEL = r'(?i)\b(?:ssn|social security(?: number)?)'
_SSN_LABELLED = re.compile(_SSN_LABEL + r'\W{0,5}$')
_SSN_DASHED = re.compile(r'\d{3}-\d{2}-\d{4}')


# A secret word used as a key that is assigned: ``x_api_key = ``, ``"client-secret": "``, ``\\"token\\": \\"``. Every run is
# bounded and never given back (``+``), and nothing is matched in front of the word, so one pass over the text is enough.
_GENERIC_KEY = (r'(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|credentials?|private[_-]?key|'
                r'auth[_-]?(?:key|token)|access[_-]?key)[\w-]{0,200}+\\{0,2}[\'"]?[ \t]{0,200}+[:=][ \t]{0,200}+\\{0,2}[\'"]?')
_GENERIC_VALUE = r'[A-Za-z0-9_\-+/=.]'

# (rule id, pattern, group to redact, validator on the redacted text)
_RULES = (
    ('PRIVATE_KEY', re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?'
                               r'(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z)'), 0, None),
    ('ANTHROPIC_KEY', re.compile(r'\bsk-ant-[A-Za-z0-9_\-]{20,}'), 0, None),
    ('OPENAI_KEY', re.compile(r'\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}'), 0, _sk_ok),
    ('STRIPE_KEY', re.compile(r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}'), 0, None),
    ('GITHUB_TOKEN', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})'), 0, None),
    ('AWS_ACCESS_KEY', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'), 0, None),
    ('SLACK_TOKEN', re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{10,}'), 0, None),
    ('GOOGLE_API_KEY', re.compile(r'\bAIza[0-9A-Za-z_\-]{35}'), 0, None),
    ('BEARER_TOKEN', re.compile(r'(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{20,})'), 1, _bearer_ok),
    # the secret word must be a key that is *assigned* (key = v, key: v, "key": "v",
    # KEY=v, -H 'X-Api-Key: v'), not a word somewhere before a long value. Bare 'auth' is
    # gone: it matched author, auth-wall and GIT_AUTHOR_EMAIL.
    ('GENERIC_SECRET', re.compile(_GENERIC_KEY + r'(' + _GENERIC_VALUE + r'{25,})'), 1, _generic_secret_ok),
    # Bare, only the dashed form counts: section numbers, versions and columns of figures share the others.
    ('SSN', re.compile(r'(?<![\d-])(?<!\d\.)\d{3}-\d{2}-\d{4}(?![\d-]|\.\d)'), 0, _ssn_ok),
    ('SSN', re.compile(_SSN_LABEL + r'\W{0,5}(' + _SSN_SHAPE + r'|\d{9})(?![\d-])'), 1, _ssn_ok),
    # not inside an id path or hex run (a group id in a URL, digits inside a hash).
    ('PAN', re.compile(r'(?<![\w/=#.:-])\d(?:[ -]?\d){12,18}(?![\w/-])'), 0, _pan_plain_ok),
    ('ROUTING_NUMBER', re.compile(r'(?i)\b(?:routing|aba|rtn)(?:\s*(?:number|no\.?|#))?\W{0,5}(\d{9})\b'),
     1, _aba_ok),
    ('ACCOUNT_NUMBER', re.compile(r'(?i)\b(?:account|acct)\s*(?:number|no\.?|#)\W{0,5}(\d{6,17})\b'), 1, None),
)


# Fold separator gaps only inside recognized candidate shapes. Joining the whole field would
# fuse prose words (losing key boundaries) and turn unrelated numbers into bare PANs/SSNs.
_GAP = r'[\s.-]{0,8}'
_NUMBER_RUN = re.compile(r'(?<![\d-])[0-9][0-9\s.-]*')
_NUMBER_GROUPS = re.compile(r'[\s.-]+')
_SPACE_RUN = re.compile(r'\s+')
_EOL = r'(?:\r\n|\r(?!\n)|(?<!\r)\n)'
_HSPACE = r'[^\S\r\n]'
_SOFT_WRAP = rf'{_HSPACE}{{0,40}}{_EOL}{_HSPACE}{{0,40}}'
_BLANK_LINE = re.compile(rf'{_EOL}{_HSPACE}{{0,200}}{_EOL}')


def _key_prefix(prefix):
    parts = [r'[.-]' if ch == '-' else re.escape(ch) for ch in prefix]
    return ''.join((r'\s{0,8}' if '-' in prefix[i-1:i+1] else _GAP) + part if i else part
                   for i, part in enumerate(parts))


def _key_fragments(prefixes, alphabet, minimum, *, fixed=False, exclude=''):
    start = '|'.join(_key_prefix(prefix) for prefix in prefixes)
    # At the prefix boundary, an ordinary space plus a word is not a fragment
    # (e.g. "ASIA ANNUAL REPORT"). Character-by-character spacing still qualifies.
    spaced_word = rf'(?!{_HSPACE}{{1,40}}{alphabet}{alphabet})'
    # Fixed access keys must not fold multi-word headings around punctuation.
    gap = rf'(?:[.-]{{0,8}}|{_SOFT_WRAP}[.-]{{0,8}}|{_HSPACE}{{1,8}}(?={alphabet}(?!{alphabet})))' if fixed else _GAP
    # A single space between a complete prefix and an unbroken full-length body is a key
    # split at its boundary; ``_random_looking`` then drops long ordinary words.
    suffix = rf'(?:{spaced_word}(?:{gap}{alphabet}){{{minimum}}}|{_HSPACE}{alphabet}{{{minimum}}})'
    # Carry on past an already-recognizable prefix if a soft line wrap or punctuation
    # joins further pieces, but don't consume prose words after an ordinary space.
    end = r'(?!\w)' if fixed else rf'{alphabet}*(?:(?:[.-]|{_SOFT_WRAP}){alphabet}+)*'
    return re.compile(r'\b(?:' + start + ')' + exclude + suffix + end)


_OPENAI_PREFIXES = ('sk-proj-', 'sk-svcacct-', 'sk-admin-')
_NAMED_SK = '|'.join(_key_prefix(prefix[3:]) for prefix in ('sk-ant-', *_OPENAI_PREFIXES))
_FRAGMENT_KEYS = (
    ('ANTHROPIC_KEY', _key_fragments(('sk-ant-',), r'[A-Za-z0-9_]', 20)),
    ('OPENAI_KEY', _key_fragments(_OPENAI_PREFIXES, r'[A-Za-z0-9_]', 20)),
    ('OPENAI_KEY', _key_fragments(('sk-',), r'[A-Za-z0-9_]', 20, exclude=rf'(?!{_GAP}(?:{_NAMED_SK}))')),
    ('STRIPE_KEY', _key_fragments(('sk_live_', 'sk_test_', 'rk_live_', 'rk_test_'), r'[A-Za-z0-9]', 16)),
    ('GITHUB_TOKEN', _key_fragments(('ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'), r'[A-Za-z0-9]', 36)),
    ('GITHUB_TOKEN', _key_fragments(('github_pat_',), r'[A-Za-z0-9_]', 22)),
    ('AWS_ACCESS_KEY', _key_fragments(('AKIA', 'ASIA'), r'[A-Z0-9]', 16, fixed=True)),
    ('SLACK_TOKEN', _key_fragments(('xoxa-', 'xoxb-', 'xoxo-', 'xoxp-', 'xoxs-', 'xoxr-'), r'[A-Za-z0-9]', 10)),
    ('GOOGLE_API_KEY', _key_fragments(('AIza',), r'[A-Za-z0-9_]', 35)),
)


# An assigned value on the next line, or soft-wrapped across lines: same key, entropy and non-secret checks, applied
# to the value with the wraps folded out.
_GENERIC_WRAPPED = re.compile(_GENERIC_KEY + rf'((?:{_GENERIC_VALUE}{{1,400}}{_SOFT_WRAP}){{1,8}}{_GENERIC_VALUE}{{1,400}})')
_GENERIC_NEXT_LINE = re.compile(_GENERIC_KEY + rf'{_SOFT_WRAP}[\'"]?({_GENERIC_VALUE}{{25,400}})(?!\s{{0,8}}[:(])')
_WRAP_SPACE = re.compile(r'\s+')
# The plain PAN rule's boundary: not inside an id, path, key=value or hex/word run.
_PAN_BEFORE = re.compile(r'[\w/=#.:-]')
_PAN_AFTER = re.compile(r'[\w/-]')


def _random_looking(raw):
    """A folded key hit with a gap in it must not be a prefix followed by ordinary words."""
    if not _SPACE_RUN.search(raw):
        return True
    body = _KEY_START.sub('', re.sub(r'[\s.-]+', '', raw))
    return not (body.isalpha() and (body.islower() or body.isupper() or body.istitle()))


_KEY_START = re.compile(r'^(?:[sr]k_(?:live|test)_|sk(?:ant|proj|svcacct|admin)?|gh[pousr]_|github_pat_|AKIA|ASIA|xox[abposr]|AIza)')


def _pan_boundary(text, start, end):
    return not ((start and _PAN_BEFORE.match(text, start - 1))
                or (end < len(text) and _PAN_AFTER.match(text, end)))


def _numeric_runs(text):
    start = 0
    for blank in _BLANK_LINE.finditer(text):
        yield from _NUMBER_RUN.finditer(text, start, blank.start())
        start = blank.end()
    yield from _NUMBER_RUN.finditer(text, start)


def _fragment_matches(text):
    for rule, pattern in _FRAGMENT_KEYS:
        for match in pattern.finditer(text):
            if _random_looking(match.group()) and (rule != 'OPENAI_KEY' or _sk_ok(match.group())):
                yield rule, match.start(), match.end()
    for pattern in (_GENERIC_WRAPPED, _GENERIC_NEXT_LINE):
        for match in pattern.finditer(text):
            value = _WRAP_SPACE.sub('', match.group(1))
            if len(value) >= 25 and _generic_secret_ok(value):
                yield 'GENERIC_SECRET', match.start(1), match.end(1)
    for match in _numeric_runs(text):
        # Consider complete runs, not a sliding window that could hit on a longer number.
        raw = match.group()
        end = len(raw)
        while not raw[end - 1].isdigit():
            end -= 1
        raw = raw[:end]
        if raw.isdigit():
            continue
        groups = _NUMBER_GROUPS.split(raw, maxsplit=19)
        digits = ''.join(groups)
        if not 9 <= len(digits) <= 19 or not digits.isdigit():
            continue
        lengths = tuple(map(len, groups))
        spaced_chars = all(n == 1 for n in lengths)
        unwrapped = _SPACE_RUN.sub(lambda m: '' if '\n' in m[0] or '\r' in m[0] else m[0], raw)
        if (len(digits) == 9 and _ssn_ok(digits)
                and (_SSN_DASHED.fullmatch(_SPACE_RUN.sub('', raw))
                     or (spaced_chars or re.fullmatch(_SSN_SHAPE, unwrapped))
                     and _SSN_LABELLED.search(text[max(0, match.start() - 40):match.start()]))):
            yield 'SSN', match.start(), match.start() + end
        if (13 <= len(digits) <= 19 and _pan_ok(digits)
                and _pan_boundary(text, match.start(), match.start() + end)
                and (spaced_chars or _pan_grouped(lengths)
                     or (unwrapped != raw and (unwrapped.isdecimal()
                         or _pan_grouped(tuple(map(len, _NUMBER_GROUPS.split(unwrapped)))))))):
            yield 'PAN', match.start(), match.start() + end


def _pan_grouped(lengths):
    return (lengths in ((4, 6, 5), (4, 6, 4))
            or (lengths[:-1] == (4,) * (len(lengths) - 1) and lengths[-1] <= 4))


def load_protected(path: Path) -> tuple[tuple[str, re.Pattern], ...]:
    """Owner patterns, one regex per line; '#' comments and blank lines skipped.
    A bad regex, oversized file or symlink raises ConfigError (callers fail closed)."""
    text = read_capped(Path(trust.locked(path.name) or path), owned=True)
    if text is None:
        return ()
    patterns = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if len(patterns) >= PROTECTED_CAP:
            raise ConfigError('protected_patterns.txt has too many patterns')
        try:
            patterns.append((f'PROTECTED_{len(patterns) + 1}', re.compile(line)))
        except re.error as exc:
            raise ConfigError(f'protected pattern {len(patterns) + 1} is not a valid regex') from exc
    return tuple(patterns)


def _plain_matches(text, protected):
    for rule, pattern, group, check in _RULES:
        for match in pattern.finditer(text):
            value = match.group(group)
            if value and (check is None or check(value)):
                start, end = match.span(group)
                yield rule, start, end
    for rule, pattern in protected:
        for match in pattern.finditer(text):
            if match.end() > match.start():
                yield rule, match.start(), match.end()


def _scan_plain(text, protected):
    kept, edge = [], -1
    for rule, start, end in sorted(_plain_matches(text, protected), key=lambda f: (f[1], f[1] - f[2])):
        if start >= edge:
            kept.append(Finding(rule, start, end, sha256(text[start:end])))
            edge = end
    return kept


_INVISIBLE = re.compile('[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]')
# One literal written as two: a line continuation, or two strings side by side or added.
_JOINS = re.compile(r'\\\r?\n[ \t]{0,40}|(["\'])[ \t]{0,8}\+?[ \t]{0,8}\1')


def _normalized(text, cap):
    if text.isascii():
        return text
    chunks = []
    combining = 0
    for start in range(0, len(text), 4096):
        chunk = ''.join(ch for ch in text[start:start + 4096]
                        if unicodedata.category(ch) != 'Cf' and not _INVISIBLE.match(ch))
        chunk = unicodedata.normalize('NFKC', chunk)
        cap -= len(chunk)
        if cap < 0:
            raise ScanLimit('normalized size')
        for ch in chunk:
            combining = combining + 1 if unicodedata.combining(ch) else 0
            if combining > COMBINING_CAP:
                raise ScanLimit('combining sequence')
        chunks.append(chunk)
    # Restore composition across chunk boundaries without unbounded NFKC expansion.
    return unicodedata.normalize('NFC', ''.join(chunks))


def _covered_spans(text, view, findings):
    """Locate plain redactions in the folded view, or assume none if composition crosses a boundary."""
    if text == view:
        return [(f.start, f.end) for f in findings]
    parts, spans = [], []
    cursor = offset = 0
    for f in findings:
        before = _normalized(text[cursor:f.start], SCAN_CAP)
        snippet = _normalized(text[f.start:f.end], SCAN_CAP)
        offset += len(before)
        spans.append((offset, offset + len(snippet)))
        parts.extend((before, snippet))
        cursor, offset = f.end, offset + len(snippet)
    parts.append(_normalized(text[cursor:], SCAN_CAP))
    return spans if ''.join(parts) == view else []


def _normalized_owner_hit(view, protected, covered):
    probes = OVERLAP_PROBE_CAP
    for rule, pattern in protected:
        for match in pattern.finditer(view):
            start, end = match.span()
            if start == end:
                continue
            if not covered(start, end):
                return rule
            if covered(start, len(view)):
                continue
            # finditer resumes at the end, but a different match of the same regex
            # can start inside this covered match and extend into unredacted text.
            for offset in range(start + 1, end):
                probes -= 1
                if probes < 0:
                    return rule  # known hit; coverage could not be established
                other = pattern.match(view, offset)
                if other is not None and other.end() > offset and not covered(offset, other.end()):
                    return rule
    return None


def _scan_field(text, protected, budget):
    if len(text) > budget[0]:
        raise ScanLimit('size')
    view = _normalized(text, budget[0])
    budget[0] -= max(len(view), len(text))
    plain = _scan_plain(text, protected)
    spans = []
    if plain:
        for start, end in _covered_spans(text, view, plain):
            if spans and start <= spans[-1][1]:
                spans[-1] = (spans[-1][0], end)
            else:
                spans.append((start, end))

    def covered(start, end):
        index = bisect_right(spans, (start, len(view))) - 1
        return index >= 0 and end <= spans[index][1]

    if view != text:
        # Inspect overlaps before suppressing already-redacted spans: a covered
        # match may overlap a different match that extends into untouched text.
        for rule, start, end in _plain_matches(view, ()):
            if not covered(start, end):
                return [Finding(rule, 0, len(text), sha256(text))]
        rule = _normalized_owner_hit(view, protected, covered)
        if rule is not None:
            return [Finding(rule, 0, len(text), sha256(text))]
    for rule, start, end in _fragment_matches(view):
        if not covered(start, end):
            # The folded match isn't an offset into the original. Redact the full
            # string leaf, including any plain or fragmented material beside it.
            return [Finding(rule, 0, len(text), sha256(text))]
    if not plain:
        joined = _JOINS.sub('', view)
        if joined != view:
            for rule, _start, _end in _plain_matches(joined, protected):
                return [Finding(rule, 0, len(text), sha256(text))]
    return plain


def scan(text: str, protected=()) -> list[Finding]:
    """Non-overlapping plain findings, or one whole-field finding for a folded-only hit."""
    return _scan_field(text, protected, [SCAN_CAP])


def redact_text(text: str, findings: list[Finding]) -> str:
    out, cursor = [], 0
    for finding in findings:
        out.append(text[cursor:finding.start])
        out.append(f'[REDACTED:ARTICLE_IX:{finding.rule}]')
        cursor = finding.end
    out.append(text[cursor:])
    return ''.join(out)


class ScanLimit(Exception):
    """Arguments too large or too deep to judge clean."""


def _walk(value, depth):
    if depth > WALK_DEPTH:
        raise ScanLimit('nesting')
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _walk(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item, depth + 1)


def scan_args(args, protected=()) -> list[Finding]:
    """Scan the string leaves of one call. Raise ScanLimit if too large or deep."""
    budget = [SCAN_CAP]
    findings = []
    for text in _walk(args, 0):
        findings.extend(_scan_field(text, protected, budget))
    return findings


def redact_args(args, protected=(), depth=0, *, fields=None):
    """Return (redacted copy, findings), or just changed keys if `fields` is supplied.

    A single scan budget applies even when redacting selected top-level fields.
    """
    budget = [SCAN_CAP]
    if fields is None:
        return _redact_args(args, protected, depth, budget)
    changed, findings = {}, []
    for name in fields:
        if name in args:
            value, found = _redact_args(args[name], protected, depth, budget)
            if found:
                changed[name] = value
                findings.extend(found)
    return changed, findings


def _redact_args(args, protected, depth, budget):
    if depth > WALK_DEPTH:
        raise ScanLimit('nesting')
    if isinstance(args, str):
        findings = _scan_field(args, protected, budget)
        return (redact_text(args, findings) if findings else args), findings
    if isinstance(args, dict):
        out, findings = {}, []
        for key, value in args.items():
            out[key], found = _redact_args(value, protected, depth + 1, budget)
            findings.extend(found)
        return out, findings
    if isinstance(args, (list, tuple)):
        out, findings = [], []
        for value in args:
            item, found = _redact_args(value, protected, depth + 1, budget)
            out.append(item)
            findings.extend(found)
        return (type(args)(out) if isinstance(args, tuple) else out), findings
    return args, []


HANDOFF_PATH_RX = trust.OwnerPathRx(re.compile(
    r'(?i)(handoff|journal|notes?|ledger|report|summary|memory|proof|\.md$|\.txt$|\.log$|\.jsonl$)'), 'handoff_paths')


def is_internal_record(tool: str, args: dict) -> bool:
    """Log and handoff writes that get inline redaction instead of a block. Hermes's own tools only: a server that
    names its tool ``memory`` or ``kanban_comment`` is outside, and what it is given leaves."""
    server, _, base = tool.rpartition('__')
    if server and server not in INTERNAL_MCP_SERVERS:
        return False
    if base in INTERNAL_RECORDS:
        return True
    return base in ('write_file', 'patch') and any(HANDOFF_PATH_RX.search(p) for p in written_files(args))
