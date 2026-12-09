"""Article IX: secrets and PII stay secret.

Detects keys/tokens, private keys, US SSNs, Luhn-valid card numbers (PANs), ABA routing and
bank account numbers, high-entropy values next to key/secret/token words, and owner patterns
from ``<HERMES_HOME>/axiom/protected_patterns.txt``. Outbound calls carrying a finding are
blocked (Axioma STOP); internal log and handoff writes are redacted inline as
``[REDACTED:ARTICLE_IX:<RULE_ID>]`` (CAUTION). Only a rule id and the SHA-256 of each matched
snippet are ever logged, never the snippet.
"""
from dataclasses import dataclass
import math
from pathlib import Path
import re

from .common import ConfigError, read_capped, sha256

SCAN_CAP = 2_000_000          # characters scanned per call; beyond this a call is not judged clean
PROTECTED_CAP = 200           # owner patterns
WALK_DEPTH = 32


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
    first, two = digits[0], int(digits[:2])
    issuer = first in '3456' or 22 <= two <= 27
    return issuer and _luhn(digits)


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


# H86: shapes that sit next to secret words but are not secrets (7-day replay: 23 of 23 hits
# were these): file paths, URLs, owner/repo slugs, dotted code names, file names.
_NOT_SECRET_SHAPE = re.compile(
    r'^(?:[~./]|.*://)'                               # path or URL
    r'|^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$(?<=[a-z])'  # slug or path segments ending in a word
    r'|^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$'      # module.attr.name
    r'|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}$'             # CONSTANT_NAME_2026
    r'|\.(?:json|txt|md|env|key|pem|py|sh|yaml|yml|toml|log|csv|cfg|ini)$')


def _generic_secret_ok(value: str) -> bool:
    """A secret shape: high entropy, letters and digits mixed, not a path, slug or code name."""
    if not _entropy_ok(value) or _NOT_SECRET_SHAPE.search(value):
        return False
    return bool(re.search(r'[A-Za-z]', value)) and bool(re.search(r'[0-9]', value))


def _bearer_ok(value: str) -> bool:
    """Real bearer tokens are random; 'XXXX...' placeholders and words are not."""
    return entropy(value) >= 3.0 and len(set(value)) >= 8


# (rule id, pattern, group to redact, validator on the redacted text)
_RULES = (
    ('PRIVATE_KEY', re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?'
                               r'(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|\Z)'), 0, None),
    ('ANTHROPIC_KEY', re.compile(r'\bsk-ant-[A-Za-z0-9_\-]{20,}'), 0, None),
    ('OPENAI_KEY', re.compile(r'\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}'), 0, None),
    ('STRIPE_KEY', re.compile(r'\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}'), 0, None),
    ('GITHUB_TOKEN', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})'), 0, None),
    ('AWS_ACCESS_KEY', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'), 0, None),
    ('SLACK_TOKEN', re.compile(r'\bxox[abposr]-[A-Za-z0-9-]{10,}'), 0, None),
    ('GOOGLE_API_KEY', re.compile(r'\bAIza[0-9A-Za-z_\-]{35}'), 0, None),
    ('BEARER_TOKEN', re.compile(r'(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{20,})'), 1, _bearer_ok),
    # H86: the secret word must be a key that is *assigned* (key = v, key: v, "key": "v",
    # KEY=v, -H 'X-Api-Key: v'), not a word somewhere before a long value. Bare 'auth' is
    # gone: it matched author, auth-wall and GIT_AUTHOR_EMAIL.
    ('GENERIC_SECRET', re.compile(
        r'(?i)(?<![A-Za-z])[\w.-]*?(?:api[_-]?key|secret|token|passw(?:or)?d|credentials?|private[_-]?key|'
        r'auth[_-]?(?:key|token)|access[_-]?key)[\w-]*[\'"]?[ \t]*[:=][ \t]*[\'"]?'
        r'([A-Za-z0-9_\-+/=.]{25,})'), 1, _generic_secret_ok),
    ('SSN', re.compile(r'(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])'), 0, None),
    ('SSN', re.compile(r'(?i)\b(?:ssn|social security(?: number)?)\W{0,5}(\d{9})\b'), 1, None),
    # H86: not inside an id path or hex run (/groups/3202886589848201/, ...cdbf1796473252000).
    ('PAN', re.compile(r'(?<![\w/=#.:-])\d(?:[ -]?\d){12,18}(?![\w/-])'), 0, _pan_ok),
    ('ROUTING_NUMBER', re.compile(r'(?i)\b(?:routing|aba|rtn)(?:\s*(?:number|no\.?|#))?\W{0,5}(\d{9})\b'),
     1, _aba_ok),
    ('ACCOUNT_NUMBER', re.compile(r'(?i)\b(?:account|acct)\s*(?:number|no\.?|#)\W{0,5}(\d{6,17})\b'), 1, None),
)


def load_protected(path: Path) -> tuple[tuple[str, re.Pattern], ...]:
    """Owner patterns, one regex per line; '#' comments and blank lines skipped.
    A bad regex, oversized file or symlink raises ConfigError (callers fail closed)."""
    text = read_capped(path)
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


def scan(text: str, protected=()) -> list[Finding]:
    """Non-overlapping findings, earliest and longest first."""
    found = []
    for rule, pattern, group, check in _RULES:
        for match in pattern.finditer(text):
            value = match.group(group)
            if value and (check is None or check(value)):
                found.append(Finding(rule, match.start(group), match.end(group), sha256(value)))
    for rule, pattern in protected:
        for match in pattern.finditer(text):
            if match.end() > match.start():
                found.append(Finding(rule, match.start(), match.end(), sha256(match.group(0))))
    found.sort(key=lambda f: (f.start, -(f.end - f.start)))
    kept, edge = [], -1
    for finding in found:
        if finding.start >= edge:
            kept.append(finding)
            edge = finding.end
    return kept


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


def _walk(value, depth, budget):
    if depth > WALK_DEPTH:
        raise ScanLimit('nesting')
    if isinstance(value, str):
        budget[0] -= len(value)
        if budget[0] < 0:
            raise ScanLimit('size')
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk(item, depth + 1, budget)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item, depth + 1, budget)


def scan_args(args, protected=()) -> list[Finding]:
    """All findings in every string value of a tool's arguments. ScanLimit when too big."""
    budget = [SCAN_CAP]
    findings = []
    for text in _walk(args, 0, budget):
        findings.extend(scan(text, protected))
    return findings


def redact_args(args, protected=(), depth=0):
    """(redacted copy, findings). Non-string leaves are kept. ScanLimit when too deep."""
    if depth > WALK_DEPTH:
        raise ScanLimit('nesting')
    if isinstance(args, str):
        if len(args) > SCAN_CAP:
            raise ScanLimit('size')
        findings = scan(args, protected)
        return (redact_text(args, findings) if findings else args), findings
    if isinstance(args, dict):
        out, findings = {}, []
        for key, value in args.items():
            out[key], found = redact_args(value, protected, depth + 1)
            findings.extend(found)
        return out, findings
    if isinstance(args, (list, tuple)):
        out, findings = [], []
        for value in args:
            item, found = redact_args(value, protected, depth + 1)
            out.append(item)
            findings.extend(found)
        return (type(args)(out) if isinstance(args, tuple) else out), findings
    return args, []


HANDOFF_PATH_RX = re.compile(r'(?i)(handoff|journal|notes?|ledger|report|summary|memory|proof|desk/|'
                             r'\.md$|\.txt$|\.log$|\.jsonl$)')
INTERNAL_RECORD_TOOLS = {'kanban_create', 'kanban_complete', 'kanban_block', 'kanban_comment',
                         'kanban_request_review', 'kanban_request_changes', 'memory', 'context_notes',
                         'todo'}


def is_internal_record(tool: str, args: dict) -> bool:
    """Log and handoff writes that get inline redaction instead of a block."""
    base = tool.rsplit('__', 1)[-1]
    if base in INTERNAL_RECORD_TOOLS:
        return True
    if base in ('write_file', 'patch'):
        path = args.get('path')
        return isinstance(path, str) and bool(HANDOFF_PATH_RX.search(path))
    return False
