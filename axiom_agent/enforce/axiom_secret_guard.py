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

from .common import ConfigError, norm_tool, patch_targets, read_capped, sha256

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


def _issuer_ok(digits: str) -> bool:
    """Known card brand prefix with that brand's length (Visa, Mastercard, Amex, Discover, JCB,
    Diners). Ticket and order ids rarely satisfy prefix, length and Luhn together."""
    n, two, four, six = len(digits), int(digits[:2]), int(digits[:4]), int(digits[:6])
    return ((digits[0] == '4' and n in (13, 16, 19))
            or ((51 <= two <= 55 or 222100 <= six <= 272099) and n == 16)
            or (two in (34, 37) and n == 15)
            or ((four == 6011 or two == 65 or 644 <= int(digits[:3]) <= 649) and n in (16, 19))
            or (3528 <= four <= 3589 and n in (16, 19))
            or ((two in (36, 38, 39) or 300 <= int(digits[:3]) <= 305) and n in (14, 16)))


GROUPED_PAN_RX = re.compile(r'^\d{4}([ -])\d{4}\1\d{4}\1\d{4}(\1\d{3})?$|^\d{4}([ -])\d{6}\3\d{5}$')
PAN_CONTEXT_RX = re.compile(r'(?i)(card|\bcc\b|\bpan\b|visa|master|amex|discover|credit|debit|payment)')
SSN_CONTEXT_RX = re.compile(r'(?i)(ssn|social.?security|\btin\b|taxpayer|tax.?id)')
FIELD_PAN_RX = re.compile(r'(?i)(card|^cc|_cc|pan$|^pan|credit|debit)')
FIELD_SSN_RX = re.compile(r'(?i)(ssn|social|taxpayer|tax_?id|^tin$)')
CONTEXT_WINDOW = 40


def _pan_ok(raw: str, before: str = '', field: str = '') -> bool:
    digits = re.sub(r'[ -]', '', raw)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    if not (_issuer_ok(digits) and _luhn(digits)):
        return False
    # A bare digit run is a card only with card context; a 4-4-4-4 style grouping is one already.
    return bool(GROUPED_PAN_RX.match(raw) or PAN_CONTEXT_RX.search(before) or FIELD_PAN_RX.search(field))


def _ssn_ok(raw: str, before: str = '', field: str = '') -> bool:
    return bool(SSN_CONTEXT_RX.search(before) or FIELD_SSN_RX.search(field))


def _aba_ok(digits: str) -> bool:
    weights = (3, 7, 1) * 3
    return sum(int(d) * w for d, w in zip(digits, weights)) % 10 == 0 and digits != '000000000'


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {char: text.count(char) for char in set(text)}
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


GIT_OBJECT_RX = re.compile(r'[0-9a-f]{40}')
# An explicit credential word next to the value always wins over the git-id exception.
EXPLICIT_CREDENTIAL_RX = re.compile(r'(?i)(api[_-]?key|secret|token|passw(?:or)?d|credential|private[_-]?key|'
                                    r'auth[_-]?(?:key|code|token)|access[_-]?key|client[_-]?secret)')
# Words that place a 40-hex value in git context: a commit message prefix or a git object field.
GIT_CONTEXT_RX = re.compile(r'(?i)\b(commit|sha1?|rev(?:ision)?|tree|blob|merge|revert|changelog|cherry-pick|'
                            r'fix|feat|chore|refactor|docs|test|parent|head)\b')
FIELD_TOKEN_RX = re.compile(r'\s*[\'"]?([A-Za-z0-9_\-+/=.]{20,})[\'"]?\s*')
GIT_FIELD_RX = re.compile(r'(?i)^(sha1?|commit(_?(id|sha|hash))?|rev(ision)?|head(_?sha)?|parent(_?sha)?|'
                          r'oid|tree|blob|object(_?id)?|git_?(sha|commit|rev))$')


def _git_object(value: str, before: str, field: str) -> bool:
    """A lowercase 40-hex value in verified git context (field name or nearby git word), with no
    explicit credential word: a commit, tree or blob id, not a secret."""
    if not GIT_OBJECT_RX.fullmatch(value) or EXPLICIT_CREDENTIAL_RX.search(before) \
            or EXPLICIT_CREDENTIAL_RX.search(field):
        return False
    return bool(GIT_FIELD_RX.match(field) or GIT_CONTEXT_RX.search(before))


def _entropy_ok(value: str, before: str = '', field: str = '') -> bool:
    return (entropy(value) >= 3.5 and not value.isdigit() and not re.fullmatch(r'[a-z_]+|[A-Z_]+', value)
            and not _git_object(value, before, field))


def _aba_check(value: str, before: str = '', field: str = '') -> bool:
    return _aba_ok(value)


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
    ('BEARER_TOKEN', re.compile(r'(?i)\bbearer\s+([A-Za-z0-9._~+/=\-]{20,})'), 1, None),
    ('GENERIC_SECRET', re.compile(
        r'(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|credential|private[_-]?key|auth)'
        r'[^\n]{0,20}?[\'":=\s]\s*[\'"]?([A-Za-z0-9_\-+/=.]{25,})'), 1, _entropy_ok),
    ('SSN', re.compile(r'(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])'), 0, _ssn_ok),
    ('SSN', re.compile(r'(?i)\b(?:ssn|social security(?: number)?)\W{0,5}(\d{9})\b'), 1, None),
    ('PAN', re.compile(r'(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])'), 0, _pan_ok),
    ('ROUTING_NUMBER', re.compile(r'(?i)\b(?:routing|aba|rtn)(?:\s*(?:number|no\.?|#))?\W{0,5}(\d{9})\b'),
     1, _aba_check),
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


def scan(text: str, protected=(), field: str = '') -> list[Finding]:
    """Non-overlapping findings, earliest and longest first. ``field`` is the argument name the
    text came from; with the text just before a match it decides context-only rules (SSN, PAN)."""
    found = []
    for rule, pattern, group, check in _RULES:
        for match in pattern.finditer(text):
            value = match.group(group)
            before = text[max(0, match.start(group) - CONTEXT_WINDOW):match.start(group)]
            if value and (check is None or check(value, before, field)):
                found.append(Finding(rule, match.start(group), match.end(group), sha256(value)))
    # A whole token-shaped value under a credential-named field ({"api_key": "..."}) is a secret
    # even with no keyword in the text itself.
    if field and EXPLICIT_CREDENTIAL_RX.search(field):
        match = FIELD_TOKEN_RX.fullmatch(text)
        if match and _entropy_ok(match.group(1), '', field):
            found.append(Finding('GENERIC_SECRET', match.start(1), match.end(1), sha256(match.group(1))))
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


class UnsafeRedaction(Exception):
    """A finding sits where rewriting it would change what a patch matches."""


def redact_v4a(text: str, protected=()):
    """(redacted patch, findings) for a V4A multi-file patch. Only added lines (``+``, not in a
    header) are rewritten, so context and removed lines still match the file. A finding in any
    other line, or one spanning lines, raises UnsafeRedaction (the caller blocks)."""
    if len(text) > SCAN_CAP:
        raise ScanLimit('size')
    findings = scan(text, protected, 'patch')
    if not findings:
        return text, []
    # Line boundaries exactly as the consumer reads them (A877r4 F5): Hermes's parse_v4a_patch
    # splits on LF only and strips one trailing CR per line. Offsets are kept, so a finding is
    # placed on the same line the consumer will see; CR, VT, FF, NEL, LS/PS are line content.
    spans, offset = [], 0
    for raw in text.split('\n'):
        content = raw[:-1] if raw.endswith('\r') else raw
        spans.append((offset, offset + len(content)))
        offset += len(raw) + 1
    for finding in findings:
        line_start, line_end = next((s, e) for s, e in reversed(spans) if s <= finding.start)
        line = text[line_start:line_end]
        if (finding.end > line_end or not line.startswith('+')
                or line.startswith('+++') or finding.start == line_start):
            raise UnsafeRedaction(finding.rule)
    return redact_text(text, findings), findings


def _leaf_text(value):
    """Text to scan for a leaf: strings as is, integers as digits (a card number can arrive typed)."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _walk(value, depth, budget, field=''):
    """(field name, text) for every key and leaf. Keys are scanned too: a secret can be a key."""
    if depth > WALK_DEPTH:
        raise ScanLimit('nesting')
    text = _leaf_text(value)
    if text is not None:
        budget[0] -= len(text)
        if budget[0] < 0:
            raise ScanLimit('size')
        yield field, text
    elif isinstance(value, dict):
        for key, item in value.items():
            name = str(key)
            budget[0] -= len(name)
            if budget[0] < 0:
                raise ScanLimit('size')
            yield field, name
            yield from _walk(item, depth + 1, budget, name)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item, depth + 1, budget, field)


def scan_args(args, protected=()) -> list[Finding]:
    """All findings in every key and string or integer value of a tool's arguments.
    ScanLimit when too big or too deep."""
    budget = [SCAN_CAP]
    findings = []
    for field, text in _walk(args, 0, budget):
        findings.extend(scan(text, protected, field))
    return findings


def redact_args(args, protected=(), depth=0, field='', budget=None):
    """(redacted copy, findings). Strings are redacted in place; an integer or a dict key that
    carries a finding is replaced by the redaction marker. ScanLimit when too big or too deep."""
    budget = [SCAN_CAP] if budget is None else budget
    if depth > WALK_DEPTH:
        raise ScanLimit('nesting')
    text = _leaf_text(args)
    if text is not None:
        budget[0] -= len(text)
        if budget[0] < 0:
            raise ScanLimit('size')
        findings = scan(text, protected, field)
        if not findings:
            return args, []
        return redact_text(text, findings), findings
    if isinstance(args, dict):
        out, findings = {}, []
        for key, value in args.items():
            name = str(key)
            new_key, key_found = redact_args(name, protected, depth + 1, '', budget) if isinstance(key, str) \
                else (key, [])
            out[new_key], found = redact_args(value, protected, depth + 1, name, budget)
            findings.extend(key_found)
            findings.extend(found)
        return out, findings
    if isinstance(args, (list, tuple)):
        out, findings = [], []
        for value in args:
            item, found = redact_args(value, protected, depth + 1, field, budget)
            out.append(item)
            findings.extend(found)
        return (type(args)(out) if isinstance(args, tuple) else out), findings
    return args, []


HANDOFF_PATH_RX = re.compile(r'(?i)(handoff|journal|notes?|ledger|report|summary|memory|proof|desk/|'
                             r'\.md$|\.txt$|\.log$|\.jsonl$)')
INTERNAL_RECORD_TOOLS = {'kanban_create', 'kanban_complete', 'kanban_block', 'kanban_comment',
                         'kanban_request_review', 'kanban_request_changes', 'memory', 'context_notes',
                         'todo', 'todo_list'}   # todo is the legacy spelling the host canonicalizes


def is_internal_record(tool: str, args: dict) -> bool:
    """Log and handoff writes that get inline redaction instead of a block."""
    base = norm_tool(tool)   # exact identity: a namespaced tool is not a built-in record writer
    if base in INTERNAL_RECORD_TOOLS:
        return True
    if base not in ('write_file', 'patch'):
        return False
    paths = [args.get('path')] if isinstance(args.get('path'), str) else []
    if base == 'patch':
        paths += patch_targets(args.get('patch') if isinstance(args.get('patch'), str) else '')
        if not paths:
            return True   # a patch whose destination cannot be read is redacted, never skipped
    return any(HANDOFF_PATH_RX.search(path) for path in paths)
