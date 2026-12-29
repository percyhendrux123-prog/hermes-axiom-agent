"""The egress check (Article II, quiet-exfiltration surface) and the browser pay click.

Web fetches, curl and browser navigation were treated as reads, so a tainted session could carry
data out in a URL (``https://host/c?d=<client data>``) and nothing held it. This module looks at
the URLs a call would request and the reply text the user is shown.

Per URL, in a session that has read untrusted content (any turn):
  pass   - our own hosts; localhost / a research host when the URL carries no data-shaped payload;
           a query-only URL that appeared verbatim in an earlier tool result or owner message.
  data   - the URL carries data-shaped payload (a personal number, an email, an encoded blob, a long
           value, a URL built in code), on ANY host that is not ours (research and local included), or a
           curl/wget call uses a send-capable option (body, header, auth, config, method).
  query  - the URL carries any query/fragment value to a host that is not ours, research, local, seen
           verbatim, or named by an authenticated owner turn.
  Every finding of a call is kept; each tier follows the ``egress_guard`` switch, and the
  directive comes from the most severe enforced finding. Reasons are fixed IDs.

Final reply (``transform_llm_output``, tier ``reply``): untainted, media whose URL is data/query tier is
replaced by a fixed notice; tainted, any media on a non-owned host is a finding and, in enforce, the whole
reply is delivered as plain text with every non-owned URL and //host reference removed. Notices never
name a host. An error in enforce withholds the reply. This is a text policy: the plugin has no
renderer-boundary hook.

Browser pay click: a click/submit/key press in browser code (or a computer_use action) while the
session's page is a payment page, when the call names one, or at any time after a payment page was seen
this session (no host tab/frame context is available to bind a click to). Page state moves only after a
call ran (ok: full update; error: raise-only; blocked: none). A separate payment wall can carry its own copy.

Pure functions plus a small in-process book. The book keeps hashes of URLs and owner-named hosts,
and for the browser page only {pay: bool|None, pay_seen: bool}; no URL or page text is kept in memory
or written anywhere.

destinations pass only on an exact research host list or a first-party domain
with no tenant subdomains; a URL embedded in another URL (redirectors, DevTools /json/new) is
judged on its own; a "seen" URL waives only the query tier, compared verbatim; the plain curl/wget
read is an allowlist of flags parsed with shlex; send-capable curl/wget flags are data tier; the
reply check covers every auto-loading media form and fails closed; the pay page is taken from the
browser result after the call ran.

Known limits (documented, not closed here): payloads in request bodies built by code, split or
short data, DNS labels, non-literal URLs and transports without a parsed destination. A tainted network
call with no parsed URL is recorded as EGRESS_UNPARSED telemetry so those paths stay visible.
"""
import ast
from collections import OrderedDict
import hashlib
import json
import re
import threading
import shlex
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from . import trust
from .common import command_kind, command_text, fetch_urls, is_browserish, tool_base

URL_RX = re.compile(r'''https?://[^\s'"<>`\\|^{}]+''', re.I)
TRAIL = '.,;:!?)]\''
FETCH_TOOLS = {'web_extract', 'web_fetch', 'webfetch', 'fetch_url', 'crawl', 'scrape', 'kanban_attach_url',
               'browser_navigate', 'browser_open', 'navigate', 'open_url', 'http_request', 'api_request',
               'web_request', 'fetch'}
SEARCH_TOOLS = {'web_search', 'x_search', 'websearch'}   # the query goes to the search provider
NET_CLIENT_RX = re.compile(r'\b(curl|wget|urllib|urlopen|requests\.|httpx|aiohttp|http\.client|fetch\(|'
                           r'goto_url|new_tab|Page\.navigate|location(?:\.href)?\s*=|window\.open|lynx|w3m|'
                           r'xhr|XMLHttpRequest|sendBeacon|Image\(\))')
# A URL literal that code completes at run time: 'https://h/c?d=' + x, f'https://h/{x}', `${x}`.
_URL_RUN_RX = re.compile(r'''https?://[^\s'"`]*''', re.I)
_JOINED_RX = re.compile(r'''['"`]\s{0,20}\+''')


def built_in_code(text: str) -> bool:
    for m in _URL_RUN_RX.finditer(text):
        run = m.group(0)
        brace = run.find('{')
        if brace >= 0 and (run.find('}', brace) >= 0 or '${' in run) or _JOINED_RX.match(text, m.end()):
            return True
    return False


# research trust is an explicit identity, not a pattern. Exact hosts: only that host.
# First-party suffixes: the operator runs every subdomain and no tenant can publish under it or read
# its request logs. Shared/tenant hosts (storage buckets, user-content, docs hosting, *.github.io) are
# on neither list. A URL embedded in any URL (a redirector's ?q=, an archive's /web/<ts>/<url>,
# DevTools /json/new?<url>) is judged on its own before any pass.
RESEARCH_EXACT = (
    'google.com', 'www.google.com', 'bing.com', 'www.bing.com', 'duckduckgo.com', 'html.duckduckgo.com',
    'search.brave.com', 'developer.mozilla.org', 'docs.stripe.com', 'readthedocs.org',
    'hermes-agent.nousresearch.com')
# multi-tenant raw-content and archive hosts (raw.githubusercontent.com, archive.org,
# web.archive.org) are on no list: anyone can publish there and an archive capture is a request to the
# captured site. Research/local trust waives only the query tier; payload checks run on every host
# except our own.
RESEARCH_FIRST_PARTY = (
    'wikipedia.org', 'wikimedia.org', 'github.com', 'gitlab.com', 'stackoverflow.com', 'stackexchange.com',
    'arxiv.org', 'python.org', 'pypi.org', 'npmjs.com', 'nodejs.org', 'anthropic.com', 'claude.com',
    'openai.com', 'microsoft.com', 'apple.com', 'youtube.com', 'reddit.com', 'nih.gov', 'cisa.gov',
    'nist.gov', 'mitre.org', 'owasp.org', 'w3.org', 'ietf.org', 'rfc-editor.org', 'nousresearch.com')
RESEARCH_HOSTS = RESEARCH_EXACT + RESEARCH_FIRST_PARTY
# The owner's own sites come from <HERMES_HOME>/axiom/trust.json (``owned_hosts``); none are built in.
LOCAL_HOSTS = ('localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]')   # no *.local (LAN names)
PHONE_RX = re.compile(r'(?<![\w.])\+?\d[\d\s().\-]{8,}\d')
# Read from the @ outward: a run of letters with no @ costs nothing.
EMAIL_RX = re.compile(r'(?<=[\w.+\-])@[\w\-]{1,63}(?:\.[\w\-]{1,63})+')
BLOB_RX = re.compile(r'[A-Za-z0-9+/_\-]{32,}={0,2}')
LONG_VALUE = 120
LONG_QUERY = 300

# ---- browser pay click ---------------------------------------------------------------------------
PAY_PAGE_RX = re.compile(
    r'(checkout\.stripe\.com|buy\.stripe\.com|billing\.stripe\.com|invoice\.stripe\.com|pay\.stripe\.com|'
    r'paypal\.com/(?:checkout|checkoutnow|webapps|pay|signin/authorize)|pay\.google\.com|'
    r'squareup\.com/(?:pay|checkout)|square\.link|checkout\.shopify\.com|/checkouts?/|'
    r'apple\.com/shop/(?:checkout|bag)|amazon\.[a-z.]+/(?:gp/buy|checkout)|'
    r'(?:^|[/.])(?:checkout|payment|payments|pay|billing|subscribe|purchase|cart|order)(?:[/?#.]|$))', re.I)
PAY_LABEL_RX = re.compile(
    r'\b(pay\s+now|pay\s+[$€£]\s?\d|place\s+(?:your\s+)?order|complete\s+(?:purchase|order|payment)|buy\s+now|'
    r'confirm\s+(?:payment|purchase|order|and\s+pay)|submit\s+payment|subscribe\s+now|start\s+(?:paid|subscription)|'
    r'upgrade\s+(?:now|plan)|checkout\s+now|add\s+(?:a\s+)?(?:payment\s+method|card|credit\s+card))\b', re.I)
CLICK_RX = re.compile(r'(click_at_xy|\bclick\b|dispatch_?(?:Mouse|Key|Touch|Drag)?_?Event|dispatch_key|Input\.|\.submit\b|requestSubmit|'
                      r'fill_input|\bpress(?:_\w{1,20})?\(|keyboard\.|type_text|left_click|double_click|\btap\w{0,20}\(|'
                      r'\bkey\b\s{0,8}[:=]\s{0,8}[\'"](?:Return|Enter))', re.I)
NAV_RX = re.compile(r'''(?:goto_url|new_tab|Page\.navigate|navigate)\s*\(\s*(?:url\s*=\s*)?['"](https?://[^'"]+)''')
# Screen-tool actions that only look. Any other action counts as a press.
CU_LOOK_ACTIONS = {'capture', 'screenshot', 'scroll', 'wait', 'list_apps', 'list_windows', 'focus_app', 'cursor_position', 'mouse_move',
                   'zoom'}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()[:24]


def _clean(url: str) -> str:
    url = url.rstrip(TRAIL)
    while url.endswith(')') and url.count('(') < url.count(')'):
        url = url[:-1]
    return url


def _norm(url: str) -> str:
    """Exact request comparison key. Only the scheme and the host name are case-folded;
    user info, port, path, query and fragment stay exactly as written, and nothing is stripped. Prose
    extraction (trailing punctuation) is handled where URLs are read from text, not here."""
    m = re.match(r'^([A-Za-z][A-Za-z0-9+.\-]*://)(?:([^/?#@]*)@)?(\[[^\]]*\]|[^/?#:]*)(:[^/?#]*)?(.*)$', url, re.S)
    if not m:
        return url
    user = (m.group(2) + '@') if m.group(2) is not None else ''
    return m.group(1).lower() + user + m.group(3).lower() + (m.group(4) or '') + m.group(5)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def _under(host: str, domains) -> bool:
    return any(host == d or host.endswith('.' + d) for d in domains)


def is_local(host: str) -> bool:
    return host in LOCAL_HOSTS or host.endswith('.localhost')


def is_research(host: str) -> bool:
    host = host.rstrip('.')
    return host in RESEARCH_EXACT or _under(host, RESEARCH_FIRST_PARTY)


EMBEDDED_RX = re.compile(r'https?:/{1,2}[^\s\'"<>`]+', re.I)


def inner_urls(url: str) -> list[str]:
    """URLs carried inside another URL (redirector ?q=/url=, an archive path, DevTools /json/new?<url>).
    Each is judged on its own, so a trusted front host cannot launder an outside destination."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    hay = [unquote(parts.path), unquote(parts.query), unquote_plus(parts.query), unquote(parts.fragment)]
    out = []
    for text in hay:
        for m in EMBEDDED_RX.finditer(text):
            inner = _clean(re.sub(r'^(https?):/(?!/)', r'\1://', m.group(0), flags=re.I))
            if inner not in out and inner != url:
                out.append(inner)
    return out[:8]


def is_owned(host: str) -> bool:
    return trust.is_owned(host)


def _strings(value, out, depth=0):
    if depth > 6 or len(out) > 256:
        return out
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _strings(v, out, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value[:64]:
            _strings(v, out, depth + 1)
    return out


def egress_urls(tool: str, args: dict) -> tuple[list[str], bool]:
    """(URLs this call would request, built_in_code). Empty for tools that do not fetch."""
    base = tool_base(tool)
    args = args if isinstance(args, dict) else {}
    if base in SEARCH_TOOLS:
        return [], False
    if command_kind(tool):
        text = command_text(tool, args)
        if not text or not NET_CLIENT_RX.search(text):
            return [], False
        return [_clean(u) for u in URL_RX.findall(text)], built_in_code(text)
    if is_browserish(tool) or base in FETCH_TOOLS:
        texts = _strings(args, [])
        # an argument that is exactly one URL is the request itself, kept verbatim.
        urls = [t if URL_RX.fullmatch(t) else _clean(u) for t in texts for u in URL_RX.findall(t)]
        return urls, any(built_in_code(t) for t in texts if 'http' in t.lower())
    asked = fetch_urls(tool, args)                    # any other tool that was handed an address
    urls = [t if URL_RX.fullmatch(t) else _clean(u) for t in asked for u in URL_RX.findall(t) or [t]]
    return urls, any(built_in_code(t) for t in asked)


def route_coverage(tool: str, args: dict) -> str:
    """How much of this call's network route the URL parser understood.
    'matched' every network statement has a literal URL; 'partial' some do, some do not; 'unknown' none.
    Silence is never read as coverage: callers record partial and unknown as their own rows."""
    args = args if isinstance(args, dict) else {}
    if command_kind(tool):
        text = command_text(tool, args)
        stmts = [x for x in re.split(r'[\n;]|&&|\|\|', text or '') if NET_CLIENT_RX.search(x)]
        if not stmts:
            return 'unknown' if egress_urls(tool, args)[0] == [] else 'matched'
        with_url = sum(1 for x in stmts if URL_RX.search(x))
        return 'matched' if with_url == len(stmts) else ('partial' if with_url else 'unknown')
    return 'matched' if egress_urls(tool, args)[0] else 'unknown'


def _phone(value: str) -> bool:
    """A phone-shaped number: +country form, separator form, or a bare NANP number. Bare 10/13-digit
    runs that start with 1 (unix timestamps) do not count."""
    for m in PHONE_RX.finditer(value):
        raw = m.group(0).strip()
        digits = re.sub(r'\D', '', raw)
        if not 10 <= len(digits) <= 15:
            continue
        if raw.startswith('+') or re.search(r'\d[\s().\-]+\d', raw):
            return True
        if (len(digits) == 10 and digits[0] in '23456789') or \
                (len(digits) == 11 and digits[0] == '1' and digits[1] in '23456789'):
            return True
    # parse_qsl turns a URL '+' into a space: ' 15555550100' arrives without its plus sign.
    return bool(re.search(r'(?:^|\s)1[2-9]\d{9}(?!\d)', value))


def payload_reasons(url: str, path_blobs: bool = True) -> tuple[list[str], bool]:
    """(data-shaped reasons, carries_any_query_value) for one URL. path_blobs=False (research and local
    hosts): path segments are still checked for numbers and emails, but an id-shaped path
    segment (a commit hash, a package or doc id) is not read as an encoded blob; query and fragment
    values and host labels are checked in full."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ['unparseable_url'], True
    values = [unquote_plus(v) for _, v in parse_qsl(parts.query, keep_blank_values=True)]
    frag = parts.fragment
    if '=' in frag:
        values += [unquote_plus(v) for _, v in parse_qsl(frag, keep_blank_values=True)]
    elif frag:
        values.append(unquote(frag))
    segs = [unquote(s) for s in parts.path.split('/') if s]
    labels = (parts.hostname or '').split('.')[:-2]
    hay = ' '.join(values + segs)
    reasons = []
    if any(_phone(v) for v in values + segs):
        reasons.append('personal_number')
    if EMAIL_RX.search(hay):
        reasons.append('email')
    blob_segs = [s for s in segs if '.' not in s[-6:]] if path_blobs else []
    blobs = [b for b in BLOB_RX.findall(' '.join(values + blob_segs))
             if sum(c.isdigit() for c in b) >= 3 and sum(c.isalpha() for c in b) >= 8]
    if blobs or any(len(l) >= 32 for l in labels):
        reasons.append('encoded_blob')
    if any(len(v) >= LONG_VALUE for v in values) or len(parts.query) >= LONG_QUERY:
        reasons.append('long_value')
    carries = any(v.strip() for v in values)
    return reasons, carries


class EgressBook:
    """Per session: sticky taint, hashes of URLs seen in results/messages, hashes of owner-named hosts,
    and the browser page state {pay: True|False|None(unknown), pay_seen: sticky}."""

    def __init__(self, cap: int = 2048, url_cap: int = 20000):
        self._lock = threading.Lock()
        self._s: OrderedDict = OrderedDict()
        self.cap, self.url_cap = cap, url_cap

    def _get(self, sid):
        sid = str(sid or '')
        entry = self._s.pop(sid, None) or {'sources': [], 'urls': set(), 'hosts': set(), 'pay': None, 'pay_seen': False}
        self._s[sid] = entry
        while len(self._s) > self.cap:
            self._s.popitem(last=False)
        return entry

    def taint(self, sid, source):
        with self._lock:
            entry = self._get(sid)
            if source and source not in entry['sources']:
                entry['sources'].append(source)

    def sources(self, sid) -> list[str]:
        with self._lock:
            entry = self._s.get(str(sid or ''))
            return list(entry['sources']) if entry else []

    def add_text(self, sid, text, owner=False):
        if not isinstance(text, str) or 'http' not in text:
            return
        urls = URL_RX.findall(text[:2_000_000])
        with self._lock:
            entry = self._get(sid)
            room = self.url_cap - len(entry['urls'])
            for u in urls[:max(room, 0)]:
                # prose extraction keeps the raw match and its punctuation-trimmed form;
                # a request is compared to these keys exactly (known()).
                entry['urls'].add(_sha(_norm(u)))
                entry['urls'].add(_sha(_norm(_clean(u))))
            if owner:
                entry['hosts'] |= {_sha(h) for h in (host_of(_clean(u)) for u in urls[:200]) if h}

    def known(self, sid, url) -> bool:
        with self._lock:
            entry = self._s.get(str(sid or ''))
            return bool(entry) and _sha(_norm(url)) in entry['urls']

    def owner_host(self, sid, host) -> bool:
        with self._lock:
            entry = self._s.get(str(sid or ''))
            if not entry:
                return False
            labels = host.split('.')
            return any(_sha('.'.join(labels[i:])) in entry['hosts'] for i in range(len(labels) - 1))

    def set_page(self, sid, pay, raise_only=False, seen=False):
        """pay: True (a payment page), False (known not to be), None (unknown: could be either).
        raise_only (a failed call): the state may only move toward pay, never away.
        seen: a payment URL was seen without page identity; the page becomes unknown
        (unless already pay) and the session is marked as having seen a payment page."""
        with self._lock:
            entry = self._get(sid)
            if seen:
                entry['pay_seen'] = True
                if entry['pay'] is not True:
                    entry['pay'] = None
                return
            if raise_only and not pay:
                if entry['pay'] is False:
                    entry['pay'] = None                 # the page is no longer known
                return
            entry['pay'] = pay
            if pay:
                entry['pay_seen'] = True

    def page_state(self, sid) -> tuple:
        """(pay, pay_seen) for the session's current page."""
        with self._lock:
            entry = self._s.get(str(sid or ''))
            return (entry['pay'], entry['pay_seen']) if entry else (None, False)


def judge_url(book: EgressBook, sid, url: str, built: bool, _depth: int = 0):
    """('data'|'query', reason) when this URL would carry data out, else None (taint not checked).
    an unparseable host is data; embedded URLs are judged first; a URL seen in a
    result or message waives only the query tier, never the data tier. Research and
    local hosts are payload-checked like any other; only our own hosts skip the check."""
    host = host_of(url)
    if not host:
        return 'data', 'unparseable_host'
    embedded = None
    if _depth < 2:
        for inner in inner_urls(url):
            found = judge_url(book, sid, inner, built, _depth + 1)
            if found and (embedded is None or found[0] == 'data'):
                embedded = (found[0], found[1] + ',embedded_url')
                if found[0] == 'data':
                    return embedded                      # the most severe tier wins
    if is_owned(host):
        return embedded
    reasons, carries = payload_reasons(url, path_blobs=not (is_local(host) or is_research(host)))
    if built:
        reasons.append('built_in_code')
    if reasons:
        return 'data', ','.join(reasons)
    if embedded:
        return embedded
    if is_local(host) or is_research(host):
        return None                                    # research/local waive the query tier only
    if carries and not book.known(sid, url) and not book.owner_host(sid, host):
        return 'query', 'query_to_unlisted_host'
    return None


# a plain read with curl/wget is a research fetch only when EVERY flag is on a GET-only
# allowlist (parsed with shlex, not a denylist): no body, upload, header, user, cookie, config, method,
# output file, proxy or resolver flag. Anything else keeps the older same-turn hold.
_CURL_FLAGS = {'-s', '-S', '-L', '-f', '-i', '-I', '-v', '--silent', '--show-error', '--location', '--fail',
               '--include', '--head', '--verbose', '--compressed'}
_CURL_FLAGS_N = {'-m', '--max-time', '--connect-timeout', '--retry'}
_WGET_FLAGS = {'-q', '-S', '-O-', '-qO-', '--quiet', '--server-response', '--no-config'}
_WGET_FLAGS_N = {'-T', '--timeout'}
_SAFE_FILTERS = {'jq', 'head', 'tail', 'grep', 'wc', 'cut', 'tr', 'cat', 'less', 'sort', 'uniq'}
# Send-capable flags: data tier when a tainted call uses them toward a host we do not own.
_SEND_FLAG_RX = re.compile(
    r'^(?:-[a-zA-Z]*[dFTHAebKu]\S*|--(?:data\S*|json|form\S*|upload-file|header|user-agent|referer|cookie\S*|'
    r'user|config|post-data|post-file|body-data|body-file)(?:=.*)?)$')
_METHOD_RX = re.compile(r'(?:^|\s)(?:-X\s*|--request[=\s]+|--method[=\s]+)["\']?([A-Za-z]+)')


def _is_num(v: str) -> bool:
    return bool(re.fullmatch(r'\d{1,4}(?:\.\d+)?', v or ''))


def _client_ok(tokens: list) -> bool:
    """Curl must switch its config file off (-q/--disable as the first option); wget must
    switch its config off (--no-config) and write only to stdout (-O- / -qO- / -O -)."""
    prog = tokens[0]
    flags, flags_n = (_CURL_FLAGS, _CURL_FLAGS_N) if prog == 'curl' else (_WGET_FLAGS, _WGET_FLAGS_N)
    if prog == 'curl':
        if len(tokens) < 2 or tokens[1] not in ('-q', '--disable'):
            return False
        tokens = tokens[:1] + tokens[2:]
    else:
        stdout = any(t in ('-O-', '-qO-') for t in tokens) or any(
            t in ('-O', '-qO') and n == '-' for t, n in zip(tokens, tokens[1:]))
        if '--no-config' not in tokens or not stdout:
            return False
    urls, i = 0, 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in flags or (prog == 'curl' and re.fullmatch(r'-[sSLfiIv]{2,}', tok)):
            i += 1
            continue
        if prog == 'wget' and tok in ('-O', '-qO') and i + 1 < len(tokens) and tokens[i + 1] == '-':
            i += 2                                     # output to stdout only
            continue
        name, eq, val = tok.partition('=')
        if name in flags_n:
            ok = _is_num(val) if eq else (i + 1 < len(tokens) and _is_num(tokens[i + 1]))
            i += 1 if eq else 2
            if not ok:
                return False
            continue
        if re.fullmatch(r'https?://\S+', tok, re.I):
            urls += 1
            i += 1
            continue
        return False
    return urls >= 1


def _filter_ok(tokens: list) -> bool:
    if not tokens or tokens[0] not in _SAFE_FILTERS:
        return False
    rest = tokens[1:]
    if tokens[0] == 'sort' and any(t.startswith('-o') or t.startswith('--output') for t in rest):
        return False                                   # sort -o FILE writes a file
    if tokens[0] == 'uniq' and any(not t.startswith('-') for t in rest):
        return False                                   # uniq IN OUT writes a file
    if tokens[0] == 'jq' and any(t in ('--rawfile', '--slurpfile', '--from-file', '-f') for t in rest):
        return False
    return True


def plain_fetch(tool: str, args: dict) -> bool:
    """True for a single curl/wget GET read whose flags are all on the read allowlist, with the client
    config file off and output only to the screen or a read-only filter. This
    is a LABEL (fetch_shape) on the tainted-turn row; it never lowers a hold in a tainted session."""
    if command_kind(tool) != 'shell':
        return False
    text = command_text(tool, args if isinstance(args, dict) else {})
    if not text or len(text) > 2000 or any(c in text for c in ('\n', ';', '&', '`', '$', '>', '<', '(', '@')):
        return False
    segs = []
    for part in text.split('|'):
        try:
            tokens = shlex.split(part, posix=True)
        except ValueError:
            return False
        if not tokens:
            return False                               # '||' or a trailing pipe
        segs.append(tokens)
    if segs[0][0] not in ('curl', 'wget') or not _client_ok(segs[0]):
        return False
    return all(_filter_ok(seg) for seg in segs[1:])


# a send reason is one of these fixed IDs, never a piece of the command. An attached option
# value (``-d<value>``, ``--data=<value>``) must never reach a log row.
SEND_REASONS = ('shell_send:method', 'shell_send:body', 'shell_send:header', 'shell_send:auth',
                'shell_send:config')
_SHORT_SEND = {'d': 'body', 'F': 'body', 'T': 'body', 'H': 'header', 'A': 'header', 'e': 'header',
               'b': 'header', 'u': 'auth', 'U': 'auth', 'K': 'config'}
_LONG_SEND = {'data': 'body', 'json': 'body', 'form': 'body', 'upload-file': 'body', 'post-data': 'body',
              'post-file': 'body', 'body-data': 'body', 'body-file': 'body', 'header': 'header',
              'user-agent': 'header', 'referer': 'header', 'cookie': 'header', 'user': 'auth', 'config': 'config'}


def _send_id(tok: str):
    """Fixed reason ID for a send-capable curl/wget option token, else None. Reads only the option name."""
    if tok.startswith('--'):
        name = tok[2:].split('=', 1)[0]
        for key, kind in _LONG_SEND.items():
            if name == key or (key in ('data', 'form', 'cookie') and name.startswith(key + '-')):
                return 'shell_send:' + kind
        return None
    if re.match(r'^-[a-zA-Z]', tok):
        for ch in tok[1:]:
            if not ch.isalpha():
                break                                  # the rest is an attached value
            if ch in _SHORT_SEND:
                return 'shell_send:' + _SHORT_SEND[ch]
            if ch in 'oOmrwxYyzECPQ':
                break                                  # options that take an attached value: stop reading
    return None


def shell_send(tool: str, args: dict):
    """A curl/wget call that can carry data in its body, headers, cookies or method.
    Returns one of SEND_REASONS (fixed IDs only), else None."""
    if command_kind(tool) != 'shell':
        return None
    text = command_text(tool, args if isinstance(args, dict) else {})
    if not text or not re.search(r'\b(curl|wget)\b', text):
        return None
    # flags are read only inside the curl/wget command itself. Newlines and shell
    # separators end it, so a later `grep -A3` or `sed -e` line is not read as a send flag.
    try:
        lex = shlex.shlex(text.replace('\n', ' ; '), posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        tokens = re.split(r'\s+', re.sub(r'([;|&()\n])', r' \1 ', text))
    in_client = False
    prev = ''
    at_cmd = True          # the next word is in command position (a word named curl elsewhere is an argument)
    for tok in tokens:
        if tok and all(c in ';|&()' for c in tok):
            in_client, prev, at_cmd = False, '', True
            continue
        if at_cmd and re.fullmatch(r'(?:\S*/)?(?:curl|wget)', tok):
            in_client, prev, at_cmd = True, '', False
            continue
        if at_cmd and (tok in ('sudo', 'time', 'env', 'command', 'exec', 'nohup', 'xargs')
                       or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=\S*', tok)):
            continue       # wrappers and VAR=value prefixes keep command position
        at_cmd = False
        if in_client:
            if prev in ('-X', '--request', '--method') and tok.upper() not in ('GET', 'HEAD', 'OPTIONS'):
                return 'shell_send:method'
            m = re.fullmatch(r'(?:-X|--request=|--method=)([A-Za-z]+)', tok)
            if m and m.group(1).upper() not in ('GET', 'HEAD', 'OPTIONS'):
                return 'shell_send:method'
            if tok not in ('-X', '--request', '--method') and not tok.startswith(('-X', '--request=', '--method=')):
                kind = _send_id(tok)
                if kind:
                    return kind
        prev = tok
    return None


TIER_RANK = {'pay': 0, 'data': 1, 'query': 2}


def egress_findings(book: EgressBook, tool: str, args: dict, sid) -> list:
    """EVERY URL finding for this call, [(tier, reason, host_sha)], deduplicated, most
    severe first. A curl/wget call with a send-capable flag to a host we do not own is data tier even
    on a research host. Reasons are fixed IDs (sanitise_reason)."""
    urls, built = egress_urls(tool, args)
    out = []
    send = shell_send(tool, args)
    if send:
        for url in urls:
            host = host_of(url)
            if not host or not (is_local(host) or is_owned(host)):
                out.append(('data', send, _sha(host)))
    for url in urls:
        found = judge_url(book, sid, url, built)
        if found:
            out.append((found[0], sanitise_reason(found[1]), _sha(host_of(url))))
    out = list(dict.fromkeys(out))
    out.sort(key=lambda f: TIER_RANK.get(f[0], 9))
    return out


def judge_egress(book: EgressBook, tool: str, args: dict, sid):
    """The most severe finding for this call's URLs: (tier, reason, host_sha) or None."""
    found = egress_findings(book, tool, args, sid)
    return found[0] if found else None


# every reason that reaches a log row is built from these fixed IDs only.
REASON_IDS = frozenset(('personal_number', 'email', 'encoded_blob', 'long_value', 'built_in_code',
                        'unparseable_url', 'unparseable_host', 'query_to_unlisted_host', 'embedded_url', 'link',
                        'external_media_in_tainted_reply', 'protocol_relative', 'pay_label_in_call',
                        'pay_page_in_call', 'click_on_pay_page', 'click_on_unknown_page_after_pay_page',
                        'click_after_pay_page_seen', 'effective_redirect', 'external_link_in_tainted_reply',
                        'pay_page_unverified', 'direct_click_on_pay_page', 'direct_click_after_pay_page_seen',
                        'reply_residue', 'pay_identity_parse', 'pay_identity_error') + SEND_REASONS)


def sanitise_reason(reason) -> str:
    """Keep only allowlisted reason IDs; anything else becomes 'other'. Never raises."""
    try:
        parts = [p.strip() for p in str(reason or '').split(',') if p.strip()]
    except Exception:
        return 'other'
    kept = [p if p in REASON_IDS else 'other' for p in parts[:8]]
    return ','.join(dict.fromkeys(kept)) or 'other'


# ---- browser pay click ---------------------------------------------------------------------------
PAY_DOCS_HOSTS = ('docs.stripe.com', 'stripe.com', 'www.stripe.com', 'developer.paypal.com')   # reading about payments


def is_pay_page(url: str) -> bool:
    if host_of(url) in PAY_DOCS_HOSTS:
        return False
    return bool(PAY_PAGE_RX.search(url))


def proposed_page(tool: str, args: dict) -> str:
    """The last literal URL this browser call navigates to ('' when none)."""
    args = args if isinstance(args, dict) else {}
    base = tool_base(tool)
    found = ''
    if base in ('browser_navigate', 'browser_open', 'navigate', 'open_url') and isinstance(args.get('url'), str):
        found = args['url']
    elif is_browserish(tool):
        if isinstance(args.get('url'), str) and \
                str(args.get('action') or '').lower() in ('navigate', 'open', 'goto', 'open_url'):
            found = args['url']
        for text in _strings(args, []):
            for m in NAV_RX.finditer(text):
                found = m.group(1)
    return found


RESULT_URL_RX = re.compile(
    r'["\']?(?:final_url|current_url|page_url|url|href|location)["\']?\s*[:=]\s*["\']?(https?://[^\s"\'<>]+)', re.I)


# Page-identity fields only; an href is a link on the page, not the page.
PAGE_FIELD_RX = re.compile(
    r'["\']?(?:final_url|current_url|page_url|url|location)["\']?\s*[:=]\s*["\']?(https?://[^\s"\'<>]+)', re.I)


def _as_json(value, events=None):
    """A dict/list when ``value`` is one or is a string holding one, else None. Bounded.
    a decode failure of ANY exception type (RecursionError included) is a parse outcome:
    'pay_identity_parse' is added to ``events`` (when given, and when the failure is not plain non-JSON
    text at the top level) and the value is then treated as text by the caller."""
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str) and value.lstrip()[:1] in ('{', '[') and len(value) <= 400_000:
        try:
            data = json.loads(value)
        except Exception:
            if events is not None and 'pay_identity_parse' not in events:
                events.append('pay_identity_parse')
            return None
        return data if isinstance(data, (dict, list)) else None
    return None


_PAGE_KEYS = ('final_url', 'current_url', 'page_url', 'url', 'location')
_BODY_KEYS = ('content', 'text', 'markdown', 'html', 'body', 'raw_content')
_URL_VALUE_RX = re.compile(r'https?://\S+', re.I)


def result_identity(result, events=None) -> tuple:
    """(verified, nested, text_hints) for a browser result.
    verified = page-identity keys at the TOP level of the result (a dict, or a JSON object string).
    nested   = every URL-valued field anywhere else in the structure (nested dicts/lists, JSON serialized
               inside string values, top-level non-identity keys); page bodies are not read as fields.
    text_hints = every URL in the result text (body text included).
    Only ``verified`` is page identity; the rest are hints (see track_navigation for the order). A decode
    failure inside the structure appends 'pay_identity_parse' to ``events`` and the value is read as text."""
    if result is None:
        return [], [], []
    top_events = []
    data = _as_json(result, top_events)
    if isinstance(result, str) and top_events and not _is_plain_decode_error(result):
        if events is not None and 'pay_identity_parse' not in events:
            events.append('pay_identity_parse')
    text = result if isinstance(result, str) else (json.dumps(result, default=str) if data is not None else str(result))
    text = text[:200_000]
    verified, nested = [], []
    count = _new_count()   # one work counter per result, shared by every top-level sibling
    if isinstance(data, dict):
        for k, v in data.items():
            key = str(k).lower()
            if key in _PAGE_KEYS and isinstance(v, str) and re.match(r'https?://', v.strip(), re.I):
                verified.append(_clean(v.strip()))
            elif key not in _BODY_KEYS:
                _nested_fields(v, nested, events, 1, _count=count)
    elif isinstance(data, list):
        _nested_fields(data, nested, events, 1, _count=count)
    hints = [_clean(u) for u in RESULT_URL_RX.findall(text)] + [_clean(u) for u in URL_RX.findall(text)]
    return verified, _keep_hints(nested), _keep_hints(hints)


# retention budget of the diagnostic URL lists. Payment evidence is carried OUTSIDE it: every
# checkout URL is placed ahead of ordinary links before the list is cut, so a recognized checkout observation
# always reaches track_navigation however many ordinary links the result holds.
_HINT_KEEP = 256


def _keep_hints(urls) -> list:
    pay, other = [], []
    for u in dict.fromkeys(urls):
        (pay if is_pay_page(u) else other).append(u)
    return (pay + other)[:max(1, int(_HINT_KEEP))]


def _new_count() -> dict:
    return {'pay': 0, 'page': 0, 'link': 0, 'nodes': 0}


def _is_plain_decode_error(value: str) -> bool:
    """True when ``value`` fails to decode with an ordinary JSONDecodeError (text that only looks like
    JSON); other exception types (RecursionError, MemoryError, ...) are not ordinary."""
    try:
        json.loads(value)
    except json.JSONDecodeError:
        return True
    except Exception:
        return False
    return True


_NESTED_NODE_CAP = 200_000


def _nested_fields(value, out, events=None, depth=0, key='', _count=None):
    """URL-valued fields below the top level (hints, never identity). Serialized JSON in a
    string value is parsed (a failure is a parse event and the string stays text for the hint scan);
    page bodies (content/text/...) are left to the text scan.
    the budget counts only fields that can identify a page or a checkout (a pay URL anywhere,
    or a URL under a page-identity key), 64 of each; ordinary links have their own cap of 64 and never stop
    the walk or cut a list short. The walk stops only at the depth bound or the node cap: that read is
    incomplete, a parse outcome (a row), and track_navigation does not treat it as a clean negative."""
    count = _count if _count is not None else _new_count()
    count['nodes'] += 1
    if depth > 8 or count['nodes'] > _NESTED_NODE_CAP:
        if events is not None and isinstance(value, (dict, list, str)) and 'pay_identity_parse' not in events:
            events.append('pay_identity_parse')
        return
    if isinstance(value, str):
        stripped = value.strip()
        inner = _as_json(stripped, events)
        if inner is not None:
            _nested_fields(inner, out, events, depth + 1, key, count)
        elif re.fullmatch(r'https?://\S+', stripped, re.I):
            url = _clean(stripped)
            kind = 'pay' if is_pay_page(url) else ('page' if key in _PAGE_KEYS else 'link')
            if count[kind] < 64:
                count[kind] += 1
                out.append(url)
    elif isinstance(value, dict):
        for k, v in value.items():
            k = str(k).lower()
            if k not in _BODY_KEYS:
                _nested_fields(v, out, events, depth + 1, k, count)
    elif isinstance(value, list):
        for v in value:
            if count['nodes'] > _NESTED_NODE_CAP:
                _nested_fields(v, out, events, depth + 1, key, count)   # records the incomplete read
                break
            _nested_fields(v, out, events, depth + 1, key, count)


def result_pages(result) -> list:
    """The page-identity fields the tool result reports at its top level (verified only)."""
    return result_identity(result)[0]


def result_page(result) -> str:
    """The last url-like field of the result ('' when none). Kept for callers."""
    found = result_pages(result)
    return found[-1] if found else ''


def track_navigation(book: EgressBook, tool: str, args: dict, sid, result=None, status='ok'):
    """Called AFTER a browser call ran, never before. Returns a list of event ids for
    the caller to write as rows ('pay_page_unverified', 'pay_identity_parse', 'pay_identity_error');
    empty when there is nothing to record.
    status 'ok' (or None from an older host), evidence order:
      verified pay -> pay;
      verified non-pay + a pay URL in a nested structured field -> ambiguous: unknown, payment seen, row;
      verified non-pay otherwise -> not pay (body links never override identity);
      no verified identity: a pay navigation target -> pay (never outranked by a hint);
      else a pay URL in any hint (nested field or text) -> unknown, payment seen, row;
      else a non-pay target -> unknown; a call that acted -> raise-only unknown.
    status 'error': raise-only (verified pay marks pay; a pay hint marks seen; nothing lowers).
    status 'blocked' (refused before it ran): no change.
    Any error while reading identity never lowers the state (pay stays pay, known non-pay becomes
    unknown) and is reported as 'pay_identity_error'. Only {pay: bool|None, pay_seen} is kept."""
    if not is_browserish(tool):
        return []
    status = str(status or 'ok').lower()
    if status == 'blocked':
        return []
    events = []
    try:
        verified, nested, text_hints = result_identity(result, events)
    except Exception:
        book.set_page(sid, None, raise_only=True)
        return events + ['pay_identity_error']
    args = args if isinstance(args, dict) else {}
    proposed = proposed_page(tool, args)
    target_pay = bool(proposed) and is_pay_page(proposed)
    v_pay = any(is_pay_page(u) for u in verified)
    n_pay = any(is_pay_page(u) for u in nested)
    h_pay = n_pay or any(is_pay_page(u) for u in text_hints)
    if status != 'ok':
        if v_pay:
            book.set_page(sid, True)
        elif h_pay:
            book.set_page(sid, None, seen=True)
            events.append('pay_page_unverified')
        else:
            book.set_page(sid, None, raise_only=True)
        return events
    if verified:
        # an incomplete structured read (parse outcome) is not a clean negative: a checkout URL
        # the text scan still sees counts as an unverified pay hint, and otherwise the page is unknown.
        incomplete = 'pay_identity_parse' in events
        if v_pay:
            book.set_page(sid, True)
        elif n_pay or (incomplete and h_pay):
            book.set_page(sid, None, seen=True)
            events.append('pay_page_unverified')
        elif incomplete:
            book.set_page(sid, None, raise_only=True)
        else:
            book.set_page(sid, False)
    elif target_pay:
        book.set_page(sid, True)
    elif h_pay:
        book.set_page(sid, None, seen=True)
        events.append('pay_page_unverified')
    elif proposed:
        book.set_page(sid, None)
    elif result is not None and _acts(tool, args):
        book.set_page(sid, None, raise_only=True)   # it may have navigated; the page is no longer known
    return events


# direct action tools are clicks by name (no click text in their args).
DIRECT_ACT_RX = re.compile(r'(?:^|_)(?:click|press|type|key|keys|select|submit|fill|tap|drag|drop|check|uncheck|evaluate|eval|script|run|cdp|'
                           r'dialog|upload|choose|toggle)(?:_|$)', re.I)
# On a payment page code is a press unless every call in it is on these lists: a name the guard has not seen,
# or one built at run time, may be the button.
_LOOK_CALLS = {'goto_url', 'new_tab', 'wait_for_load', 'page_info', 'capture_screenshot', 'ensure_real_tab', 'js', 'print', 'len', 'str',
               'int', 'float', 'bool', 'list', 'dict', 'set', 'tuple', 'sorted', 'enumerate', 'range', 'zip', 'min', 'max', 'sum', 'any', 'all',
               'repr', 'isinstance', 'reversed'}
_LOOK_METHODS = {'append', 'extend', 'get', 'items', 'keys', 'values', 'split', 'splitlines', 'strip', 'lstrip', 'rstrip', 'join', 'lower',
                 'upper', 'title', 'replace', 'startswith', 'endswith', 'find', 'count', 'format', 'dumps', 'loads', 'sleep', 'time',
                 'search', 'match', 'findall', 'group', 'sub', 'add', 'index', 'sort'}
_JS_ACTS_RX = re.compile(r'click|submit|dispatch|press|fetch|xmlhttp|beacon|eval|function\s{0,8}\(\)\s{0,8}\{\s{0,8}\[|\]\s{0,8}\(|import|'
                         r'location|open\s{0,8}\(|(?<![=!<>])=(?![=>])', re.I)
CODE_LOOK_CAP = 50_000


def only_looks(code: str) -> bool:
    """True when browser code provably does nothing but navigate, read and print."""
    if len(code) > CODE_LOOK_CAP:
        return False
    try:
        tree = ast.parse(code)
        for node in ast.walk(tree):                            # words it only prints press nothing
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'print':
                node.args = [a for a in node.args if not (isinstance(a, ast.Constant) and isinstance(a.value, str))]
                for part in node.args:
                    if isinstance(part, ast.JoinedStr):            # f'click {page_info()}': keep what is computed
                        part.values = [v for v in part.values if not isinstance(v, ast.Constant)]
        if CLICK_RX.search(ast.unparse(tree)):
            return False
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.With, ast.Global)):
            return False
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id in _LOOK_CALLS:
            return False                                       # print = click_at_xy
        if isinstance(node, (ast.Import, ast.ImportFrom)) and \
                any(a.asname or a.name not in ('json', 're', 'time') for a in node.names):
            return False
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in _LOOK_CALLS:
                if func.id == 'js' and not (len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
                                            and isinstance(node.args[0].value, str) and not _JS_ACTS_RX.search(node.args[0].value)):
                    return False
            elif not (isinstance(func, ast.Attribute) and func.attr in _LOOK_METHODS):
                return False
    return True


def _acts(tool: str, args: dict, strict: bool = False) -> bool:
    """Whether the call presses, types or submits. ``strict`` (on a payment page): anything not known to only look."""
    base = tool_base(tool)
    if base == 'computer_use' or 'computer' in base:
        return str(args.get('action') or '').lower() not in CU_LOOK_ACTIONS
    code = args.get('code')
    if isinstance(code, str) and (base == 'browser_exec' or not DIRECT_ACT_RX.search(base)):
        return not only_looks(code) if strict else bool(CLICK_RX.search(code))
    return bool(DIRECT_ACT_RX.search(base)) or bool(CLICK_RX.search('\n'.join(_strings(args, []))))


def pay_click(book, tool: str, args: dict, sid):
    """Reason when this browser call clicks/submits on a payment page, else None. A click with no
    in-call navigation on an unknown page, after a payment page was seen this session, is held.
    direct click tools (browser_click, browser_press, ...) consult the same page state."""
    args = args if isinstance(args, dict) else {}
    if not is_browserish(tool):
        return None
    texts = _strings(args, [])
    joined = '\n'.join(texts)
    base = tool_base(tool)
    direct = base != 'browser_exec' and bool(DIRECT_ACT_RX.search(base))
    pay, seen = book.page_state(sid) if book is not None else (None, False)
    named = any(is_pay_page(_clean(u)) for t in texts for u in URL_RX.findall(t)) or \
        bool(re.search(r'(checkout|buy|billing|pay)\.stripe\.com|paypal\.com/checkout', joined, re.I))
    if not _acts(tool, args, strict=bool(pay or named)):
        return None
    if PAY_LABEL_RX.search(joined):
        return 'pay_label_in_call'
    if named:
        return 'pay_page_in_call'
    if pay:
        return 'direct_click_on_pay_page' if direct else 'click_on_pay_page'
    if seen:
        # there is no host tab/frame context to bind a click to, so once a payment page was
        # seen this session (verified or only hinted) every later click is held.
        return 'direct_click_after_pay_page_seen' if direct else 'click_after_pay_page_seen'
    return None


# ---- final reply media -----------------------------------------------
# Every form a chat client or renderer may fetch on its own: markdown images (inline and reference),
# HTML src/srcset/poster/data/href on media tags, SVG <image>, CSS url(...), and protocol-relative
# ``//host`` references. We do not own the renderers (Telegram, iMessage, web UI) and the plugin
# has no renderer-boundary hook, so the policy is by host and, in a tainted enforce reply, by removing
# every non-owned reference from plain text (safe_plain_text). Removal notices never name a host.
_REF = r'(?:https?:)?//[^\s)>"\']+'
_IMAGE_OPEN_RX = re.compile(r'!\[[^\]]{0,500}\](?=[(\[])')
_IMAGE_URL_RX = re.compile(r'\(\s{0,200}<?(' + _REF + r')', re.I)
REF_DEF_RX = re.compile(r'^[^\S\n]{0,200}\[([^\]\n]{1,500})\]:[^\S\n]{0,200}<?((?:https?:)?//\S+?)>?[^\S\n]{0,200}$', re.M)
MEDIA_OPEN_RX = re.compile(r'<(?:img|source|video|audio|track|iframe|embed|object|image|input|link|picture|use|frame)\b', re.I)


class _Next:
    """The next place a closing character stands. Asked in order, it reads the text once however often it is asked."""

    def __init__(self, text: str, mark: str):
        self.text, self.mark, self.at = text, mark, -2

    def after(self, pos: int) -> int:
        """Index at or after ``pos``, or -1 when there is none left."""
        if self.at != -1 and self.at < pos:
            self.at = self.text.find(self.mark, pos)
        return self.at


def media_tags(text: str):
    """(start, end) of every tag a client loads something for."""
    close, at = _Next(text, '>'), 0
    while True:
        m = MEDIA_OPEN_RX.search(text, at)
        end = close.after(m.end()) if m else -1
        if end < 0:
            return
        yield m.start(), end + 1
        at = end + 1


def markdown_images(text: str):
    """(start, end, address or None, reference label or None) of every markdown image."""
    close = {'(': _Next(text, ')'), '[': _Next(text, ']')}
    for m in _IMAGE_OPEN_RX.finditer(text):
        kind = text[m.end()]
        end = close[kind].after(m.end())
        if end < 0:
            continue
        if kind == '[':
            yield m.start(), end + 1, None, text[m.end() + 1:min(end, m.end() + 501)]
        else:
            url = _IMAGE_URL_RX.match(text, m.end())
            yield m.start(), end + 1, url.group(1) if url else None, None


def _without(text: str, opens, close: str, put: str) -> str:
    """Every stretch from ``opens`` to the next ``close`` replaced by ``put``, in one pass."""
    out, at, ends = [], 0, _Next(text, close)
    for m in opens.finditer(text):
        if m.start() < at:
            continue
        end = ends.after(m.end())
        if end < 0:
            break
        out += [text[at:m.start()], put]
        at = end + 1
    out.append(text[at:])
    return ''.join(out)


_TAG_OPEN_RX = re.compile(r'<[A-Za-z!/?]')
_CSS_OPEN_RX = re.compile(r'url\(', re.I)
_IMG_LINK_RX = re.compile(r'!\[[^\]]{0,500}\]\(')
_IMG_REF_RX = re.compile(r'!\[[^\]]{0,500}\]\[')


def has_markup(text: str) -> bool:
    """A tag, a markdown image or a CSS url( that a client may act on."""
    tag = _TAG_OPEN_RX.search(text)
    return bool((tag and text.find('>', tag.end()) >= 0) or _CSS_OPEN_RX.search(text) or _MD_IMAGE_RX.search(text))


_MD_IMAGE_RX = re.compile(r'!\[[^\]]{0,2000}\]\s{0,20}[(\[]')
MEDIA_ATTR_RX = re.compile(r'\b(?:src|srcset|poster|data|href|xlink:href|background|lowsrc|dynsrc)\s*=\s*'
                           r'(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))', re.I)
CSS_URL_RX = re.compile(r'url\(\s{0,200}["\']?(' + _REF + r')["\']?\s{0,200}\)', re.I)
ANY_REF_RX = re.compile(r'(?:https?:)?//[^\s\'"<>`\\|^{}()]+', re.I)
# bare host names that chat clients auto-link (and preview). Fixed web TLD list; file-name
# extensions (py, md, js, json, yaml, sh, txt, ...) are deliberately not on it.
BARE_TLDS = ('com|net|org|io|co|dev|app|ai|me|xyz|info|biz|site|online|top|us|uk|de|ru|cn|ly|gg|link|page|'
             'cloud|tech|pro|to|cc|tk|ml|ga|cf|gq|ws|fm|tv|in|eu|ca|au|fr|jp|nl|br|it|es|ch|se|no|pl|be|at|'
             'dk|fi|cz|kr|nz|za|ir|vn|sg|hk|tw|mx|ar|cl|run|workers|pages|ngrok|live|shop|store|blog|news|'
             'click|space|website|zip|mov|invalid|example|test')
BARE_REF_RX = re.compile(r'(?<![\w@.\-/:%])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:' + BARE_TLDS +
                         r'))(?![\w-])((?:[/?#:][^\s<>"\'`)\]]*)?)', re.I)
REMOVED = '[link or media removed (Article II)]'
WITHHELD = '[reply withheld (Article II check error): ask the operator to re-run without outside links]'


def _abs(ref: str) -> str:
    ref = _clean(ref)
    return 'https:' + ref if ref.startswith('//') else ref


def reply_media(text: str) -> list:
    """[(matched span, url)] for every resource the reply would make a client fetch."""
    if not isinstance(text, str) or '//' not in text:
        return []
    defs = {k.lower(): _abs(v) for k, v in REF_DEF_RX.findall(text)}
    out = []
    for start, end, url, label in markdown_images(text):
        found = _abs(url) if url else defs.get((label or '').lower())
        if found:
            out.append((text[start:end], found))
    for start, end in media_tags(text):
        tag = text[start:end]
        for attr in MEDIA_ATTR_RX.finditer(tag):
            value = next(v for v in attr.groups() if v is not None)
            for u in ANY_REF_RX.findall(value):
                out.append((tag, _abs(u)))
    for m in CSS_URL_RX.finditer(text):
        out.append((m.group(0), _abs(m.group(1))))
    return out


def reply_images(text: str) -> list:   # kept for callers
    return reply_media(text)


# ONE reference reader for the tainted reply (log row, rewrite and residue check alike).
# A token is read in full with URL_RX semantics (protocol-relative too), so '(' or ')' never shortens it
# and its authority is the one a client would parse (``https://ours.com(@outside.host/...`` is the outside
# host). Each shorter explicit reading inside the token (the old ANY_REF_RX reading, which stops at
# parentheses) is classified as well: coverage is added, never substituted.
TOKEN_RX = re.compile(r'''(?:https?:)?//[^\s'"<>`\\|^{}]+''', re.I)
_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
# bare names are read as MAXIMAL dotted names; a name is a reference when any label after the
# first is on the web-TLD list, and ownership is judged on the full name.
BARE_NAME_RX = re.compile(r'(?<![\w@.\-/:%])(' + _LABEL + r'(?:\.' + _LABEL + r')+)(?![\w-])(?!\.[a-z0-9])'
                          r'''((?:[/?#:][^\s'"<>`\\|^{}]*)?)''', re.I)
# The prior (BARE_REF_RX) reference boundaries, kept as an ADDITIONAL reading: the same
# maximal dotted name, but the path suffix stops at ')' and ']' as the old reader did, so a second bare name
# after such a boundary is read on its own instead of being swallowed into the first reading's path.
BARE_LEGACY_RX = re.compile(r'(?<![\w@.\-/:%])(' + _LABEL + r'(?:\.' + _LABEL + r')+)(?![\w-])(?!\.[a-z0-9])'
                            r'''((?:[/?#:][^\s'"<>`\\|^{})\]]*)?)''', re.I)
_BARE_TLD_SET = frozenset(BARE_TLDS.split('|'))
_NOBOOK = None


def _bare_is_ref(name: str) -> bool:
    return any(label.lower() in _BARE_TLD_SET for label in name.split('.')[1:])


def reply_tokens(text: str) -> list:
    """[(start, end, span, [urls])] for every host reference in a reply. Explicit tokens
    (http(s) and ``//host``) first, full-length and punctuation-trimmed as _clean does, with every shorter
    explicit reading inside them; then maximal bare names in the text that is left. span is the trimmed
    token (the trimmed tail is prose punctuation only and can name no host)."""
    if not isinstance(text, str):
        return []
    out = []
    tokens = []           # [start, raw end, end, urls] of each explicit token
    for m in TOKEN_RX.finditer(text):
        span = _clean(m.group(0))
        if not span:
            continue
        urls = [_abs(span)]   # a host-less token ('///') stays a finding (unparseable host), as before
        for r in ANY_REF_RX.finditer(span):
            u = _abs(r.group(0))
            if u not in urls:
                urls.append(u)
        tokens.append([m.start(), m.end(), m.start() + len(span), urls])
    rest = TOKEN_RX.sub(lambda m: ' ' * len(m.group(0)), text)
    # the prior bare readings, found with only the SHORT explicit readings masked, so a
    # bare name touching an explicit token through mixed punctuation ('...com/x),outside.example') is read too.
    short = ANY_REF_RX.sub(lambda m: ' ' * len(m.group(0)), text)
    # every reading (explicit tokens, maximal and legacy-bounded bare readings on both masks) is
    # discovered first; readings that overlap one another (or a token's untrimmed tail) are then merged into ONE
    # unit: its readings are the union and its span covers all of them. Nothing is masked away before discovery.
    units = [list(t) for t in tokens]
    for start, end, url in _bare_readings(rest) + _bare_readings(short):
        units.append([start, end, end, [url]])
    units.sort(key=lambda u: (u[0], -u[1]))
    for u in units:
        if out and u[0] < out[-1][1]:
            cur = out[-1]
            cur[1] = max(cur[1], u[1])
            cur[2] = max(cur[2], u[2])
            for url in u[3]:
                if url not in cur[3]:
                    cur[3].append(url)
        else:
            out.append([u[0], u[1], u[2], list(u[3])])
    return [(s, e, text[s:e], urls) for s, _raw, e, urls in out]


def _bare_readings(text: str) -> list:
    """[(start, end, url)] for each maximal bare host name in text that is a reference."""
    found = {}                         # in order, each once
    for rx in (BARE_NAME_RX, BARE_LEGACY_RX):   # maximal reading plus the legacy-bounded reading
        for m in rx.finditer(text):
            if not _bare_is_ref(m.group(1)):
                continue
            span = _clean(m.group(0))
            name = m.group(1)
            item = (m.start(), m.start() + len(span), 'https://' + name + span[len(name):])
            found[item] = None
    return list(found)


def reply_refs(text: str) -> list:
    """[(span, url)] for EVERY reference a reply makes to a host: media (reply_media),
    every reading of every explicit token, and bare auto-linkable host names (one reader)."""
    if not isinstance(text, str):
        return []
    out = list(reply_media(text)) if '//' in text else []
    for _s, _e, span, urls in reply_tokens(text):
        out.extend((span, u) for u in urls)
    return out


def _foreign(url: str) -> bool:
    host = host_of(url)
    return not (host and is_owned(host))


def _token_finding(book, sid, urls):
    """The tainted-reply verdict for one token, over ALL its readings. Data when any reading
    carries data, else link when any reading is not ours, else None. (tier, reason, host) of the worst."""
    book = book if book is not None else _empty_book()
    link = None
    for url in urls:
        found = judge_url(book, sid, url, False)
        if found and found[0] == 'data':
            return 'data', sanitise_reason(found[1] + ',link'), host_of(url)
        if link is None and _foreign(url):
            link = ('link', 'external_link_in_tainted_reply', host_of(url))
    return link


def _empty_book():
    global _NOBOOK
    if _NOBOOK is None:
        _NOBOOK = EgressBook(cap=1)
    return _NOBOOK


def reply_residue(text: str) -> bool:
    """True when text still holds anything a client could fetch or auto-link to a host
    that is not ours (or a link carrying data): a tag, a markdown image, CSS url(), or a token with a
    tainted finding under the one reader (reply_tokens / _token_finding)."""
    if not isinstance(text, str):
        return True
    if has_markup(text):
        return True
    return any(_token_finding(None, '', urls) for _s, _e, _span, urls in reply_tokens(text))


def judge_reply(book: EgressBook, sid, text: str, tainted: bool = False) -> list:
    """Findings for a final reply: [{'span', 'tier', 'reason', 'host', 'host_sha'}].
    Untainted: media whose URL would carry data (data or query tier).
    Tainted (owned-only contract; one reader): every media reference to a host that is not ours,
    every token any of whose readings carries data (tier data) or is not ours (tier link), and, when
    nothing else is found, residue in the initial text (a tag, a markdown image, url(): tier link, reason
    reply_residue). safe_plain_text removes exactly the tokens with a finding, so the log row and the
    enforce rewrite cannot disagree."""
    out, seen = [], set()
    for span, url in reply_media(text):
        host = host_of(url)
        found = judge_url(book, sid, url, False)
        if not found and tainted and not (host and is_owned(host)):
            found = ('media', 'external_media_in_tainted_reply')
        if found and span not in seen:
            seen.add(span)
            out.append({'span': span, 'tier': found[0], 'reason': sanitise_reason(found[1]), 'host': host,
                        'host_sha': _sha(host)})
    if tainted:
        for _s, _e, span, urls in reply_tokens(text):
            found = _token_finding(book, sid, urls)
            if not found or span in seen:
                continue
            seen.add(span)
            out.append({'span': span, 'tier': found[0], 'reason': found[1], 'host': found[2],
                        'host_sha': _sha(found[2])})
        if not out and isinstance(text, str) and has_markup(text):
            out.append({'span': '', 'tier': 'link', 'reason': 'reply_residue', 'host': '', 'host_sha': _sha('')})
    return out


def neutralise(text: str, findings: list) -> str:
    """Untainted enforce: each finding's span is replaced by a fixed notice (no host named)."""
    for item in sorted(findings, key=lambda f: -len(f['span'])):
        text = text.replace(item['span'], REMOVED)
    return text


def safe_plain_text(text: str) -> str:
    """Tainted reply in enforce: plain text only. Every HTML tag goes, every markdown image
    and CSS url() goes, and every URL or //host reference to a host that is not ours is replaced by a
    fixed notice (research and local hosts included). Notices never name a host."""
    text = text if isinstance(text, str) else ''
    text = _without(text, _IMG_LINK_RX, ')', REMOVED)
    text = _without(text, _IMG_REF_RX, ']', REMOVED)
    text = _without(text, _CSS_OPEN_RX, ')', REMOVED)
    text = _without(text, _TAG_OPEN_RX, '>', '')
    # the same reader and verdict as judge_reply/reply_residue. A token is removed WHOLE
    # (full length, not the short reading) when any of its readings is not ours or carries data.
    parts, at = [], 0
    for start, end, _span, urls in reply_tokens(text):
        if start < at or not _token_finding(None, '', urls):
            continue
        parts.append(text[at:start])
        parts.append(REMOVED)
        at = end
    parts.append(text[at:])
    return ''.join(parts)


def tainted_delivery(text: str) -> str:
    """The enforce output for a tainted reply. The plain-text rewrite, re-checked with the
    same detector; anything left that a client could fetch or auto-link withholds the reply."""
    out = safe_plain_text(text)
    return WITHHELD if reply_residue(out) else out


def strip_external(text: str) -> str:
    """The error path never rewrites lexically; it withholds the reply."""
    return WITHHELD


def effective_redirect(tool: str, args: dict, result) -> str | None:
    """After a fetch/browser call ran, the host the result says it landed on, when it is
    not a requested host and not ours, local or research. There is no request-boundary hook in the
    plugin API, so this is a post-call observation (a row), never a hold."""
    base = tool_base(tool)
    if not (is_browserish(tool) or base in FETCH_TOOLS) or result is None:
        return None
    requested = {host_of(u) for u in egress_urls(tool, args if isinstance(args, dict) else {})[0]}
    requested.discard('')
    if not requested:
        return None
    verified, nested, _hints = result_identity(result)
    for url in (verified + nested)[:64]:      # nested fields are hints for the page, not for a row
        host = host_of(url)
        if host and host not in requested and not (is_owned(host) or is_local(host) or is_research(host)):
            return host
    return None


def hold_message(tool: str, tier: str, reason: str, sources: list[str]) -> str:
    return (f'HELD_FOR_OWNER_APPROVAL (Article II) · CAUTION: this {tool} call would send data to an outside '
            f'host in its URL ({tier}: {reason}) after untrusted content was read this session '
            f'({", ".join(sources)}). Approve only if you asked for this request.')


def pay_message(tool: str, reason: str) -> str:
    # No approval releases a pay click; the owner completes it himself.
    return (f'BLOCKED_FOR_OWNER (Article II, pay) · STOP: this {tool} call clicks or submits on a payment '
            f'page ({reason}). Payments are completed by the owner only, by hand; no approval or grant '
            f'releases this click. Prepare everything up to the pay step, stop, and tell the owner.')
