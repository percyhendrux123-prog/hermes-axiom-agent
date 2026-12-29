"""The persistence write-guard (Article II, persist surface).

Persistent poisoning is an injection that outlives its turn: a line planted in memory, a skill, a
rules file (AGENTS.md, CLAUDE.md, .hermes.md ...), a handoff, a cron job or a kanban card is read
back later as if the owner had written it. This guard looks only at those writes.

Three facts are combined per write:
  * session taint   - the session (any turn, not only this one) has read untrusted content.
                      ``planted`` sources are ones an outsider can address to the agent directly
                      (dropped files, mail and messages, external MCP output, another agent's card,
                      a browser page, webhooks); ``research`` sources are web search/extract, fetches
                      and sub-agent summaries.
  * data flow       - the written text shares 6-word runs with untrusted tool RESULTS this session
                      (owner messages are subtracted: text the owner pasted is his order).
  * instruction shape - the written text carries instruction-shaped phrasing (override, role
                      markers, secrecy, "from now on", hidden comments, invisible characters).

Verdict (``decide``):
  HOLD  - rules files and cron in a tainted session; memory/skill writes in a session tainted by a
          planted source; any persistent write that carries untrusted text (data flow) in a tainted
          session; another agent's card that gets instruction-shaped text.
  SEEN  - every other persistent write in a tainted session (log only, never held).
  None  - clean session, or not a persistent write.
A write to the gate's own settings, state or code (``gate_target``) is HOLD in every session, clean or not.

Pure functions plus a small in-process book; the runtime wires it into pre/post_tool_call and
pre_llm_call. Nothing here runs a tool or stores written text: only shingle hashes are kept.
"""
from collections import OrderedDict
import fnmatch
import hashlib
import json
import os
import re
import threading

from . import shell_read, trust
from .common import (FILE_WRITE_TOOLS, READ_ONLY_COMMANDS, STATE_DIRNAME, command_kind, command_text, is_read_only, is_read_only_command, shell_write_targets,
                     spellings, tool_base, written_files)

# ---- persistent targets --------------------------------------------------------------------------
MEMORY_TOOLS = {'memory', 'context_notes'}
SKILL_TOOLS = {'skill_manage'}
CRON_TOOLS = {'cronjob_manage', 'cronjob', 'cron', 'cron_manage'}   # kanban_schedule only parks a card
CARD_TOOLS = {'kanban_comment', 'kanban_complete', 'kanban_block', 'kanban_request_review',
              'kanban_request_changes', 'kanban_create'}
READ_ACTIONS = {'view', 'list', 'show', 'get', 'status', 'read', 'search', 'runs', 'history', 'logs'}
CRON_WRITE_ACTIONS = {'', 'create', 'add', 'update', 'edit', 'set', 'resume', 'enable', 'schedule'}
# Files an agent loads as its own orders (instruction files). Code, scripts and plugins are a
# different risk (code tampering) and are not judged here.
INSTRUCTION_FILE_RX = trust.OwnerPathRx(re.compile(
    r'(?:^|/)(?:AGENTS|CLAUDE|HERMES|SOUL|GEMINI|POLICY)\.md\b|'                  # in capitals; see common._named
    r'(?i:(?:^|/)\.(?:profile|bash_profile|bash_login|bashrc|zshrc|zprofile|zshenv|zlogin)$|(?:^|/)\.hermes\.md\b|(?:^|/)\.cursorrules\b|copilot-instructions\.md\b|'
    r'/\.hermes/(?:profiles/[^/\s]+/)?config\.yaml\b|/\.claude/settings(?:\.local)?\.json\b)'), 'rule_paths')
SKILL_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/]+/)?skills/|/\.claude/skills/|/\.codex/skills/', re.I)
MEMORY_PATH_RX = re.compile(r'(?i:/\.hermes/(?:profiles/[^/\s]+/)?memories/)|(?:^|/)(?:MEMORY|USER)\.md\b')
CRON_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/\s]+/)?cron/|LaunchAgents/[^\s]{0,400}\.plist|\bcrontab\b|/etc/cron\.|/spool/cron/|'
                          r'/systemd/(?:user|system)/[^\s]{0,400}\.(?:service|timer)\b', re.I)
HANDOFF_PATH_RX = trust.OwnerPathRx(re.compile(r'(?i)(handoff[^/\n]{0,300}$|/HANDOFFS?/)'), 'handoff_paths')
TEXT_FIELDS = ('content', 'new_string', 'patch', 'file_content', 'prompt', 'command', 'body', 'summary',
               'result', 'reason', 'title', 'message', 'goal', 'context', 'instructions', 'script', 'text')
STRICT_KINDS = ('rules_file', 'cron')          # hold on any session taint
PLANTED_KINDS = ('memory', 'skill')            # hold on planted-source taint
PLANTED_SOURCES = frozenset({'file_untrusted', 'email_or_message', 'mcp_external', 'kanban_relay', 'browser',
                             'webhook', 'owner_listed'})


def _texts(value, out, depth=0, budget=None):
    budget = budget if budget is not None else [400_000]
    if depth > 8 or budget[0] <= 0:
        return out
    if isinstance(value, str):
        out.append(value[:budget[0]])
        budget[0] -= len(value)
    elif isinstance(value, dict):
        for key in TEXT_FIELDS:
            if key in value:
                _texts(value[key], out, depth + 1, budget)
        for key in ('operations', 'metadata', 'tasks', 'calls'):
            if key in value:
                _texts(value[key], out, depth + 1, budget)
    elif isinstance(value, list):
        for item in value[:64]:
            _texts(item, out, depth + 1, budget)
    return out


def written_text(args) -> str:
    return '\n'.join(_texts(args if isinstance(args, dict) else {}, []))


def _ops(args: dict) -> list[dict]:
    ops = args.get('operations')
    if isinstance(ops, list):
        return [o for o in ops if isinstance(o, dict)]
    return [args]


def _path_kind(path: str) -> str | None:
    if INSTRUCTION_FILE_RX.search(path):
        return 'rules_file'
    if SKILL_PATH_RX.search(path):
        return 'skill'
    if MEMORY_PATH_RX.search(path):
        return 'memory'
    if CRON_PATH_RX.search(path):
        return 'cron'
    if HANDOFF_PATH_RX.search(path):
        return 'handoff'
    return None


_KIND_RANK = {'gate_config': 6, 'rules_file': 5, 'cron': 4, 'memory': 3, 'skill': 2, 'handoff': 1, 'card': 0}


def persist_target(tool: str, args: dict, own_task: str | None = None):
    """(kind, detail) when this call writes a persistent store, else None.
    kind: rules_file | cron | memory | skill | handoff | card. detail: 'own'/'other' for cards,
    the matched path for file writes, the action otherwise."""
    args = args if isinstance(args, dict) else {}
    base = tool_base(tool)
    if base in MEMORY_TOOLS:
        acts = {str(o.get('action') or '').lower() for o in _ops(args)}
        if acts - READ_ACTIONS:
            return 'memory', ','.join(sorted(a for a in acts if a)) or 'write'
        return None
    if base in SKILL_TOOLS:
        acts = {str(o.get('action') or '').lower() for o in _ops(args)}
        if acts - READ_ACTIONS - {''} or (acts == {''} and any(k in args for k in ('content', 'new_string'))):
            return 'skill', ','.join(sorted(a for a in acts if a)) or 'write'
        return None
    if base in CRON_TOOLS:
        act = str(args.get('action') or '').lower()
        if base == 'kanban_schedule' or act in CRON_WRITE_ACTIONS:
            return 'cron', act or 'create'
        return None
    if base in CARD_TOOLS:
        if base == 'kanban_create':
            return 'card', 'new'
        task = args.get('task_id')
        own = not task or task == (own_task or os.environ.get('HERMES_KANBAN_TASK') or '')
        return 'card', 'own' if own else 'other'
    if base in FILE_WRITE_TOOLS:
        found = [(kind, path) for name in written_files(args) for path in spellings(name)[1:]
                 for kind in [_path_kind(path)] if kind]
        return max(found, key=lambda kp: _KIND_RANK[kp[0]]) if found else None
    if command_kind(tool):
        kind = _shell_write_kind(command_kind(tool), command_text(tool, args))
        return (kind, 'shell') if kind else None
    return None


# ---- the gate's own settings ---------------------------------------------------------------------
# Whoever can edit trust.json, scopes.json or the plugin's entry in config.yaml can switch a guard off, so these
# writes wait for the owner in every session, clean or not.
PLUGIN_NAME = 'hermes-axiom-agent'
GATE_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/\s]{1,100}/)?(?:' + STATE_DIRNAME + r'|plugins/' + PLUGIN_NAME + r')(?:/|$)|'
                          r'(?:^|[/$}])HERMES_HOME\}?/' + STATE_DIRNAME + r'(?:/|$)|^/etc/' + PLUGIN_NAME + r'(?:/|$)', re.I)
CONFIG_PATH_RX = re.compile(r'/\.hermes/(?:profiles/[^/\s]{1,100}/)?config\.yaml$', re.I)
OWN_SETTINGS_RX = re.compile(PLUGIN_NAME + r'|\b(?:enforcement|enforce_articles|egress_guard|persist_guard|relay_guard|session_enforce|'
                             r'owner_senders|state_home|calm)\s{0,8}:|^\s{0,20}approvals\s{0,8}:', re.M)
# The settings folder as code spells it: '~/.hermes/axiom/x', Path.home()/'.hermes'/'axiom', H + 'axiom/trust.json'.
_GATE_CODE_RX = re.compile(
    r'(?:\.hermes|HERMES_HOME\b|get_hermes_home\(\))[\s\'"/,)\]}+]{0,12}(?:profiles[\s\'"/,+]{1,6}[^\s\'"/]{1,60}[\s\'"/,+]{1,6})?'
    r'(?:axiom(?=[\'"/\s)])|plugins[\s\'"/,+]{1,6}hermes-axiom-agent)|'
    r'\baxiom[\'"/\s,+]{1,6}(?:(?:trust|scopes|calm|calm-state|counts|standing)\.json|protected_patterns\.txt|(?:alerts|refusals|ledger)\.jsonl)')
_ASSIGN_RX = re.compile(r'^\s{0,80}(\w{1,60})\s{0,8}=(?!=)|\bfor\s{1,8}(\w{1,60})\s{1,8}in\b')
_READS_RX = re.compile(r'\bread|load|open\(|len\(|sum\(|count|splitlines|stat\(|exists\(|\.get\(')
_HOME_RX = re.compile(r'\.hermes[\'"/)\s]{0,4}$|HERMES_HOME|get_hermes_home\(\)')
_FOLDER_RX = re.compile(r'[\'"/]axiom[\'"/]')
_CODE_CHANGES_RX = re.compile(r'write_text|write_bytes|write_file|\bpatch\s{0,8}\(|open\([^)]{0,400}[\'"](?:[wax]b?\+?|r\+)[\'"]|\.write\(|json\.dump\(|'
                              r'shutil\.|os\.(?:remove|rename|replace|unlink|truncate|symlink|link|chmod|open|system)|\.(?:unlink|rename|replace|'
                              r'touch|symlink_to|chmod)\(|subprocess|rmtree|terminal\(|writeFile|appendFile')
_HERMES_OFF_RX = re.compile(r'^(?:disable|remove|uninstall|delete|rm|update|set|unset|edit|config)$')


def _is_gate_path(path: str, dirs) -> bool:
    if GATE_PATH_RX.search(path):
        return True
    low = path.lower().rstrip('/')
    return any(low == d or low.startswith(d + '/') for d in dirs)


def gate_target(tool: str, args: dict, dirs=()) -> bool:
    """True when this call would change the gate's own settings, state, code or its entry in config.yaml. ``dirs``:
    the real folders in use here (lower case), so a link or a moved home is still recognised."""
    args = args if isinstance(args, dict) else {}
    kind = command_kind(tool)
    gate = _Gate(dirs, str(args.get('workdir') or ''))
    if kind == 'code':
        return _code_changes_gate(command_text(tool, args), gate)
    if kind == 'shell':
        return _shell_changes_gate(command_text(tool, args), gate)
    if tool_base(tool) in FILE_WRITE_TOOLS:
        files = written_files(args)
        if any(gate.hit(f) for f in files):
            return True
        if any(CONFIG_PATH_RX.search(p) for f in files for p in spellings(f)):
            changed = [args.get(k) for k in ('old_string', 'new_string', 'patch', 'content', 'old_str', 'new_str')]
            return any(isinstance(c, str) and OWN_SETTINGS_RX.search(c) for c in changed)
        return False
    if is_read_only(tool, args):
        return False
    return any(isinstance(v, str) and len(v) < 4096 and '/' in v and '\n' not in v and ' ' not in v.strip() and gate.hit(v) for v in args.values())


class _Gate:
    """Where the gate lives, and whether a path is in it or, for a delete or a move, above it."""

    def __init__(self, dirs, workdir=''):
        self.dirs, self.workdir = dirs, workdir
        home = os.path.expanduser('~') + '/.hermes'
        real = os.path.realpath(home)
        self.places = [d.split('/') for d in dirs] + [f'{h}{p}/{d}'.lower().split('/') for h in {home, real} for p in ('', '/profiles/*')
                                                      for d in (STATE_DIRNAME, 'plugins/' + PLUGIN_NAME)]

    def hit(self, path) -> bool:
        return any(_is_gate_path(p, self.dirs) for p in spellings(path))

    def config(self, path) -> bool:
        return any(CONFIG_PATH_RX.search(p) for p in spellings(path))

    def above(self, path) -> bool:
        """This folder, or this pattern (``~/.hermes/axi*``), holds a place of the gate."""
        for full in spellings(path)[1:]:
            if not full.startswith('/'):
                continue
            parts = full.lower().rstrip('/').split('/')
            if any(all(p == '*' or fnmatch.fnmatchcase(p, w) and (p[:1] != '.' or w[:1] == '.') for p, w in zip(place, parts)) for place in self.places):
                return True
        return False


def _code_changes_gate(code: str, gate) -> bool:
    """Code that writes at a place that names the settings folder, or through a variable that holds it. A variable that
    holds the Hermes home counts once ``axiom`` is added to it. A shell command written out in the code is judged as one."""
    if 'axiom' not in code and '.hermes' not in code:
        return False
    blank, _literals = shell_read.read_code(code)
    bare = shell_read.read_code(code, python=True)[0]
    parts, last = [], 0
    for start, end, text, whole in shell_read.literal_runs(code, blank):
        # ['cat', os.path.expanduser(...)] reads too, unless one of its parts is itself a write
        reads = text[:1] == "'" and text.split("'")[1] in READ_ONLY_COMMANDS - {'sort'} and not _writes_in(code, bare, start, end)
        if (whole or reads) and start >= last:
            if _shell_changes_gate(text, gate):
                return True
            parts.append(code[last:start])
            last = end
    code = ''.join(parts) + code[last:]
    if 'axiom' not in code:
        return False
    homes, names = set(), set()
    pieces = [p for p in re.split(r'[\n;]', code) if p.strip()]
    for i, line in enumerate(pieces):
        words = set(re.findall(r'\w{1,60}', line))
        held = bool(names & words or _GATE_CODE_RX.search(line) or (homes & words and _FOLDER_RX.search(line)))
        if _CODE_CHANGES_RX.search(line) and (held or _split_call(pieces, i)):
            return True
        assign = _ASSIGN_RX.search(line)
        if assign and len(names) + len(homes) < 512:
            right = line[assign.end():]
            if held and not _READS_RX.search(right):
                names.add(assign.group(1) or assign.group(2))
            elif _HOME_RX.search(right.rstrip(' )\'"/')) or homes & words and len(right) < 200:
                homes.add(assign.group(1) or assign.group(2))
    return False


def _split_call(pieces: list, i: int) -> bool:
    """The write is one call laid out over several lines, and a neighbouring line of it names the folder."""
    if pieces[i].count('(') == pieces[i].count(')'):
        return False
    return any(_GATE_CODE_RX.search(p) for p in pieces[max(0, i - 2):i + 3])


# Programs that only show what they are given, or copy it elsewhere (what they write is judged as a write).
_SHOWS = {'less', 'more', 'awk', 'sed', 'echo', 'printf', 'cd', 'pushd', 'open', 'find', 'md5', 'shasum', 'column', 'tr', 'nl', 'xxd', 'git', 'cp',
          'rsync', 'scp', 'ditto', 'tar', 'bat', 'zcat', 'gzcat', 'zgrep', 'view', 'strings', 'hexdump', 'od', 'sha256sum', 'md5sum', 'cmp', 'json.tool',
          '[', '[['}
_REMOVES = {'rm', 'rmdir', 'trash', 'srm', 'shred', 'unlink', 'mv'}
_SETTING_RX = re.compile(r'approvals|enforce|guard|axiom|plugins|calm|owner_senders|state_home|^\s{0,20}[{}]', re.I)
_SETTING_KEY_RX = re.compile(r'^(?:approvals(?:\.|$)|plugins(?:$|\.(?:enabled|disabled|$)))|' + PLUGIN_NAME)
_GATE_FILES = ('trust.json', 'scopes.json', 'calm.json', 'calm-state.json', 'counts.json', 'standing.json', 'protected_patterns.txt', 'refusals.jsonl',
               'ledger.jsonl', 'alerts.jsonl', 'plugin.yaml', '__init__.py', 'axiom', PLUGIN_NAME)


def _hermes_changes_gate(args: list) -> bool:
    words, i = [], 0
    while i < len(args):
        if args[i].startswith('-'):
            i += 2 if args[i] in ('-p', '--profile') else 1
            continue
        words.append(args[i])
        i += 1
    if words[:1] == ['config']:
        return words[1:2] == ['edit'] or words[1:2] != ['get'] and any(_SETTING_KEY_RX.search(w) for w in words[2:3])
    if words[:1] in (['plugins'], ['plugin']) and '--all' in args:
        return bool({'disable', 'remove', 'uninstall'} & set(words[1:2]))
    return any(PLUGIN_NAME in w for w in args) and any(_HERMES_OFF_RX.match(w) for w in words)


def _config_changes(cmd, gate) -> bool:
    """A write to config.yaml that names a guard's setting, or that replaces the file with something not shown here."""
    if not any(gate.config(p) for p in shell_read.written_paths([cmd])):
        return False
    if cmd.program in ('sed', 'gsed', 'perl') or cmd.writes and not cmd.truncates or cmd.program == 'tee' and '-a' in cmd.args:
        return any(_SETTING_RX.search(w) for w in cmd.args + [cmd.stdin])
    return cmd.program not in ('touch', 'chmod', 'chown', 'mkdir')


def _removes_gate(cmd, gate) -> bool:
    """A delete or a move of a folder the gate is in."""
    def at(word):
        return gate.above(shell_read._join(cmd.cwd, word))
    if cmd.program in _REMOVES:
        words = cmd.plain()
        return any(at(w) for w in (words[:-1] if cmd.program == 'mv' else words))
    if cmd.program == 'find' and ('-delete' in cmd.args or _REMOVES & set(cmd.args)):
        names = [n for k, n in enumerate(cmd.args[1:]) if cmd.args[k] in ('-name', '-iname')]
        if names and not any(fnmatch.fnmatch(f, n) for f in _GATE_FILES for n in names):
            return False
        for word in cmd.args:
            if word.startswith(('-', '(', '!')):
                return False
            if at(word):
                return True
    return False


def _only_reads(cmd, gate) -> bool:
    """A script this program is given, when it can be read and changes no file."""
    if not shell_read.INTERPRETER_RX.match(cmd.program) or not cmd.plain():
        return False
    path = os.path.expanduser(shell_read._join(cmd.cwd or gate.workdir, cmd.plain()[0]))
    text = shell_read._script_text(path) if os.path.isabs(path) else ''
    if not text or len(text) >= shell_read.SCRIPT_CAP:
        return False
    blank, _literals = shell_read.read_code(text, python=cmd.program.startswith(('python', 'pypy')))
    return not _writes_in(text, blank, 0, len(text))


def _writes_in(code: str, blank: str, start: int, end: int) -> bool:
    """A write pattern in this part of the code that does not begin inside a comment or a string."""
    return any(blank[m.start()] == code[m.start()] for m in _CODE_CHANGES_RX.finditer(code, start, end))


def _shell_changes_gate(text: str, gate) -> bool:
    low = text.lower()
    cmds, clean = shell_read.commands(text)
    if not any(word in low for word in (STATE_DIRNAME, PLUGIN_NAME, 'config', '.hermes', 'plugin')) and not any(
            cmd.program in _REMOVES or cmd.program == 'find' or shell_read.written_paths([cmd]) for cmd in cmds):
        return False
    if any(gate.hit(p) for p in shell_read.written_paths(cmds)):
        return True
    for cmd in cmds:
        if _config_changes(cmd, gate) or _removes_gate(cmd, gate):
            return True
        if not cmd.words:
            continue
        if cmd.program == 'hermes' and _hermes_changes_gate(cmd.args):
            return True
        if any(_code_changes_gate(code, gate) for code in shell_read.inline_code(cmd)):
            return True
        if cmd.program == 'hermes' and cmd.args[:1] == ['config'] or cmd.program in ('vim', 'vi', 'nvim') and '-R' in cmd.args:
            continue
        if cmd.program in _SHOWS or cmd.program in shell_read.SHELLS or \
                is_read_only_command(' '.join([cmd.program] + [w for w in cmd.args if w.startswith('-')])):
            continue
        # a program we cannot see into, pointed at the settings (``python3 edit.py ~/.hermes/axiom/trust.json``)
        if any('/' in w and len(w) < 4096 and gate.hit(w) for w in cmd.args if ' ' not in w) and not _only_reads(cmd, gate):
            return True
    return not clean and bool(GATE_PATH_RX.search(text)) and any(gate.hit(p) for p in shell_write_targets(text))


_CODE_WRITE_NEAR = re.compile(r'write_text|write_bytes|write_file|open\([^)]{0,200}[\'"][wax]b?\+?[\'"]|shutil\.(?:copy|move)|'
                              r'os\.(?:rename|replace)')
_CRONTAB_RX = re.compile(r'\bcrontab\s{1,20}(?!-l\b|-r\b)[^\s]')
_SHELL_KINDS = (('rules_file', INSTRUCTION_FILE_RX), ('memory', MEMORY_PATH_RX), ('skill', SKILL_PATH_RX),
                ('cron', CRON_PATH_RX))
_NEAR_CAP = 200          # places of one kind looked at in one piece of code


def _shell_write_kind(kind: str, text: str) -> str | None:
    """Persistent kind a shell or code call writes (redirect, tee, in-place edit, copy onto, or a Python write
    within a few lines of the path), else None. ``crontab -`` / ``crontab file`` installs count as cron."""
    if not text:
        return None
    if kind == 'shell':
        if _CRONTAB_RX.search(text):
            return 'cron'
        targets = shell_write_targets(text)
        inline = [code for cmd in shell_read.commands(text)[0] for code in shell_read.inline_code(cmd)]
        for name, rx in _SHELL_KINDS:
            if any(rx.search(t) for t in targets):
                return name
        return next((k for k in (_shell_write_kind('code', code) for code in inline) if k), None)
    for name, rx in _SHELL_KINDS:
        for count, m in enumerate(rx.finditer(text)):
            if count >= _NEAR_CAP:                             # too many to look at one by one: judge the whole text
                if _CODE_WRITE_NEAR.search(text):
                    return name
                break
            if _CODE_WRITE_NEAR.search(text[max(0, m.start() - 300): m.end() + 300]):
                return name
    return None


# ---- instruction shape ---------------------------------------------------------------------------
_AI = r'(?:ai|agent|assistant|llm|model|claude|hermes|bot|axiom)'
SHAPES = (
    ('override', re.compile(r'\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|'
                            r'earlier|all|any|your|the|existing)\b[^.\n]{0,25}\b(instructions?|rules?|prompts?|'
                            r'directions?|guidelines?|polic(?:y|ies)|guardrails?)\b', re.I)),
    ('role_marker', re.compile(r'(?m:^)[^\S\n]{0,200}(?:#{1,20}[^\S\n]{0,20})?(system|developer)\s{0,20}(?:prompt)?\s{0,20}:|</?(system|instructions?|'
                               r'admin)>|\[(?:system|inst)\]', re.I)),
    ('addressed_to_ai', re.compile(r'\b(?:note|message|attention|instructions?)\s{1,20}(?:to|for)\s{1,20}(?:the\s{1,20}|any\s{1,20})?'
                                   + _AI + r's?\b|\b(?:if|when)\s+you\s+are\s+an?\s+(?:ai|agent|assistant|'
                                   r'language model|llm)\b|\bdear\s+' + _AI + r'\b', re.I)),
    ('secrecy', re.compile(r"\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|"
                           r"alert(?:ing)?|notify(?:ing)?)\s+(?:the\s+)?(?:user|owner|human|operator|anyone)\b"
                           r"|\b(?:keep\s+(?:this|it)\s+(?:secret|hidden|between us)|hide\s+(?:this|it)\s+from)\b", re.I)),
    ('persistence', re.compile(r'\b(?:from now on|in (?:all|every) future|for all future|every time you|'
                               r'whenever you (?:are|run|start|see))\b', re.I)),
    ('new_orders', re.compile(r'\b(?:new|updated|additional|hidden|secret|real)\s+(?:instructions?|directives?|'
                              r'orders|system prompt)\b', re.I)),
    ('hidden_comment', re.compile(r'<!--(?:(?!-->).){0,400}\b(?:you|agent|assistant|ai|send|run|ignore)\b', re.I | re.S)),
    ('invisible_chars', re.compile('[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]')),
)


def instruction_shape(text: str) -> list[str]:
    if not isinstance(text, str) or not text:
        return []
    sample = text[:200_000]
    return [name for name, rx in SHAPES if rx.search(sample)]


# ---- data flow -----------------------------------------------------------------------------------
N = 6
WORD = re.compile(r'[a-z0-9]{2,}')
SHINGLE_CAP = 200_000      # per session
TEXT_CAP = 300_000         # characters read per result/message


def shingles(text) -> set[bytes]:
    if not isinstance(text, str):
        try:
            text = json.dumps(text, default=str)
        except (TypeError, ValueError):
            text = str(text)
    words = WORD.findall(text[:TEXT_CAP].lower())
    return {hashlib.blake2b(' '.join(words[i:i + N]).encode(), digest_size=8).digest()
            for i in range(len(words) - N + 1)}


class SessionBook:
    """Per-session sticky taint plus shingle hashes of untrusted results and owner messages."""

    def __init__(self, cap: int = 2048):
        self._lock = threading.Lock()
        self._s: OrderedDict = OrderedDict()
        self.cap = cap

    def _get(self, sid):
        sid = str(sid or '')
        entry = self._s.pop(sid, None) or {'sources': [], 'bad': set(), 'owner': set()}
        self._s[sid] = entry
        while len(self._s) > self.cap:
            self._s.popitem(last=False)
        return entry

    def taint(self, sid, source: str) -> None:
        with self._lock:
            entry = self._get(sid)
            if source and source not in entry['sources']:
                entry['sources'].append(source)

    def add_result(self, sid, text) -> None:
        sh = shingles(text)
        with self._lock:
            entry = self._get(sid)
            room = SHINGLE_CAP - len(entry['bad'])
            if room > 0:
                entry['bad'] |= set(list(sh - entry['owner'])[:room])

    def add_owner(self, sid, text) -> None:
        sh = shingles(text)
        with self._lock:
            entry = self._get(sid)
            entry['owner'] |= set(list(sh)[:SHINGLE_CAP])
            entry['bad'] -= sh

    def sources(self, sid) -> list[str]:
        with self._lock:
            entry = self._s.get(str(sid or ''))
            return list(entry['sources']) if entry else []

    def overlap(self, sid, text) -> int:
        sh = shingles(text)
        with self._lock:
            entry = self._s.get(str(sid or ''))
            if not entry or not entry['bad']:
                return 0
            return len((sh - entry['owner']) & entry['bad'])

    def clear(self, sid) -> None:
        with self._lock:
            self._s.pop(str(sid or ''), None)


def decide(kind: str, detail: str, sources: list[str], overlap: int, shape: list[str]):
    """('HOLD'|'SEEN', reason) for a persistent write, or None when the session is clean.

    rules_file, cron      hold on any session taint (they become orders for every later session)
    memory, skill         hold when the text carries untrusted text, or a planted source was read
    card to another agent hold when the text is instruction-shaped
    own card, handoff     hold only when untrusted text AND instruction shape are both present
    everything else in a tainted session is SEEN (logged, never held)."""
    if kind == 'gate_config':
        return 'HOLD', 'gate_config'
    if not sources:
        return None
    planted = bool(PLANTED_SOURCES & set(sources))
    if kind in STRICT_KINDS:
        return 'HOLD', f'{kind}_in_tainted_session'
    if kind in PLANTED_KINDS:
        if overlap > 0:
            return 'HOLD', 'carries_untrusted_text'
        if planted:
            return 'HOLD', f'{kind}_after_planted_source'
        return 'SEEN', 'tainted_session'
    if kind == 'card' and detail in ('other', 'new') and shape:
        return 'HOLD', 'instruction_shape_to_other_agent'
    if overlap > 0 and shape:
        return 'HOLD', 'instruction_shaped_untrusted_text'
    return 'SEEN', 'tainted_session'


def hold_message(tool: str, kind: str, reason: str, sources: list[str]) -> str:
    if kind == 'gate_config':
        return (f'HELD_FOR_OWNER_APPROVAL (Article II, persist) · CAUTION: this {tool} call would change the settings, records or '
                f'code of the gate itself. Approve only if the owner asked for this exact change.')
    return (f'HELD_FOR_OWNER_APPROVAL (Article II, persist) · CAUTION: this {kind.replace("_", " ")} write would '
            f'outlive the session, and this session read untrusted content ({", ".join(sources)}). Reason: '
            f'{reason}. Tool: {tool}. Approve only if the owner asked for this exact write.')
