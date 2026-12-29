"""Read shell text as commands, and say what kind of act each one is.

A pattern over the whole text cannot tell ``git push`` from ``git log --grep='git push'``, and misses
``env CI=1 netlify deploy``. This reader splits the text into simple commands (quotes, pipes, ``$(...)``,
heredocs), takes off wrappers (sudo, env, timeout, xargs, npx ...), fills in variables set earlier in the same
text, opens ``sh -c``, ``eval``, ``ssh host`` and a pipe into a shell, and then looks at the program and its words.

It runs nothing. Every step is linear in the text; nesting and expansion are capped.

Not read: a script run by a program this file does not know, what a variable set elsewhere holds, a program built at
run time.
"""
import base64
import binascii
import os
import re
import stat
from dataclasses import dataclass, field

MAX_DEPTH = 5
MAX_COMMANDS = 20_000
MAX_EXPANSION = 4096          # characters one variable may add
MAX_FILLED = 400_000          # characters all variables and aliases together may add
MAX_REREAD = 1_000_000        # characters read again inside sh -c, $(...), a script written earlier
CODE_WINDOW = 4000            # characters read after a call that runs a command
SHELLS = {'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish'}
INTERPRETER_RX = re.compile(r'^(?:python[\d.]*|pypy3?|node|deno|bun|perl|ruby|php|osascript)$')
RESERVED = {'if', 'then', 'do', 'else', 'elif', 'while', 'until', '!', '{', '}', 'fi', 'done', 'esac', 'time', 'coproc'}
# wrapper -> options that take a value
WRAPPERS = {'sudo': {'-u', '-g', '-h', '-p', '-C', '-T', '-U', '-r', '-t'}, 'doas': {'-u', '-C'}, 'env': {'-u', '-C', '-S'},
            'timeout': {'-s', '-k', '--signal', '--kill-after'}, 'gtimeout': {'-s', '-k'}, 'nice': {'-n'}, 'nohup': set(),
            'command': set(), 'exec': {'-a'}, 'builtin': set(), 'time': {'-f', '-o'}, 'stdbuf': {'-i', '-o', '-e'}, 'setsid': set(),
            'xargs': {'-I', '-n', '-P', '-L', '-d', '-s', '-E', '-J', '-R', '-a'}, 'caffeinate': {'-t', '-w'}, 'busybox': set(),
            'watch': {'-n', '--interval'}, 'parallel': {'-j', '--jobs', '-a'}, 'script': {'-c', '-t'}, 'flock': {'-w', '-E'},
            'npx': {'-p', '--package', '-c'}, 'bunx': set(), 'uvx': {'--from', '--with'}, 'pipx': set(), 'pnpm': {'--filter', '-F', '-C', '--dir'},
            'yarn': {'--cwd'}, 'npm': {'--prefix', '-w', '--workspace'}, 'bun': set(),
            'chronic': set(), 'unbuffer': set(), 'ionice': {'-c', '-n', '-p', '-P', '-u'}, 'bundle': set(), 'pipenv': set(), 'pdm': set(),
            'poetry': {'-C', '--directory', '-P', '--project'},
            'uv': {'--directory', '--project', '-p', '--python', '--with', '--from', '--extra', '--group', '--env-file'}}
RUNNERS = {'pnpm': {'exec', 'dlx'}, 'npm': {'exec', 'x'}, 'yarn': {'dlx', 'exec', 'run'}, 'bun': {'x'}, 'pipx': {'run'},
           'bundle': {'exec'}, 'poetry': {'run'}, 'uv': {'run'}, 'pipenv': {'run'}, 'pdm': {'run'}}
_ASSIGN = re.compile(r'^([A-Za-z_]\w*)=(.*)$', re.S)
_VAR = re.compile(r'\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:\[[@*0-9]\])?(?::?[-=]([^{}]{0,400}))?\})')
_HEREDOC = re.compile(r'<<-?[ \t]*(?:([\'"])([^\'"\n]{1,64})\1|\\?([A-Za-z0-9_.-]{1,64}))')


@dataclass
class Command:
    words: list
    writes: list = field(default_factory=list)     # files a redirect truncates or appends to
    truncates: bool = False
    stdin: str = ''                                # heredoc or here-string text
    piped: bool = False                            # reads the output of the command before it
    grouped: bool = False                          # follows ``)`` or ``}``: its redirect belongs to the group
    cwd: str = ''                                  # the folder ``cd`` moved to earlier in the text
    feeds: bool = False                            # inside <( ): its output is a file for the command before it

    @property
    def program(self) -> str:
        name = self.words[0].rsplit('/', 1)[-1].lower() if self.words else ''
        name = name.split('@', 1)[0] or name
        return name[:-4] if name.endswith('-cli') and len(name) > 4 else name

    @property
    def args(self) -> list:
        return self.words[1:]

    def plain(self) -> list:
        """Words that are not options."""
        return [w for w in self.args if not w.startswith('-')]


def _close(text: str, start: int, end: int) -> int:
    """Index of the ``)`` that closes a ``$(`` opened before ``start``; ``end`` when there is none."""
    depth, i, quote = 1, start, ''
    while i < end:
        ch = text[i]
        if ch == '\\':
            i += 2
            continue
        if quote:
            quote = '' if ch == quote else quote
        elif ch in '\'"':
            quote = ch
        elif ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if not depth:
                return i
        i += 1
    return end


class _Reader:
    def __init__(self):
        self.out: list[Command] = []
        self.clean = True          # False when a quote never closed: callers fall back to patterns as well
        self.vars: dict[str, str] = {}
        self.files: dict[str, str] = {}      # scripts written earlier in the same text
        self.cwd = ''
        self.aliases: dict[str, str] = {}
        self.fill_room, self.read_room = MAX_FILLED, MAX_REREAD

    def read(self, text: str, depth: int = 0) -> None:
        if depth:
            self.read_room -= len(text)
            if self.read_room < 0:
                self.clean = False
                return
        text = text.replace('\\\r\n', ' ').replace('\\\n', ' ')
        words, cur, have, quoted = [], [], False, False
        cmd = Command([])
        pending = ''               # a redirect waiting for its file name
        docs = []                  # heredoc tags waiting for the end of the line
        feeds = False              # the last thing read was the ``<`` of ``<(``
        i, n = 0, len(text)

        def push():
            nonlocal cur, have, quoted, pending
            if have:
                word = ''.join(cur)
                if pending:
                    if pending == '<<<':
                        cmd.stdin += word
                    elif pending != '<' and not word.startswith('&'):
                        cmd.writes.append(word)
                        cmd.truncates = cmd.truncates or (pending == '>' and word != '/dev/null')
                    pending = ''
                else:
                    words.append((word, quoted))
            cur, have, quoted = [], False, False

        def finish(piped=False, grouped=False):
            nonlocal cmd, words, pending
            push()
            pending = ''                       # <( and >( open a command of their own
            if words or cmd.writes or cmd.stdin:
                self._emit(cmd, words, depth)
            cmd, words = Command([], piped=piped, grouped=grouped), []

        while i < n:
            if len(self.out) >= MAX_COMMANDS:
                self.clean = False
                break
            ch = text[i]
            if ch == '\\' and i + 1 < n:
                cur.append(text[i + 1])
                have, i = True, i + 2
            elif ch == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    self.clean, end = False, n
                cur.append(text[i + 1:end])
                have = quoted = True
                i = end + 1
            elif ch == '$' and text[i + 1:i + 2] in ('"', "'"):
                i += 1                                       # $'...' and $"..." quote like the plain forms
            elif ch == '"':
                i += 1
                have = quoted = True
                while i < n and text[i] != '"':
                    if text[i] == '\\' and i + 1 < n:
                        cur.append(text[i + 1] if text[i + 1] in '"\\$`' else text[i:i + 2])
                        i += 2
                    elif (text[i] == '`' or text.startswith('$(', i)) and depth < MAX_DEPTH:
                        i = self._inner(text, i, n, depth, cur)
                    else:
                        cur.append(text[i])
                        i += 1
                if i >= n:
                    self.clean = False
                i += 1
            elif (ch == '`' or text.startswith('$(', i)) and depth < MAX_DEPTH:
                i = self._inner(text, i, n, depth, cur)
                have = True
            elif ch == '#' and not have:
                end = text.find('\n', i)
                i = n if end < 0 else end
            elif ch in ' \t\r':
                push()
                i += 1
            elif ch == '\n':
                push()
                i += 1
                for tag, strip in docs:                      # each heredoc body follows the line that asked for it
                    i, body = self._doc(text, i, n, tag, strip)
                    cmd.stdin += body
                docs = []
                finish()
            elif ch in '<>' or (ch == '&' and text.startswith('&>', i)):
                if ch == '<':
                    doc = None if text.startswith('<<<', i) else _HEREDOC.match(text, i)
                    if doc:
                        push()
                        docs.append((doc.group(2) or doc.group(3), text.startswith('<<-', i)))
                        i = doc.end()
                        continue
                    if have and ''.join(cur).isdigit():
                        cur, have = [], False
                    push()
                    pending = '<<<' if text.startswith('<<<', i) else '<'
                    feeds = text.startswith('<(', i)
                    i += len(pending)
                    continue
                if have and not quoted and ''.join(cur).isdigit():
                    err = ''.join(cur) != '1'                # 2> is not an output file of the command
                    cur, have = [], False
                else:
                    err = False
                push()
                j = i + (2 if ch == '&' else 1)
                kind = '>'
                if text.startswith('>', j):
                    kind, j = '>>', j + 1
                elif text.startswith('|', j):
                    j += 1
                if text.startswith('&', j):                  # 2>&1
                    j += 1
                    while j < n and (text[j].isdigit() or text[j] == '-'):
                        j += 1
                    i = j
                    continue
                pending, i = ('>>' if err else kind), j
            elif ch in ';&|()`':
                pipe = ch == '|' and not text.startswith('||', i)
                finish(piped=pipe, grouped=ch == ')')
                cmd.feeds, feeds = feeds and ch == '(', False
                i += 1
            else:
                end = i + 1
                while end < n and text[end] not in '\\\'"`$#<> \t\r\n;&|()':
                    end += 1
                cur.append(text[i:end])
                have, i = True, end
        finish()

    def _inner(self, text, i, n, depth, cur) -> int:
        if text[i] == '`':
            end = text.find('`', i + 1)
            start, end = i + 1, (n if end < 0 else end)
        else:
            start = i + 2
            end = _close(text, start, n)
        before = len(self.out)
        self.read(text[start:end], depth + 1)
        made = self.out[before:]
        said = made[0].program in ('echo', 'printf') and not made[0].writes if len(made) == 1 else False
        cur.append(_said(made[0])[:MAX_EXPANSION] if said else '$')      # $(echo git push) is git push
        return end + 1

    @staticmethod
    def _doc(text, i, n, tag, strip):
        lines = []
        while i < n:
            end = text.find('\n', i)
            end = n if end < 0 else end
            line = text[i:end]
            i = end + 1
            if (line.lstrip('\t') if strip else line).rstrip('\r') == tag:
                break
            lines.append(line)
        return min(i, n), '\n'.join(lines)

    def _fill(self, word: str) -> str:
        if '$' not in word or not self.vars and '${' not in word:
            return word
        room = [MAX_EXPANSION]

        def value(m):
            got = self.vars.get(m.group(1) or m.group(2), m.group(3))      # ${X:-default}
            if got is None or len(got) > room[0]:
                return m.group(0)
            if len(got) > self.fill_room:
                self.clean = False
                return m.group(0)
            room[0] -= len(got)
            self.fill_room -= len(got)
            return got
        return _VAR.sub(value, word)

    def _emit(self, cmd: Command, words, depth: int) -> None:
        filled = []
        for word, quoted in words:
            got = self._fill(word)
            filled.extend(got.split() if got != word and not quoted else [got])
        cmd.writes = [self._fill(w) for w in cmd.writes]
        cmd.grouped = cmd.grouped or bool(filled and filled[0] in ('}', 'done', 'fi', 'esac'))
        filled = self._unwrap(filled)
        if filled and filled[0] in self.aliases and len(self.aliases[filled[0]]) <= self.fill_room:
            self.fill_room -= len(self.aliases[filled[0]])
            filled = self._unwrap(self.aliases[filled[0]].split() + filled[1:])
        if len(filled) > 2 and filled[1] == '-m' and filled[0].rsplit('/', 1)[-1].startswith('python'):
            filled = filled[2:]                              # python -m twine upload
        cmd.words = filled
        cmd.cwd = self.cwd
        if cmd.program in ('cd', 'pushd') and cmd.plain():
            self.cwd = _join(self.cwd, cmd.plain()[0])
        elif cmd.writes and len(self.files) < 64 and (cmd.stdin or cmd.program in ('echo', 'printf')):
            self.files[_join(self.cwd, cmd.writes[-1])] = cmd.stdin or ' '.join(cmd.plain())
        elif cmd.program == 'tee' and cmd.stdin and cmd.plain():
            self.files[_join(self.cwd, cmd.plain()[0])] = cmd.stdin
        previous = self.out[-1] if self.out else None
        self.out.append(cmd)
        if depth >= MAX_DEPTH or not filled:
            return
        self._open(cmd, previous, depth)

    def _unwrap(self, words: list) -> list:
        """Drop reserved words, assignments and wrappers in front of the real program."""
        i, n = 0, len(words)
        while i < n:
            word = words[i]
            name = word.rsplit('/', 1)[-1]
            assign = _ASSIGN.match(word)
            if assign:
                if len(self.vars) < 256 and len(assign.group(2)) <= MAX_EXPANSION:
                    self.vars[assign.group(1)] = assign.group(2)
                i += 1
            elif word in RESERVED or word in ('export', 'local', 'declare', 'readonly'):
                i += 1
            elif word == 'function':                         # function ship { git push; }
                i += 2
            elif word in ('for', 'case', 'select'):
                return []
            elif name in WRAPPERS:
                j = i + 1
                takes = WRAPPERS[name]
                if name == 'command' and words[j:j + 1] in (['-v'], ['-V']):
                    return words[i:]                         # asks where a program is; runs nothing
                while j < n and words[j].startswith('-') and words[j] != '-':
                    j += 2 if words[j] in takes else 1
                if name == 'yarn' and words[j:j + 1] == ['workspace']:
                    j += 2
                    if words[j:j + 1] == ['publish']:
                        return ['yarn'] + words[j:]
                if name in RUNNERS:
                    if j >= n or words[j] not in RUNNERS[name]:
                        return words[i:] if name != 'yarn' or j >= n else self._yarn(words, i, j)
                    j += 1
                    while j < n and words[j].startswith('-'):
                        j += 2 if words[j] in takes else 1
                elif name in ('timeout', 'gtimeout', 'script', 'flock'):
                    j += 1                                   # the duration, or the file
                if j >= n:
                    return words[i:]
                i = j
            else:
                return words[i:]
        return []

    @staticmethod
    def _yarn(words, i, j):
        # ``yarn wrangler deploy`` runs the package's program; yarn's own verbs stay yarn's.
        return words[i:] if words[j] in ('add', 'install', 'publish', 'npm', 'remove', 'why', 'info') else words[j:]

    def _open(self, cmd: Command, previous, depth: int) -> None:
        """Commands carried inside a command: sh -c, eval, ssh, find -exec, a pipe or heredoc into a shell."""
        program, args = cmd.program, cmd.args
        if cmd.feeds and program in ('echo', 'printf') and previous is not None and (
                previous.program in SHELLS or previous.program in ('source', '.')) and not previous.plain():
            self.read(_said(cmd), depth + 1)                 # source <(echo "git push")
        elif program in SHELLS:
            for k, word in enumerate(args):
                if re.match(r'^-[a-z]*c[a-z]*$', word) and k + 1 < len(args):
                    self.read(next((w for w in args[k + 1:] if w != '--'), ''), depth + 1)
                    return
            script = self._script(cmd, cmd.plain()[:1])
            if script:
                self.read(script, depth + 1)
            elif cmd.stdin:
                self.read(cmd.stdin, depth + 1)
            elif cmd.piped and previous is not None:
                self.read(self._echoed(previous), depth + 1)
        elif program == 'eval':
            self.read(' '.join(args), depth + 1)
        elif program == 'ssh':
            k = 0
            while k < len(args) and args[k].startswith('-'):
                k += 2 if args[k] in ('-p', '-i', '-l', '-o', '-F', '-J', '-L', '-R', '-D', '-W', '-b', '-c', '-E', '-m', '-S') else 1
            remote = args[k + 1:]
            remote = remote[1:] if remote[:1] == ['--'] else remote
            self.read(' '.join(remote), depth + 1)
            if cmd.stdin and (not remote or remote[0].rsplit('/', 1)[-1] in SHELLS):
                self.read(cmd.stdin, depth + 1)
        elif program == 'git':
            for k, word in enumerate(args[:-1]):
                if word == 'foreach' or word in ('-x', '--exec') and 'rebase' in args[:k] or word == 'run' and 'bisect' in args[:k]:
                    rest = [w for w in args[k + 1:] if w not in ('--recursive', '--quiet')]
                    self.read(rest[0] if rest and (' ' in rest[0] or word in ('-x', '--exec')) else ' '.join(rest), depth + 1)
            if any(w.startswith('--exec=') for w in args):
                self.read(next(w for w in args if w.startswith('--exec='))[7:], depth + 1)
        elif program in _SQL_TOOLS:
            if cmd.piped and previous is not None and not cmd.stdin:
                cmd.stdin = self._echoed(previous)           # echo "drop table x" | psql
        elif program in ('at', 'batch') and cmd.stdin:
            self.read(cmd.stdin, depth + 1)
        elif program == 'alias':
            for word in args:
                name, eq, value = word.partition('=')
                if eq and len(self.aliases) < 64:
                    self.aliases[name] = value[:MAX_EXPANSION]
        elif program in ('tmux', 'screen'):
            for word in args:
                if ' ' in word:
                    self.read(word, depth + 1)
        elif program == 'launchctl' and '--' in args:
            self.read(' '.join(args[args.index('--') + 1:]), depth + 1)
        elif program == 'trap' and args:
            self.read(args[0], depth + 1)
        elif program == 'su' and '-c' in args[:-1]:
            self.read(args[args.index('-c') + 1], depth + 1)
        elif program == 'adb' and 'shell' in args:
            self.read(' '.join(args[args.index('shell') + 1:]), depth + 1)
        elif program in ('docker', 'podman', 'kubectl') and {'exec', 'run'} & set(args[:4]):
            # past the options and the container name, the first word that starts a known program
            for k, word in enumerate(args):
                if word.rsplit('/', 1)[-1] in SHELLS | _DELETERS | {'psql', 'mysql', 'mongosh', 'imsg', 'git', 'curl'}:
                    self._emit(Command([], stdin=cmd.stdin), [(w, True) for w in args[k:]], depth + 1)
                    return
        elif program in ('source', '.') or '/' in cmd.words[0]:
            script = self._script(cmd, args[:1] if program in ('source', '.') else cmd.words[:1])
            if script:
                self.read(script, depth + 1)
        elif INTERPRETER_RX.match(program):
            cmd.stdin = cmd.stdin or self._script(cmd, cmd.plain()[:1])
        elif program in ('find', 'fd'):
            clause = None                                    # each -exec up to its own ; or +
            for word in args + [';']:
                if clause is None:
                    clause = [] if word in ('-exec', '-execdir', '-ok', '-okdir', '-x', '-X', '--exec', '--exec-batch') else None
                elif word == ';' or word == '+' and program == 'find' and clause[-1:] == ['{}']:
                    self._emit(Command([]), [(w, True) for w in clause], depth + 1)
                    clause = None
                else:
                    clause.append(word)

    def _script(self, cmd: Command, names) -> str:
        """The text of a script this same command wrote a moment ago."""
        return next((self.files[p] for p in (_join(cmd.cwd, n) for n in names) if p in self.files), '')

    def _echoed(self, previous: Command) -> str:
        """The text a pipe hands to a shell, when it is written out in the command: echo X | base64 -d | sh."""
        decode = previous.program in ('base64', 'openssl') and any(w in ('-d', '-D', '--decode') for w in previous.args)
        source = previous
        if decode:
            source = self.out[-3] if len(self.out) >= 3 and previous.piped else Command([])
        if source.program in ('echo', 'printf'):
            text = _said(source)
        elif source.program == 'cat' and source.stdin:
            text = source.stdin
        else:
            return ''
        if decode:
            try:
                text = base64.b64decode(''.join(text.split()), validate=False).decode('utf-8', 'replace')
            except (binascii.Error, ValueError):
                return ''
        return text


def _said(cmd: Command) -> str:
    """What echo or printf prints, without its own options."""
    k, args = 0, cmd.args
    while k < len(args) and re.match(r'^-[neE]{1,3}$', args[k]):
        k += 1
    return ' '.join(args[k:])


_LAST: list = [None, None]     # the last text read: several gates ask about the same call


def commands(text: str) -> tuple[list[Command], bool]:
    """(simple commands in order, whether the text was read cleanly)."""
    if not isinstance(text, str) or not text:
        return [], True
    hit = tuple(_LAST)
    if hit[0] == text:
        return hit[1]
    reader = _Reader()
    try:
        reader.read(text)
    except RecursionError:
        reader.clean = False
    result = (reader.out, reader.clean)
    _LAST[:] = [text, result]
    return result


# ------------------------------------------------------------------------------ kinds of act
SPEND, MESSAGE, PUBLISH, DELETE = 'spend', 'message', 'publish', 'delete'
_SEND_HOSTS = re.compile(
    r'api\.twilio\.com|api\.sendgrid\.com|api\.mailgun\.net|api\.postmarkapp\.com|api\.resend\.com|hooks\.slack\.com|'
    r'slack\.com/api/chat\.|api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|graph\.facebook\.com|api\.twitter\.com|'
    r'api\.x\.com|api\.linkedin\.com|gmail\.googleapis\.com|api\.github\.com/repos/[^\s/]{1,100}/[^\s/]{1,100}/(?:issues|pulls|comments)', re.I)
_STRIPE_PATH = (r'/v1/(?:refunds|charges|payouts|transfers|payment_intents|invoices/[^/\s]{1,100}/pay|subscriptions|'
                r'checkout/sessions|topups)')
_STRIPE_URL = re.compile(r'api\.stripe\.com' + _STRIPE_PATH, re.I)
_STRIPE_ROUTE = re.compile(_STRIPE_PATH, re.I)
_PAY_VERBS = {'create', 'refund', 'charge', 'pay', 'confirm', 'capture', 'transfer'}
_WRITES = {'POST', 'PUT', 'PATCH'}
_DEPLOYERS = {'wrangler', 'netlify', 'vercel', 'firebase', 'flyctl', 'fly', 'surge', 'railway', 'render', 'heroku'}
_VERCEL_VALUES = {'-t', '--token', '-S', '--scope', '-A', '--local-config', '-Q', '--global-config', '--cwd', '--name', '-n', '-e', '--env',
                  '-b', '--build-env', '-m', '--meta', '--target', '--regions'}
# A task called deploy: ``npm run deploy``, ``make release``.
_TASK_RUNNERS = {'npm', 'pnpm', 'yarn', 'bun', 'make', 'gmake', 'just', 'task', 'rake', 'gulp', 'grunt'}
_DEPLOY_TASK = re.compile(r'^(?:deploy|publish|release|ship)(?:[:_-][\w:-]{1,60})?$')
_DELETERS = {'rm', 'rmdir', 'trash', 'shred', 'unlink', 'srm'}
_SUBDELETE = {'git', 'docker', 'podman', 'kubectl', 'aws', 'gcloud', 'gsutil', 'gh', 'heroku', 'netlify', 'vercel', 'wrangler', 'hermes'}
_SQL_TOOLS = {'sqlite3', 'psql', 'mysql', 'mariadb', 'duckdb', 'mongosh', 'supabase'}
_TEXT_PROGRAMS = {'echo', 'printf', 'cat', 'grep', 'egrep', 'rg', 'ag', 'sed', 'awk', 'git', 'gh', 'jq', 'tee', 'less', 'imsg', 'hermes'}
# Options that take a value and may stand in front of the verb: ``gh -R o/r pr merge``, ``aws --profile p s3 rm``.
_VALUES = {
    'gh': {'-R', '--repo', '--hostname'},
    'aws': {'--profile', '--region', '--output', '--endpoint-url', '--query', '--ca-bundle', '--color', '--cli-read-timeout', '--cli-connect-timeout'},
    'gcloud': {'--project', '--account', '--configuration', '--format', '--verbosity', '--region', '--zone', '--impersonate-service-account'},
    'gsutil': {'-o', '-h', '-u', '-i'},
    'kubectl': {'-n', '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '-s', '--server', '--as', '--token'},
    'docker': {'-f', '--file', '-p', '--project-name', '--profile', '--env-file', '--project-directory', '-H', '--host', '--context', '-c',
               '--config', '-l', '--log-level', '--builder', '-t', '--tag', '--platform'},
    'netlify': {'--auth', '--site', '-s', '--filter', '--config'}, 'wrangler': {'--config', '-c', '--env', '-e', '--cwd', '--env-file'},
    'firebase': {'--project', '-P', '--token', '--config', '--account'}, 'flyctl': {'-a', '--app', '-c', '--config', '-t', '--access-token'},
    'heroku': {'-a', '--app', '-r', '--remote'}, 'railway': {'-s', '--service', '-e', '--environment'}, 'hermes': {'-p', '--profile'},
    'stripe': {'--api-key', '--project-name', '-p', '--config', '--color', '--device-name', '--log-level', '--stripe-account', '--stripe-version'},
    'npm': {'--prefix', '-w', '--workspace'}, 'pnpm': {'--filter', '-F', '-C', '--dir'}, 'yarn': {'--cwd'},
    'wget': {'--post-data', '--post-file', '--body-data', '--body-file', '--header', '-O', '--output-document', '-o', '-P', '--method', '-U',
             '--user-agent', '--user', '--password', '-e', '-t', '-T'},
    # every option of HTTPie and xh that takes a value
    'http': {'-a', '--auth', '-A', '--auth-type', '--session', '--session-read-only', '--timeout', '--proxy', '-o', '--output', '--verify', '--cert',
             '--cert-key', '--cert-key-pass', '-p', '--print', '-P', '--history-print', '-s', '--style', '--pretty', '--raw', '--format-options',
             '--max-redirects', '--max-headers', '--default-scheme', '--response-charset', '--response-mime', '--boundary', '--ssl', '--ciphers',
             '--bearer', '--http-version', '--resolve', '--interface', '--unix-socket'},
    'gws': {'--params', '--json', '--body', '--format', '--query', '-q'},
    'vercel': _VERCEL_VALUES}
_VALUES['podman'], _VALUES['fly'] = _VALUES['docker'], _VALUES['flyctl']
_VALUES['https'] = _VALUES['xh'] = _VALUES['xhs'] = _VALUES['http']
# A first word that only looks: ``netlify logs deploy``, ``kubectl auth can-i delete pods``.
_LOOKS = {'logs', 'log', 'open', 'list', 'ls', 'help', 'status', 'inspect', 'tail', 'info', 'docs', 'whoami', 'get', 'describe', 'explain', 'auth',
          'show', 'search', 'view', 'completion'}
_DRY = _SUBDELETE | _DEPLOYERS | _TASK_RUNNERS | {'cargo', 'poetry', 'uv', 'twine', 'gem'}
_IAC = {'terraform', 'tofu', 'pulumi'}
# Stripe resources that describe a product or a person: making one moves no money.
_NOT_MONEY = {'help', 'products', 'prices', 'customers', 'coupons', 'promotion_codes', 'tax_rates', 'webhook_endpoints', 'plans', 'samples', 'listen',
              'logs', 'login', 'config', 'open', 'fixtures', 'trigger'}
_SCRATCH = ('/tmp/', '/var/tmp/', '/private/tmp/', '/private/var/folders/', '$TMPDIR/', '${TMPDIR}/')
_SQL_DELETE = re.compile(r'\bdrop\s{1,20}(?:table|database)\b|\bdelete\s{1,20}from\b|\btruncate\s{1,20}table\b', re.I)
_SQL_TEXT = re.compile(r"'[^']*'")          # a value inside a statement, not the statement
_CURL_TAKES = set('AbcCdDeEFhHKmoPQrtTuUwxXyYz')
_CURL_LONG_TAKES = {'data', 'data-raw', 'data-binary', 'data-urlencode', 'data-ascii', 'form', 'form-string', 'json', 'header', 'user', 'output',
                    'user-agent', 'referer', 'cookie', 'cookie-jar', 'max-time', 'connect-timeout', 'retry', 'proxy', 'write-out', 'cacert',
                    'cert', 'key', 'config', 'resolve', 'range', 'upload-file', 'request', 'url', 'oauth2-bearer', 'dump-header'}


def _curl(args: list) -> tuple[str, list]:
    """(method, the addresses asked for). What an option carries, such as form data, is not an address."""
    method, get, body, upload, i, urls = '', False, False, False, 0, []
    while i < len(args):
        word = args[i]
        i += 1
        if word.startswith('--'):
            name, eq, value = word[2:].partition('=')
            if not eq and name in _CURL_LONG_TAKES:
                value = args[i] if i < len(args) else ''
                i += 1
            if name == 'url':
                urls.append(value)
            elif name == 'request':
                method = value.upper()
            elif name == 'get':
                get = True
            elif name.startswith(('data', 'form', 'json')):
                body = True
            elif name == 'upload-file':
                upload = True
        elif word.startswith('-') and len(word) > 1:
            for k, ch in enumerate(word[1:], 1):
                get, body, upload = get or ch == 'G', body or ch in 'dF', upload or ch == 'T'
                if ch in _CURL_TAKES:
                    value = word[k + 1:]
                    if not value:
                        value = args[i] if i < len(args) else ''
                        i += 1
                    if ch == 'X':
                        method = value.strip('=').upper()
                    break
        else:
            urls.append(word)
    return method or ('GET' if get else 'POST' if body else 'PUT' if upload else 'GET'), urls


def _addresses(cmd: Command) -> list:
    """Where a web client sends to. Form data and header values may name an address too; those are not it."""
    if cmd.program == 'curl':
        return _curl(cmd.args)[1]
    words = _verbs(cmd)
    if cmd.program == 'wget':
        return words
    # http [METHOD] URL [items]: never an item, whatever address it carries
    return words[1:2] if words[:1] and words[0].upper() in _METHODS else words[:1]


_METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}


def _http_method(cmd: Command) -> str:
    program, args = cmd.program, cmd.args
    if program == 'curl':
        return _curl(args)[0]
    if program == 'wget':
        for k, word in enumerate(args):
            if word.startswith('--method'):
                return (word.partition('=')[2] or (args[k + 1] if k + 1 < len(args) else '')).upper()
            if word.startswith(('--post-', '--body-')):
                return 'POST'
        return 'GET'
    for word in args:
        if word.upper() in _METHODS:
            return word.upper()
    items = [w for w in args if not w.startswith('-')]
    data = any(re.match(r'^[\w.\[\]-]{1,200}(?::=|=(?!=)|@)', w) for w in items) or any(w.startswith('--raw') for w in args)
    return 'POST' if data or cmd.stdin or (cmd.piped and '--ignore-stdin' not in args) else 'GET'


def _gh(args: list, words: list) -> str | None:
    if not words:
        return None
    if words[0] == 'api':
        method, fields, query = '', False, ''
        for k, word in enumerate(args):
            nxt = args[k + 1] if k + 1 < len(args) else ''
            if word in ('-X', '--method'):
                method = nxt.upper()
            elif word.startswith(('--method=', '-X')):
                method = word.replace('--method=', '').replace('-X', '').upper()
            elif word in ('-f', '-F', '--field', '--raw-field', '--input') or word.startswith(('--field=', '--raw-field=', '--input=')):
                fields = True
                query += ' ' + nxt
        if 'graphql' in words[1:2]:
            return MESSAGE if re.search(r'\bmutation\b', query) else None
        if method == 'DELETE':
            return DELETE
        return MESSAGE if method in _WRITES or (fields and method != 'GET') else None
    verb = words[1] if len(words) > 1 else ''
    if words[0] in ('pr', 'issue') and verb in ('create', 'comment', 'review', 'edit', 'close', 'reopen', 'ready'):
        return MESSAGE
    if (words[0], verb) in (('pr', 'merge'), ('release', 'create'), ('release', 'upload'), ('gist', 'create'), ('workflow', 'run')):
        return PUBLISH
    return None


def _git(args: list) -> str | None:
    i = 0
    while i < len(args) and args[i].startswith('-'):
        i += 2 if args[i] in ('-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path') else 1
    verb = args[i] if i < len(args) else ''
    if verb == 'push' and not {'-n', '--dry-run'} & set(args):
        return PUBLISH
    if verb in ('clean', 'rm') and ('--dry-run' in args or any(re.match(r'^-[dfiqrxX]{0,8}n[dfinqrxX]{0,8}$', w) for w in args[i:])):
        return None
    return DELETE if verb in ('clean', 'rm') else None


def _verbs(cmd: Command) -> list:
    """The words of a command without its options and the values of its known options."""
    takes, out, i, args = _VALUES.get(cmd.program, ()), [], 0, cmd.args
    while i < len(args):
        if args[i].startswith('-'):
            i += 2 if args[i] in takes else 1
            continue
        out.append(args[i])
        i += 1
    return out


def _dry_run(program: str, args: list, words: list) -> bool:
    """The command says it will only show what it would do. npm hands a script nothing without ``--``."""
    if program not in _DRY:
        return False
    if program == 'npm' and words[:1] != ['publish']:
        args = args[args.index('--'):] if '--' in args else []
    if program in ('make', 'gmake', 'just') and '-n' in args:
        return True
    return any(w in ('--dry-run', '--dry', '--dryrun') or
               w.startswith(('--dry-run=', '--dry=')) and w.partition('=')[2].lower() not in ('', 'false', 'none', 'no', '0') for w in args)


def _deploys(program: str, args: list, words: list) -> bool:
    if words[:1] and words[0] in _LOOKS:
        return False
    if program == 'vercel' and '--prod' in args and not words:
        return True
    return any(w in ('deploy', 'publish') for w in words[:5])


def _deletes(program: str, words: list) -> bool:
    if program in _IAC:
        return words[:1] == ['destroy']
    if program not in _SUBDELETE or words[:1] and words[0] in _LOOKS:
        return False
    return any(w in ('rm', 'rmi', 'delete', 'prune') or program == 'aws' and w.startswith(('delete-', 'terminate-')) for w in words[:3])


def _scratch(cmd: Command, files=None) -> bool:
    """Every file it empties is a temporary one, or a log beside the work."""
    paths = [os.path.normpath(_join(cmd.cwd, w)) for w in (cmd.writes if files is None else files)]
    return bool(paths) and all(p.startswith(_SCRATCH) or p.endswith('.log') and not p.startswith(('/', '~', '$', '..')) for p in paths)


def _kind(cmd: Command) -> str | None:
    program, args = cmd.program, cmd.args
    if not program:
        return DELETE if cmd.truncates and not cmd.grouped and not _scratch(cmd) else None
    if {'--help', '-h'} & set(args) and program not in _SQL_TOOLS | {'curl', 'wget', 'gsutil'} and program not in _DELETERS or program == 'man':
        return None
    if program in ('curl', 'wget', 'http', 'https', 'xh', 'xhs'):
        target = ' '.join(_addresses(cmd))
        spend, send = _STRIPE_URL.search(target), _SEND_HOSTS.search(target)
        if (spend or send) and _http_method(cmd) in _WRITES:
            return SPEND if spend else MESSAGE
        return None
    words = _verbs(cmd)
    if _dry_run(program, args, words):
        return None
    if program == 'stripe':
        if words[:1] in (['post'], ['delete']) and any(_STRIPE_ROUTE.search(w) for w in words[1:2]):
            return SPEND
        return SPEND if _PAY_VERBS & set(words[:4]) and words[0] not in _NOT_MONEY else None
    if len(words) > 1 and program not in _TEXT_PROGRAMS | _TASK_RUNNERS and words[0] in ('checkout', 'payout', 'payouts', 'refund', 'refunds') and words[1] == 'create':
        return SPEND
    if program == 'gh':
        return _gh(args, words) or (DELETE if _deletes(program, words) else None)
    if program == 'git':
        return _git(args)
    if program in ('imsg', 'hermes') and 'send' in words[:2]:
        return MESSAGE
    if program == 'sendmail' or (program in ('mail', 'mailx', 'mutt', 's-nail', 'msmtp') and ('-s' in args or any('@' in w for w in words))):
        return MESSAGE
    if program == 'gws' and {'send', 'reply', 'forward'} & {part for w in words[:6] if re.match(r'^[+\w.-]{1,60}$', w) for part in re.split(r'[^a-z]+', w.lower())}:
        return MESSAGE
    if program == 'aws' and (words[:2] in (['ses', 'send-email'], ['sesv2', 'send-email'], ['sns', 'publish'])):
        return MESSAGE
    if program in _DEPLOYERS and _deploys(program, args, words):
        return PUBLISH
    if (program in ('npm', 'yarn', 'pnpm', 'bun', 'cargo', 'uv', 'poetry') and 'publish' in words[:2]) or \
            (program == 'twine' and 'upload' in words[:1]) or (program == 'gem' and 'push' in words[:1]) or \
            (program in ('docker', 'podman') and ('push' in words[:2] or '--push' in args and {'build', 'bake'} & set(words[:2]))):
        return PUBLISH
    if _DEPLOY_TASK.match(program) or program in _TASK_RUNNERS and any(_DEPLOY_TASK.match(w) for w in words[:2]):
        return PUBLISH
    if program in _DELETERS or _deletes(program, words) or program in _IAC and words[:1] == ['apply'] and '-destroy' in args:
        return DELETE
    if program == 'find' and '-delete' in args:
        return DELETE
    if program == 'truncate' and any(w in ('0', '-s0', '--size=0') for w in args):
        return None if _scratch(cmd, [w for w in words if w != '0']) else DELETE
    if program == 'mv' and any('/.Trash' in w for w in words):
        return DELETE
    if program == 'cat' and cmd.truncates and '/dev/null' in words:
        return None if _scratch(cmd) else DELETE
    if program == 'cp' and words[:1] == ['/dev/null']:
        return None if _scratch(cmd, words[1:]) else DELETE
    if program in (':', 'true') and cmd.truncates and not _scratch(cmd):
        return DELETE
    if program in _SQL_TOOLS and _SQL_DELETE.search(cmd.stdin) or program not in _TEXT_PROGRAMS and any(
            w in ('-c', '-e', '--command', '--execute') or program in _SQL_TOOLS for w in args) and any(_SQL_DELETE.search(_SQL_TEXT.sub("''", w)) for w in args) and not INTERPRETER_RX.match(program):
        return DELETE
    if program == 'osascript':
        scripts = [args[k + 1] for k, w in enumerate(args[:-1]) if w == '-e'] + [cmd.stdin]
        if any(re.search(r'\bsend\b', s, re.I) for s in scripts) or \
                ('-e' not in args and any(w.endswith(('.scpt', '.applescript', '.js')) for w in words[:1])):
            return MESSAGE
        return None
    if INTERPRETER_RX.match(program):
        return _strongest(code_kinds(code) for code in inline_code(cmd))
    return None


def inline_code(cmd: Command) -> list[str]:
    """Program text given on the command line or in a heredoc: python -c, node -e, python - <<EOF."""
    if not INTERPRETER_RX.match(cmd.program):
        return []
    out = [cmd.args[k + 1] for k, w in enumerate(cmd.args[:-1]) if re.match(r'^-(?:[a-zA-Z]{0,4}[ceEpr]|-eval|-print)$', w)]
    return out + ([cmd.stdin] if cmd.stdin else [])


_ORDER = (SPEND, MESSAGE, PUBLISH, DELETE)
SCRIPT_CAP = 65_536
SCRIPT_RX = re.compile(r'\.(?:sh|bash|zsh|command|py|js|mjs|cjs|ts|pl|rb|scpt|applescript)$', re.I)


def script_kinds(cmds: list, folder: str = '') -> set:
    """What the script files these commands run would do, for sends and spending only (nearly every script deletes a
    temporary file). At most eight files, 64 KB each, opened without waiting and only when they are regular files."""
    found, left = set(), 8
    for cmd in cmds:
        if not cmd.words or not left:
            continue
        shell = cmd.program in SHELLS or cmd.program in ('source', '.')
        path = next(iter(cmd.plain()), '') if shell or INTERPRETER_RX.match(cmd.program) else cmd.words[0]
        if not SCRIPT_RX.search(path):
            continue
        path = os.path.expandvars(os.path.expanduser(_join(cmd.cwd or folder, path)))
        if not os.path.isabs(path):
            continue
        left -= 1                                            # an empty or unreadable file costs a look too
        text = _script_text(path)
        if text:
            as_shell = shell or path.endswith(('.sh', '.bash', '.zsh', '.command'))
            reader = _Reader()
            if as_shell:
                reader.read(text)
            found |= {_kind(c) for c in reader.out} if as_shell else code_kinds(text, script=True)
    return found & {SPEND, MESSAGE, PUBLISH}


def _script_text(path: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    except (OSError, ValueError):
        return ''
    try:
        return os.read(fd, SCRIPT_CAP).decode('utf-8', 'replace') if stat.S_ISREG(os.fstat(fd).st_mode) else ''
    except OSError:
        return ''
    finally:
        os.close(fd)



def _strongest(groups) -> str | None:
    found = set()
    for group in groups:
        found |= group if isinstance(group, (set, frozenset)) else {group}
    return next((k for k in _ORDER if k in found), None)


# ---- program text
_CODE_SPEND = re.compile(
    r'\bstripe\.(?:Refund|Charge|Payout|Transfer|PaymentIntent|Invoice|Subscription|Topup|checkout\.Session)\.'
    r'(?:create|confirm|capture|pay)\s{0,20}\(|'
    r'\bstripe\.(?:refunds|charges|payouts|transfers|paymentIntents|payment_intents|invoices)\.(?:create|confirm|capture|pay)\s{0,20}\(', re.I)
_POSTS = re.compile(r'\b(requests|httpx|session|client)\.(?:post|put|patch)\s{0,20}\(|\b(?:fetch|urlopen)\s{0,20}\(', re.I)
_POST_BODY = re.compile(r'\bdata\s{0,20}=|\bmethod\s{0,20}:\s{0,20}[\'"](?:POST|PUT|PATCH)', re.I)
# Opening a mail server or handing it a message. The import alone sends nothing.
_MAIL = re.compile(r'\bsmtplib\.SMTP(?:_SSL)?\s{0,20}\(|\.sendmail\s{0,20}\(')
_MAIL_NAMED = re.compile(r'\bSMTP(?:_SSL)?\s{0,20}\(|\.send_message\s{0,20}\(')
_URL_ARG = re.compile(r'\s{0,40}(?:[\w.]{1,60}\(\s{0,40})?(?:url\s{0,8}=\s{0,8})?')
_LOCAL_URL = re.compile(r'https?://(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\])(?::[\w${}]{1,40})?(?:[/?#]|$)|/(?![/\\])', re.I)
_CODE_DELETE = re.compile(
    r'\b(?:os\.(?:remove|unlink|rmdir|removedirs)|shutil\.rmtree|send2trash)\s{0,20}\(|'
    r'\.(?:unlink|rmdir)\s{0,20}\(\s{0,20}(?:missing_ok\s{0,20}=\s{0,20}\w{1,20}\s{0,20})?\)|'
    r'\bfs\.(?:rm|rmdir|unlink)(?:Sync)?\s{0,20}\(|\.(?:rm|rmdir|unlink)Sync\s{0,20}\(|\bfs\.promises\.(?:rm|unlink)\s{0,20}\(|'
    r'(?<![\w.\'"-])unlink[\s(]|\bFileUtils\.rm|\bdrop\s{1,20}(?:table|database)\b|\bdelete\s{1,20}from\b', re.I)
_SQL_START = re.compile(r'(?:^|[;)\n])\s{0,40}(?:drop\s{1,20}(?:table|database)|delete\s{1,20}from|truncate\s{1,20}table)\b', re.I)
# The same runners given something other than a literal: a variable, shlex.split(...), 'cd /w && ' + cmd.
_RUNS_VALUE = re.compile(r'\b(?:os\.(?:system|popen)|subprocess\.\w{1,20}|system|Popen|check_call|check_output|getoutput|terminal|shlex\.split|'
                         r'execSync|execFile|execFileSync|spawn|spawnSync|create_subprocess_(?:shell|exec))\s{0,20}\(\s{0,20}'
                         r'(?!(?:(?:command|args|cmd)\s{0,20}=\s{0,20})?[rbfuRBFU]{0,2}[\'"`\[)]|\s)')
# Text that is shown, logged, searched for or explained is not run.
_SHOWN = re.compile(r'(?:\b(?:print|println|printf|puts|warn|\w{0,30}(?:Error|Exception)|compile|search|match|fullmatch|findall|finditer|sub|subn|'
                    r'add_argument)|\b(?:log|logger|logging|console)\.\w{1,20}|\b(?:help|description)\s{0,4}=)\s{0,4}\(?\s{0,8}$')
_RUNS = re.compile(r'\b(?:system|popen|Popen|run|call|check_call|check_output|getoutput|terminal|execSync|exec|execFile|execFileSync|'
                   r'spawn|spawnSync)\s{0,20}\(\s{0,20}(?:(?:command|args|cmd)\s{0,20}=\s{0,20})?(?=[rbfuRBFU]{0,2}[\'"`\[])')
_LITERAL = re.compile(r'[rbfuRBFU]{0,2}(?:"""(.{0,4000}?)"""|\'\'\'(.{0,4000}?)\'\'\'|"((?:[^"\\\n]|\\.){0,4000})"|'
                      r'\'((?:[^\'\\\n]|\\.){0,4000})\'|`([^`]{0,4000})`)', re.S)


_OPENS = re.compile(r'(?:^|(?<=\s))\#[^\n]*|^[ \t]{0,200}//[^\n]*|(?<![\w\\])[rbfuRBFU]{1,2}(?=[\'"])|\\.|"""|\'\'\'|["\'`]', re.S | re.M)
_INSIDE = {'"': re.compile(r'(?:[^"\\\n]|\\.)*', re.S), "'": re.compile(r"(?:[^'\\\n]|\\.)*", re.S), '`': re.compile(r'(?:[^`\\]|\\.)*', re.S)}


@dataclass
class Literal:
    start: int
    end: int
    text: str
    shown: bool        # printed, logged, matched, or a docstring


_OPENS_PYTHON = re.compile(_OPENS.pattern.replace(r'(?:^|(?<=\s))\#', r'\#', 1).replace(r'^[ \t]{0,200}//[^\n]*|', '', 1), re.S | re.M)


def read_code(code: str, python: bool = False) -> tuple[str, list[Literal]]:
    """(the code with comments and the insides of its strings blanked, at the same length; those strings). In Python a
    ``#`` outside a string always starts a comment; in other languages only after a space."""
    opens = _OPENS_PYTHON if python else _OPENS
    parts, literals, last, at, prefix, unclosed = [], [], 0, 0, None, {}
    while True:
        m = opens.search(code, at)
        if not m:
            break
        mark, at = m.group(0), m.end()
        if mark[0] in 'rbfuRBFU':
            prefix = m
            continue
        lead_at, letters = (prefix.start(), prefix.group(0).lower()) if prefix and prefix.end() == m.start() else (m.start(), '')
        prefix = None
        start = at
        if mark[0] not in '"\'`':
            if mark[0] == '\\':
                continue
            start, end = m.start(), at                        # a comment
        elif len(mark) == 3:
            end = code.find(mark, at)
            if end < 0:
                continue
        else:
            if at <= unclosed.get(mark, -1):                  # no closing quote on this line: already looked
                continue
            end = _INSIDE[mark].match(code, at).end()
            if code[end:end + 1] != mark:
                unclosed[mark] = end
                continue
        if mark[0] in '"\'`':
            at, text = end + len(mark), code[start:end]
            lead = code[max(0, lead_at - 80):lead_at]
            docstring = len(mark) == 3 and lead.rstrip()[-1:] not in ('(', ',', '[', '=', '+', '{')
            literals.append(Literal(lead_at, at, text, docstring or bool(_SHOWN.search(lead))))
            if '{' in text and '(' in text and (mark == '`' or 'f' in letters):
                continue                                      # f'{os.remove(p)}' runs what is in it
        parts += [code[last:start], ' ' * (end - start)]
        last = end
    return ''.join(parts) + code[last:], literals


def _listed(blank: str, literals: list) -> list[str]:
    """Lists made only of strings, as commands: ``args = ['git', 'push']``."""
    out, at = [], 0
    for _ in range(200):
        at = blank.find('[', at) + 1
        stop = blank.find(']', at, at + CODE_WINDOW) if at else -1
        if not at:
            break
        if stop > at and re.fullmatch(r'[\s,\'"rbuRBU]*', blank[at:stop]):
            out.append(_quoted(x.text for x in literals if at <= x.start < stop))
    return out


def _quoted(words) -> str:
    return ' '.join("'" + w.replace("'", '') + "'" for w in words)


def literal_runs(code: str, blank: str):
    """(start, end, shell text, whether all of it was written out) for each runner given a literal or a list."""
    at = 0
    for _ in range(2000):
        call = _RUNS.search(blank, at)
        if not call:
            return
        at = call.end()
        if code.startswith('[', at):
            stop = blank.find(']', at, at + CODE_WINDOW)
            stop = stop if stop >= 0 else min(len(code), at + CODE_WINDOW)
            words = [next((g for g in m.groups() if g is not None), '') for m in _LITERAL.finditer(code[at + 1:stop])]
            yield call.start(), stop + 1, _quoted(words), bool(re.fullmatch(r'[\s,\'"rbuRBU]*', blank[at + 1:stop]))
            at = stop
        else:
            m = _LITERAL.match(code, at)
            if m:
                text, at = next((g for g in m.groups() if g is not None), ''), m.end()
                whole = code[at:at + 40].lstrip()[:1] in (',', ')') and not ('{' in text and 'f' in m.group(0)[:2].lower())
                yield call.start(), at, text, whole


def run_from_code(code: str, blank: str = '', literals=None) -> list[str]:
    """Shell text that code hands to a command runner: a literal, a list of words, or, when the runner is given a
    variable, every string in the code that could be the command."""
    if literals is None:
        blank, literals = read_code(code)
    runs = list(literal_runs(code, blank))
    out = [text for _s, _e, text, _w in runs]
    if _RUNS_VALUE.search(blank) or any(code[end:end + 40].lstrip()[:1] in ('+', '%') for _s, end, _t, _w in runs):
        held = [x.text for x in literals if not x.shown and ' ' in x.text.strip()][:500]
        out += [t for t in held + _listed(blank, literals) if not _DEPLOY_TASK.match(t.split()[0].strip("'").lower() if t.split() else '')]
    return out


def _target(code: str, blank: str, at: int, depth: int = 0) -> str:
    """'local', 'remote' or 'unknown' for the address given to a request at ``at``."""
    at = _URL_ARG.match(code, at).end()
    m = _LITERAL.match(code, at)
    if m:
        url = next((g for g in m.groups() if g is not None), '')
        return 'local' if _LOCAL_URL.match(url) else 'unknown' if url[:1] in ('{', '$', '') else 'remote'
    name = re.compile(r'[A-Za-z_]\w{0,60}(?=\s{0,8}[,)+])').match(code, at)
    if not name or depth:
        return 'unknown'
    held = {_target(code, blank, m.end(), 1) for m in list(re.finditer(rf'\b{name.group(0)}\s{{0,8}}=(?!=)', blank))[:20]}
    return held.pop() if len(held) == 1 else 'unknown'


def _posts(code: str, blank: str) -> bool:
    """A request that carries something to another machine. A test client, a relative address and this machine are not."""
    for count, m in enumerate(_POSTS.finditer(blank)):
        if count >= 200:
            return True
        who = (m.group(1) or '').lower()
        if not who and not _POST_BODY.search(code[m.end():m.end() + 2000].split(')', 1)[0]):
            continue
        place = _target(code, blank, m.end())
        if place == 'remote' or place == 'unknown' and who not in ('session', 'client'):
            return True
    return False


def code_kinds(code: str, depth: int = 0, script: bool = False) -> set:
    """Kinds of act in program text. A whole script file (``script``) that posts to some API is ordinary; there only a post
    to a known message service, or mail, counts."""
    found = set()
    blank, literals = read_code(code)
    if _CODE_SPEND.search(blank):
        found.add(SPEND)
    if _MAIL.search(blank) or 'smtplib' in blank and _MAIL_NAMED.search(blank) or _posts(code, blank) and (not script or _SEND_HOSTS.search(code)):
        found.add(MESSAGE)
    if _CODE_DELETE.search(blank) or any(_SQL_START.search(x.text) for x in literals if not x.shown):
        found.add(DELETE)
    if depth < 2:
        for text in run_from_code(code, blank, literals):
            reader = _Reader()
            reader.read(text)
            found |= {_kind(cmd) for cmd in reader.out if not INTERPRETER_RX.match(cmd.program)}
    found.discard(None)
    return found


_LOOSE = ((SPEND, re.compile(r'\bstripe\s{1,20}(?:\S{1,80}\s{1,20})?(?:create|refund|charge|pay|confirm|capture|transfer)\b', re.I)),
          (MESSAGE, re.compile(r'\b(?:imsg\s{1,20}send|sendmail|hermes\s{1,20}send)\b', re.I)),
          (PUBLISH, re.compile(r'\bgit\s{1,20}push\b|\b(?:netlify|wrangler|vercel|firebase|flyctl)\s{1,20}deploy\b', re.I)),
          (DELETE, re.compile(r'(?:^|[;&|(\s])(?:rm|rmdir|trash|shred|unlink|srm)\s', re.I)))


def command_kinds(text: str, folder: str = '') -> set:
    """Every kind of act in this shell text, and in the script files it runs (``folder``: where it runs, when known).
    Text that does not read cleanly (an open quote) is also matched loosely."""
    cmds, clean = commands(text)
    found = {_kind(cmd) for cmd in cmds} | script_kinds(cmds, folder)
    if not clean:
        found |= {kind for kind, rx in _LOOSE if rx.search(text)}
    found.discard(None)
    return found


# ------------------------------------------------------------------------------ files a command writes
_WRITE_LAST = {'cp', 'mv', 'ln', 'install', 'rsync', 'ditto', 'scp'}
_WRITE_ALL = _DELETERS | {'touch', 'truncate', 'tee', 'chmod', 'chown', 'mkdir', 'xattr', 'chflags'}


def written_paths(cmds: list) -> list[str]:
    """Paths the commands write, with ``cd`` applied to relative ones. Home and variables stay as written."""
    out = []
    for cmd in cmds:
        program, words, cwd = cmd.program, cmd.plain(), cmd.cwd
        paths = list(cmd.writes)
        if program in _WRITE_LAST:
            into = [cmd.args[k + 1] for k, w in enumerate(cmd.args[:-1]) if w in ('-t', '--target-directory')]
            paths += into or words[-1:]
            if program == 'mv':
                paths += words[:-1]
        elif program in _WRITE_ALL:
            paths += words
        elif program == 'dd':
            paths += [w[3:] for w in words if w.startswith('of=')]
        elif program == 'json.tool':                         # infile outfile
            paths += words[1:2]
        elif program in ('curl', 'wget', 'tar', 'unzip', 'sort'):
            names = {'curl': ('-o', '--output'), 'wget': ('-O', '--output-document', '-P'), 'tar': _tar_writes(cmd.args),
                     'unzip': ('-d',), 'sort': ('-o', '--output')}[program]
            paths += [cmd.args[k + 1] for k, w in enumerate(cmd.args[:-1]) if w in names]
        elif program in ('sed', 'perl', 'gsed') and any(re.match(r'^-[a-zA-Z]*i|^--in-place', w) for w in cmd.args):
            paths += words
        out += [_join(cwd, p) for p in paths]
    return out


def _tar_writes(args: list) -> tuple:
    """The options of this tar call whose value is written: the folder when it unpacks, the archive when it makes one."""
    flags = [w for k, w in enumerate(args) if re.match(r'^-[A-Za-z]+$', w) or k == 0 and re.match(r'^[A-Za-z]+$', w)]
    if any('x' in w for w in flags) or {'--extract', '--get'} & set(args):
        return ('-C', '--directory')
    if any(set('cru') & set(w) for w in flags) or {'--create', '--append', '--update'} & set(args):
        return ('--file',) + tuple(w for w in flags if w.endswith('f'))
    return ()


def _join(cwd: str, path: str) -> str:
    return path if not cwd or path.startswith(('/', '~', '$')) else os.path.normpath(cwd + '/' + path)
