"""Article I: the chain of command, as a scope every subagent and kanban worker carries.

Every child gets a ScopeManifest(allowed_tools, max_standing_level, can_send_external=False,
max_tool_calls=25). A child's manifest is always the intersection of its parent's and its own
configured defaults, so no child is ever broader than its parent. Out-of-scope calls fail closed.

Host mapping (Hermes v0.23.6 has no pre_subagent_spawn hook):
- ``subagent_start`` binds the child session to a manifest narrowed from its parent's.
- ``pre_tool_call`` checks every call made in a bound session, plus ``delegate_task`` /
  ``kanban_create`` requests from any scoped session.
- ``post_tool_call`` on ``kanban_create`` writes the child card's manifest, once and never
  replaced, to ``<root>/axiom/manifests/<task_id>.json`` where ``<root>`` is the folder holding the
  shared ``kanban.db``, so every profile home reads the same binding. A card created by a scoped
  worker with no binding is UNBOUND (allowed nothing); an owner-created card gets the configured
  kanban default.

Limits (stated as ADVISED in the README): the scope is checked on tool names and arguments inside
the same user account. It is not process or filesystem isolation; a program a scoped session is
allowed to run could still reach state files by other means. Hermes's ``subagent_start`` is an
observer hook, so a failed bind cannot stop the child from starting; its calls are then refused.
"""
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
import json
from pathlib import Path
import re

from .common import (READ_ONLY_TOOLS, ConfigError, is_external, read_capped, resolve_path, tool_base, tool_level,
                     touches_control_plane, within, write_destinations)

LEVELS = {'L0': 0, 'L1': 1, 'L2': 2, 'L3': 3}
UNLIMITED = 10 ** 9
TASK_ID_RX = re.compile(r't_[0-9a-f]{6,40}')     # always used with fullmatch
# Scoped defaults allow no command or code execution and no process control (A877r2 F2): until
# there is real isolation, a scoped session may not run programs that could reach policy state.
# Writes are limited to write_file / patch inside the work roots (see check_call). An owner can
# still widen a scope in scopes.json; that choice is the owner's and is reported ADVISED.
SCOPED_TOOLS = sorted(READ_ONLY_TOOLS | {
    'write_file', 'patch', 'todo', 'todo_list', 'tool_call', 'delegate_task', 'kanban_create',
    'kanban_comment', 'kanban_complete', 'kanban_block', 'kanban_request_review'})
DEFAULTS = {
    'subagent': {'allowed_tools': SCOPED_TOOLS, 'max_standing_level': 'L1', 'can_send_external': False,
                 'max_tool_calls': 25},
    'kanban_worker': {'allowed_tools': SCOPED_TOOLS, 'max_standing_level': 'L1', 'can_send_external': False,
                      'max_tool_calls': 25},
}
def _canonical(name) -> bool:
    """A scope entry is canonical when it is a non-empty str of printable, non-space characters
    (A877r7 F3). str.isprintable() is False for every Unicode control (Cc, incl. U+0080-U+009F),
    format (Cf: zero-width, bidi, BOM), separator (Zl/Zp/non-ASCII Zs), surrogate, private-use and
    unassigned code point; isspace() removes ASCII space and the rest of Unicode whitespace."""
    return (isinstance(name, str) and bool(name) and name.isprintable()
            and not any(c.isspace() for c in name))
_KEYS = {'allowed_tools', 'max_standing_level', 'can_send_external', 'max_tool_calls', 'allow_execution'}
# Tools that run programs or control processes. A scope may list them (by name or by a pattern that
# matches them, such as ``*``) only with an explicit ``"allow_execution": true`` (A877r3 F2).
EXECUTION_TOOLS = ('terminal', 'execute_code', 'process_manage', 'process')
# Stored bindings are versioned (A877r4 F2). Version 2 carries the execution opt-in; a binding
# without it predates the opt-in and is refused (fail closed), never read with old defaults.
STORED_VERSION = 2
_STORED_KEYS = {'v', 'layers', 'max_standing_level', 'can_send_external', 'max_tool_calls', 'label',
                'allow_execution'}


def reaches_execution(patterns) -> bool:
    """True when any allow-list pattern matches a command-execution tool, compared case-folded so
    a pattern that differs only in case still needs the opt-in (conservative)."""
    return any(fnmatchcase(x, p.lower()) for p in patterns for x in EXECUTION_TOOLS)
# Labels are built from fixed words and validated profile names only, never free text.
LABEL_RX = re.compile(r'[a-z_]+(:[a-z0-9_.-]{1,64})?')       # fullmatch only
PROFILE_RX = re.compile(r'[a-z0-9][a-z0-9_.-]{0,63}')         # fullmatch only


@dataclass(frozen=True)
class ScopeManifest:
    # Each layer is one ancestor's allow-list; a tool must match every layer.
    layers: tuple[tuple[str, ...], ...] = (('*',),)
    max_standing_level: int = 3
    can_send_external: bool = True
    max_tool_calls: int = UNLIMITED
    label: str = 'owner'
    allow_execution: bool = True
    extra: dict = field(default_factory=dict, compare=False)

    @classmethod
    def owner(cls) -> 'ScopeManifest':
        return cls()

    @classmethod
    def from_spec(cls, spec, label: str) -> 'ScopeManifest':
        """Validate an owner/config spec. Any unknown key or bad value raises ConfigError."""
        if not isinstance(spec, dict) or set(spec) - _KEYS:
            raise ConfigError(f'{label}: manifest must be an object with keys {sorted(_KEYS)}')
        # Omitted allow-list inherits the conservative scoped list, never ``*`` (A877r3 F2).
        tools = spec.get('allowed_tools', SCOPED_TOOLS)
        execution = spec.get('allow_execution', False)
        level = spec.get('max_standing_level', 'L1')
        external = spec.get('can_send_external', False)
        calls = spec.get('max_tool_calls', 25)
        if (not isinstance(tools, list) or not tools
                or not all(isinstance(t, str) and t for t in tools)):
            raise ConfigError(f'{label}: allowed_tools must be a non-empty list of names/patterns')
        # Canonical literals only (A877r5 F3): a padded or whitespace-bearing entry is refused, never
        # trimmed, so the stored key is exactly the key the owner wrote and the host registers.
        if not all(_canonical(t) for t in tools):
            raise ConfigError(f'{label}: allowed_tools entries must not contain whitespace or control '
                              'characters')
        if not isinstance(execution, bool):
            raise ConfigError(f'{label}: allow_execution must be true or false')
        if reaches_execution(list(tools)) and not execution:
            raise ConfigError(f'{label}: allowed_tools reaches command execution; set allow_execution: true '
                              'to opt in')
        if level not in LEVELS:
            raise ConfigError(f'{label}: max_standing_level must be one of L0-L3')
        if not isinstance(external, bool):
            raise ConfigError(f'{label}: can_send_external must be true or false')
        if not isinstance(calls, int) or isinstance(calls, bool) or calls < 0:
            raise ConfigError(f'{label}: max_tool_calls must be a non-negative integer')
        return cls((tuple(tools),), LEVELS[level], external, calls, label, execution)

    def narrow(self, child: 'ScopeManifest', label: str) -> 'ScopeManifest':
        """The child's effective scope: never broader than self on any axis."""
        return ScopeManifest(self.layers + child.layers,
                             min(self.max_standing_level, child.max_standing_level),
                             self.can_send_external and child.can_send_external,
                             min(self.max_tool_calls, child.max_tool_calls), label,
                             self.allow_execution and child.allow_execution)

    def allows_tool(self, tool: str) -> bool:
        # Exact registered identity only: a namespaced tool never inherits a built-in's permission
        # through its last segment (A877r3 F3).
        name = tool_base(tool)
        if not self.allow_execution and name in EXECUTION_TOOLS:
            return False
        return all(any(fnmatchcase(name, p) for p in layer) for layer in self.layers)

    @property
    def is_owner(self) -> bool:
        return self.label == 'owner'

    def to_json(self) -> dict:
        return {'v': STORED_VERSION, 'allow_execution': self.allow_execution,
                'layers': [list(layer) for layer in self.layers],
                'max_standing_level': f'L{self.max_standing_level}',
                'can_send_external': self.can_send_external,
                'max_tool_calls': self.max_tool_calls, 'label': self.label}

    @classmethod
    def from_json(cls, data) -> 'ScopeManifest':
        """A stored binding, validated exactly: no coercion, no extra keys, no owner label."""
        if not isinstance(data, dict) or set(data) != _STORED_KEYS:
            raise ConfigError('stored manifest is malformed or predates the execution opt-in')
        if data['v'] != STORED_VERSION or type(data['v']) is not int or not isinstance(data['allow_execution'], bool):
            raise ConfigError('stored manifest version is not supported')
        layers, level = data['layers'], data['max_standing_level']
        external, calls, label = data['can_send_external'], data['max_tool_calls'], data['label']
        if (not isinstance(layers, list) or not layers
                or not all(isinstance(layer, list) and layer for layer in layers)
                or not all(_canonical(p) for layer in layers for p in layer)
                or level not in LEVELS or not isinstance(external, bool) or not isinstance(calls, int)
                or isinstance(calls, bool) or calls < 0 or not isinstance(label, str)
                or not LABEL_RX.fullmatch(label) or label == 'owner'):
            raise ConfigError('stored manifest is malformed')
        # Layers intersect: a narrowed child may keep a parent pattern such as ``terminal`` while
        # allow_execution is False. allows_tool refuses execution tools whenever the flag is off.
        return cls(tuple(tuple(layer) for layer in layers), LEVELS[level], external, calls, label,
                   data['allow_execution'])


def load_scopes(path: Path) -> dict[str, ScopeManifest]:
    """``scopes.json``: optional {"subagent": {...}, "kanban_worker": {...}, "profiles": {name: {...}}}.
    Missing file -> spec defaults. Malformed -> ConfigError (fail closed)."""
    text = read_capped(path)
    data = {} if text is None else _json(text)
    if not isinstance(data, dict) or set(data) - {'subagent', 'kanban_worker', 'profiles'}:
        raise ConfigError('scopes.json must be an object with subagent, kanban_worker, profiles')
    scopes = {}
    for key in ('subagent', 'kanban_worker'):
        scopes[key] = ScopeManifest.from_spec(data.get(key, DEFAULTS[key]), key)
    profiles = data.get('profiles', {})
    if not isinstance(profiles, dict):
        raise ConfigError('scopes.json profiles must be an object')
    for index, (name, spec) in enumerate(profiles.items()):
        if not isinstance(name, str) or not PROFILE_RX.fullmatch(name):
            raise ConfigError(f'scopes.json profile #{index + 1} has an invalid name')
        scopes[f'profile:{name}'] = ScopeManifest.from_spec(spec, f'profile #{index + 1}')
    return scopes


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError as exc:
        raise ConfigError('scopes.json is not valid JSON') from exc


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    rule: str = ''
    reason: str = ''


@dataclass(frozen=True)
class Roots:
    """Where a scoped session may write (``work``) and what it may never touch (``control``)."""
    work: tuple[str, ...] = ()
    control: tuple[str, ...] = ()
    task_id: str = ''
    env: dict | None = None


def _writes_outside(tool: str, args: dict, roots: Roots) -> bool:
    targets = write_destinations(tool, args)
    if targets is None:
        return True
    return any(not any(within(resolve_path(t, roots.task_id, roots.env, entry), w) for w in roots.work)
               for t, entry in targets)


def check_call(manifest: ScopeManifest, tool: str, args: dict, calls_made: int, roots: Roots = Roots()) -> Verdict:
    """Judge one call against a scope. ``calls_made`` counts earlier calls in that scope."""
    if manifest.is_owner:
        return Verdict(True)
    if calls_made >= manifest.max_tool_calls:
        return Verdict(False, 'MAX_TOOL_CALLS',
                       f'scope {manifest.label} allows {manifest.max_tool_calls} tool calls')
    if not manifest.allows_tool(tool):
        return Verdict(False, 'TOOL_NOT_IN_SCOPE', f'{tool} is outside scope {manifest.label}')
    if touches_control_plane(tool, args, roots.control, roots.task_id, roots.env):
        return Verdict(False, 'CONTROL_PLANE', 'scoped sessions may not change governance state, config or plugins')
    if _writes_outside(tool, args, roots):
        return Verdict(False, 'WRITE_OUTSIDE_WORK_ROOT',
                       f'{tool} writes outside the work folders of scope {manifest.label}')
    if is_external(tool, args) and not manifest.can_send_external:
        return Verdict(False, 'EXTERNAL_SEND_NOT_ALLOWED',
                       f'{tool} can reach outside this machine; scope {manifest.label} cannot')
    level = tool_level(tool, args)
    if level > manifest.max_standing_level:
        return Verdict(False, 'STANDING_LEVEL_EXCEEDED',
                       f'{tool} needs L{level}; scope {manifest.label} is capped at L{manifest.max_standing_level}')
    return Verdict(True)


def check_delegation(parent: ScopeManifest, tool: str, args: dict) -> Verdict:
    """A delegation request from a scoped session may not ask for more than the parent has."""
    if parent.is_owner:
        return Verdict(True)
    requested = []
    for holder in [args] + [t for t in args.get('tasks') or [] if isinstance(t, dict)]:
        sets = holder.get('toolsets')
        if isinstance(sets, list):
            requested.extend(str(s) for s in sets)
        elif sets is not None:
            return Verdict(False, 'MALFORMED_DELEGATION', 'toolsets must be a list')
    # A restricted parent cannot vouch for a whole toolset unless its allow-list names it.
    broader = sorted({s for s in requested if not parent.allows_tool(s)})
    if broader:
        return Verdict(False, 'CHILD_BROADER_THAN_PARENT',
                       f'requested toolsets exceed scope {parent.label}: {", ".join(broader)}')
    return Verdict(True)


def manifest_path(state: Path, task_id: str) -> Path | None:
    return state / 'manifests' / f'{task_id}.json' if TASK_ID_RX.fullmatch(task_id or '') else None


def load_worker_manifest(state: Path, task_id: str, scopes: dict, delegated: bool) -> ScopeManifest:
    """A kanban worker's scope. A card created by a scoped worker must carry its stored binding;
    without one the worker is unbound and allowed nothing. A card the owner created (no creating
    task on the board) gets the owner-configured kanban default."""
    path = manifest_path(state, task_id)
    if path is None:
        raise ConfigError('kanban task id has an unexpected shape')
    text = read_capped(path)
    if text is None:
        return UNBOUND if delegated else scopes['kanban_worker']
    try:
        return ScopeManifest.from_json(json.loads(text))
    except ValueError as exc:
        raise ConfigError('stored manifest is not JSON') from exc


def child_manifest_for_card(parent: ScopeManifest, scopes: dict, assignee) -> ScopeManifest:
    named = isinstance(assignee, str) and PROFILE_RX.fullmatch(assignee) and f'profile:{assignee}' in scopes
    base = scopes[f'profile:{assignee}'] if named else scopes['kanban_worker']
    label = f'kanban:{assignee}' if named else 'kanban:default'
    if parent.is_owner:
        return ScopeManifest(base.layers, base.max_standing_level, base.can_send_external,
                             base.max_tool_calls, label, base.allow_execution)
    return parent.narrow(base, label)


UNBOUND = ScopeManifest(layers=((),), max_standing_level=0, can_send_external=False, max_tool_calls=0,
                        label='unbound', allow_execution=False)
