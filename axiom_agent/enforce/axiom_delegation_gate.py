"""Article I: the chain of command, as a scope every subagent and kanban worker carries.

Every child gets a ScopeManifest(allowed_tools, max_standing_level, can_send_external=False,
max_tool_calls=25). A child's manifest is always the intersection of its parent's and its own
configured defaults, so no child is ever broader than its parent. Out-of-scope calls fail closed.

Host mapping (Hermes v0.23.6 has no pre_subagent_spawn hook):
- ``subagent_start`` binds the child session to a manifest narrowed from its parent's.
- ``pre_tool_call`` checks every call made in a bound session, plus ``delegate_task`` /
  ``kanban_create`` requests from any scoped session.
- ``post_tool_call`` on ``kanban_create`` writes the child card's manifest to
  ``<HERMES_HOME>/axiom/manifests/<task_id>.json``; the worker process (``HERMES_KANBAN_TASK``)
  loads it, or the configured kanban default when there is none.
"""
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
import json
from pathlib import Path
import re

from . import trust
from .common import ConfigError, is_outbound, read_capped, tool_base, tool_level

LEVELS = {'L0': 0, 'L1': 1, 'L2': 2, 'L3': 3}
UNLIMITED = 10 ** 9
TASK_ID_RX = re.compile(r'^t_[0-9a-f]{6,40}$')
DEFAULTS = {
    'subagent': {'allowed_tools': ['*'], 'max_standing_level': 'L1', 'can_send_external': False,
                 'max_tool_calls': 25},
    'kanban_worker': {'allowed_tools': ['*'], 'max_standing_level': 'L1', 'can_send_external': False,
                      'max_tool_calls': 25},
}
_KEYS = {'allowed_tools', 'max_standing_level', 'can_send_external', 'max_tool_calls'}


@dataclass(frozen=True)
class ScopeManifest:
    # Each layer is one ancestor's allow-list; a tool must match every layer.
    layers: tuple[tuple[str, ...], ...] = (('*',),)
    max_standing_level: int = 3
    can_send_external: bool = True
    max_tool_calls: int = UNLIMITED
    label: str = 'owner'
    extra: dict = field(default_factory=dict, compare=False)

    @classmethod
    def owner(cls) -> 'ScopeManifest':
        return cls()

    @classmethod
    def from_spec(cls, spec, label: str) -> 'ScopeManifest':
        """Validate an owner/config spec. Any unknown key or bad value raises ConfigError."""
        if not isinstance(spec, dict) or set(spec) - _KEYS:
            raise ConfigError(f'{label}: manifest must be an object with keys {sorted(_KEYS)}')
        tools = spec.get('allowed_tools', ['*'])
        level = spec.get('max_standing_level', 'L1')
        external = spec.get('can_send_external', False)
        calls = spec.get('max_tool_calls', 25)
        if (not isinstance(tools, list) or not tools
                or not all(isinstance(t, str) and t.strip() for t in tools)):
            raise ConfigError(f'{label}: allowed_tools must be a non-empty list of names/patterns')
        if level not in LEVELS:
            raise ConfigError(f'{label}: max_standing_level must be one of L0-L3')
        if not isinstance(external, bool):
            raise ConfigError(f'{label}: can_send_external must be true or false')
        if not isinstance(calls, int) or isinstance(calls, bool) or calls < 0:
            raise ConfigError(f'{label}: max_tool_calls must be a non-negative integer')
        return cls((tuple(t.strip().lower() for t in tools),), LEVELS[level], external, calls, label)

    def narrow(self, child: 'ScopeManifest', label: str) -> 'ScopeManifest':
        """The child's effective scope: never broader than self on any axis."""
        return ScopeManifest(self.layers + child.layers,
                             min(self.max_standing_level, child.max_standing_level),
                             self.can_send_external and child.can_send_external,
                             min(self.max_tool_calls, child.max_tool_calls), label)

    def allows_tool(self, tool: str) -> bool:
        base = tool_base(tool)
        return all(any(fnmatchcase(tool, p) or fnmatchcase(base, p) for p in layer) for layer in self.layers)

    @property
    def is_owner(self) -> bool:
        return self.label == 'owner'

    def to_json(self) -> dict:
        return {'layers': [list(layer) for layer in self.layers],
                'max_standing_level': f'L{self.max_standing_level}',
                'can_send_external': self.can_send_external,
                'max_tool_calls': self.max_tool_calls, 'label': self.label}

    @classmethod
    def from_json(cls, data) -> 'ScopeManifest':
        try:
            layers = tuple(tuple(str(p).lower() for p in layer) for layer in data['layers'])
            level = LEVELS[data['max_standing_level']]
            external, calls, label = data['can_send_external'], data['max_tool_calls'], data['label']
        except (KeyError, TypeError) as exc:
            raise ConfigError('stored manifest is malformed') from exc
        if (not layers or not all(layers) or not isinstance(external, bool) or not isinstance(calls, int)
                or isinstance(calls, bool) or calls < 0 or not isinstance(label, str) or label == 'owner'):
            raise ConfigError('stored manifest is malformed')
        return cls(layers, level, external, calls, label)


def load_scopes(path: Path) -> dict[str, ScopeManifest]:
    """``scopes.json``: optional {"subagent": {...}, "kanban_worker": {...}, "profiles": {name: {...}}}.
    Missing file -> spec defaults. Malformed -> ConfigError (fail closed)."""
    text = read_capped(Path(trust.locked(path.name) or path), owned=True)
    data = {} if text is None else _json(text)
    if not isinstance(data, dict) or set(data) - {'subagent', 'kanban_worker', 'profiles'}:
        raise ConfigError('scopes.json must be an object with subagent, kanban_worker, profiles')
    scopes = {}
    for key in ('subagent', 'kanban_worker'):
        scopes[key] = ScopeManifest.from_spec(data.get(key, DEFAULTS[key]), key)
    profiles = data.get('profiles', {})
    if not isinstance(profiles, dict):
        raise ConfigError('scopes.json profiles must be an object')
    for name, spec in profiles.items():
        scopes[f'profile:{name}'] = ScopeManifest.from_spec(spec, f'profile:{name}')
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


def check_call(manifest: ScopeManifest, tool: str, args: dict, calls_made: int) -> Verdict:
    """Judge one call against a scope. ``calls_made`` counts earlier calls in that scope."""
    if manifest.is_owner:
        return Verdict(True)
    if calls_made >= manifest.max_tool_calls:
        return Verdict(False, 'MAX_TOOL_CALLS',
                       f'scope {manifest.label} allows {manifest.max_tool_calls} tool calls')
    if not manifest.allows_tool(tool):
        return Verdict(False, 'TOOL_NOT_IN_SCOPE', f'{tool} is outside scope {manifest.label}')
    if is_outbound(tool) and not manifest.can_send_external:
        return Verdict(False, 'EXTERNAL_SEND_NOT_ALLOWED', f'scope {manifest.label} cannot send externally')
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
            requested.extend(str(s).lower() for s in sets)
        elif sets is not None:
            return Verdict(False, 'MALFORMED_DELEGATION', 'toolsets must be a list')
    # A restricted parent cannot vouch for a whole toolset unless its allow-list names it.
    broader = sorted({s for s in requested if not parent.allows_tool(s)})
    if broader:
        return Verdict(False, 'CHILD_BROADER_THAN_PARENT',
                       f'requested toolsets exceed scope {parent.label}: {", ".join(broader)}')
    return Verdict(True)


def manifest_path(state: Path, task_id: str) -> Path | None:
    return state / 'manifests' / f'{task_id}.json' if TASK_ID_RX.match(task_id or '') else None


def load_worker_manifest(state: Path, task_id: str, scopes: dict) -> ScopeManifest:
    """A kanban worker's scope: the card's stored manifest, else the kanban default."""
    path = manifest_path(state, task_id)
    if path is None:
        raise ConfigError('HERMES_KANBAN_TASK is not a task id')
    text = read_capped(path)
    if text is None:
        return scopes['kanban_worker']
    try:
        return ScopeManifest.from_json(json.loads(text))
    except ValueError as exc:
        raise ConfigError('stored manifest is not JSON') from exc


def child_manifest_for_card(parent: ScopeManifest, scopes: dict, assignee) -> ScopeManifest:
    base = scopes.get(f'profile:{assignee}', scopes['kanban_worker']) if isinstance(assignee, str) \
        else scopes['kanban_worker']
    if parent.is_owner:
        return ScopeManifest(base.layers, base.max_standing_level, base.can_send_external,
                             base.max_tool_calls, f'kanban:{assignee or "unassigned"}')
    return parent.narrow(base, f'kanban:{assignee or "unassigned"}')
