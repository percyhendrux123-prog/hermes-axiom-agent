# Axiom Agent

Adds the nine-article Axiom Doctrine to each Hermes model turn, reports which
articles have a loaded, enabled enforcer, and enforces three articles itself:

- **I. The chain of command**: every subagent and kanban worker runs inside a
  scope that is never broader than its parent's.
- **II. The instruction boundary**: after a turn reads untrusted content,
  consequential actions in that turn wait for the owner's approval.
- **IX. Secrets stay secret**: outbound calls carrying a key, token, card number,
  SSN or bank number are blocked; internal logs and handoffs are redacted.

These gates ship in **log-only** mode. They record what they would block, hold or
redact and change nothing until the owner sets `enforcement: enforce`.

## The nine articles

| No. | Article | Enforcer | How |
|---|---|---|---|
| I | The chain of command | this plugin | `pre_tool_call` scope gate, bound by `subagent_start` and kanban card manifests |
| II | The instruction boundary | this plugin | `pre_tool_call` taint mark and hold through Hermes's approval gate |
| III | The gate | hermes-axioma or hermes-gatekeeper; the report lists which | separate plugins |
| IV | Proof over claims | standing | separate plugin |
| V | Trust is earned | standing | separate plugin |
| VI | Every refusal is recorded | tripwire | separate plugin (this plugin also writes its own refusals) |
| VII | Work is handed off, not dropped | handydandy | separate plugin |
| VIII | Messages follow the owner's rules | hermes-gatekeeper | separate plugin |
| IX | Secrets stay secret | this plugin | `pre_tool_call` block (outbound) and `modify` redaction (internal records) |

A label says only what it proves: LOADED (an enforcer is on; nothing proven),
TESTED (this plugin's gate runs in `enforcement: enforce` and its named test,
`tests/test_doctrine_enforcers.py`, ships with it) or ENFORCED (TESTED plus a
real BLOCK or HOLD for that article in `<HERMES_HOME>/axiom/refusals.jsonl`).
Loading another plugin never reads above LOADED: hermes-axioma is an advisor,
handydandy a nudge and tripwire a recorder that fails open, by their own
manifests. What each gate does not cover is listed under
[Limits](#limits-advised-not-enforced); those parts are ADVISED, not ENFORCED.

[Read the complete doctrine](DOCTRINE.md). The root copy and the shipped
`axiom_agent/DOCTRINE.md` are byte-identical. Compact context extracts sentences
and action labels from that file; it does not maintain a separate wording source.

## Install

Requires Python 3.10+ on macOS or Linux and Hermes's documented plugin context APIs.
The safe-read guarantees need POSIX descriptor support; on a platform without it,
owner additions are reported unavailable and installed state as unknown.
Once the catalog entry is admitted:

```sh
hermes plugins install hermes-axiom-agent
hermes plugins enable hermes-axiom-agent
```

Installing this plugin does not install or enable any other enforcer plugin.
Its own gates start in log-only mode.

## Commands

- `/doctrine` or `/doctrine status`: nine-article install-state table.
- `/doctrine show`: the complete shipped doctrine, followed by owner additions.
- `/doctrine show 3` or `/doctrine show III`: the full text of one canonical article.
- `/doctrine plugins`: installed/enabled state and install commands for missing enforcers.

Example on a fresh install (default log-only mode, no other enforcer plugins loaded):

```text
No. | Article | Enforcer(s) | State
I | The chain of command | hermes-axiom-agent | LOADED (axiom-agent: log-only)
II | The instruction boundary | hermes-axiom-agent | LOADED (axiom-agent: log-only)
III | The gate | hermes-axioma, hermes-gatekeeper | ADVISED
IV | Proof over claims | standing | ADVISED
V | Trust is earned | standing | ADVISED
VI | Every refusal is recorded | tripwire | ADVISED
VII | Work is handed off, not dropped | handydandy | ADVISED
VIII | Messages follow the owner's rules | hermes-gatekeeper | ADVISED
IX | Secrets stay secret | hermes-axiom-agent | LOADED (axiom-agent: log-only)
LOADED=on, unproven; TESTED=gate+named test shipped; ENFORCED=TESTED+live refusal.
0 enforced, 0 tested, 3 loaded, 6 advised of 9
refusal log not read (gate not in enforce mode)
0 of 9 enforced on this install
```

For articles III to VIII the label is LOADED at most: it reports install state
and the plugin's own role (advisor, nudge, recorder), **not a security claim**.
Article III lists both names when both are loaded. For articles I, II and IX the
label follows this plugin's own `enforcement` setting and its evidence: LOADED
(log: recorded, never blocked), TESTED or ENFORCED (enforce; see above) or ADVISED
(off). Unknown runtime state for other plugins is treated as ADVISED. A malformed
`enforcement` value is treated as enforce, and the report says so.

### How plugin state is read

Enabled state comes only from the public `ctx.has_plugin()` runtime probe.
Standing is checked under both its catalog name `standing` and manifest name
`hermes-standing`. The probe is refreshed for every report and injected turn,
not during registration while other plugins may still be loading.

There is no documented context API for inventorying disabled plugins. To report
installed state, the plugin reads manifest metadata, without importing code,
from the documented `<HERMES_HOME>/plugins/` location: flat packages and one
category level, `plugin.yaml` or `plugin.yml`. It never reads another plugin's
settings, credentials or data. A loaded runtime probe also proves installation,
including pip/bundled plugins. An inactive pip/bundled install cannot be
inventoried this way; `not found` means not found in the user-plugin metadata,
not proof of absence everywhere. Unreadable, malformed, non-regular or oversized
metadata is reported conservatively as unknown. Manifest reads are limited to
65,536 characters each, and at most 1,024 directory entries are inspected per
report. A symlinked plugin directory (for example a development checkout) is
followed, as Hermes follows it; a symlinked manifest file is never read. Every
file is checked on the opened descriptor, so a swap between check and read is
refused. Only each manifest's top-level `name:` line is read, and the name must
be a plain plugin identifier; no YAML document is ever built, so anchors, aliases
and nesting cost nothing. The plugin declares no Python dependencies. The doctrine
report rewrites no config file and creates no directory; only the Article I, II
and IX gates write, and only under `<HERMES_HOME>/axiom/`.

### Configuration

Set these values through Hermes plugin settings or the plugin's namespace in
`config.yaml`:

```yaml
plugins:
  entries:
    hermes-axiom-agent:
      settings:
        inject: true
        form: compact
        enforcement: log      # off | log | enforce
```

`inject` defaults to `true`; `false` disables context injection, not `/doctrine`.
`form` is `compact` (default) or `full`. Compact canonical context is capped at
1,800 characters; full canonical context at 4,000, including a truncation note
when needed. Both forms include current article states. Invalid settings or an
unavailable settings reader skip injection, without blocking the turn.

The `pre_llm_call` hook returns only `{'context': text}`. Hermes appends that to
the current turn's user message; it is not a system-prompt replacement.

### Owner additions

The owner may create `<HERMES_HOME>/axiom-agent/doctrine.local.md`, for example:

```markdown
## X. Local review
Show evidence before sharing a result.

## XI. Plain language
Explain the next step without jargon.
```

The active home is resolved with `hermes_constants.get_hermes_home()`, never a
fixed path or an environment guess. The plugin does not create this file.
Additions are appended as owner-authored text, separate from the nine canonical
articles. They do not change enforcement counts or acquire an ENFORCED label.
Their entire injected section, including its label and truncation note, has a
separate 800-character cap. `/doctrine show` displays the owner file without the
context cap; `show n` selects only canonical articles I–IX. A missing or empty
file is fine. An unreadable or non-regular file (including a symbolic link, or an
`axiom-agent` folder that is a symbolic link) produces a brief notice without
exposing error details. Keep secrets and private
material out of additions: the text is sent
to the model as context by Hermes.

## Enforcement: Articles I, II and IX

All three gates run inside Hermes's `pre_tool_call` hook, the one hook that can
veto a tool call (`block`), send it to the owner's approval prompt (`approve`) or
rewrite its arguments (`modify`). Hermes v0.23.6 has no `pre_subagent_spawn`,
`post_tool_result` or `pre_handoff_write` hook, so those moments are mapped:

| Moment | Hook used |
|---|---|
| Subagent spawn | `pre_tool_call` on `delegate_task` checks the request; `subagent_start` binds the child's scope |
| Kanban worker spawn | `pre_tool_call` on `kanban_create`; `post_tool_call` stores the card's scope; `on_kanban_worker_spawned` records it; the worker's session is matched to its card by `HERMES_KANBAN_TASK`, or, when one Hermes process serves every worker, by the board's `owner_admitted` event for that session |
| Untrusted read | `pre_tool_call` on the read itself (marked before it runs) |
| Handoff and log writes | `pre_tool_call` `modify` on `write_file`/`patch` to handoff-like paths and on kanban/memory records |
| End of turn | `on_session_end` clears that turn's taint |

### Modes

`enforcement: log` (default) writes every would-be block, hold and redaction and
returns nothing, so no call is changed. `enforce` blocks, holds and redacts.
`off` disables the gates. In `enforce`, any error inside a gate (malformed
`scopes.json`, a bad protected pattern, a symlinked state folder, an unreadable
manifest, an unexpected exception) blocks the call and is recorded: the gates
fail closed. In `log`, the same error is recorded and the call proceeds.

### Article I: delegation scope

Every subagent and kanban worker carries a `ScopeManifest`: `allowed_tools`
(names or `fnmatch` patterns), `max_standing_level` (L0 read, L1 internal write,
L2 external send, L3 money), `can_send_external` (default false) and
`max_tool_calls` (default 25). A child's scope is the intersection of its
parent's and its own default on every axis, so no child is broader than its
parent, including grandchildren. A call outside scope is blocked with an Axioma
STOP, a failure is added to the actor's count in `standing.json`, and the refusal
is recorded. A delegation request asking for toolsets the parent's allow-list
does not name is blocked. A malformed or unreadable scope file, count file,
session store or kanban board blocks the call (fail closed).

Who is calling, in order (positive evidence only):

1. a subagent: its binding in `sessions/<hash>.json`, written once at
   `subagent_start` and never replaced. A subagent with no binding is UNBOUND; it
   never falls back to its parent worker's scope.
2. a kanban worker: the board's `owner_admitted` event whose `session_id` is this
   session and whose `db` is this home's `state.db`, for a card the board shows as
   created. If the process also carries `HERMES_KANBAN_TASK`, it must name the
   same card, else UNBOUND.
3. the owner: a top-level, non-kanban session in Hermes's session store.

Anything else is UNBOUND and may do nothing. A scope expires 7 days after it was
bound (UNBOUND from then on). The owner and UNBOUND sessions keep no quota row.

Scoped defaults allow reads, `write_file`, `patch`, todos, `tool_call`,
delegation and kanban records; they do not include `terminal`, `execute_code` or
`process_manage`. A scope that omits `allowed_tools` inherits these defaults, never
`*`. Any pattern in `scopes.json` that matches `terminal`, `execute_code` or
`process_manage` must also set `"allow_execution": true`, else the config is an
error (fail closed). Stored bindings record the opt-in and a format version
(`v: 2`); a binding written before this version has no opt-in and is refused,
which leaves that session or card UNBOUND until it is re-bound. Narrowing keeps
the opt-in only when every layer has it. Tool names are matched exactly as the
host registry keys them, case included: `Read_File` is not `read_file` and
`mcp__x__send` is not `send`. Only Hermes's own legacy aliases `todo`, `cronjob`,
`process` are read as `todo_list`, `cronjob_manage`, `process_manage`. Scoped writes must land in a work folder
(`HERMES_KANBAN_WORKSPACE` or `<home>/cache/scratch`), else
`WRITE_OUTSIDE_WORK_ROOT`, and may never touch policy state: the `axiom/` folders,
`config.yaml`, `plugins/`, `state.db` and `kanban.db` (`CONTROL_PLANE`). Paths are
resolved the way Hermes's file tools resolve them. A work folder that contains
policy state is a configuration error (fail closed).

Shared and profile state: bindings, manifests, counts and standing live in the
`axiom/` folder next to the shared `kanban.db` (the Hermes root), so every profile
home reads the same ones. Bindings written by an earlier version into a profile's
own `axiom/sessions/` are not read; those subagents are UNBOUND until rebound (start
them again).

Defaults can be changed in `<HERMES_HOME>/axiom/scopes.json`:

```json
{
  "subagent":      {"allowed_tools": ["read_file", "write_file", "patch"], "max_standing_level": "L1", "can_send_external": false, "max_tool_calls": 25},
  "kanban_worker": {"allowed_tools": ["read_file", "write_file", "patch"], "max_standing_level": "L1", "can_send_external": false, "max_tool_calls": 25},
  "profiles":      {"writer": {"allowed_tools": ["read_file", "write_file"], "max_tool_calls": 200}}
}
```

`profiles` sets the default for kanban cards assigned to that profile; a scoped
parent still narrows it. The owner's own session is unscoped.

### Article II: taint hold

Web search/extract/fetch, browser and computer-use tools, email and client-message
reads, webhook ingest, social signal reads, and terminal or code calls that fetch
from the network mark the turn `tainted_by_untrusted_input` with the source kind.
After that, in the same turn, any consequential call (an outbound send, a file
write or patch, a non-read-only terminal command, code execution, kanban/memory
writes, delegation, or any tool the gate does not know to be read-only) is
`HELD_FOR_OWNER_APPROVAL` through Hermes's own approval prompt with the CAUTION
"Untrusted external content read in this turn; consequential action requires
explicit owner confirmation." Each hold carries a per-call rule key, so one
approval never becomes a standing allowlist entry. Reading trusted files later in
the turn does not lower the taint; only a new turn starts clean. Without a turn
id, taint lasts for the whole session.

### Article IX: secret and PII guard

Detected: OpenAI, Anthropic, Stripe secret, GitHub, AWS access, Slack and Google
API key shapes; `Bearer` tokens; PEM private keys; high-entropy values over 24
characters next to key/secret/token/password words; US SSNs; Luhn-valid 13 to 19
digit card numbers with a card-network prefix; ABA routing numbers (checksum
verified) and account numbers next to a routing/account label; and one regex per
line from `<HERMES_HOME>/axiom/protected_patterns.txt`.

- Outbound calls (send/post/publish/reply tools, email and messaging connectors,
  web and browser tools, terminal or code calls that use a network client) that
  carry a finding are blocked with an Axioma STOP.
- Internal records (kanban comments, completions and blocks, memory, and
  `write_file`/`patch` to handoff, notes, journal, log or Markdown paths) are
  redacted inline as `[REDACTED:ARTICLE_IX:<RULE_ID>]` with a CAUTION event.
- Only the rule id and the SHA-256 of each matched snippet are recorded, never
  the snippet. Arguments too large (over 2,000,000 characters) or too deeply
  nested to scan are blocked when outbound.

### Records

All under `<HERMES_HOME>/axiom/`, files 0600, one JSON object per line:

- `refusals.jsonl`: `BLOCK`, `HOLD`, `WOULD_BLOCK`, `WOULD_HOLD`, `ERROR`, with
  `ts`, `article`, `verdict`, `signal` (STOP, CAUTION, WHISPER), `rule`, `tool`,
  `actor` (`owner`, `worker:subagent:<id>`, `worker:kanban:<task>`), a hashed
  `session`, `mode`, and `snippet_sha256` or `sources` where relevant.
- `ledger.jsonl`: `TAINT`, `SCOPE_BIND`, `REDACT`, `WOULD_REDACT`.
- Records are written by one background writer thread with a bounded queue (1024
  records); a gate callback only enqueues. A slow, stuck or failing audit file
  cannot delay or change a decision. If the queue is full the record is dropped
  and counted, and append failures go to stderr from the writer, so a gap in the
  record is possible under a stalled disk. Each line is one `O_APPEND` write,
  capped at 16 KB.
- `standing.json`: `actors.<actor>.failures` for Article I blocks.
- `manifests/<task_id>.json`: the scope stored for each kanban card.
- `sessions/<hash>.json` and `counts-log.json` / `counts-enforce.json`: bound
  subagent scopes (written once, never replaced) and per-scope call counts. Log
  and enforce count separately, so a day of logging does not start enforcement
  pre-spent. Each entry is `[count, first charge]`. A count file holds 4,096
  scopes; when full, only expired scopes (first charge over 7 days ago) are
  pruned, and if it is still full the gate fails closed rather than reset a live
  quota. A `tool_call` batch is charged one call plus one per inner call. All lock
  waits in one hook callback share a 3-second budget; past it the call fails
  closed.
- These files live next to the shared `kanban.db` (the Hermes root), so every
  profile home reads the same bindings and counts.

Session ids are stored only as a 12-character hash prefix.

### Limits (ADVISED, not ENFORCED)

- **Hook availability.** Hermes drops a plugin callback that raises or whose plugin
  host dies (fail open on the host side). The gates catch their own errors and
  fail closed, but they cannot act if Hermes never calls them, including in
  Hermes's safe-worker mode, which disables plugin hooks.
- **Who is calling.** Identity comes from positive evidence only (see Article I).
  `HERMES_KANBAN_TASK` alone is ambient process state and never grants a scope.
  `subagent_start` is an observer hook: a failed bind cannot stop the child from
  starting, but its calls are then refused.
- **Confinement is not isolation.** Scoped sessions are refused calls that name
  the governance files, Hermes config, plugins, `kanban.db` or `state.db`. That is
  a string check on tool arguments inside one user account, not process or
  filesystem isolation: a program a scoped session may run could still reach those
  files by other means. Scoped defaults leave out `terminal`, `execute_code` and
  `process_manage` for that reason; an owner who adds them back in `scopes.json`
  widens what a scoped session can reach. Article I confinement is ADVISED on
  that point.
- **Browser actions.** Browser, computer-use and URL-attach tools are untrusted
  reads and also EXTERNAL actions: scanned for secrets as outbound, held in a
  tainted turn, and refused to scopes that cannot send externally.
- **Terminal and code.** A command is read-only only when it is one simple command
  from a short list with no shell metacharacters; anything else counts as
  consequential. Secrets are scanned only when the command or code names a
  network client, so a secret sent by a program the command runs indirectly is not
  seen.
- **Kanban card scope.** The card's scope file is written by `post_tool_call`, an
  observer. If that write fails for a card a scoped worker created, its worker is
  UNBOUND (allowed nothing); an owner-created card gets the `kanban_worker`
  default. The failure is recorded.
- **Unknown tools.** Every call is classified by its effect: READ, WRITE, EXTERNAL
  or MONEY. A tool not recognised as a read or local write is EXTERNAL (level L2),
  and a name with a payment word is MONEY (L3). `todo` / `todo_list` and
  `cronjob` / `cronjob_manage` are judged by their arguments (list reads; pause,
  remove, cancel are local writes; create, update, run are EXTERNAL). A
  `tool_call` wrapper is parsed the way Hermes parses it; a malformed one is
  blocked for every session.
- **Patch destinations.** A V4A patch is checked at every path the host could
  touch: the union of Hermes's patch parser and its write pre-check headers, both
  ends of a Move, and the directory entry (not its target) for Delete and Move. A
  patch neither reading can parse is refused to scoped sessions.
- **Detection.** Pattern detection misses secrets with no known shape and no
  keyword nearby, and can flag look-alikes. Use `protected_patterns.txt` for
  owner-specific values.
- **State.** Taint lives in memory per plugin instance; a restart starts it clean.
  Live taint is never evicted: when the book is full it saturates and holds every
  consequential call until restart. Hermes's session finalize, reset and delete
  hooks retire a closed session's taint.
- **Card and SSN look-alikes.** A bare digit run counts as a card number only with
  card context nearby, a card-style grouping or a card field name, plus a real
  issuer prefix, length and Luhn check; a dashed SSN shape needs SSN context or
  field. A 40-character hex value is treated as a git object id only under a git
  field name or nearby git word and no credential word; under an `api_key` style
  field or next to `token`, `password` or similar it is a secret. Seeded benign
  fixtures (ticket ids, inventory ids, changelog SHAs, 1,000 each) produce no hits
  in the tests.
- **Hot install.** Restart Hermes after enabling this plugin. On a long-running
  Hermes process that loaded it through `hermes plugins enable` without a
  restart, the parent session's calls were gated but its subagent's tool calls
  did not reach the gate (observed 2026-12-05, log-only). The same flow passes
  through Hermes's real hook dispatch in a fresh process; see
  `tests/hermes_runtime_check.py` (run all parts with `sh tests/run_native_checks.sh`:
  owner, board-admitted worker, and audit-file contention in log and enforce
  modes, each under isolation off and host).
- **Patches.** A V4A patch is redacted only in its added lines, with lines split
  the way Hermes's patch parser splits them (LF only, one trailing CR stripped). A secret in a
  context or removed line cannot be rewritten without breaking the patch, so the
  call is blocked (`UNSAFE_PATCH_REDACTION`).

## What it will not do

- Make network, subprocess or model calls, or start background work.
- Read credentials, message history, tool results or unrelated owner files. The
  gates read tool-call arguments in memory and never store them.
- Import or run another plugin's code, install enforcers or change their settings.
- Write anywhere but `<HERMES_HOME>/axiom/`.
- Make any setup safe, compliant or correct merely by adding doctrine text or gates.

## Enforcer plugins

These are separate plugins with their own limits and configuration:

| Plugin | Install |
|---|---|
| [standing](https://github.com/percyhendrux123-prog/hermes-standing) | `hermes plugins install standing` |
| [hermes-axioma](https://github.com/percyhendrux123-prog/hermes-axioma) | `hermes plugins install hermes-axioma` |
| [tripwire](https://github.com/percyhendrux123-prog/hermes-tripwire) | `hermes plugins install tripwire` |
| [handydandy](https://github.com/percyhendrux123-prog/hermes-handydandy) | `hermes plugins install handydandy` |
| [hermes-gatekeeper](https://github.com/percyhendrux123-prog/hermes-gatekeeper) | `hermes plugins install hermes-gatekeeper` |

The install commands use catalog names. Until a plugin's catalog entry is
admitted, install it from its repository instead, for example
`hermes plugins install percyhendrux123-prog/hermes-standing`.

Enable a plugin explicitly after installing it. This package never does so.

## Contributor path

Work in a local checkout. `axiom_agent/doctrine.py` reads articles and extracts
compact rules; `context.py` handles caps and additions; `state.py` probes the
public host API and reads metadata; `service.py` serves the command and context
hook. `axiom_agent/enforce/` holds the gates: `axiom_delegation_gate.py` (I),
`axiom_taint_guard.py` (II), `axiom_secret_guard.py` (IX), `common.py` (tool
classes, state files) and `runtime.py` (hook wiring). The root `__init__.py` only
registers those surfaces. `tests/test_doctrine_enforcers.py` covers secret leaks,
Luhn traps, privilege escalation and taint downgrade with fake secrets and
published test card numbers.

```sh
python -m pip install -r requirements-dev.txt coverage
python -m pytest -q -W error
python -m coverage run --branch --source=axiom_agent/enforce -m pytest -q && python -m coverage report --fail-under=90
hermes plugins validate .
hermes plugins doctor . --ci
```

Run pytest on Python 3.10 and the newest available Python. Host shims in tests
are not native Hermes validation: run validate and doctor with Hermes too, then
exercise a model turn and `/doctrine` using a throwaway home, never a real one.
Use invented data and keep local review output out of the public source tree.
Changes to doctrine wording need explicit review; keep both copies identical.
`CATALOG-ENTRY.yaml` pins the reviewed full commit submitted to the catalog. Nothing in this repository publishes or updates itself.

## License

Code: MIT, see [LICENSE](LICENSE). Both copies of `DOCTRINE.md` are dedicated to
the public domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).
