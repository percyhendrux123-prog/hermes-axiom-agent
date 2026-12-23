# Axiom Agent

> **Part of the seat**, a collection of Hermes plugins that work together: watch, decide, act, prove, hand off. This one covers **rules**: it names the rules and shows which are enforced. [See the whole collection](https://github.com/percyhendrux123-prog#the-seat-a-collection-of-hermes-plugins).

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
| IV | Proof over claims | axl-gate | separate plugin (refuses a card close without a GREEN AXL/1 proof note) |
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

Requires Hermes 0.23.6 or newer and Python 3.10+ on macOS or Linux.
The safe-read guarantees need POSIX descriptor support; on a platform without it,
owner additions are reported unavailable and installed state as unknown.
From the official Hermes plugin catalog:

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
IV | Proof over claims | axl-gate | ADVISED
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

To enforce one article while the others keep logging, list it in `enforce_articles`
(for example `[IX]`); it applies only while `enforcement` is `log`.

### Article I: delegation scope

Every subagent and kanban worker carries a `ScopeManifest`: `allowed_tools`
(names or `fnmatch` patterns), `max_standing_level` (L0 read, L1 internal write,
L2 external send, L3 money), `can_send_external` (default false) and
`max_tool_calls` (default 25). A child's scope is the intersection of its
parent's and its own default on every axis, so no child is broader than its
parent, including grandchildren. A call outside scope is blocked with an Axioma
STOP, a failure is added to the actor's count in `standing.json`, and the refusal
is recorded. A delegation request asking for toolsets the parent's allow-list
does not name is blocked. Subagent scopes and call counts are kept on disk too
(`sessions/`, `counts.json`), so every plugin instance in the same Hermes home
sees them. If binding a subagent ever fails, sessions the gate has not already
seen get an allow-nothing scope until restart. A malformed or unreadable scope
file, count file or kanban board blocks the call (fail closed).

Defaults can be changed in `<HERMES_HOME>/axiom/scopes.json`:

```json
{
  "subagent":      {"allowed_tools": ["*"], "max_standing_level": "L1", "can_send_external": false, "max_tool_calls": 25},
  "kanban_worker": {"allowed_tools": ["*"], "max_standing_level": "L1", "can_send_external": false, "max_tool_calls": 25},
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
- `standing.json`: `actors.<actor>.failures` for Article I blocks.
- `manifests/<task_id>.json`: the scope stored for each kanban card.
- `sessions/<hash>.json` and `counts.json`: bound subagent scopes and per-scope
  call counts (counts keep the newest 4,096 scopes; session files are not pruned).

Session ids are stored only as a 12-character hash prefix.

### Limits (ADVISED, not ENFORCED)

- **Hook availability.** Hermes drops a plugin callback that raises or whose plugin
  host dies (fail open on the host side). The gates catch their own errors and
  fail closed, but they cannot act if Hermes never calls them, including in
  Hermes's safe-worker mode, which disables plugin hooks.
- **Browser actions.** Browser and computer-use tools count as untrusted reads and
  are scanned for secrets as outbound, but they are not held as consequential in a
  tainted turn, so a form submitted through the browser after reading a page is
  not held by Article II.
- **Terminal and code.** A command is read-only only when it is one simple command
  from a short list with no shell metacharacters; anything else counts as
  consequential. Secrets are scanned only when the command or code names a
  network client, so a secret sent by a program the command runs indirectly is not
  seen.
- **Kanban card scope.** The card's scope file is written by `post_tool_call`, an
  observer. If that write fails, the worker starts under the `kanban_worker`
  default, which the owner should keep no broader than any scoped parent. The
  failure is recorded.
- **Unknown tools.** New tools are classified by name. Unknown names count as
  consequential and level L1; an outbound tool whose name has no send/post/reply
  style verb is not treated as outbound.
- **Detection.** Pattern detection misses secrets with no known shape and no
  keyword nearby, and can flag look-alikes. Use `protected_patterns.txt` for
  owner-specific values.
- **State.** Taint lives in memory per plugin instance; a restart starts it clean.
- **Hot install.** Restart Hermes after enabling this plugin. On a long-running
  Hermes process that loaded it through `hermes plugins enable` without a
  restart, the parent session's calls were gated but its subagent's tool calls
  did not reach the gate (observed 2026-12-05, log-only). The same flow passes
  through Hermes's real hook dispatch in a fresh process; see
  `tests/hermes_runtime_check.py`.

## Calm guard: approvals under pressure

Attackers raise an alarm first, then queue approvals while the person is tapping fast, then flood
them so "approve all" looks like the way out. The calm guard watches send, spend and delete only.

- **Rate limit.** After 3 approvals in 5 minutes, the next send/spend/delete waits until 60 seconds
  after the last one, with a plain "slow down" notice. Nothing is dropped; the agent retries.
- **Cooling during an alert.** An alert is a front-desk escalation in `client_escalation`, `money`
  or `inbound_person`, alarm words (security, fraud, urgent...) in a non-routine escalation, or a
  line `{"ts_epoch": ..., "kind": "..."}` in `<HERMES_HOME>/axiom/alerts.jsonl`, in the last 10
  minutes. The first attempt at each send/spend/delete is held 30 seconds. A retry after that goes
  to the owner as one prompt with the alert warning, under a per-call rule key, so "always" or
  "session" covers that call only.
- **One at a time.** During an alert only one send/spend/delete may wait for the owner, so
  "/approve all" can never clear several together.
- **Logged.** Every pause, cooling, hold and alert-time answer goes to `refusals.jsonl` /
  `ledger.jsonl` (rules `CALM_*`), with an argument hash, never the arguments.
- **The gate's words, not the attacker's.** The notice names the alert's category only; alert text
  is never echoed.
- **Approvals off.** When Hermes approvals are bypassed (`approvals.mode: off`, yolo), no prompt
  exists: send/spend calls count as the yes for the rate limit, and the 30-second hold is the
  cooling step.

Setting `calm: off | log | enforce` (default `log`: decisions are logged as `WOULD_*`, nothing is
held). Numbers live in `<HERMES_HOME>/axiom/calm.json` (`rate_max`, `rate_window`, `rate_pause`,
`alert_window`, `cool_seconds`, `release_window`, `slot_ttl`). `/calm` shows alert state, recent
approvals and calls cooling. Limits: Hermes approval hooks are observers, so the guard acts in
`pre_tool_call`; it cannot tell a "/approve all" answer from a single one, which is why it keeps
one consequential approval pending at a time instead. Typed release words are not built; the
deliberate step is the 30-second wait plus the single prompt.

## What it will not do

- Make network, subprocess or model calls, or start background work.
- Read credential stores, message history or tool results. The gates read tool-call
  arguments in memory and never store them.
- Read files outside `<HERMES_HOME>/axiom/` other than the ones listed next.
- Import or run another plugin's code, install enforcers or change their settings.
- Write anywhere but `<HERMES_HOME>/axiom/`.
- Make any setup safe, compliant or correct merely by adding doctrine text or gates.

### Files it reads outside its own data

All read-only, all local, contents never stored or sent:

- `<HERMES_HOME>/config.yaml`: read as text by the calm guard to find `approvals.mode`.
  Nothing else in it is used or recorded.
- The kanban board (`kanban.db`, or `HERMES_KANBAN_DB`): one query that matches a worker
  session to its card.
- The front-desk plugin's `plugin-data/front-desk/desk.db`, when present: category, title,
  detail and time of recent escalations, checked for an active alert. Only the category
  name chosen by this plugin is ever shown.
- From a profile, the kanban and front-desk files of the parent Hermes home are read too.
- Other plugins' manifests (the `name:` line) and the optional owner additions file, both
  described above.

## Enforcer plugins

These are separate plugins with their own limits and configuration:

| Plugin | Install |
|---|---|
| [standing](https://github.com/percyhendrux123-prog/hermes-standing) | `hermes plugins install hermes-standing` |
| [hermes-axioma](https://github.com/percyhendrux123-prog/hermes-axioma) | `hermes plugins install hermes-axioma` |
| [tripwire](https://github.com/percyhendrux123-prog/hermes-tripwire) | `hermes plugins install tripwire` |
| [handydandy](https://github.com/percyhendrux123-prog/hermes-handydandy) | `hermes plugins install handydandy` |
| [hermes-gatekeeper](https://github.com/percyhendrux123-prog/hermes-gatekeeper) | `hermes plugins install hermes-gatekeeper` |

The install commands use catalog names. The catalog installs a
reviewed, exact commit, which can be older than this repository's latest version.

Enable a plugin explicitly after installing it. This package never does so.

## Also for Claude Code

The doctrine also ships as a skills-only Claude Code plugin in [`claude-plugin/axiom-agent`](claude-plugin/axiom-agent). Two skills carry the same doctrine text and report which articles have an enabled enforcer plugin. It has no hooks, scripts or servers, and it enforces nothing. It does not inject the doctrine on every turn the way the Hermes plugin does; the plugin README lists these gaps. It is separate from the Hermes plugin above and needs neither Hermes nor Python.

```sh
claude plugin marketplace add percyhendrux123-prog/hermes-axiom-agent
claude plugin install axiom-agent@deploy-axiom-agent
```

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
