# Axiom Agent

> **Part of the seat**, a collection of Hermes plugins that work together: watch, decide, act, prove, hand off. This one covers **rules**: it names the rules and shows which are enforced. [See the whole collection](https://github.com/percyhendrux123-prog#the-seat-a-collection-of-hermes-plugins).

Adds the nine-article Axiom Doctrine to each Hermes model turn, reports which
articles have a loaded, enabled enforcer, and enforces three articles itself:

- **I. The chain of command**: every subagent and kanban worker runs inside a
  scope that is never broader than its parent's.
- **II. The instruction boundary**: after a turn reads untrusted content,
  consequential actions in that turn wait for the owner's approval. Three narrower guards
  watch what a tainted session sends out in a URL, writes somewhere permanent, or hands to
  another agent. A write to the gate's own settings waits for the owner in every session.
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
TESTED (this plugin's gate runs in `enforcement: enforce` and that article's own tests
ship in `tests/test_doctrine_enforcers.py`; CI ran them, this install did not) or
ENFORCED (TESTED plus a real BLOCK or HOLD for that article in
`<HERMES_HOME>/axiom/refusals.jsonl`).
Loading another plugin never reads above LOADED: hermes-axioma is an advisor,
handydandy a nudge and tripwire a recorder that fails open, by their own
manifests. What each gate does not cover is listed under
[Limits](#limits-advised-not-enforced); those parts are ADVISED, not ENFORCED.

[Read the complete doctrine](DOCTRINE.md). The root copy and the shipped
`axiom_agent/DOCTRINE.md` are byte-identical. Compact context extracts sentences
and action labels from that file; it does not maintain a separate wording source.

## Install

Requires Hermes 0.23.6 or newer and Python 3.11 to 3.14 on macOS or Linux (CI runs all four on
Linux and 3.13 on macOS).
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
LOADED=on, unproven; TESTED=enforcing+tests ship (not run here); ENFORCED=TESTED+live refusal.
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
        enforce_articles: []  # e.g. [IX]: enforce these while the rest only log
        egress_guard: log     # off | log | enforce, or per tier: {data, query, pay, reply}
        persist_guard: log    # off | log | enforce
        relay_guard: "off"    # off | log | enforce
        session_enforce: "off"  # see "Session-scoped enforce"
        calm: log             # off | log | enforce
        state_home: own       # own | root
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

When `trust.json`, `scopes.json`, `protected_patterns.txt` or the `enforcement` setting cannot be
used while `enforcement` is `log` and a guard is on `enforce` by itself (an article in `enforce_articles`, a tier of `egress_guard`,
`persist_guard`, or `session_enforce` for a session it covers), only plain local reads run until it
is fixed. What the session read meanwhile still counts as read.

**Approvals off.** Hermes passes an approval request without asking anyone when `approvals.mode` is
`off` or `HERMES_YOLO_MODE` is set. A hold that is enforced is then a **block** instead: turn
approvals on, or do that step by hand. The calm guard keeps its own rule (below).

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

Tools are recognised by what they do as well as by name: `sendMessage`, `send_to_list` and
`mail__forward` are sends; a tool handed a web address is a web request; `bash` or `run_command` from
another server is read like the terminal, and so is text typed into a running process. An MCP server
you have not listed as your own is outside: its results are untrusted and what it is given is scanned
like a send. Paths are compared without regard to case and after links are followed (not under network
folders such as `/net`, where asking can take longer than a hook has); bare names such as
`USER.md` count in capitals, in your home or an agent's folder, or when they open a file so named.

Shell text is split into commands before it is judged, so `env CI=1 npx netlify deploy`,
`sh -c '...'`, `ssh host '...'`, `echo ... | sh`, a variable set earlier in the same text, and a script
file named on the command line are read. The calm guard therefore does not mistake `git log --grep='git push'`,
a heredoc of notes or a dry run for the act. The taint hold also looks for the same words in the raw text, on
purpose: after untrusted content was read, a command that only mentions `curl` or `git push` can still be held.

#### Session-scoped enforce (`session_enforce`, default off)

Enforces the taint hold for set A (`send`, `pay`, `cron`, `delegate`, `rules`)
in unwatched sessions only, while `enforcement` stays `log` everywhere else:

```yaml
session_enforce:
  mode: log            # off | log | enforce
  sessions: [cron, subagent]
  categories: [send, pay, cron, delegate, rules]
```

The session type comes from Hermes: a turn whose agent platform is `cron`, or
whose `sessions.source` in `state.db` is `cron`, is a cron session; a turn with a
parent session id, a `subagent_start` binding, or `sessions.source = subagent` is
a subagent (a subagent wins over kanban and cron). `sessions` can name only cron
and subagent, and `categories` only set A, so kanban and local sessions and every
other hold category keep the global mode. `log` adds `session_kind` and
`scoped: would_enforce` to the hold row; `enforce` turns that hold into a real
`HOLD` (`scoped: enforce`). A gate error fails closed only for an in-scope call.
A malformed value reads as `log` with a `CONFIG_ERROR` row; global
`enforcement: off` turns it off.

`state_home: root` (default `own`) makes a profile under `<root>/profiles/<p>`
write its records to the root home, so the delegate-route profiles (where
`delegate_task` children run) log their calls in the same ledger as the parent.

### Egress guard (Article II, data leaving in a URL; `egress_guard`, default log)

A fetch is a read, but its URL can carry data out. In a session that has read untrusted
content, this guard looks at the URLs a fetch, `curl`/`wget` or browser call would request, at
browser clicks, and at the final reply. Each tier has its own setting:

- `data`: a personal number, an email address, an encoded blob or a long value in the URL, on any
  host that is not the owner's, or a `curl`/`wget` option that can send (body, header, method). This
  covers any tool that is handed an address, such as an image to look at.
- `query`: any query value to a host that is not the owner's, a listed research site, or a URL
  already seen word for word. A host the owner named counts as the owner's choice only from a
  local session, or from a chat sender listed in `owner_senders` (`["telegram:12345"]`).
- `pay`: a click, key press or submit while the session is on, or has been on, a payment page. On the
  page itself, browser code is a press unless every call in it only navigates, reads or prints, and
  any screen-tool action other than looking counts. When enforced this is a **block**, never an approval
  prompt: the owner completes payments by hand.
- `reply`: images and links in the final reply that would load from someone else's host. When
  enforced in a tainted session the reply is delivered as plain text without them.

Global `enforcement: enforce` turns every tier on unless it is `off`. An invalid value reads as
`log` and is recorded. No URL is logged, only a hash of the host. This guard is newer and
stricter than the rest and does flag some ordinary research: read your own `WOULD_HOLD` rows
before you enforce it.

### Persistence guard (Article II, writes that outlive the turn; `persist_guard`, default log)

Looks at writes to memory, skills, rules files, handoffs, cron jobs and cards. In a session that
read untrusted content it holds rules-file and cron writes; memory and skill writes when the
source could have been addressed to the agent (a file, a message, a browser page, an outside
MCP server); and any write that repeats six-word runs from the untrusted text or reads like
instructions to an agent. It is raised to enforce when `enforcement` is `enforce` or `II` is in
`enforce_articles`. An invalid value is treated as enforce.

**The gate's own settings.** Whoever can edit them can switch a guard off, so a call that would change
`<HERMES_HOME>/axiom/`, this plugin's folder, its entry in `config.yaml`, or `approvals:` there waits for
the owner in every session, whether or not it read anything. It is enforced as soon as any guard of this
plugin is on `enforce`, and recorded otherwise. That includes `hermes config edit`, deleting or moving a folder
above them, and replacing `config.yaml` as a whole. Reading or copying those files is fine; a script pointed at
them passes only when it can be read and changes no file.

### What you trust: `trust.json`

Nothing is trusted out of the box. To name your own sites, servers and files, create
`<HERMES_HOME>/axiom/trust.json` (every key is optional):

```json
{
  "owned_hosts": ["example.com", "*--mysite.netlify.app"],
  "trusted_mcp_servers": ["my_notes_server"],
  "untrusted_roots": ["~/Clients"],
  "rule_paths": ["TEAM-RULES.md"],
  "handoff_paths": ["/journal.md"],
  "untrusted_tools": ["client_inbox"],
  "screen_tools": ["phone_run"]
}
```

`owned_hosts` covers a host and its subdomains; `*--site.host` covers named preview builds. Hosts
where anyone can publish (such as `netlify.app` or `github.io`) are refused. `untrusted_roots` are
folders whose files count as outside content. `rule_paths` and `handoff_paths` are pieces of a
path; writes to `handoff_paths` are redacted like other notes. `untrusted_tools` are pieces of the names
of tools whose results come from outside, and `screen_tools` are the exact names of tools that drive a
browser or a phone. A malformed file, or one that another user owns or can write, trusts nothing: a guard
that enforces blocks (see Modes) and log records it. A profile without its own file uses the one in
`~/.hermes/axiom/`.

To put these lists out of the agent's reach, have an administrator keep `trust.json`, `scopes.json`,
`calm.json` or `protected_patterns.txt` in `/etc/hermes-axiom-agent/`, owned by root. A file there is used
instead of the one in the Hermes home.

### Relay guard (Article II across handoffs; `relay_guard`, default off)

Carries Article II taint across agent handoffs: subagents, kanban cards,
comments, completions, attachments, the `tool_call` bridge and agent CLIs. Its
setting is separate: global `enforcement` and `enforce_articles` never raise it,
and it is read once at load. `log` records only. `enforce` holds a relayed call
from a tainted or unproven chain and wraps relayed text as evidence (the wrapper
is a label, not a trust boundary). All relay work runs on one bounded background
lane: a hook only enqueues, log mode never waits, enforce waits at most 0.2 s and
then falls back. A full lane drops the job, counts it, and marks the session
`inherited:observation_lost`. The relay never changes another check's decision
and never reads or writes the base guard's attribution cache.

Relay rows go to `<HERMES_HOME>/axiom/relay.jsonl` (rotates at 16 MB, one
generation). The one exception is an enforced `HOLD`, which goes to
`refusals.jsonl` (Article VI):

- `WOULD_HOLD` (status `WOULD_HOLD_LOG_ONLY`) or `HOLD` (status
  `HELD_FOR_OWNER_APPROVAL`), rule `BROKEN_CHAIN`, `POWER_GAIN`,
  `INHERITED_TAINT`, `TAINTED_HANDOFF` or `UNKNOWN_PROVENANCE`, with `actor`,
  `reason`, `relay_category`, hashed `session` and `rule_key`.
- `RELAY_SEEN` (rule `ENVELOPE`), `RELAY_LABEL` (rule `CARD`: the card's
  provenance label), `RELAY_BIND` (rule `SUBAGENT`), `TAINT` (rule
  `RELAY_CHILD_SUMMARY` or `RELAY_RESULT_UNKNOWN`).
- `ERROR`: `RELAY_ERROR` (a relay job failed), `RELAY_DROP` (lane full),
  `RELAY_CONFIG_ERROR` (invalid or unreadable `relay_guard`; treated as off).

Relay state (per-key checkpoints) lives under `~/.hermes/axiom/relay/`, shared by every profile. A
write that fails leaves a `.dirty` marker, and the key reads as unknown in every
process until recovered. Keys idle 30 days are swept, except a session that carries taint (kept while
there are fewer than 20,000). Not covered: files
for another agent, MCP or messaging tools that reach agents, browser actions,
board writes Hermes does not route through a hook, and shell relays it does not
recognize.

### Article IX: secret and PII guard

Detected: OpenAI, Anthropic, Stripe secret, GitHub, AWS access, Slack and Google
API key shapes; `Bearer` tokens; PEM private keys; high-entropy values over 24
characters next to key/secret/token/password words; US SSNs; Luhn-valid 13 to 19
digit card numbers with a card-network prefix; ABA routing numbers (checksum
verified) and account numbers next to a routing/account label; and one regex per
line from `<HERMES_HOME>/axiom/protected_patterns.txt`.

- Outbound calls (send/post/publish/reply tools, email and messaging connectors,
  web and browser tools, any tool handed a web address, MCP servers not listed as your
  own, text typed into a running process, terminal or code calls that use a network
  client) that carry a finding are blocked with an Axioma STOP.
- Values that are spaced out, wrapped over lines, written in full-width or with
  invisible characters, or split into joined strings are folded before the check.
- Internal records (Hermes's own kanban comments, completions and blocks, memory, and
  `write_file`/`patch` to handoff, notes, journal, log or Markdown paths) are
  redacted inline as `[REDACTED:ARTICLE_IX:<RULE_ID>]` with a CAUTION event.
- Only the rule id and the SHA-256 of each matched snippet are recorded, never
  the snippet. Arguments too large (over 2,000,000 characters) or too deeply
  nested to scan are blocked when outbound.

### Records

All under `<HERMES_HOME>/axiom/`, files 0600, one JSON object per line:

- `trust.json`: optional, written by the owner (above); the plugin only reads it.
- `relay.jsonl` and `~/.hermes/axiom/relay/`: relay guard rows and checkpoints, when it is on.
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

- **Hook availability.** The gates catch their own errors and fail closed in enforce. The
  Hermes we test on also blocks a call when this hook raises or runs past the time limit; an
  older Hermes may let it through. Nothing here can act if Hermes never calls the hook,
  including in Hermes's safe-worker mode, which disables plugin hooks. A gate waits at most a second for
  a state lock and then answers itself, so a stuck lock does not hold a call until Hermes's
  hook time limit.
- **Other plugins.** Hermes runs every plugin's hook on the call it was given. If another plugin
  rewrites the arguments, this one has not checked the rewritten version.
- **Egress and pay clicks.** Not seen: request bodies built in code, data split across calls or
  hidden in DNS names, URLs assembled at run time, and programs that open their own connection.
  A tainted network call with no readable URL is logged as `EGRESS_UNPARSED`. A payment page with
  neither a known address nor a known button label is not recognised. What closes these is
  outside a tool-call hook: an outbound allowlist on the machine or container, and a payment
  login the agent does not have.
- **Persistence guard.** Every chat message counts as the owner's own words here, so text a
  stranger typed into a shared chat is not treated as untrusted, and a paraphrase shares no
  six-word run.
- **Programs it cannot see into.** A program started by the agent can open files and connections
  without another tool call. Script files named on the command line are read for sends and spending
  (first 64 KB), but not what a compiled program, an imported module or a script fetched later
  does. That includes the gate's own settings: a program running as the agent's user can
  change any file that user can. Keep the lists in `/etc/hermes-axiom-agent/`, and run the agent as
  a user that cannot write Hermes's `config.yaml`, to close that.
- **Browser actions.** Browser and computer-use tools count as untrusted reads and
  are scanned for secrets as outbound, but they are not held as consequential in a
  tainted turn, so a form submitted through the browser after reading a page is
  not held by Article II.
- **Terminal and code.** A command is read-only only when it is one simple command
  from a short list with no shell metacharacters; anything else counts as
  consequential. Secrets in a command are scanned only when the command or code names a
  network client.
- **Kanban card scope.** The card's scope file is written by `post_tool_call`, an
  observer. If that write fails, the worker starts under the `kanban_worker`
  default, which the owner should keep no broader than any scoped parent. The
  failure is recorded.
- **Unknown tools.** New tools are classified by name. Unknown names count as
  consequential and level L1; an outbound tool whose name has no send/post/reply
  style verb is not treated as a send, though what an outside server is given is still
  scanned.
- **Detection.** Pattern detection misses secrets with no known shape and no
  keyword nearby, and can flag look-alikes. Use `protected_patterns.txt` for
  owner-specific values. Encoded or encrypted values (base64, a zip) are not decoded. Your
  own patterns run as you wrote them, so keep them simple: a slow one slows every call.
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
- **One at a time.** During an alert only one approval may wait for the owner in this Hermes home,
  whatever the payload, so "/approve all" can never clear several together. Any other approval
  prompt already on screen counts as the one waiting (`pre_approval_request`).
- **No timer clears a wait.** A waiting approval is removed by an exact approval response, a calm
  call finishing without a prompt and with matching tool, arguments and lifecycle IDs
  (`post_tool_call`), the waiting process dying (its liveness lock is freed), or `/calm release`
  when no prompt is on screen. The guard keeps a wait when it sees missing or reused IDs rather
  than guessing. Reuse detection retains the latest 256 ingress digests per policy view; beyond
  that history it still relies on the host not repeating the full set of lifecycle IDs.
- **Logged.** Every pause, cooling, hold and alert-time answer goes to `refusals.jsonl` /
  `ledger.jsonl` (rules `CALM_*`), with an argument hash, never the arguments.
- **The gate's words, not the attacker's.** The notice, the logs and the prompt name the alert by a
  fixed label (security, login, fraud, phishing, money, account, drill); an unknown kind reads
  "security". Alert text and raw kinds are never echoed.
- **Alerts are read fresh.** Every check reads the desk and up to the last 1 MiB of `alerts.jsonl`;
  no cache. Only alerts timed inside the window and not in the future count. If the scan cannot
  establish there is no alert (for example, the tail is truncated and contains no active match),
  the guard treats the feed as unreadable and logs `CALM_FEED_ERROR`. Keep `alerts.jsonl` under
  the scan limit, retaining all entries within the alert window.
- **Bounded waits.** The guard waits at most 1 second for its state lock. In log mode a busy lock
  abstains (`CALM_BUSY`); in enforce it fails closed. Files are opened non-blocking, so a FIFO in
  place of a state file is refused instead of hanging.
- **Approvals off.** When the guard sees a direct `approvals.mode: off` in `config.yaml`, send/spend
  calls count as the yes for the rate limit, and the 30-second hold is the cooling step. It uses a
  bounded, regular-file read and doesn't infer bypass from nested settings, an unreadable file,
  or runtime overrides such as `--yolo`.

Setting `calm: off | log | enforce` (default `log`: decisions are logged as `WOULD_*`, nothing is
held; log mode keeps its own shadow state, so it never changes what enforce would decide). Numbers
live in `<HERMES_HOME>/axiom/calm.json` (`rate_max` an integer of at least 1, `rate_window`,
`rate_pause`, `alert_window`, `cool_seconds`, `release_window`, `slot_ttl`; all finite;
`slot_ttl` clears shadow waits only). `/calm` shows alert state, recent approvals, calls cooling and
waits; `/calm release` clears waits no prompt shows. Limits: Hermes approval hooks are observers, so the guard acts in
`pre_tool_call`; it cannot tell a "/approve all" answer from a single one, which is why it keeps
one consequential approval pending at a time instead. Typed release words are not built; the
deliberate step is the 30-second wait plus the single prompt. Send, spend and delete are read
from the command as described under Article II, including script files it runs (sends and spending
only). A program name that is set outside the command, or an action a program builds at run time, is
not recognised, so the guard does not slow it.

## What it will not do

- Make network, subprocess or model calls. The one background thread is the relay guard's
  bounded queue, and it runs only when `relay_guard` is on.
- Read credential stores or saved message history.
- Store what it reads. In memory, the gates read tool-call arguments, tool results, the
  owner's message and the final reply. They keep hashes of URLs and six-word runs for the
  session, the last command read, and an unfinished line typed into a running process. Rows on
  disk carry rule ids, tool names, categories and hashes, never the text.
- Read files outside `<HERMES_HOME>/axiom/` other than the ones listed next.
- Import or run another plugin's code, install enforcers or change their settings.
- Write anywhere but `<HERMES_HOME>/axiom/`, plus, for a profile, the shared
  `~/.hermes/axiom/relay/` when the relay guard is on, or the root home's `axiom/` when
  `state_home: root`.
- Make any setup safe, compliant or correct merely by adding doctrine text or gates.

### Files it reads outside its own data

All read-only, all local, contents never stored or sent:

- `<HERMES_HOME>/config.yaml`: read as text to find `approvals.mode`.
  Nothing else in it is used or recorded.
- The kanban board (`kanban.db`, or `HERMES_KANBAN_DB`): one query that matches a worker
  session to its card, and, with the relay guard on, a card's title, body, assignee, parents and
  workspace.
- A script file that a command is about to run (`bash x.sh`, `python3 y.py`): up to 64 KB, at most eight
  per command, to tell whether it sends or spends; and a script pointed at the gate's own files, to tell
  whether it changes them.
- `/etc/hermes-axiom-agent/`, when an administrator made it.
- Hermes's `state.db` (or `HERMES_STATE_DB`): one query for a session's `source` value, to tell
  cron and subagent sessions apart.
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
`axiom_taint_guard.py`, `axiom_egress_guard.py`, `axiom_write_guard.py` and
`axiom_relay_guard.py` (II), `axiom_calm_guard.py` (III), `axiom_secret_guard.py` (IX),
`trust.py` (the owner's lists), `shell_read.py` (commands and code), `common.py` (tool classes, state files), `runtime.py` and
`relay_hooks.py` (hook wiring). The root `__init__.py` only
registers those surfaces. `tests/test_doctrine_enforcers.py` covers secret leaks,
Luhn traps, privilege escalation and taint downgrade with fake secrets and
published test card numbers. `tests/test_other_ways_round.py` drives each gate by the other ways the same
act can happen, `tests/test_command_shapes.py` holds the ordinary commands that must pass, and
`tests/test_time_limits.py` times every reader on hostile text.

```sh
python -m pip install -r requirements-dev.txt coverage
python -m pytest -q -W error
python -m coverage run --branch --source=axiom_agent/enforce -m pytest -q && python -m coverage report --fail-under=90
hermes plugins validate .
hermes plugins doctor . --ci
```

Run pytest on Python 3.11 and the newest available Python. Host shims in tests
are not native Hermes validation: run validate and doctor with Hermes too, then
exercise a model turn and `/doctrine` using a throwaway home, never a real one.
Use invented data and keep local review output out of the public source tree.
Changes to doctrine wording need explicit review; keep both copies identical.
`CATALOG-ENTRY.yaml` names the reviewed full commit when a version is submitted to the catalog; until then its `sha` is `TBD`. Nothing in this repository publishes or updates itself.

## Security

Report a way past a gate privately: see [SECURITY.md](SECURITY.md).

## License

Code: MIT, see [LICENSE](LICENSE). Both copies of `DOCTRINE.md` are dedicated to
the public domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).
