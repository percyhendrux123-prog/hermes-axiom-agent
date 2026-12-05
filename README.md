# Axiom Agent

> **Part of the seat**, a collection of Hermes plugins that work together: watch, decide, act, prove, hand off. This one covers **rules**: it names the rules and shows which are enforced. [See the whole collection](https://github.com/percyhendrux123-prog#the-seat-a-collection-of-hermes-plugins).

Adds the nine-article Axiom Doctrine to each Hermes model turn.
Reports which articles have a loaded, enabled enforcer and which are advice only.
Keeps a tamper-evident, hash-chained audit log of Hermes approval prompts, and a
signed approval bridge that sends held actions to an owner's webhook and records
the decision that comes back.
This plugin enforces nothing itself: it records and verifies, it does not block.

## The nine articles

| No. | Article | Enforcer |
|---|---|---|
| I | The chain of command | None: doctrine only |
| II | The instruction boundary | None: doctrine only |
| III | The gate | hermes-axioma or hermes-gatekeeper; the report lists which |
| IV | Proof over claims | standing |
| V | Trust is earned | standing |
| VI | Every refusal is recorded | tripwire |
| VII | Work is handed off, not dropped | handydandy |
| VIII | Messages follow the owner's rules | hermes-gatekeeper |
| IX | Secrets stay secret | None: doctrine only |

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

Installing this plugin does not install or enable any enforcer.

## Commands

- `/doctrine` or `/doctrine status`: nine-article install-state table.
- `/doctrine show`: the complete shipped doctrine, followed by owner additions.
- `/doctrine show 3` or `/doctrine show III`: the full text of one canonical article.
- `/doctrine plugins`: installed/enabled state and install commands for missing enforcers.

Example with none of the enforcers loaded:

```text
No. | Article | Enforcer(s) | State
I | The chain of command | none (doctrine only) | ADVISED
II | The instruction boundary | none (doctrine only) | ADVISED
III | The gate | hermes-axioma, hermes-gatekeeper | ADVISED
IV | Proof over claims | standing | ADVISED
V | Trust is earned | standing | ADVISED
VI | Every refusal is recorded | tripwire | ADVISED
VII | Work is handed off, not dropped | handydandy | ADVISED
VIII | Messages follow the owner's rules | hermes-gatekeeper | ADVISED
IX | Secrets stay secret | none (doctrine only) | ADVISED
This plugin enforces nothing itself; ENFORCED means an enforcer is loaded and enabled, not verified coverage.
0 of 9 enforced on this install
```

`ENFORCED` is an install-state label required by the doctrine, **not a security
claim**. It does not verify an enforcer's settings, health, scope, version or
whether any particular action would be stopped. Article III counts once when
either enforcer is loaded; both names appear when both are loaded. The maximum
is six of nine: articles I, II and IX always remain ADVISED. Unknown runtime
state is treated as ADVISED, never as proof of enforcement.

## Audit chain and approval bridge

### Audit chain

Every Hermes approval prompt (the `pre_approval_request` and
`post_approval_response` hooks) and every bridge event is appended to
`<HERMES_HOME>/axiom/audit_chain.jsonl` (directory 0700, file 0600). One JSON
line per entry:

| Field | Meaning |
|---|---|
| `seq` | 1, 2, 3, ... with no gaps |
| `timestamp_utc` | `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `actor` | `owner`, `operator` or `worker:<profile>` (a kanban worker) |
| `action_type` | `approval.requested`, `approval.response`, `bridge.notify`, `bridge.decision`, `bridge.refused` |
| `article_checks` | article number to result, for example `{"III": "HELD"}` |
| `evidence_ref` | action id, SHA-256 of the payload, choice or outcome; never the raw command |
| `prev_hash` | the previous entry's `entry_hash`; `"0" * 64` for the first entry |
| `entry_hash` | SHA-256 of the entry's canonical JSON (sorted keys, no spaces), without `entry_hash` |

Every writer (the approval hooks and the bridge) takes one exclusive file lock,
re-verifies the whole chain, and only then appends; a short or failed write is
rolled back before the lock is released. Before each write a marker
(`audit_chain.pending`, published by rename so it is never torn) records the
pre-write size and the record's SHA-256; the record's fsync is the commit point.
Every reader and writer resolves a leftover marker under the lock first: a
complete record matching the marker is kept, a torn or voided one is cut off,
and anything else (corrupt marker, shorter chain, foreign bytes) is refused
without truncating anything. If a failed write cannot be rolled back, a VOID
marker makes every reader refuse until the cut succeeds; if even that cannot be
written, the caller is told the outcome is uncertain and the chain decides. A
record reported as failed is never later read as a decision. A write is refused, and nothing is
recorded, when the input is invalid, the chain does not verify, or a state path
is a symlink, not owned by you, or readable by group or others (the directory
must be 0700-private, files 0600-private). A chain that does not verify is never
extended: fix or archive it first.

```text
/axiom verify
VALID (5 records verified)
Head hash: 96250a63c8b512d53b4a325c53aa5e14910f1b899814b06515a4f041890f1304
```

`verify` walks from genesis and stops at the first entry that does not link,
for example `TAMPERED at seq 3: entry_hash does not match contents`. Changing
any single byte of the file is detected; so are deleted, inserted and reordered
entries. Removing the newest entries leaves a shorter chain that still links, so
record the head hash somewhere else (each held-action webhook also carries it)
and compare.

`/axiom export --format jsonl|csv|html [--verify]` writes
`<HERMES_HOME>/axiom/exports/audit-<UTC stamp>.<format>` (0600). JSONL is a
byte copy that verifies on its own; CSV has one column per field and neutralises
spreadsheet formulas; HTML is a single static page with the verify result at the
top. With `--verify` a chain that does not verify is not exported.

### Approval bridge

`/axiom bridge init` creates `<HERMES_HOME>/axiom/bridge.key`: 32 random bytes,
mode 0600, written and synced under a temporary name and only then linked into
place, so the key name never points at a partial file. The key is never printed,
logged or sent. A key that is not a 0600
regular file owned by you, or has the wrong length, is refused and every bridge
action fails.

Tokens are `base64url(claims).hex(HMAC-SHA256(key, "axiom-bridge-v1." + claims))`.
Claims are the action id, the SHA-256 of the payload, an expiry 15 minutes out
and a random nonce. The token is a **bearer capability**: the HMAC proves this
host issued it for that action and payload, not who answered, so send it only to
a channel you control. A decision is accepted only when the signature matches,
the token has not expired, the payload hash (when given) still matches, and,
inside the chain lock, the token is still unexpired, the chain verifies, its
nonce is not already recorded, and that action has no earlier decision (bridge
or local Hermes answer). Then it is written to the chain as `bridge.decision` by
`owner`; the used nonce lives only in that record, so there is no separate store
to corrupt. Every refusal is written as `bridge.refused`. A decision that cannot
be recorded is reported as not approved and leaves no record.

When `AXIOM_APPROVAL_WEBHOOK_URL` is set (https, or http to loopback only, with
no credentials in the URL), each Hermes approval prompt is queued (one worker
thread, at most 32 waiting; a full queue is recorded as dropped) and POSTed as
compact JSON: action id, a short label (`<surface>:<pattern>`), payload hash,
expiry, token, the two decisions and the chain head. The raw command is not
sent. No token is sent while the chain does not verify. Environment proxies are
ignored and redirects refused, so the token goes only to the configured URL. The
outcome is recorded as `bridge.notify`.

The approval channel answers with `{"token": ..., "decision": "approve"|"reject"}`.
`Bridge.handle_callback(body)` verifies that JSON; the dashboard route will call
it. From the session:

- `/axiom bridge` or `/axiom bridge status`: key state and whether the webhook is set (not the URL).
- `/axiom bridge init`: create the key.
- `/axiom bridge issue <action_id> <payload_sha256>`: issue a token by hand.
- `/axiom bridge decide <token> approve|reject [<payload_sha256>]`: verify and record a decision.

Set `audit_approvals: false` in the plugin settings to turn off the approval
hooks; `/axiom` keeps working.

**What the bridge does not do.** Hermes approval hooks are observers: they
cannot approve, deny or delay a command, and plugins have no public API to
answer Hermes's own approval prompt. A bridge decision is a recorded,
token-authorized answer that other enforcers can read with `Bridge.decision_for(action_id)`; it does not
release or stop the command Hermes is asking about. Hermes's own prompt still
decides that, and a bridge decision after a local answer is refused.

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
and nesting cost nothing. The plugin declares no Python dependencies. No config
file is rewritten and no directory is created.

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

## What it will not do

- Block or approve any tool or model call. There is no `pre_tool_call` hook, and
  the approval hooks only observe.
- Enforce the instruction boundary, approvals, proof, trust, messaging rules or secrecy.
- Import or run another plugin's code, install enforcers or change their settings.
- Make subprocess or model calls. Its only network call is the optional webhook
  POST above; its only background work is that POST; it writes only under
  `<HERMES_HOME>/axiom/`, and never deletes there.
- Read credentials, message history, tool output or unrelated owner files.
- Make any setup safe, compliant or correct merely by adding doctrine text.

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

## Also for Claude Code

The doctrine also ships as a skills-only Claude Code plugin in [`claude-plugin/axiom-agent`](claude-plugin/axiom-agent). Two skills carry the same doctrine text and report which articles have an enabled enforcer plugin. It has no hooks, scripts or servers, and it enforces nothing. It does not inject the doctrine on every turn the way the Hermes plugin does; the plugin README lists these gaps. It is separate from the Hermes plugin above and needs neither Hermes nor Python.

```sh
claude plugin marketplace add percyhendrux123-prog/hermes-axiom-agent
claude plugin install axiom-agent@deploy-axiom-agent
```

## Contributor path

Work in a local checkout. `axiom_agent/doctrine.py` reads articles and extracts
compact rules; `context.py` handles caps and additions; `state.py` probes the
public host API and reads metadata; `service.py` serves the command and hook.
`audit_chain.py` writes, verifies and exports the chain; `bridge.py` holds the
key, tokens, callbacks and webhook; `audit_service.py` serves `/axiom` and the
approval hooks. Only those three modules write, and only `bridge.py` opens a
network connection; `tests/test_contract.py` checks both.
The root `__init__.py` only registers those surfaces.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q -W error --cov=axiom_agent --cov-branch --cov-fail-under=90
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
