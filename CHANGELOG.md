# Changelog

## Unreleased

- A877r7 review fix. A scope entry must be printable with no whitespace: every Unicode control (including U+0080-U+009F), format (zero-width, bidi, BOM), line/paragraph separator, private-use and unassigned code point is refused in fresh scopes and stored layers (`str.isprintable()`), not only ASCII controls. Printable non-ASCII names still load.
- A877r5 review fixes. The audit writer rebuilds its lock, queue and thread in a forked child (at-fork hook, plus a pid check that never touches the parent's lock), so a fork during writer startup cannot deadlock. Scope `allowed_tools` entries with padding, whitespace or control characters are refused (ConfigError), never trimmed, and stored layers are held to the same rule. `run_native_checks.sh` takes setup and run exit codes from the shell, not from log text, so a child that prints a passing summary and exits nonzero fails the run.
- A877r4 review fixes. Stored scope bindings are versioned (`v: 2`) and carry `allow_execution`; a pre-opt-in binding (e.g. the exact record 9021eef wrote) is refused, the opt-in survives storage and only narrows. Tool identity is the literal registry key, case included; only host legacy aliases are canonicalized; word heuristics alone fold case. V4A redaction uses the consumer's line boundaries. Audit writes moved to a bounded background writer (callbacks only enqueue; full queue drops and counts). Native check adds a mixed-case registry probe, a `\f` V4A negative control through the real patch handler, an agent-level outer `tool_call` rewrite reaching the bridge, the TodoStore holding redacted items, and a FIFO-stalled audit file (log and enforce); `run_native_checks.sh` now fails on any nonzero exit or wrong check count. 148 checks, 8 runs.
- A877r3 review fixes. Article I: a cached worker identity re-checks ambient `HERMES_KANBAN_TASK` like a fresh lookup. Scopes that omit `allowed_tools` inherit the scoped defaults (never `*`); patterns reaching `terminal` / `execute_code` / `process_manage` need `allow_execution: true`. V4A destinations are the union of the host parser and write pre-check, both Move ends, entry-resolved Delete/Move; unparseable patches refused to scoped sessions. Tool identity is exact (no `mcp__` / `connectors__` stripping); legacy `todo` / `cronjob` / `process` aliases canonicalized. `todo_list` items redacted as internal records. Audit appends are lock-free single `O_APPEND` writes off the decision path.
- Native-host check split into parts (`tests/run_native_checks.sh`): owner (incl. a reachable `tool_call`-wrapped deferred `patch` that lands redacted, `todo`/`todo_list` redaction, unsafe V4A refusal, host/stdlib parser parity), board-admitted worker with env set before load (positive read/write controls, policy write, V4A move out, terminal, unbound child), and audit-file contention held by another process (log and enforce). 104 checks, 8 runs, off and host.

- A877r2 review fixes. Article I: a kanban worker is named only by the board's `owner_admitted` row for this session in this home's `state.db`; ambient `HERMES_KANBAN_TASK` must match it and never grants scope; a subagent with no binding is UNBOUND. Scoped defaults drop `terminal`, `execute_code`, `process_manage`; scoped writes must land in a work folder and never in policy state. `todo` and `cronjob` judged by action; `tool_call` parsed like the host, malformed wrappers blocked. Scopes expire after 7 days; quotas prune only expired scopes; no quota row for owner or UNBOUND; 3-second lock budget per callback.
- Article IX: V4A patches redacted only in added lines, else blocked (`UNSAFE_PATCH_REDACTION`); 40-hex git ids exempt only in git context with no credential word; a token-shaped value under a credential-named field is a secret.
- Native-host check: 23 checks under isolation off and host, including real `write_file` / `patch` execution (approve once writes redacted, deny and unattended never run, V4A redacted or blocked), a board-admitted worker and its unbound child, and proof that host mode runs the gates in the plugin host. Setup now seeds config before Hermes starts.

- Labels rise only on evidence (H73): LOADED / TESTED (gate + named test) / ENFORCED (TESTED + a live BLOCK/HOLD on record). Advisors, nudges and recorders read LOADED at most. Replaces LOG-ONLY and the install-state ENFORCED.
- A877r review fixes. Article I: identity from positive evidence only (binding, kanban task with a board `created` record, or a top-level session in Hermes's store); everything else UNBOUND. Bindings, manifests, counts and standing live next to the shared `kanban.db`, written once and never replaced. Scoped sessions may not touch governance files, config or plugins (string check, ADVISED as confinement). Calls are classified by effect (READ / WRITE / EXTERNAL / MONEY); unknown means EXTERNAL.
- Article II: taint never evicted (saturates, fails closed); session finalize/reset/delete hooks clear a closed session. `read_email` style tools count as reads and taint; `webhook_ingest` is inbound.
- Article IX: redaction covers `tool_call`-wrapped writes and V4A patch targets; keys and integer leaves are scanned; PAN and dashed SSN need context, grouping or field name; git object ids are not secrets.
- Audit records carry a label and `manifest_sha256`, never raw manifests or profile text; stored manifests are validated exactly. Separate log/enforce counts; batches charged per inner call; bounded locks.
- Native-host check (`tests/hermes_runtime_check.py`): 13 checks incl. interactive approve/deny, approve+modify compose and unbound sessions, under isolation off and host.

## 0.2.0

- Enforce Articles I, II and IX with built-in `pre_tool_call` gates; log-only by default (`enforcement: off | log | enforce`).
- Article I: scope manifests for subagents (`subagent_start`) and kanban workers (card manifests via `post_tool_call`, `HERMES_KANBAN_TASK`); children never broader than parents; standing failure counts.
- Article II: per-turn taint after untrusted reads; consequential calls held through Hermes's approval gate with a per-call rule key.
- Article IX: secret/PII detection (key shapes, Bearer, PEM, entropy near keywords, SSN, Luhn PAN, ABA routing, account numbers, owner patterns); outbound blocked, internal records redacted; only SHA-256 digests logged.
- Fail closed in enforce mode on malformed settings, config, manifests or gate errors.
- Records under `<HERMES_HOME>/axiom/` (refusals.jsonl, ledger.jsonl, standing.json, manifests/).
- `/doctrine` reports LOG-ONLY / ENFORCED for I, II and IX from the plugin's own mode.

## 0.1.0

- Ship the nine-article Axiom Doctrine, with compact or full per-turn context.
- Add `/doctrine`, `/doctrine show [n]` and `/doctrine plugins`.
- Report loaded, enabled enforcers separately from advice-only articles.
- Read optional owner additions with a separate injection cap.
- Register no tools, approval hooks or middleware; perform no writes or external calls.
- Declare no Python dependencies; read only each plugin manifest's top-level `name:` line, never a full YAML document.
- Read files without following symlinks below HERMES_HOME (plugin directory symlinks excepted), check each read on the opened descriptor, close every descriptor on every path, and bound inventory work.
- Support macOS and Linux; where POSIX descriptor support is missing, report owner additions unavailable and installed state unknown.
