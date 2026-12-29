# Changelog

## 0.4.2

First public release since 0.2.0. It covers everything in 0.3.0 to 0.4.1 below, which ran privately first.

- Every gate was reviewed for other ways the same act can happen, and widened:
  - Shell text is read as commands (wrappers, `sh -c`, `ssh`, pipes into a shell, variables, heredocs, script files) instead of matched as one string. Fewer misses. For the calm guard, quoted text, notes, dry runs and requests to this machine do not count; the taint hold still matches the raw text as well.
  - Tools are recognised under other names and spellings, when they are handed a web address, and when text is typed into a running process. MCP servers you have not listed are treated as outside.
  - Writes to the gate's own settings wait for the owner in every session.
  - The payment-page check allows looking and blocks everything else.
  - Paths are compared without regard to case and after links are followed. Linux cron, systemd and shell startup files count as persistent.
  - Secrets that are spaced out, wrapped, restyled or split into strings are found.
- A settings file that cannot be used stops everything but local reads while any guard enforces. Settings files another user can write are refused. `/etc/hermes-axiom-agent/` can hold them out of the agent's reach.
- With approvals off, an enforced hold is a block, because Hermes would pass the request without asking.
- Every pattern that reads outside text runs in linear time; tests time them. State files and databases that are not regular files are refused instead of waited on.
- Relay guard: a message steered into a running child is wrapped as evidence, and an idle session that carries taint is not swept.
- Calm guard: covers mail, deploy tools, API writes, payment SDKs, truncation and interpreter deletes; a clock that moves back restarts the wait.
- `TESTED` needs the article's own tests in the shipped file, not only the file.
- `trust.json` gains `untrusted_tools` and `screen_tools`, which replace tool names that were built in.
- New `<HERMES_HOME>/axiom/trust.json`: the owner's own sites, trusted MCP servers, untrusted folders, rule files and handoff files. Nothing is trusted out of the box, hosts where anyone can publish are refused, and a malformed file trusts nothing.
- The per-scope call counter and the standing counter now wait at most one second for their lock. Before, a stuck lock held the hook until Hermes's own time limit.
- Claude Code plugin 0.1.1: doctrine text back in step with `DOCTRINE.md`; Article IV has no Claude Code enforcer, so its report no longer names one.
- `plugin.yaml` declares every setting the code reads; the README covers the egress and persistence guards, and lists what the gates read in memory.

## 0.4.1

- A write into a profile's own scratch directory (`~/.hermes/profiles/<p>/cache/scratch/`, no `..`) no longer counts as a rules write. Profile config, skills, memories and `..` escapes still do.

## 0.4.0

- Session-scoped enforce, setting `session_enforce` (default off): enforces the Article II hold for sends, payments, cron, delegation and rules in cron and subagent sessions only. Hold rows carry `session_kind` and `scoped`.
- Relay guard: a cron session is owner-scheduled, not an unknown actor. Taint holds still apply to cron and its children.
- A delegated child seen only by its parent session id is attributed `worker:subagent:<id>`. Setting `state_home: own | root` lets a profile write to the root home's ledger.

## 0.3.1

- Relay guard, log mode: the post hook takes `tool_call_id` as a named parameter and never looks anything up in the extra keywords on the caller; `uncaptured` rows carry a fixed reason.

## 0.3.0

- Relay guard, setting `relay_guard: off | log | enforce` (default off; global `enforcement` never raises it): Article II across subagents, cards, comments, handoffs and agent CLIs. In log mode every relay step runs on one bounded background lane and changes no decision.
- Egress guard, setting `egress_guard` (default log), with `data`, `query`, `pay` and `reply` tiers. An enforced pay click is a block, never an approval prompt.
- Persistence guard, setting `persist_guard` (default log): memory, skills, rules files, handoffs, cron and cards.
- More untrusted sources: mail and drive commands, files from outside, external MCP servers, other agents' cards and results. Hold rows carry a category.
- Per-article flip, setting `enforce_articles: [IX]` (any of I, II, IX) while `enforcement` is `log`. The list can only make a gate stricter.
- Article IX matches real secret shapes: the secret word must be an assigned key; paths, URLs, slugs, code names and file names are not secrets; Bearer needs a random-looking token; card numbers inside id paths or hex runs are ignored.
- Calm guard, setting `calm: off | log | enforce` (default log), for send, spend and delete: a rate limit after 3 approvals in 5 minutes, a 30-second hold during an alert, and one waiting approval at a time so "/approve all" cannot clear several. Waits clear only on the exact answer, the call finishing, the owning process dying, or `/calm release`. Alerts are read fresh, lock waits are bounded, and FIFOs are refused.
- Labels rise only on evidence: LOADED, TESTED (gate plus named test), ENFORCED (TESTED plus a live refusal on record).
- `requires_hermes: ">=0.23.6"` declared; the README lists every file read outside the plugin's own data.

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
