# Changelog

## Unreleased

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
