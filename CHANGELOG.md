# Changelog

## Unreleased

- Labels rise only on evidence (H73): LOADED / TESTED (gate + named test) / ENFORCED (TESTED + a live BLOCK/HOLD on record). Advisors, nudges and recorders read LOADED at most. Replaces LOG-ONLY and the install-state ENFORCED.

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
