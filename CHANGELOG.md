# Changelog

## 0.2.0 additions

- README lists every file read outside the plugin's own data; `requires_hermes: ">=0.23.6"` declared.
- Per-article flip (H86), setting `enforce_articles: [IX]` (any of I, II, IX). While `enforcement` is `log`, listed articles enforce and the rest keep logging; `/doctrine` labels follow. Unknown entries are ignored; the list can only make a gate stricter.
- Article IX matches real secret shapes (H86): the secret word must be an assigned key (`key = v`, `KEY=v`, `"key": "v"`, `X-Api-Key: v`); bare `auth` dropped; paths, URLs, owner/repo slugs, dotted code names, CONSTANT_NAMES and file names are not secrets; Bearer needs a random-looking token (no `XXXX` placeholders); card numbers inside id paths or hex runs are ignored. 7-day replay: 34 false hits to 0.
- Calm guard (A922), Article III under pressure, setting `calm: off | log | enforce` (default log). For send, spend and delete only: after 3 approvals in 5 minutes the next one waits until 60 s after the last; during an alert (front-desk escalation in client_escalation / money / inbound_person or alarm words, or a line in `<HERMES_HOME>/axiom/alerts.jsonl`, last 10 minutes) each call is held 30 s, then asked once under a per-call rule key, one at a time, so "/approve all" cannot clear several. Every pause, cooling and alert-time answer is logged (`CALM_*`). `/calm` shows the state. Numbers in `<HERMES_HOME>/axiom/calm.json`.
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
