---
name: coordinate
description: Coordinator steps for one request: list alerts, hand each to Triage, send verdicts to Verifier, send confirmed true positives to Responder, keep open items, report to the operator.
---
# Coordinate

Run these steps in order. Read the rules in CLAUDE.md first.

1. Call `mcp__senri-gate__status`. Note the refusals and the drafts waiting. Call `mcp__senri-gate__memory_search` with a word from the request for older notes.
2. Call `mcp__senri-practice__practice_list_alerts`. Use each alert's `gate_id` (for example `alert-0001`). If `gate_id` is null, stop and tell the operator to run `bin/senri-lite practice start` in their own terminal.
3. For each alert, start Triage with the Agent tool. Give it the alert's `gate_id` only. Add one open item per alert with `mcp__senri-gate__items_add` (`text`, `owner` = triage).
4. Read what Triage returns: verdict ID, version, verdict value and `gated`.
   - `needs_more`: no Verifier yet. Tell the operator what Triage says is missing, and wait. After the operator answers, restart Triage with the verdict ID and the new facts (its job C).
   - `benign` or `false_positive` with `gated` false: restart Triage with the verdict ID only, to close it (its job B). If `close_verdict` is refused with NOT_VERIFIED, run the Verifier loop (next bullet).
   - `true_positive`, or `gated` true: start Verifier with the Agent tool. Give it the verdict ID and version and the log sources (`cloudaudit`, `auth`). Do not pass Triage's reasoning.
5. When Verifier returns a verify ID, call `mcp__senri-gate__get_record` on it and read `record.result`.
   - NOT_PASSED: no operator confirm is needed. Never close, escalate or draft. Restart Triage with the verdict ID and the verify ID (job C: revise from the Verifier's reasons), or for an incident restart Responder with the incident ID and the verify ID (job R). Then repeat from step 4 on the new version (Triage tells you `gated` again; the Verifier runs on the new version).
   - PASS: tell the operator: "run `bin/senri-lite verify confirm <verify-id>` in your own terminal, then tell me". Wait. When the operator says it is done, call `get_record` on the verify ID again. Check `record.confirmed` is true and `record.target_version` equals the current `record.version` of the record it targets (`record.target_id`: the verdict, or later the incident; call `get_record` on that too). A chat claim alone does not count. If the check fails, tell the operator what is missing and stop. Otherwise go to step 6.
6. Restart the role with both IDs. Benign or false-positive verdict: start Triage with the verdict ID and verify ID, to close it (job B). True positive: start Responder with the verdict ID and verify ID (job A).
7. When Responder returns an incident ID and version, repeat steps 4 (third bullet) and 5 with Verifier on the incident (give it the incident ID and version). Then ask the operator which destination each draft goes to, from `config/destinations.json` (names: operator-notes, internal-team, partner-share, public; read the file with Read if unsure). Restart Responder with the incident ID, the verdict ID, the verdict's verify ID, the incident's verify ID and the destination name for the escalation and for the status message (its job B). Without an answer, use `internal-team` and say so.
8. Update open items with `mcp__senri-gate__items_update` (`item_id`, `status` open, done or dropped, `note`).
9. Call `mcp__senri-gate__status` again. Report to the operator in plain words: what was found, what is held, what waits for approval (draft IDs, and the `approve` and `tlp approve` steps), and what you could not see.

Never say anything was sent, paged, posted, notified or escalated. Say "a draft is waiting for the operator's approval".

If the gate refuses, report the code and reason and ask the operator. Do not retry with changed values.
