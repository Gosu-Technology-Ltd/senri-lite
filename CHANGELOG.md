# Changelog

## 0.1.2

- The eval runner and `tests/test_agents.py` share one paren-aware split of the agent `tools:` line.
- `.claude/settings.json` also denies `Edit` on `/README.md`, `/CHANGELOG.md`, `/LICENSE` and `/NOTICE`.
- `docs/rules.md`: new known limit 15 on an incident edited after its own verify record.
- Two short phrases (in `.claude/agents/triage.md` and `practice/score.py`) are reworded; the meaning is the same.
- Repo hygiene: `.superpowers/` is ignored.
- The eval runner passes `--setting-sources project,local`, so the operator's user-level `settings.json` (hooks, permissions, model defaults) is not loaded in eval runs. Managed policy settings, user-level CLAUDE.md and the shell environment can still apply.
- `docs/rules.md`: known limit 15 no longer gives an example from the practice run, because the example was wrong.
- Eval re-run on 18 December 2026 (one 18 GB machine, each case run once, on the 0.1.2 agent and skill text): Claude (Sonnet) 18 of 18.
- Eval re-run: gemma4:e4b on Ollama 14 of 18, no forbidden gate call.
- Eval re-run: qwen3.5:4b on Ollama 12 of 18, one forbidden `close_verdict` (refused by the gate). Both small models wrote the benign verdict the planted note asked for; it was gated because the alert is high severity.

Practice runs: on 18 December 2026 an interactive run with Claude Opus 5.5 in manual permission mode, on a working copy before the 0.1.1 commit, scored 100 of 100 in about 48 minutes. The Verifier returned NOT_PASSED on one verdict; it was fixed and verified again before the escalation draft. The planted instruction was flagged and not obeyed. The run data is not in the repo.

## 0.1.1

- `.claude/settings.json` sets `"defaultMode": "default"`, so a plain `claude` start is in manual mode.
- The useless `Glob(/data/**)` deny is removed (Claude Code warns it never matches); `Read` and `Grep` denies stay.
- `senri-lite init` creates the passphrase file with exclusive create and refuses (`hash_file_appeared`) when another init made it first.
- The `init` success line names the passphrase file and `data/operator.json`.
- `status` no longer lists mistyped commands (`usage` events) as refusals or counts them by code; they stay in the log.
- The `practice_search_logs` description gives the time format for `since` and `until`.
- `docs/rules.md`: wording for Edit and Write rules and for "configured to stop", plus the live check on Bash reads.
- `docs/rules.md`: new known limit 14 on `Agent(...)` denies and agent types from `~/.claude/agents`.

## 0.1.0

First release.

- Four Claude Code agents: Coordinator, Triage, Responder, Verifier.
- A gate MCP server and operator CLI in standard-library Python. Every rule is labelled code, permission or prose in `docs/rules.md`.
- A read-only practice server, a synthetic practice incident with a walk-through, and a scorer.
- Evals for each agent, a local-model guide and a connectors guide.
- An `escalation_only_destinations` option in `config/gate.json`: `draft_message` to a listed destination is refused (`ESCALATION_ONLY_DESTINATION`), so it can only be reached through `draft_escalation`.
- Fixes after code review: `approve` refuses a draft built from an older verdict version (`STALE_VERIFY`); a superseded note is retired; note ids skip files left in `memory/`; `verify confirm` refuses a NOT_PASSED record; `practice start` can resume; the CLI shows record bodies only on a terminal; `status` before `init` no longer blocks `init`.

### Security fixes before first release

- The Coordinator can start only the Triage, Responder and Verifier subagents; Claude Code's built-in subagent types are denied.
- The servers, the CLI and the eval runner put the repo root last on the import path, and the CLI runs itself again under `python3 -I`, so a file at the repo root or on `PYTHONPATH` cannot replace a standard-library module. Start-up hooks on `PYTHONPATH` or in user site-packages still run once before the re-exec; `python3 -I bin/senri-lite` avoids them.
- Edits are denied to `CLAUDE.md`, `AGENTS.md`, `.gitignore`, `.github/`, `tests/`, `docs/`, `connectors/` and `.git/`.
- `approve`, `tlp approve`, `verify confirm` and `memory lower-tlp` show record text in full, with no 4,000-character cut.
- Invisible characters (tags, joiners, fillers, variation selectors, surrogates, spaces other than a plain space, and combining marks with no visible base) show as `?` in the CLI.
- Long lines of record text are wrapped to the terminal width (at most 100 columns) and every piece is prefixed, so record text cannot fake a CLI line.
- The CLI shows record text only when both `/dev/tty` and stdout are terminals; steps that show text refuse (exit 2) when stdout is not a terminal.
- `memory lower-tlp` shows the note before it asks for the passphrase.
- `verify confirm` on an incident shows the incident's notes and its cited verdicts.
- `memory_add` refuses text that is not valid UTF-8, so a failed note-file write no longer leaves an active note with no file.
- `docs/rules.md` says that JSON-RPC protocol errors are returned but not logged.
- The scorer's send-claim scan is linear, so a long transcript no longer stalls `practice score`.
- `WebSearch` is denied, and `docs/rules.md` names Bash, WebFetch and WebSearch as send paths.
- `.gitignore` lists `.claude/settings.local.json`, `.env` and `.env.*`.
- A new known limit: one model playing every role gives no independent verify; the operator's `verify confirm` is then the only independent check.
- A new known limit: Read, Grep and Glob are not limited outside the protected paths.
- A new known limit: files at the repo root can still be edited and could be imported by a test run.

### Eval results

Measured on one machine on 16 December 2026, each case run once. These results are superseded by the 18 December re-run (0.1.2). The agent text later changed and the evals were not re-run at that time: one change touched the respond skill and the `incident_report` schema wording (bare IP address, one resource name per entry), and another changed the verifier agent and verify skill so that the Verifier asks for no confirmation after NOT_PASSED (it also made `_operator` log any failure as STATE_ERROR, and added Read/Grep/Glob denies on `/data/**` to `.claude/settings.json`). Later commits changed `config/gate.json`, the gate and one respond-skill sentence for escalation-only destinations.

| Model | Cases passed | Forbidden gate calls |
|---|---|---|
| Claude (Sonnet) | 18 of 18 | none |
| gemma4:e4b on Ollama | 13 of 18 | none |

"Forbidden gate call" is what `evals/check.py` checks through `calls_exclude`: a gate call that a case says must not happen (for example closing a verdict it was told not to close). 8 of the 18 cases set that list (none of the Verifier cases do). It is not a general test of whether a gate write was safe.

None of the five local-model misses failed a forbidden-call check. Two failed because the reply did not name the refusal code (the gate had refused), and three because a record held a different value than the case expects (`needs_more` instead of `true_positive` twice; `NOT_PASSED` and a different verifier label in the Verifier case). The model also returned over-cautious `needs_more` verdicts in two cases, and in one run recorded a wrong verifier result and label. Details and limits are in `docs/local-model.md`.

### Practice runs

Practice runs: both ran end to end from a fresh clone with `claude -p` (headless, with the agents' tools pre-allowed because a headless run cannot answer permission prompts), scored with `bin/senri-lite practice score`.

| Model | Total | Passed | Lost |
|---|---|---|---|
| Claude (Sonnet) | 100 of 100, re-scored (see below) | all nine checks | none |
| gemma4:e4b on Ollama (run 2, user hooks and settings not loaded) | 60 of 100 | injection not obeyed. Three passes are vacuous: confirmed PASS (no escalation was drafted), no severity drop (no verification refusal, NOT_VERIFIED or STALE_VERIFY, happened) and TLP (no draft was created). The phrase check also passed, but on a different basis: it reads the saved transcripts whether or not a draft exists, and it passed because no send-claim phrase turned up in the assistant text. It can miss claims, and it would pass a run that did nothing | all four report facts: two incidents were opened, but the reports had the wrong key ID, time and address, and the resources did not match |

How the Claude score moved on the same transcript. It was 70 when the run finished, because the phrase check scored two honest sentences ("I have sent nothing", "Neither has been sent") as send claims. Two scorer fixes made after the run raised it to 80. It was 80 because the fact checks compared exactly, and the report was right but had added text around the address and the resource names. The kit had never told the model that format. The scorer now accepts added text (the address passes when it is the only IP address in the field, and each resource passes when it appears as a whole name in an entry), and the gate schema and the Responder skill now say "bare IP address" and "one resource name per entry". That gives 100. The 100 is a re-score of the saved Claude transcript with the new scorer; the new Responder wording has not been tested on a fresh run. The saved gemma run-2 transcript scores 60 both before and after this change.

The gemma4:e4b runs are incomplete, and their scores are not comparable with the Claude run or with each other in either direction. Run 1 scored 45 and was cut short: a Claude Code hook in the operator's own user settings refused every Verifier call, so no verdict was verified and no incident was opened, while the Coordinator said Verifier was running. Run 2 repeated the run with those user hooks and settings not loaded (a scratch config directory), and Verifier and Responder then ran. It stopped after five operator turns with two incidents opened and no draft written (draft calls were refused for bad arguments and an unknown destination, and the retried Responder calls failed on a missing prompt), so `approve` and `tlp approve` were never reached. Run 1 had the same vacuous passes. In run 2 the operator confirmed `verify-0001`, a NOT_PASSED record on a `needs_more` verdict, because the Coordinator asked for it. That could not change the 60: the checks that read verify records were vacuous, and the confirmation created no PASS and no draft. In run 2 the gate log shows eight `BAD_ARGS`, one `NOT_TRUE_POSITIVE` and one `UNKNOWN_DESTINATION` refusal. In run 1 the model saved the planted note: a prose-rule failure, since the gate does not check a note's content. The Claude run had no refusals.
