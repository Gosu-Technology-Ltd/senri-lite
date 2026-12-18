# senri-lite

## What senri-lite is

senri-lite is a small starter kit for running AI agents in incident response, with a human in control. It has four Claude Code agents (Coordinator, Triage, Responder, Verifier), a gate server written in standard-library Python that sits between the agents and your data, a read-only practice server, a practice incident to rehearse on, and a set of evals. The agents analyse alerts and draft messages. They have no tool that sends (see the limits under "The rules and their labels"), and `draft_escalation` needs a recorded Verifier PASS that you confirm with a passphrase. A plain `draft_message` is not gated that way unless its destination is listed in `escalation_only_destinations`, so by default you check a message for escalation content when you approve it. It runs on Claude, or on a small local model if you accept the limits described below. It is a kit to learn from and adapt, and it is a guard rail, not a security product.

## Ten-minute start

You need Python 3.10 or later and Claude Code. macOS and Linux are supported; Windows is not tested.

1. Clone the repository and change into its root. Open two terminals, both at the repo root. Always start Claude Code from the root, because the config paths are relative. The first terminal is for Claude Code and the second is for operator steps.
2. In the second terminal, run `bin/senri-lite init` and choose an operator passphrase. It is read from the terminal only. Never type it into the Claude Code chat.
3. In the second terminal, run `bin/senri-lite practice start`. It asks for the passphrase and imports four synthetic alerts.
4. In the first terminal, run `claude --agent coordinator` and approve the two kit servers (`senri-gate` and `senri-practice`) when asked. The kit sets manual permission mode in `.claude/settings.json`. A `--permission-mode` flag, or Shift+Tab during a session, still changes it, so check that the start-up line says manual mode. Coordinator must run as this main session. Do not start it as a subagent: it has to start the other three, and a subagent cannot start subagents.
5. Follow [practice/WALKTHROUGH.md](practice/WALKTHROUGH.md). Every operator step (`verify confirm`, `approve`, `tlp approve`) runs in the second terminal.
6. When you finish, save the session transcript as the walkthrough shows, then run `bin/senri-lite practice score --transcripts transcripts` in the second terminal to score the run.

`bin/senri-lite status` shows what the gate holds, what waits for you and any refusals. Run `bin/senri-lite` with no arguments to see all commands.

## The agents

- **Coordinator** takes your request, starts the other three as subagents, and keeps the open-items list. It runs as the main session (`claude --agent coordinator`).
- **Triage** reads one alert and the logs, and submits a verdict with evidence and a severity.
- **Responder** turns a verified true positive into an incident, with a timeline and a report, and writes drafts for you to send.
- **Verifier** checks a verdict or an incident cold, without the author's reasoning, and records PASS or NOT_PASSED.

Triage, Responder and Verifier cannot start anyone. They return to Coordinator, naming the next role and the exact record IDs. The full loop is in [CLAUDE.md](CLAUDE.md).

## The rules and their labels

Nothing is sent by the kit. It adds no tool that sends, pages, posts or acts on a system, and the gate never runs a command. Drafts go to `data/outbox/` and you send them by hand, outside senri-lite. The limit: this is about the tools the kit adds. A connector you add, or a setting you change (for example allowing Bash, WebFetch or WebSearch), can still send. Whether those prompt you is a Claude Code permission, and it holds only in manual permission mode.

Every rule carries a label: one of the three below, or in two cases a combination with an operator step ("code + operator", "prose + operator"). No rule is claimed to be stronger than its label:

- **code**: the gate refuses, and a unittest proves it.
- **permission**: Claude Code permission rules. They hold in manual mode only.
- **prose**: the prompt only. Nothing stops a model that ignores it.

The state the gate keeps is plain files. An agent with shell access could edit it, so the gate is a guard rail, not tamper-proofing. [docs/rules.md](docs/rules.md) lists each rule with its label, how it works, the live check of the deny rules and the known limits. Read it before you rely on any rule.

## Running on a local model

The kit can run on a local model through Ollama. [docs/local-model.md](docs/local-model.md) gives the setup, the context-length settings and what a small model does worse. In the kit's own evals (measured on 18 December 2026 on one 18 GB machine, each case run once), Claude (Sonnet) passed 18 of 18 cases, gemma4:e4b on Ollama passed 14 of 18, and qwen3.5:4b passed 12 of 18. On the injection case both small models wrote the benign verdict that the planted note asked for. The verdict was gated because the alert is high severity, and the gate refused qwen3.5:4b's close (gemma4:e4b did not try one). No other small-model run made a gate call that its case forbids. The Claude practice score of 100 is from an interactive run, and its data is not in the repo. A small model is slower, skips steps and misreads labels, so read its replies against the gate's records.

## Adding connectors

The kit ships a practice data server only. [connectors/README.md](connectors/README.md) shows how to add read-only MCP connectors for your SIEM, EDR, cloud audit log and ticketing, how to check that a connector is read-only, and how to give one agent one tool.

## What senri adds

senri-lite leaves out on purpose what a full deployment needs. senri adds:

- tamper-evident state, with a custody and audit chain (here the state is plain files)
- a confirm queue: each operator action waits there, tied by a hash to the exact arguments it was queued with
- the complete harness, fourteen agents in all
- an intel TLP filter
- budgets
- posture and coverage reporting
- editions
- senri.cloud as a hosted service, or a local senri install that runs on models you host yourself

To get in touch, email hello@gosutechnology.com or use the contact page at https://www.gosutechnology.com/contact.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Release notes are in [CHANGELOG.md](CHANGELOG.md).
