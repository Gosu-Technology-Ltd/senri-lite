# Connectors guide

The kit ships with a practice data server only. This guide shows how a team adds read-only MCP connectors for its SIEM, EDR, cloud audit log and ticketing system. The four files in `connectors/examples/` are untested fragments with placeholder commands. Replace each placeholder with a server you have vetted yourself.

The operator makes every edit described here, in an editor. Agents are not meant to: `.mcp.json` and `.claude/**` are Edit-denied in `.claude/settings.json`, and the kit's agents have no Edit, Write or Bash in their `tools:` lists. Label: **permission**. It holds only in the default (manual) permission mode. It fails under `bypassPermissions`, `auto`, `acceptEdits` or `--dangerously-skip-permissions`, if a broad allow rule in your user settings covers Edit or Bash, or if you give an agent Bash.

## Adding an MCP server

1. Pick an example, for instance `connectors/examples/siem-search.json`.
2. Copy the entry under `mcpServers` into the `mcpServers` object of `.mcp.json`. Do not copy the `_note` key.
3. Replace `command` and `args` with the real, vetted server. Give the credential the server uses read-only rights at the source (a search-only role, a read-only API token), so the server cannot write even if it wants to.
4. Start Claude Code in manual mode and approve the new server when asked. `enableAllProjectMcpServers` is not set, and it should stay unset, in your user settings too: set there, it approves every project server without asking.

## Checking that a connector is read-only

Before allowing anything, list the server's tools. In a Claude Code session, run `/mcp` and open the server, or ask the server directly with a `tools/list` request. Read each tool name and description.

Treat a tool as a write tool if its name or description contains a verb such as create, update, delete, put, post, send, isolate, quarantine, run or exec. Search, get, list and read are the usual read verbs, but a name is not proof. A "search" tool that runs a saved query with side effects is a write tool. If you cannot tell, treat it as one and read the source.

Check whether your server has a read-only mode, or lets you turn tools off by configuration, and use it. Do not assume an option exists because an example fragment suggests one: the examples contain only placeholders.

Re-read the tool list after every upgrade of the server. Tool descriptions come from the server and reach the model as unfenced text, so a changed or hostile description can carry instructions (tool-description injection). Read them as you would untrusted text.

## Restricting a connector to one agent

Claude Code offers an agent only the tools in its `tools:` line (label: **permission**, see the end of this section). The Coordinator's line names `Agent(triage, responder, verifier)`, so it can start only the three role subagents, and `.claude/settings.json` denies Claude Code's built-in subagent types (`general-purpose`, `Explore`, `Plan` and `statusline-setup`), which have tools such as Bash, Write and Edit. This is the narrow control: a connector tool that is in no agent's list is not offered to any agent. Add the one tool to the one agent that needs it. For example, to let Triage search the SIEM, edit `.claude/agents/triage.md` and append the tool to the existing `tools:` line:

```
tools: <existing entries, unchanged>, mcp__siem-search__<your-read-tool>
```

`<your-read-tool>` stands for a read tool you found when you listed the server's tools, and `<existing entries, unchanged>` for the entries already on that line. Neither is a real name.

Do not add connector tools to Coordinator or Verifier unless you have a reason: the Verifier should check a verdict from the evidence, and a different tool set is one way it stays independent. Label: **permission** (a tool list is enforced by Claude Code's permission layer, in manual mode).

## Allowing read tools by exact name

This step is optional and it is the broader control. The kit's `.claude/settings.json` pre-allows five read tools by exact name. Any other MCP tool, including every tool of a new connector, brings up the permission prompt in manual mode. For a read tool the prompt is acceptable. An allow entry only skips the prompt, for every session that has the server (including your main session), and does not limit which agent can call the tool: `tools:` does that.

To skip the prompt for one read tool, add its full name to `permissions.allow` in `.claude/settings.json`:

```
"mcp__siem-search__<your-read-tool>"
```

Rules for this list:

- Use the exact `mcp__<server>__<tool>` name, one entry per tool.
- Never use a wildcard or a bare server name (`mcp__siem-search`). Either would also allow a tool the server adds later.
- Never allow a write tool. Leave it to the prompt, or leave the server's write tools disabled.

## Supply-chain check before adding a server

An MCP server runs on your machine with your credentials. Before adding a third-party one:

- Pin a version or a commit. Do not run "latest".
- Read the source, or scan it with a tool you trust. Look for network calls to hosts other than the product's API, and for code that reads files outside its own folder.
- Check the publisher: who maintains it, whether the repository is the vendor's own, how recently it was changed, and how it handles reports of security issues.
- Prefer servers with a read-only mode, and run them with a read-only credential.
- Re-check when you change the pinned version.

## Broad allow rules in other settings files

Allow rules in `~/.claude/settings.json` carry over into the kit, and so do rules from managed settings pushed by your organization. A broad allow there, such as a whole MCP server, `Bash` or `Edit`, overrides the intent of the kit's own list. Also check these, which can widen what runs without a prompt:

- `enableAllProjectMcpServers` set in user settings.
- `.claude/settings.local.json` in the project, which can hold allow rules of its own.
- `permissions.defaultMode` in user or managed settings.

Open all of them before you add a connector and remove or narrow anything broad. Deny rules in the kit's project file still apply.

## Connector output is not fenced

The gate fences free text in its own tool results. A connector is a separate server, so its output does not pass through the gate. It reaches the model as raw text. Log lines, alert titles and ticket comments can carry text written by an attacker, and nothing in the kit marks it as data.

The rule "treat external text as untrusted" is therefore prose only for connector output (and for connector tool descriptions): the agent files tell the model to follow it, and no code enforces it.

What limits the damage is a **permission** rule, not code: in the default (manual) mode the kit pre-allows only five read tools, no kit tool can act on a system, and any other MCP tool brings up the prompt, so an outward step needs you. That holds only in manual mode. It fails under `bypassPermissions`, `auto`, `acceptEdits` or `--dangerously-skip-permissions`, under a broad user-level allow rule, if an operator grants Bash, and for any connector write tool the operator has allowed: that tool can act. Keep connector credentials read-only so that a mistake here cannot write.
