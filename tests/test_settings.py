import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

READ_TOOLS = {
    "mcp__senri-gate__status", "mcp__senri-gate__get_record", "mcp__senri-gate__memory_search",
    "mcp__senri-practice__practice_list_alerts", "mcp__senri-practice__practice_search_logs",
}
PROJECT_PROTECTED = ("/data/**", "/memory/**", "/config/**", "/.claude/**", "/.mcp.json", "/gate/**", "/practice/**",
                     "/bin/**", "/evals/**",
                     # loaded into later sessions, run by the operator, or the docs the operator trusts
                     "/CLAUDE.md", "/AGENTS.md", "/.gitignore", "/README.md", "/CHANGELOG.md", "/LICENSE", "/NOTICE",
                     "/.github/**", "/tests/**", "/docs/**",
                     "/connectors/**", "/.git/**")
HOME_PROTECTED = "~/.config/senri-lite/**"
PROTECTED = PROJECT_PROTECTED + (HOME_PROTECTED,)
READ_DENIED = ("/memory/**", "/data/**", "/practice/answer-key.json", HOME_PROTECTED)
BUILTIN_SUBAGENTS_DENIED = ("Agent(general-purpose)", "Agent(Explore)", "Agent(Plan)", "Agent(statusline-setup)")
RULE_LABELS = {
    "Nothing is sent or done by the kit": "code",
    "Verify before escalation": "code",
    "Escalation-only destinations": "code",
    "Verify before closing": "code",
    "No severity drop to skip the gate": "code",
    "The operator sends, not the agent": "code + operator",
    "No false claims of action": "prose",
    "TLP on drafts": "code",
    "Independent verify": "prose + operator",
    "Untrusted text": "prose",
    "Other MCP tools need the operator": "permission",
    "Raw state files are not read by agents": "permission",
}
LIMITS = {
    "operator steps": ["alert add", "practice start", "practice score", "tlp approve"],
    "permission modes": ["bypasspermissions", "acceptedits", "--dangerously-skip-permissions", "`auto`"],
    "user-level allow rules": ["~/.claude/settings.json", "allow rules"],
    "bash prefix deny bypass": ["sh -c", "python3 -c", "prefix"],
    "passphrase limits": ["script", "delete the hash file", "guard rail, not tamper-proofing"],
    "forged hash file": ["forge", "hash file", "operator_id"],
    "isatty flags": ["stdin_isatty", "stdout_isatty", "cannot tell"],
    "script moves marker": ["status marker", "marker move", "all-time", "many cheap calls"],
    "verdict on a different low alert": ["different", "low held alert"],
    "memory note lower tlp": ["lower tlp", "copied text", "taint"],
    "repo root": ["start claude code from the repo root"],
    "race": ["check-then-write", "interleave", "single operator"],
    "checked_version": ["checked_version"],
    "benign below bar ungated": ["not gated", "verify_benign_at", "bin/senri-lite config set verify_benign_at"],
    "readable on disk": ["answer key", "memory note", "readable on disk"],
    "score checks": ["practice score", "phrase check", "send-claim"],
    "protocol errors not logged": ["json-rpc protocol errors", "unparseable line", "unknown method",
                                   "returned to the client but not logged"],
    "single model": ["one model plays every role", "no independent verify", "only independent check"],
    "reads outside data": ["read and grep are not limited outside", "not tested by the kit"],
    "root files": ["files at the repo root", "a test run started from the repo root could import them"],
    "agent denies built-in only": ["agent denies name only the four built-in types", "~/.claude/agents",
                                   "limited by its own `tools:` line"],
    "piped stdout refused": ["stdout is not a terminal, these four steps refuse"],
}


def load(rel):
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def rules_text():
    return (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.perm = load(".claude/settings.json")["permissions"]

    def test_allow_is_exactly_read_tools(self):
        self.assertEqual(set(self.perm["allow"]), READ_TOOLS)
        self.assertEqual(len(self.perm["allow"]), len(READ_TOOLS))

    def test_no_write_gate_tool_preallowed(self):
        from gate import tools
        from practice import server as practice_server  # noqa: F401
        for entry in self.perm["allow"]:
            self.assertTrue(entry.startswith("mcp__senri-"), entry)
            self.assertNotIn("*", entry)
        writes = {"submit_verdict", "record_verify", "close_verdict", "draft_escalation", "draft_message",
                  "memory_add", "items_add", "items_update", "incident_open", "incident_note",
                  "incident_report"}
        self.assertTrue(writes <= set(tools.REGISTRY_NAMES))
        for w in writes:
            self.assertNotIn("mcp__senri-gate__" + w, self.perm["allow"])
        for bad in ("Bash", "Edit", "Write", "WebFetch", "WebSearch"):
            self.assertFalse(any(e == bad or e.startswith(bad + "(") for e in self.perm["allow"]))

    def test_deny_covers_webfetch_and_protected_paths(self):
        deny = set(self.perm["deny"])
        self.assertIn("WebFetch", deny)
        self.assertIn("WebSearch", deny)
        for path in PROTECTED:
            self.assertIn("Edit(%s)" % path, deny)

    def test_deny_covers_read_of_memory_and_answer_key(self):
        deny = set(self.perm["deny"])
        for path in READ_DENIED:
            self.assertIn("Read(%s)" % path, deny)

    def test_data_dir_is_denied_for_read_and_grep(self):
        deny = set(self.perm["deny"])
        for tool in ("Read", "Grep"):
            self.assertIn("%s(/data/**)" % tool, deny)
        self.assertNotIn("Glob(/data/**)", deny)  # Claude Code says it never matches

    def test_deny_covers_builtin_subagent_types(self):
        deny = set(self.perm["deny"])
        for rule in BUILTIN_SUBAGENTS_DENIED:
            self.assertIn(rule, deny)

    def test_deny_has_nothing_unexpected(self):
        expected = {"WebFetch", "WebSearch"} | set(BUILTIN_SUBAGENTS_DENIED)
        for path in PROTECTED:
            expected.add("Edit(%s)" % path)
        expected |= {"Read(%s)" % p for p in READ_DENIED}
        expected |= {"Grep(/data/**)"}
        self.assertEqual(set(self.perm["deny"]), expected)

    def test_default_mode_is_manual_and_first_key(self):
        self.assertEqual("default", self.perm["defaultMode"])
        self.assertEqual("defaultMode", next(iter(self.perm)))

    def test_enable_all_project_servers_not_set(self):
        s = load(".claude/settings.json")
        for key in ("enableAllProjectMcpServers", "enabledMcpjsonServers", "defaultMode"):  # defaultMode belongs under permissions, not at top level
            self.assertNotIn(key, s)

    def test_mcp_json_registers_both_servers(self):
        self.assertEqual(load(".mcp.json"), {"mcpServers": {
            "senri-gate": {"command": "python3", "args": ["-I", "gate/server.py"]},
            "senri-practice": {"command": "python3", "args": ["-I", "practice/server.py"]}}})
        self.assertTrue((ROOT / "gate" / "server.py").is_file())
        self.assertTrue((ROOT / "practice" / "server.py").is_file())


class RulesDocTest(unittest.TestCase):
    def rows(self):
        out = {}
        for line in rules_text().splitlines():
            if line.startswith("|"):
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if len(cells) == 3:
                    out[cells[0]] = cells
        return out

    def test_rules_doc_has_permission_row_for_data_read_deny(self):
        row = next(r for k, r in self.rows().items() if k.startswith("Raw state"))
        self.assertEqual("permission", row[1].replace("*", ""))
        self.assertIn("trusted", row[2])
        self.assertIn("Read(/data/**)", rules_text())

    def test_rules_doc_live_check_covers_data_read(self):
        text = rules_text()
        live = text[text.index("## Live check of the deny rules"):]
        self.assertIn("data/", live.split("| Request | Result |")[1])
        self.assertRegex(live, r"Read[^\n]*`?data/")

    def test_rules_doc_labels_exact(self):
        rows = self.rows()
        for rule, label in RULE_LABELS.items():
            self.assertIn(rule, rows)
            self.assertEqual(rows[rule][1].replace("*", ""), label, rule)

    def test_every_table_row_is_a_known_rule(self):
        rows = self.rows()
        extra = set(rows) - set(RULE_LABELS) - {"Rule", "---"}
        self.assertEqual(extra, set())

    def test_rules_doc_names_each_limit(self):
        text = rules_text().lower()
        for name, needles in LIMITS.items():
            for n in needles:
                self.assertIn(n.lower(), text, "%s: %s" % (name, n))

    def test_protected_path_list_matches_settings(self):
        text = rules_text()
        m = re.search(r"denies `Edit` on ([^(]*)\(", text)
        self.assertIsNotNone(m)
        listed = set(re.findall(r"`([^`]+)`", m.group(1)))
        deny = load(".claude/settings.json")["permissions"]["deny"]
        edit = {d[len("Edit("):-1] for d in deny if d.startswith("Edit(")}
        # Claude Code 2.1.346 ignores Write(path) rules and says Edit(path) covers every file-editing tool
        self.assertFalse([d for d in deny if d.startswith("Write(")])
        self.assertEqual(listed, edit)
        m = re.search(r"denies `Read` of ([^(]*)\(", text)
        self.assertIsNotNone(m)
        self.assertEqual(set(re.findall(r"`([^`]+)`", m.group(1))),
                         {d[len("Read("):-1] for d in deny if d.startswith("Read(")})

    def test_send_paths_named_in_the_lead_control(self):
        text = rules_text()
        limit = text[text.index("Its limit:"):].split("\n", 1)[0]
        for name in ("Bash", "WebFetch", "WebSearch"):
            self.assertIn(name, limit)
        self.assertIn("denies `WebFetch` and `WebSearch`", limit)

    def test_isatty_limit_scope_is_accurate(self):
        text = rules_text()
        self.assertIn("every operator step", text)

    def test_rules_doc_records_claude_code_version_and_live_check(self):
        text = rules_text()
        self.assertRegex(text, r"Claude Code [0-9]+\.[0-9]+\.[0-9]+")

    def test_no_rule_called_stronger_than_label(self):
        text = rules_text().lower()
        for phrase in ("cannot be bypassed", "impossible to bypass", "guarantees"):
            self.assertNotIn(phrase, text)
        for m in re.finditer("tamper-proof(?!ing)", text):
            self.assertTrue(text[:m.start()].endswith("not "), text[max(0, m.start() - 30):m.end()])
        self.assertIn("not tamper-proofing", text)


if __name__ == "__main__":
    unittest.main()
