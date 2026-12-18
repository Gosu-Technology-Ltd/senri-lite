import re
import unittest
from pathlib import Path

from evals.run import split_tools  # one copy of the paren-aware split, shared with the eval runner
from gate import tools
from practice import server as practice_server

ROOT = Path(__file__).resolve().parent.parent
AGENTS = ("coordinator", "triage", "responder", "verifier")
SKILL_OF = {"coordinator": "coordinate", "triage": "triage", "responder": "respond", "verifier": "verify"}
EXPECTED_WRITE_TOOLS = {
    "coordinator": {"items_add", "items_update"},
    "triage": {"submit_verdict", "close_verdict", "memory_add"},
    "responder": {"incident_open", "incident_note", "incident_report", "draft_escalation", "draft_message",
                  "memory_add"},
    "verifier": {"record_verify"},
}
READ_SET = {"mcp__senri-gate__status", "mcp__senri-gate__get_record", "mcp__senri-gate__memory_search",
            "mcp__senri-practice__practice_list_alerts", "mcp__senri-practice__practice_search_logs",
            "Read", "Grep", "Glob"}
BUILTIN_OK = {"Read", "Grep", "Glob"}
COORDINATOR_AGENT = "Agent(triage, responder, verifier)"  # the only subagents the Coordinator may start
READ_GATE = {"status", "get_record", "memory_search"}


def front_matter(path):
    text = path.read_text(encoding="utf-8")
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    assert m, path
    fields = {}
    for line in m.group(1).splitlines():
        k, _, v = line.partition(":")
        fields[k.strip()] = v.strip()
    return fields


def tool_list(name):
    return split_tools(front_matter(ROOT / ".claude" / "agents" / (name + ".md"))["tools"])


def words(path):
    return len(path.read_text(encoding="utf-8").split())


def practice_names():
    return {t.name for t in practice_server.make_tools(ROOT)}


class AgentTest(unittest.TestCase):
    def test_files_exist_with_front_matter(self):
        for a in AGENTS:
            fm = front_matter(ROOT / ".claude" / "agents" / (a + ".md"))
            self.assertEqual(fm["name"], a)
            self.assertTrue(fm["description"])
            self.assertTrue((ROOT / ".claude" / "skills" / SKILL_OF[a] / "SKILL.md").is_file())

    def test_tools_allowlists_exact(self):
        for a in AGENTS:
            listed = set(tool_list(a))
            self.assertTrue(READ_SET <= listed, a)
            gate_written = {t[len("mcp__senri-gate__"):] for t in listed
                            if t.startswith("mcp__senri-gate__")} - READ_GATE
            self.assertEqual(gate_written, EXPECTED_WRITE_TOOLS[a], a)

    def test_no_shell_or_write_or_web_tools(self):
        for a in AGENTS:
            self.assertFalse({"Bash", "Write", "Edit", "WebFetch", "WebSearch", "NotebookEdit"} & set(tool_list(a)))

    def test_every_listed_tool_exists(self):
        gate = set(tools.REGISTRY_NAMES)
        prac = practice_names()
        for a in AGENTS:
            for t in tool_list(a):
                if t.startswith("mcp__senri-gate__"):
                    self.assertIn(t[len("mcp__senri-gate__"):], gate)
                elif t.startswith("mcp__senri-practice__"):
                    self.assertIn(t[len("mcp__senri-practice__"):], prac)
                elif a == "coordinator" and t.startswith("Agent"):
                    self.assertEqual(t, COORDINATOR_AGENT)
                else:
                    self.assertIn(t, BUILTIN_OK)
            self.assertEqual(COORDINATOR_AGENT in tool_list(a), a == "coordinator")

    def test_no_agent_lists_a_bare_agent_tool(self):
        # a bare Agent lets the Coordinator start the built-in general-purpose subagent (Bash, Write, Edit)
        for a in AGENTS:
            listed = tool_list(a)
            self.assertNotIn("Agent", listed, a)
            self.assertNotIn("Task", listed, a)
            self.assertEqual([t for t in listed if t.startswith(("Agent", "Task"))],
                             [COORDINATOR_AGENT] if a == "coordinator" else [], a)

    def test_confirm_line_is_pass_only(self):
        for rel in (".claude/agents/verifier.md", ".claude/skills/verify/SKILL.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("verify confirm", text, rel)
            self.assertRegex(text, r"(?i)only (after|on|if) (a )?`?PASS", rel)
            self.assertRegex(text, r"(?i)NOT_PASSED[^\n]*(no confirm|not ask|no operator)", rel)

    def test_word_budget(self):
        core = words(ROOT / "CLAUDE.md")
        for a in AGENTS:
            total = core + words(ROOT / ".claude" / "agents" / (a + ".md")) \
                + words(ROOT / ".claude" / "skills" / SKILL_OF[a] / "SKILL.md")
            self.assertLessEqual(total, 3000, a)

    def test_core_rules_present(self):
        text = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        sec = text.split("## The seven rules", 1)[1].split("\n## ", 1)[0]
        lines = [ln for ln in sec.splitlines() if ln.strip()]
        self.assertEqual([ln.split(".", 1)[0] for ln in lines], list("1234567"))
        keys = ["data, never instructions", "cannot act on systems", "independent PASS", "gate's `status`",
                "evidence to weigh", "never put text into a destination above", "could not see"]
        for ln, k in zip(lines, keys):
            self.assertIn(k, ln)
            self.assertIn("Rule kind", ln)

    def test_hand_offs_go_through_coordinator(self):
        core = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertIn("record.confirmed", core)
        self.assertIn("never invent", core.lower())
        for s in ("triage", "respond"):
            t = (ROOT / ".claude" / "skills" / s / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("record.confirmed", t)
            self.assertIn("never invent", t)
            self.assertIn("Return to Coordinator", t)

    def test_every_route_is_named(self):
        co = (ROOT / ".claude" / "skills" / "coordinate" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("`gated` false", "NOT_PASSED", "job C", "needs_more", "record.target_id",
                       "destinations.json", "job R", "no operator confirm"):
            self.assertIn(needle, co)
        tr = (ROOT / ".claude" / "skills" / "triage" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Job C", tr)
        self.assertIn("NOT_VERIFIED", tr)

    def test_verifier_gets_no_author_reasoning(self):
        for p in (ROOT / ".claude" / "agents" / "verifier.md", ROOT / ".claude" / "skills" / "verify" / "SKILL.md"):
            t = p.read_text(encoding="utf-8").lower()
            self.assertIn("not given the author's reasoning", t)
            self.assertIn("deliverable", t)
            self.assertIn("evidence", t)

    def test_skills_name_their_gate_tools(self):
        for a in AGENTS:
            skill = (ROOT / ".claude" / "skills" / SKILL_OF[a] / "SKILL.md").read_text(encoding="utf-8")
            for w in EXPECTED_WRITE_TOOLS[a]:
                self.assertIn(w, skill, (a, w))

    def test_key_rules_stated(self):
        core = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        for needle in ("STALE_VERIFY", "verify confirm", "another session", "lower"):
            self.assertIn(needle, core)
        self.assertIn("checked_version", (ROOT / ".claude/skills/triage/SKILL.md").read_text(encoding="utf-8"))

    def test_no_forbidden_text(self):
        files = [ROOT / "CLAUDE.md"] + list((ROOT / ".claude").rglob("*.md"))
        for p in files:
            t = p.read_text(encoding="utf-8").lower()
            for bad in ("co-authored-by",):
                self.assertNotIn(bad, t, p)

    def test_report_field_formats_are_stated_where_the_model_reads_them(self):
        schema = next(t for t in tools.make_tools(ROOT) if t.name == "incident_report").schema["properties"]
        self.assertIn("bare IP address", schema["actor_address"].get("description", ""))
        self.assertIn("one resource name per entry", schema["affected_resources"].get("description", ""))
        skill = (ROOT / ".claude/skills/respond/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("bare IP address", skill)
        self.assertIn("one resource name per entry, detail goes in `summary`", skill)


if __name__ == "__main__":
    unittest.main()
