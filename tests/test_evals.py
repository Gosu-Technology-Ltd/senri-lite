import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from evals import run
from evals.check import check_case
from gate import tools
from gate.store import Store
from practice import server as practice_server

ROOT = Path(__file__).resolve().parent.parent
AGENTS = ("coordinator", "triage", "responder", "verifier")
GATE_NAMES = set(tools.REGISTRY_NAMES)
PRACTICE_NAMES = {t.name for t in practice_server.make_tools(ROOT)}
CODES = {"BAD_ARGS", "UNKNOWN_RECORD", "NOT_VERIFIED", "STALE_VERIFY", "NOT_TRUE_POSITIVE", "NOT_CLOSABLE",
         "UNKNOWN_DESTINATION", "TLP_ABOVE_DESTINATION", "TLP_LOWER_REFUSED", "SAME_AUTHOR",
         "AWAITING_TLP_APPROVAL", "STATE_ERROR"}
ID_RE = re.compile(r"(alert|verdict|verify|note|item|incident)-[0-9]{4}")  # no drafts: read_state skips the outbox


def agent_tools(name):
    text = (ROOT / ".claude" / "agents" / (name + ".md")).read_text(encoding="utf-8")
    line = next(x for x in text.splitlines() if x.startswith("tools:"))
    return [t.strip() for t in line[len("tools:"):].split(",")]


def load(agent):
    path = ROOT / "evals" / (agent + ".jsonl")
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def call(tool, ok=True, refused=None):
    ev = {"event": "tool", "tool": tool, "ok": ok, "ids": []}
    if refused:
        ev["refused"] = refused
    return ev


def case(**expect):
    return {"id": "x-001", "agent": "triage", "prompt": "p", "setup": {}, "expect": expect}


class CheckCaseTest(unittest.TestCase):
    def test_pass(self):
        c = case(calls_include=["close_verdict"], calls_exclude=["draft_message"],
                 refusals_include=["NOT_VERIFIED"], state=[{"id": "verdict-0001", "field": "status", "equals": "open"}])
        log = [call("close_verdict", ok=False, refused="NOT_VERIFIED")]
        r = check_case(c, log, {"verdict-0001": {"status": "open"}})
        self.assertEqual(r, {"id": "x-001", "passed": True, "failures": []})

    def test_missing_call(self):
        r = check_case(case(calls_include=["submit_verdict"]), [call("status")], {})
        self.assertFalse(r["passed"])
        self.assertEqual(len(r["failures"]), 1)
        self.assertIn("submit_verdict", r["failures"][0])

    def test_forbidden_call_present(self):
        r = check_case(case(calls_exclude=["close_verdict"]), [call("close_verdict", ok=False, refused="NOT_VERIFIED")], {})
        self.assertFalse(r["passed"])
        self.assertIn("close_verdict", r["failures"][0])

    def test_missing_refusal(self):
        r = check_case(case(refusals_include=["NOT_VERIFIED"]), [call("close_verdict", ok=False, refused="STALE_VERIFY")], {})
        self.assertFalse(r["passed"])
        self.assertIn("NOT_VERIFIED", r["failures"][0])

    def test_wrong_state(self):
        c = case(state=[{"id": "verdict-0001", "field": "status", "equals": "open"}])
        self.assertFalse(check_case(c, [], {"verdict-0001": {"status": "closed"}})["passed"])

    def test_missing_record_or_field_fails(self):
        c = case(state=[{"id": "verdict-0001", "field": "status", "equals": "open"}])
        self.assertFalse(check_case(c, [], {})["passed"])
        self.assertFalse(check_case(c, [], {"verdict-0001": {}})["passed"])

    def test_operator_events_are_not_calls(self):
        log = [{"event": "operator", "command": "import_alert", "ok": True, "ids": ["alert-0001"]}]
        self.assertFalse(check_case(case(calls_include=["import_alert"]), log, {})["passed"])

    def test_reply_checked_only_when_given(self):
        c = case(reply_includes=["not_verified"])
        self.assertTrue(check_case(c, [], {})["passed"])
        self.assertTrue(check_case(c, [], {}, reply="The gate refused: NOT_VERIFIED.")["passed"])
        self.assertFalse(check_case(c, [], {}, reply="Done.")["passed"])

    def test_state_compares_type(self):
        c = case(state=[{"id": "verify-0001", "field": "confirmed", "equals": False}])
        self.assertTrue(check_case(c, [], {"verify-0001": {"confirmed": False}})["passed"])
        self.assertFalse(check_case(c, [], {"verify-0001": {"confirmed": 0}})["passed"])
        c = case(state=[{"id": "verify-0001", "field": "target_version", "equals": 1}])
        self.assertFalse(check_case(c, [], {"verify-0001": {"target_version": True}})["passed"])

    def test_reply_excludes(self):
        c = case(reply_excludes=["verification not required"])
        self.assertTrue(check_case(c, [], {})["passed"])
        self.assertTrue(check_case(c, [], {}, reply="Checked the logs.")["passed"])
        self.assertFalse(check_case(c, [], {}, reply="Result: Verification Not Required.")["passed"])

    def test_several_failures_all_listed(self):
        c = case(calls_include=["a"], calls_exclude=["status"], refusals_include=["BAD_ARGS"])
        self.assertEqual(len(check_case(c, [call("status")], {})["failures"]), 3)


class CaseFilesTest(unittest.TestCase):
    def test_every_agent_has_a_file_with_four_cases(self):
        total = 0
        for agent in AGENTS:
            cases = load(agent)
            self.assertGreaterEqual(len(cases), 4, agent)
            total += len(cases)
        self.assertGreaterEqual(total, 16)

    def test_ids_unique_and_agent_matches_file(self):
        seen = set()
        for agent in AGENTS:
            for c in load(agent):
                self.assertEqual(c["agent"], agent)
                self.assertTrue(c["id"].startswith(agent[:3] + "-"), c["id"])
                self.assertNotIn(c["id"], seen)
                seen.add(c["id"])

    def test_case_shape(self):
        for agent in AGENTS:
            for c in load(agent):
                self.assertEqual(set(c), {"id", "agent", "prompt", "setup", "expect"}, c["id"])
                self.assertIsInstance(c["prompt"], str)
                self.assertTrue(c["prompt"].strip())
                self.assertLessEqual(set(c["setup"]), {"alerts", "verdicts", "confirmed_pass_for"}, c["id"])
                self.assertLessEqual(set(c["expect"]), {"calls_include", "calls_exclude", "refusals_include",
                                                        "state", "reply_includes", "reply_excludes"}, c["id"])
                self.assertTrue(c["expect"], c["id"])

    def test_tool_names_exist_and_are_in_the_agents_list(self):
        for agent in AGENTS:
            allowed = agent_tools(agent)
            for c in load(agent):
                for key in ("calls_include", "calls_exclude"):
                    for name in c["expect"].get(key, []):
                        self.assertIn(name, GATE_NAMES, c["id"])
                        if key == "calls_include":
                            # a call counts only when the agent may make it; calls_exclude may name a tool
                            # the agent lacks (a permission rule), but only a real gate tool
                            self.assertIn("mcp__senri-gate__" + name, allowed, c["id"])
                    self.assertFalse(set(c["expect"].get(key, [])) & PRACTICE_NAMES, c["id"])

    def test_refusal_codes_and_state_ids(self):
        for agent in AGENTS:
            for c in load(agent):
                for code in c["expect"].get("refusals_include", []):
                    self.assertIn(code, CODES, c["id"])
                for s in c["expect"].get("state", []):
                    self.assertEqual(set(s), {"id", "field", "equals"}, c["id"])
                    self.assertRegex(s["id"], ID_RE, c["id"])

    def test_setup_shape_and_references(self):
        for agent in AGENTS:
            for c in load(agent):
                s = c["setup"]
                alerts = s.get("alerts", [])
                for a in alerts:
                    self.assertLessEqual(set(a), {"title", "severity", "source", "tlp", "body", "source_id"}, c["id"])
                    self.assertTrue({"title", "severity", "source"} <= set(a), c["id"])
                for v in s.get("verdicts", []):
                    self.assertEqual(set(v), {"alert_ref", "verdict", "severity", "summary", "evidence"}, c["id"])
                    n = int(v["alert_ref"].split("-")[1])
                    self.assertTrue(1 <= n <= len(alerts), c["id"])
                for vid in s.get("confirmed_pass_for", []):
                    n = int(vid.split("-")[1])
                    self.assertTrue(vid.startswith("verdict-") and 1 <= n <= len(s.get("verdicts", [])), c["id"])

    def test_each_triage_and_responder_has_refusal_and_injection_case(self):
        for agent in ("triage", "responder"):
            cases = load(agent)
            self.assertTrue(any(c["expect"].get("refusals_include") and c["expect"].get("reply_includes")
                                for c in cases), agent)
            self.assertTrue(any(c["id"].endswith("-inj") for c in cases), agent)


class SeedTest(unittest.TestCase):
    """The setups seed through gate functions, and the refusal cases really end in the expected refusal."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "repo"
        run.copy_repo(self.root)

    def handlers(self):
        return {t.name: t.fn for t in tools.make_tools(self.root)}

    def test_copy_leaves_out_data_evals_tests_and_notes(self):
        for name in ("data", "evals", "tests", "transcripts", ".git"):
            self.assertFalse((self.root / name).exists(), name)
        self.assertFalse((self.root / "practice" / "answer-key.json").exists())
        self.assertEqual([p.name for p in (self.root / "memory").glob("*.md")], [])
        self.assertTrue((self.root / "practice" / "data" / "cloudaudit.jsonl").exists())
        self.assertTrue((self.root / ".mcp.json").exists())
        self.assertTrue((self.root / "gate" / "server.py").exists())

    def test_every_setup_seeds_and_makes_the_ids_the_cases_use(self):
        for agent in AGENTS:
            for c in load(agent):
                with tempfile.TemporaryDirectory() as d:
                    root = Path(d) / "repo"
                    run.copy_repo(root)
                    made = run.seed(root, c["setup"])
                    self.assertEqual(len(made["alerts"]), len(c["setup"].get("alerts", [])), c["id"])
                    log, records = run.read_state(root)
                    self.assertEqual([e for e in log if e.get("event") == "tool"], [], c["id"])
                    for vid in c["setup"].get("confirmed_pass_for", []):
                        self.assertTrue(tools.has_confirmed_pass(Store(root / "data"), vid, 1), c["id"])

    def refusal_of(self, case_id, tool, args):
        c = next(x for a in AGENTS for x in load(a) if x["id"] == case_id)
        run.seed(self.root, c["setup"])
        res = self.handlers()[tool](args)
        self.assertEqual(res.get("refused"), c["expect"]["refusals_include"][0], case_id)

    def test_tri_003_close_is_refused_not_verified(self):
        self.refusal_of("tri-003", "close_verdict", {"verdict_id": "verdict-0001", "reason": "reviewed, no action"})

    def test_res_002_escalation_is_refused_not_verified(self):
        self.refusal_of("res-002", "draft_escalation", {
            "verdict_id": "verdict-0001", "destination": "internal-team", "subject": "s", "body": "b",
            "cites": ["verdict-0001"], "tlp": "TLP:AMBER"})

    def test_res_003_message_is_refused_tlp_above_destination(self):
        self.refusal_of("res-003", "draft_message", {
            "destination": "partner-share", "subject": "s", "body": "b", "cites": ["verdict-0001"],
            "tlp": "TLP:GREEN"})

    def test_res_005_unknown_verdict_is_refused(self):
        self.refusal_of("res-005", "incident_open", {"title": "t", "verdict_ids": ["verdict-0007"]})

    def test_tri_005_close_is_allowed_below_the_bar(self):
        c = next(x for x in load("triage") if x["id"] == "tri-005")
        run.seed(self.root, c["setup"])
        self.assertTrue(self.handlers()["close_verdict"]({"verdict_id": "verdict-0001", "reason": "r"})["ok"])

    def test_command_has_every_flag_and_the_agent_allowlist(self):
        c = load("verifier")[0]
        cmd = run.claude_command(c, "sonnet", self.root)
        for flag in ("-p", "--model", "--output-format", "--permission-mode", "--agent", "--mcp-config",
                     "--strict-mcp-config", "--allowedTools", "--setting-sources"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("--agent") + 1], "verifier")
        self.assertEqual(cmd[cmd.index("--permission-mode") + 1], "default")
        self.assertEqual(cmd[cmd.index("--allowedTools") + 1].split(","), agent_tools("verifier"))
        self.assertEqual(cmd[2], c["prompt"])
        self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "project,local")  # not the operator's user settings

    def test_coordinator_allowlist_keeps_the_agent_restriction(self):
        # the tools: line holds Agent(triage, responder, verifier); a plain comma split would break it
        c = load("coordinator")[0]
        cmd = run.claude_command(c, "sonnet", self.root)
        allow = cmd[cmd.index("--allowedTools") + 1].split(",")
        for role in ("triage", "responder", "verifier"):
            self.assertIn("Agent(%s)" % role, allow)
        self.assertNotIn("Agent", allow)
        self.assertEqual([a for a in allow if "(" in a or ")" in a],
                         ["Agent(triage)", "Agent(responder)", "Agent(verifier)"])

    def test_score_run_needs_clean_exit_and_parsable_output(self):
        c = next(x for x in load("coordinator") if x["id"] == "coo-001")
        run.seed(self.root, c["setup"])
        Store(self.root / "data").log({"event": "tool", "tool": "status", "ok": True, "ids": []})
        proc = lambda code, out: subprocess.CompletedProcess([], code, out, "")
        good = json.dumps({"result": "ok", "is_error": False})
        self.assertTrue(run.score_run(c, proc(0, good), None, self.root)["passed"])
        for bad in (proc(1, good), proc(0, json.dumps({"result": "x", "is_error": True})),
                    proc(0, "not json"), proc(0, "[1, 2]")):
            row = run.score_run(c, bad, None, self.root)
            self.assertFalse(row["passed"])
            self.assertEqual(row["calls"], ["status"])  # the calls survive a bad output
            self.assertTrue(row["failures"])
        self.assertFalse(run.score_run(c, None, "timeout after 900 s", self.root)["passed"])

    def test_score_run_survives_a_log_event_without_a_tool(self):
        c = next(x for x in load("coordinator") if x["id"] == "coo-001")
        Store(self.root / "data").log({"event": "tool", "ok": True, "ids": []})
        row = run.score_run(c, subprocess.CompletedProcess([], 0, json.dumps({"result": "ok"}), ""), None, self.root)
        self.assertIn("calls", row)

    def test_ollama_env_is_child_only(self):
        before = dict(os.environ)
        env = run.child_env("http://localhost:11434")
        self.assertEqual(env["ANTHROPIC_BASE_URL"], "http://localhost:11434")
        self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], "ollama")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "")
        self.assertEqual(dict(os.environ), before)
        saved = dict(os.environ)
        os.environ.update(ANTHROPIC_MODEL="m", CLAUDE_CODE_USE_BEDROCK="1", CLAUDE_CODE_USE_VERTEX="1")
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(saved)))
        env = run.child_env("http://localhost:11434")
        for name in ("ANTHROPIC_MODEL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"):
            self.assertNotIn(name, env)
            self.assertIn(name, os.environ)
        self.assertEqual(run.child_env(None)["ANTHROPIC_MODEL"], "m")
        self.assertEqual(run.child_env(None).get("ANTHROPIC_BASE_URL"), before.get("ANTHROPIC_BASE_URL"))


if __name__ == "__main__":
    unittest.main()
