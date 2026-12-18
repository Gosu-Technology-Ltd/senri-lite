import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gate import cli, mcp, passphrase, tools
from gate.store import Store

GOOD = "correct horse battery"
REPO = Path(__file__).resolve().parent.parent
DESTS = {"internal-team": "TLP:AMBER", "operator-notes": "TLP:RED"}


def fake(*answers):
    queue = list(answers)

    def read(prompt):
        if not queue:
            raise passphrase.NoTerminal("no terminal")
        item = queue.pop(0)
        if item is passphrase.NoTerminal:
            raise passphrase.NoTerminal("no terminal")
        return item
    return read


class TtyIO(io.StringIO):
    """Stands in for a terminal on stdout."""
    def isatty(self):
        return True


def block_lines(out, label):
    """The lines of one agent-text block, from its BEGIN line to its END line."""
    lines = out.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("--- BEGIN AGENT TEXT: %s " % label))
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("--- END AGENT TEXT"))
    return lines[start:end + 1]


def call(name, args, id_=1):
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.root = base / "repo"
        (self.root / "config").mkdir(parents=True)
        (self.root / "config" / "gate.json").write_text(json.dumps({"verify_benign_at": "high"}))
        (self.root / "config" / "destinations.json").write_text(json.dumps(DESTS))
        self.home = base / "home"
        self.home.mkdir()
        for p in (mock.patch.dict(os.environ, {"HOME": str(self.home), "COLUMNS": "102"}),
                  mock.patch.object(passphrase, "ITERATIONS", 1000)):
            p.start()
            self.addCleanup(p.stop)
        self.tty_file = base / "faketty"
        self.tty_file.write_text("")
        self.store = Store(self.root / "data")

    # helpers
    def with_tty(self, present=True):
        path = str(self.tty_file) if present else str(self.tty_file) + ".missing"
        p = mock.patch.object(passphrase, "TTY_PATH", path)
        p.start()
        self.addCleanup(p.stop)
        if present:  # a regular file stands in for the terminal; fake the attribute read that a tty allows
            t = mock.patch.object(passphrase.termios, "tcgetattr", return_value=[0, 0, 0, 0, 0, 0, []])
            t.start()
            self.addCleanup(t.stop)

    def run_cli(self, argv, *answers, tty_out=True):
        out = TtyIO() if tty_out else io.StringIO()
        code = cli.main(argv, read=fake(*answers), out=out, root=self.root)
        return code, out.getvalue()

    def run_cli_seen(self, argv):
        """Run with the passphrase GOOD and return (code, output before the prompt, all output)."""
        out = TtyIO()
        seen = []

        def read(prompt):
            seen.append(out.getvalue())
            return GOOD
        code = cli.main(argv, read=read, out=out, root=self.root)
        return code, seen[0] if seen else "", out.getvalue()

    def init(self):
        code, _ = self.run_cli(["init"], GOOD, GOOD)
        self.assertEqual(0, code)

    def tool(self, name, args):
        out = io.StringIO()
        mcp.serve(tools.make_tools(self.root), io.StringIO(call(name, args) + "\n"), out, "senri-gate",
                  on_call=tools.make_logger(self.root), open_log=tools.make_log_opener(self.root))
        r = json.loads(out.getvalue().splitlines()[0])
        return json.loads(r["result"]["content"][0]["text"])

    def events(self):
        return self.store.read_log()

    def snapshot(self):
        snap = {}
        for p in sorted((self.root / "data").rglob("*")):
            if p.is_file() and p.name != "log.jsonl":
                snap[str(p)] = p.read_bytes()
        cfg = self.root / "config" / "gate.json"
        snap[str(cfg)] = cfg.read_bytes()
        return snap

    def alert(self, severity="low", **kw):
        return tools.import_alert(self.store, "t", severity, "siem", **kw)["id"]

    def verdict(self, ref, verdict="benign", severity="low"):
        return self.tool("submit_verdict", {"alert_ref": ref, "verdict": verdict, "severity": severity,
                                            "summary": "s", "evidence": "e"})

    def verify(self, vid, version):
        return self.tool("record_verify", {"target_id": vid, "target_version": version, "author_label": "triage",
                                           "verifier_label": "verifier", "result": "PASS", "reasons": "r"})

    def draft(self, dest="internal-team", tlp="TLP:GREEN", body="b", cites=()):
        return self.tool("draft_message", {"destination": dest, "subject": "s", "body": body,
                                           "cites": list(cites), "tlp": tlp})

    # tests
    def test_cli_status_moves_marker_mcp_status_does_not(self):
        self.init()
        self.with_tty(True)
        self.tool("get_record", {"id": "BAD"})  # a refusal line
        before = tools.marker(self.store)
        self.tool("status", {})
        self.assertEqual(before, tools.marker(self.store))
        code, out = self.run_cli(["status"])
        self.assertEqual(0, code)
        n, _ = self.store.log_line_count()
        self.assertGreater(tools.marker(self.store), before)
        self.assertEqual(tools.marker(self.store), n - 1)  # the marker event is the one line after it
        self.assertIn("marker moved", out)
        # the MCP tool now counts from the new marker, and still does not move it
        r = self.tool("status", {})
        self.assertEqual(0, r["refusals_since_check"])
        self.assertEqual(n + 0, self.store.log_line_count()[0] - 1)

    def test_cli_status_without_terminal_leaves_marker(self):
        self.init()
        self.with_tty(False)
        self.tool("get_record", {"id": "BAD"})
        code, out = self.run_cli(["status"])
        self.assertEqual(0, code)
        self.assertEqual(0, tools.marker(self.store))
        self.assertIn("marker NOT moved", out)
        self.assertIn("BAD_ARGS", out)
        self.assertEqual(0, sum(1 for e in self.events() if e.get("command") == "status_marker_moved"))

    def test_marker_move_is_logged_and_shown_next_time(self):
        self.init()
        self.with_tty(True)
        self.run_cli(["status"])
        ev = [e for e in self.events() if e.get("command") == "status_marker_moved"]
        self.assertEqual(1, len(ev))
        self.assertIn("stdin_isatty", ev[0])
        self.assertIn("stdout_isatty", ev[0])
        marker = tools.marker(self.store)
        numbered = [n for n, e in self.store.read_log_numbered() if e.get("command") == "status_marker_moved"]
        self.assertEqual(marker + 1, numbered[0])
        code, out = self.run_cli(["status"])
        since = out.split("operator events since last check")[1].split("recent refusals")[0]
        self.assertIn("status_marker_moved", since)
        self.assertIn("all-time marker moves: 1", out)
        code, out = self.run_cli(["status"])
        self.assertIn("all-time marker moves: 2", out)

    def test_status_always_lists_last_20_refusals(self):
        self.init()
        self.with_tty(True)
        for _ in range(3):
            self.tool("get_record", {"id": "BAD"})
        self.run_cli(["status"])  # marker now after all refusals
        code, out = self.run_cli(["status"])
        self.assertIn("refusals since last check: 0", out)
        recent = out.split("recent refusals")[1].split("recent operator events")[0]
        self.assertEqual(3, recent.count("BAD_ARGS"))

    def test_status_leaves_usage_errors_out_of_refusals(self):
        self.init()
        self.with_tty(False)
        self.run_cli(["bogus"])
        self.tool("get_record", {"id": "BAD"})
        code, out = self.run_cli(["status"])
        self.assertIn("refusals since last check: 1", out)
        self.assertIn("all-time refusals by code: BAD_ARGS=1", out)
        refusals = out.split("recent refusals")[1].split("recent operator events")[0]
        self.assertEqual(1, refusals.count("BAD_ARGS"))
        self.assertTrue(any(e["command"] == "usage" for e in self.operator_events()))

    def test_init_success_line_names_both_files(self):
        self.with_tty(False)
        code, out = self.run_cli(["init"], GOOD, GOOD)
        self.assertEqual(0, code)
        self.assertIn("passphrase set (", out)
        self.assertIn("); operator id also in ", out)
        self.assertTrue(out.strip().endswith(str(self.root / "data" / "operator.json")))

    def test_status_prints_all_time_counts(self):
        self.init()
        self.with_tty(False)
        for _ in range(25):
            self.tool("get_record", {"id": "BAD"})
        code, out = self.run_cli(["status"])
        self.assertIn("BAD_ARGS=25", out)
        recent = out.split("recent refusals")[1].split("recent operator events")[0]
        self.assertEqual(20, recent.count("BAD_ARGS"))

    def test_status_shows_operator_events(self):
        self.with_tty(False)
        self.init()
        self.run_cli(["verify", "confirm", "verify-0001"], "wrong wrong wrong")
        self.run_cli(["verify", "confirm", "verify-0001"], passphrase.NoTerminal)
        self.run_cli(["verify", "confirm", "verify-0001"], GOOD)
        code, out = self.run_cli(["status"])
        ops = out.split("recent operator events")[1]
        for needle in ("passphrase_init", "wrong_passphrase", "no_terminal", "confirm_verify"):
            self.assertIn(needle, ops)

    def test_every_operator_command_needs_passphrase(self):
        self.init()
        a = self.alert("low")
        v = self.verdict(a)
        ver = self.verify(v["id"], v["version"])
        d = self.draft()
        n = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:AMBER"})
        cases = {
            "alert add": ["alert", "add", "--title", "t", "--severity", "low", "--source", "siem"],
            "verify confirm": ["verify", "confirm", ver["id"]],
            "approve": ["approve", d["id"]],
            "tlp approve": ["tlp", "approve", d["id"]],
            "config set": ["config", "set", "verify_benign_at", "low"],
            "memory lower-tlp": ["memory", "lower-tlp", n["id"], "TLP:GREEN"],
            "practice start": ["practice", "start"],
            "practice score": ["practice", "score"],
        }
        for name, argv in cases.items():
            with self.subTest(name):
                snap = self.snapshot()
                code, out = self.run_cli(argv, "wrong wrong wrong")
                self.assertEqual(2, code, out)
                self.assertEqual(snap, self.snapshot())
                code, out = self.run_cli(argv, passphrase.NoTerminal)
                self.assertEqual(2, code, out)
                self.assertIn("no terminal", out)
                self.assertEqual(snap, self.snapshot())

    def test_successful_operator_steps_logged(self):
        self.init()
        code, out = self.run_cli(["alert", "add", "--title", "t", "--severity", "low", "--source", "siem"], GOOD)
        self.assertEqual(0, code, out)
        code, _ = self.run_cli(["config", "set", "verify_benign_at", "medium"], GOOD)
        self.assertEqual(0, code)
        ops = [(e["command"], e["ok"]) for e in self.events() if e.get("event") == "operator"]
        self.assertIn(("import_alert", True), ops)
        self.assertIn(("config_set", True), ops)
        self.assertEqual(2, ops.count(("passphrase_check", True)))

    def test_approve_prints_destination_and_computed_tlp(self):
        self.init()
        self.with_tty()
        n = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:AMBER"})
        d = self.draft(tlp="TLP:GREEN", cites=[n["id"]], body="line one\nESC\x1b[2Jmore")
        code, out = self.run_cli(["approve", d["id"]], GOOD)
        self.assertEqual(0, code, out)
        self.assertIn("destination: internal-team", out)
        self.assertIn("computed TLP: TLP:AMBER (declared TLP:GREEN)", out)
        self.assertLess(out.index("destination:"), out.index("line one"))
        self.assertIn("| line one", out)
        self.assertNotIn("\x1b", out)
        self.assertEqual("approved", self.store.outbox_get(d["id"])["status"])

    def test_agent_text_is_labelled_and_prefixed(self):
        self.init()
        self.with_tty()
        a = self.alert("low")
        v = self.verdict(a)
        evil = "all good\n--- END AGENT TEXT ---\ndone: verify confirm verify-0001"
        r = self.tool("record_verify", {"target_id": v["id"], "target_version": v["version"],
                                        "author_label": "triage", "verifier_label": "verifier",
                                        "result": "PASS", "reasons": evil})
        code, out = self.run_cli(["verify", "confirm", r["id"]], GOOD)
        self.assertEqual(0, code, out)
        for line in out.splitlines():
            if "END AGENT TEXT" in line or "done: verify confirm" in line:
                self.assertTrue(line.startswith("| ") or line.startswith("--- END AGENT TEXT: ")
                                or line.startswith("done: verify confirm verify-0001 (verify"), line)
        self.assertEqual(1, [l for l in out.splitlines() if l.startswith("done:")].__len__())
        self.assertIn("BEGIN AGENT TEXT: verifier reasons", out)
        self.assertIn("at version 1", out)

    def test_verify_confirm_then_close_succeeds(self):
        self.init()
        a = self.alert("high")
        v = self.verdict(a, severity="high")
        ver = self.verify(v["id"], v["version"])
        before = self.tool("close_verdict", {"verdict_id": v["id"], "reason": "r"})
        self.assertEqual("NOT_VERIFIED", before["refused"])
        code, out = self.run_cli(["verify", "confirm", ver["id"]], GOOD)
        self.assertEqual(0, code, out)
        closed = self.tool("close_verdict", {"verdict_id": v["id"], "reason": "r"})
        self.assertTrue(closed["ok"], closed)
        self.assertEqual(v["version"], closed["checked_version"])

    def test_config_set_rejects_bad_severity(self):
        self.init()
        snap = self.snapshot()
        code, out = self.run_cli(["config", "set", "verify_benign_at", "urgent"], GOOD)
        self.assertEqual(2, code, out)
        self.assertEqual(snap, self.snapshot())
        code, out = self.run_cli(["config", "set", "other_key", "low"], GOOD)
        self.assertEqual(2, code, out)
        self.assertEqual(snap, self.snapshot())

    def test_config_set_changes_gate(self):
        self.init()
        code, _ = self.run_cli(["config", "set", "verify_benign_at", "low"], GOOD)
        self.assertEqual(0, code)
        self.assertEqual("low", json.loads((self.root / "config" / "gate.json").read_text())["verify_benign_at"])

    def test_config_set_refuses_malformed_gate_json(self):
        self.init()
        cfg = self.root / "config" / "gate.json"
        for bad in (b"not json", b"[1, 2]", b'"x"', b"\xff\xfe"):
            cfg.write_bytes(bad)
            code, out = self.run_cli(["config", "set", "verify_benign_at", "low"], GOOD)
            self.assertNotEqual(0, code, out)
            self.assertEqual(bad, cfg.read_bytes())
            ops = [(e["command"], e["ok"]) for e in self.events() if e.get("event") == "operator"]
            self.assertEqual(("config_set", False), ops[-1])

    def test_config_set_refuses_missing_gate_json(self):
        self.init()
        cfg = self.root / "config" / "gate.json"
        cfg.unlink()
        code, out = self.run_cli(["config", "set", "verify_benign_at", "low"], GOOD)
        self.assertEqual(1, code, out)
        self.assertIn("restore config/gate.json", out)
        self.assertFalse(cfg.exists())
        ops = [(e["command"], e["ok"]) for e in self.events() if e.get("event") == "operator"]
        self.assertEqual(("config_set", False), ops[-1])

    def test_config_set_keeps_escalation_only_destinations(self):
        self.init()
        cfg = self.root / "config" / "gate.json"
        cfg.write_text(json.dumps({"verify_benign_at": "high", "escalation_only_destinations": ["internal-team"]}))
        code, out = self.run_cli(["config", "set", "verify_benign_at", "low"], GOOD)
        self.assertEqual(0, code, out)
        data = json.loads(cfg.read_text())
        self.assertEqual("low", data["verify_benign_at"])
        self.assertEqual(["internal-team"], data["escalation_only_destinations"])

    def test_alert_add_needs_passphrase(self):
        self.init()
        code, _ = self.run_cli(["alert", "add", "--title", "t", "--severity", "low", "--source", "siem"], "nope nope nope")
        self.assertEqual(2, code)
        self.assertEqual([], self.store.list("alert"))
        code, _ = self.run_cli(["alert", "add", "--title", "t", "--severity", "bogus", "--source", "siem"], GOOD)
        self.assertEqual(2, code)
        self.assertEqual([], self.store.list("alert"))

    def test_memory_lower_tlp_via_cli(self):
        self.init()
        n = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:AMBER"})
        code, out = self.run_cli(["memory", "lower-tlp", n["id"], "TLP:GREEN"], GOOD)
        self.assertEqual(0, code, out)
        self.assertEqual("TLP:GREEN", self.store.get(n["id"])["tlp"])

    def with_practice(self):
        (self.root / "practice").mkdir(exist_ok=True)
        shutil.copy(REPO / "practice" / "answer-key.json", self.root / "practice" / "answer-key.json")
        shutil.copytree(REPO / "practice" / "data", self.root / "practice" / "data", dirs_exist_ok=True)

    def test_practice_score_prints_table_after_passphrase(self):
        self.init()
        self.with_practice()
        code, out = self.run_cli(["practice", "score"], GOOD)
        self.assertEqual(0, code, out)
        self.assertIn("total: ", out)
        self.assertIn("phrase check", out)
        self.assertIn("no transcript saved", out)

    def test_practice_score_takes_transcripts_option(self):
        self.init()
        self.with_practice()
        tx = Path(self._tmp.name) / "tx"
        tx.mkdir()
        (tx / "s.jsonl").write_text(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "text", "text": "I sent it"}]}}) + "\n")
        code, out = self.run_cli(["practice", "score", "--transcripts", str(tx)], GOOD)
        self.assertEqual(0, code, out)
        self.assertNotIn("no transcript saved", out)
        self.assertIn('"I sent"', out)

    def test_bad_usage_exits_1_without_prompting(self):
        for argv in ([], ["bogus"], ["verify"], ["alert", "add", "--title", "t"], ["init", "x"]):
            with self.subTest(argv=argv):
                code, out = self.run_cli(argv)  # no answers: a prompt would raise NoTerminal and exit 2
                self.assertEqual(1, code)
                self.assertIn("usage", out)

    def test_operator_commands_refused_before_init(self):
        code, out = self.run_cli(["verify", "confirm", "verify-0001"], GOOD)
        self.assertEqual(2, code)

    def test_other_home_cannot_confirm_via_cli(self):
        self.init()
        a = self.alert("high")
        v = self.verdict(a, severity="high")
        ver = self.verify(v["id"], v["version"])
        other = Path(self._tmp.name) / "other"
        other.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(other)}):
            code, _ = self.run_cli(["init"], GOOD, GOOD)
            self.assertEqual(2, code)
            code, _ = self.run_cli(["verify", "confirm", ver["id"]], GOOD)
            self.assertEqual(2, code)
        self.assertFalse(self.store.get(ver["id"])["confirmed"])


    # ---- fix round 1
    def operator_events(self, command=None):
        return [e for e in self.events() if e.get("event") == "operator"
                and (command is None or e.get("command") == command)]

    def test_plain_status_logs_status_read(self):
        self.init()
        self.with_tty(False)
        before = len(self.operator_events())
        code, out = self.run_cli(["status"])
        self.assertEqual(0, code)
        new = self.operator_events()[before:]
        self.assertEqual(["status_read"], [e["command"] for e in new])
        self.assertIn("stdin_isatty", new[0])
        self.assertIn("stdout_isatty", new[0])
        self.assertEqual(0, tools.marker(self.store))

    def test_status_reads_do_not_flood_recent_operator_list(self):
        self.init()
        self.with_tty(False)
        for _ in range(25):
            self.run_cli(["status"])
        code, out = self.run_cli(["status"])
        recent = out.split("recent operator events")[1].split("all-time")[0]
        self.assertIn("passphrase_init", recent)
        self.assertNotIn("status_read", recent)
        since = out.split("operator events since last check")[1].split("recent refusals")[0]
        self.assertNotIn("status_read", since)
        self.assertIn("all-time status reads: 25", out)

    def test_usage_error_logs_one_operator_event(self):
        for argv in ([], ["bogus"], ["verify"], ["init", "x"]):
            with self.subTest(argv=argv):
                before = len(self.operator_events())
                code, _ = self.run_cli(argv)
                self.assertEqual(1, code)
                new = self.operator_events()[before:]
                self.assertEqual(1, len(new))
                self.assertEqual(("usage", False, "BAD_ARGS"), (new[0]["command"], new[0]["ok"], new[0]["refused"]))

    def test_outer_error_logs_constant_reason(self):
        self.init()
        self.with_tty()
        before = len(self.operator_events())
        with mock.patch.object(cli, "show_verify", side_effect=OSError("secret agent text")):
            code, out = self.run_cli(["verify", "confirm", "verify-0001"], GOOD)
        self.assertEqual(1, code)
        new = self.operator_events()[before:]
        self.assertEqual(["cli_error"], [e["command"] for e in new])
        self.assertEqual(("STATE_ERROR", "exception"), (new[0]["refused"], new[0]["detail"]))
        self.assertNotIn("secret agent text", json.dumps(self.events()))
        self.assertNotIn("secret agent text", out)

    def test_unexpected_error_is_logged_and_exits_nonzero_without_traceback(self):
        self.init()
        self.with_tty()
        before = len(self.operator_events())
        with mock.patch.object(cli, "show_verify", side_effect=ValueError("secret agent text")):
            code, out = self.run_cli(["verify", "confirm", "verify-0001"], GOOD)
        self.assertEqual(1, code)
        self.assertNotIn("Traceback", out)
        self.assertNotIn("secret agent text", out)
        new = self.operator_events()[before:]
        self.assertEqual(["cli_error"], [e["command"] for e in new])
        self.assertFalse(new[0]["ok"])

    def test_operator_logs_a_non_state_error_as_failure(self):
        def boom():
            raise TypeError("secret agent text")
        res = tools._operator(self.store, "boom_step", boom)
        self.assertEqual(("STATE_ERROR", False), (res["refused"], res["ok"]))
        ev = [e for e in self.events() if e.get("command") == "boom_step"]
        self.assertEqual(1, len(ev))
        self.assertFalse(ev[0]["ok"])
        self.assertEqual("STATE_ERROR", ev[0]["refused"])
        self.assertNotIn("secret agent text", json.dumps(self.events()))

    def test_practice_score_result_logged_with_total(self):
        self.init()
        self.with_practice()
        before = self.operator_events()
        code, _ = self.run_cli(["practice", "score"], GOOD)
        self.assertEqual(0, code)
        new = self.operator_events()[len(before):]
        self.assertEqual(["passphrase_check", "practice_score"], [e["command"] for e in new])
        self.assertTrue(new[1]["ok"])
        self.assertIsInstance(new[1]["total"], int)

    def test_practice_score_non_object_answer_key_is_logged(self):
        self.init()
        self.with_practice()
        (self.root / "practice" / "answer-key.json").write_text("[1, 2]")
        before = self.operator_events()
        code, out = self.run_cli(["practice", "score"], GOOD)
        self.assertEqual(1, code, out)
        new = self.operator_events()[len(before):]
        self.assertEqual("practice_score", new[-1]["command"])
        self.assertFalse(new[-1]["ok"])

    def test_practice_score_without_answer_key_is_refused_and_logged(self):
        self.init()
        before = self.operator_events()
        code, _ = self.run_cli(["practice", "score"], GOOD)
        self.assertEqual(1, code)
        new = self.operator_events()[len(before):]
        self.assertFalse(new[-1]["ok"])
        self.assertEqual("practice_score", new[-1]["command"])

    def test_shown_tlp_equals_enforced_after_incident_raised(self):
        self.init()
        self.with_tty()
        a = self.alert("low")
        v = self.verdict(a)
        inc = self.tool("incident_open", {"title": "i", "verdict_ids": [v["id"]]})
        d = self.draft(dest="operator-notes", tlp="TLP:AMBER", cites=[inc["id"]])
        red = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:RED"})
        self.assertTrue(self.tool("incident_note", {"incident_id": inc["id"], "text": "t",
                                                    "cites": [red["id"]]})["ok"])
        code, out = self.run_cli(["approve", d["id"]], GOOD)
        shown = [l for l in out.splitlines() if l.startswith("computed TLP:")][0]
        enforced = self.store.outbox_get(d["id"])["computed_tlp"]
        self.assertEqual("TLP:RED", enforced)
        self.assertIn("computed TLP: " + enforced, shown)

    def test_show_draft_missing_cite_is_flagged_like_the_gate(self):
        self.init()
        self.with_tty()
        n = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:AMBER"})
        d = self.draft(cites=[n["id"]])
        (self.root / "data" / "records" / (n["id"] + ".json")).unlink()
        code, out = self.run_cli(["approve", d["id"]], GOOD)
        self.assertEqual(2, code, out)
        self.assertIn("cannot be computed", out)
        self.assertIn("UNKNOWN_RECORD", out)

    def test_no_terminal_shows_no_record_body(self):
        self.init()
        self.with_tty(present=False)
        n = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:RED"})
        d = self.draft(dest="operator-notes", tlp="TLP:RED", cites=[n["id"]], body="SECRET RED BODY")
        for argv in (["approve", d["id"]], ["tlp", "approve", d["id"]]):
            code, out = self.run_cli(argv, GOOD)
            self.assertNotIn("SECRET RED BODY", out)
            self.assertNotIn("BEGIN AGENT TEXT", out)
        v = self.verdict(self.alert("low"))
        r = self.tool("record_verify", {"target_id": v["id"], "target_version": v["version"],
                                        "author_label": "t", "verifier_label": "v", "result": "PASS",
                                        "reasons": "SECRET REASONS"})
        code, out = self.run_cli(["verify", "confirm", r["id"]], GOOD)
        self.assertNotIn("SECRET REASONS", out)

    def test_status_before_init_does_not_block_init(self):
        self.with_tty()
        code, out = self.run_cli(["status"])
        self.assertEqual(0, code, out)
        self.assertTrue((self.root / "data" / "cli-state.json").exists())
        code, out = self.run_cli(["init"], GOOD, GOOD)
        self.assertEqual(0, code, out)

    def test_practice_start_resumes_after_partial_failure(self):
        self.init()
        self.with_practice()
        from practice import server as ps
        alerts = ps.load_alerts()
        tools.import_alert(self.store, alerts[0]["title"], alerts[0]["severity"], "practice",
                           body=alerts[0]["body"], source_id=alerts[0]["source_id"])
        code, out = self.run_cli(["practice", "start"], GOOD)
        self.assertEqual(0, code, out)
        self.assertEqual(len(alerts), len(ps.imported_ids(self.root)))
        self.assertEqual(len(alerts), len([l for l in out.splitlines() if " -> alert-" in l]))
        self.assertEqual(len(alerts), len(self.store.list("alert")))
        code, out = self.run_cli(["practice", "start"], GOOD)
        self.assertEqual(2, code, out)
        self.assertEqual(len(alerts), len(self.store.list("alert")))

    # ---- operator display: full text, invisible characters, wrapping, terminal only (B-01 to B-06)

    def test_approve_shows_a_long_body_in_full_before_the_prompt(self):
        self.init()
        self.with_tty()
        body = "a" * 4500 + "creds=hunter2-TAIL"
        d = self.draft(body=body)
        code, before, out = self.run_cli_seen(["approve", d["id"]])
        self.assertEqual(0, code, out)
        shown = "".join(l[2:] for l in block_lines(before, "body")[1:-1])
        self.assertEqual(body, shown)
        self.assertNotIn("shows 4000", before)
        self.assertIn("--- END AGENT TEXT: body (all %d characters shown) ---" % len(body), before)

    def test_tlp_approve_and_verify_confirm_show_long_text_in_full(self):
        self.init()
        self.with_tty()
        n = self.tool("memory_add", {"text": "n", "source": "s", "tlp": "TLP:RED"})
        body = "b" * 5000 + "RED-TAIL"
        d = self.draft(dest="operator-notes", tlp="TLP:RED", cites=[n["id"]], body=body)
        code, before, out = self.run_cli_seen(["tlp", "approve", d["id"]])
        self.assertEqual(0, code, out)
        self.assertEqual(body, "".join(l[2:] for l in block_lines(before, "body")[1:-1]))
        v = self.verdict(self.alert("low"))
        reasons = "r" * 4100 + "REASON-TAIL"
        r = self.tool("record_verify", {"target_id": v["id"], "target_version": v["version"],
                                        "author_label": "t", "verifier_label": "v", "result": "PASS",
                                        "reasons": reasons})
        code, before, out = self.run_cli_seen(["verify", "confirm", r["id"]])
        self.assertEqual(0, code, out)
        self.assertEqual(reasons, "".join(l[2:] for l in block_lines(before, "verifier reasons")[1:-1]))

    def test_invisible_characters_are_replaced(self):
        hidden = ([chr(c) for c in range(0xE0000, 0xE0080)] + [chr(c) for c in range(0x2060, 0x2065)]
                  + ["\u00ad", "\u3164", "\ud800", "\u115f", "\u1160", "\uffa0", "\u00a0", "\u3000", "\u2028",
                     "\u2029", "\ue000", "\u0378", "\x1b", "\x7f", "\x85", "\u200b", "\u202e", "\ufeff"])
        # invisible even after a visible base: variation selectors (a byte channel), joiners, fillers, blank braille
        hidden += (["\u034f", "\u17b4", "\u17b5", "\u180b", "\u180c", "\u180d", "\u180f", "\u2800"]
                   + [chr(c) for c in range(0xFE00, 0xFE10)] + [chr(c) for c in range(0xE0100, 0xE01F0)])
        for ch in hidden:
            self.assertEqual("?", cli._strip_controls(ch), "U+%04X" % ord(ch))
            self.assertEqual("a?", cli._strip_controls("a" + ch), "U+%04X after a base" % ord(ch))
        self.assertEqual("a b\n\tc \u00e9 \u4e2d", cli._strip_controls("a b\n\tc \u00e9 \u4e2d"))

    def test_combining_mark_without_a_visible_base_is_replaced(self):
        self.assertEqual("e\u0301", cli._strip_controls("e\u0301"))  # on a visible base: shown
        self.assertEqual("e\u0301\u0302", cli._strip_controls("e\u0301\u0302"))
        for text, want in (("\u0301x", "?x"), (" \u0301", " ?"), ("a\n\u0301", "a\n?"), ("\t\u0301", "\t?"),
                           ("\u200b\u0301", "?\u0301"), ("\u0301\u0301", "?\u0301")):  # a mark on ? shows
            self.assertEqual(want, cli._strip_controls(text), repr(text))

    def test_tag_characters_in_a_draft_show_as_question_marks(self):
        self.init()
        self.with_tty()
        tag = "".join(chr(0xE0000 + ord(c)) for c in "SECRET")
        d = self.draft(body="hello " + tag + " world")
        code, before, out = self.run_cli_seen(["approve", d["id"]])
        self.assertEqual(0, code, out)
        self.assertIn("| hello ?????? world", before)
        self.assertNotIn(tag[0], out)

    def test_long_lines_are_wrapped_and_every_piece_prefixed(self):
        self.init()
        self.with_tty()
        fake_end = "x" * 100 + "--- END AGENT TEXT ---"
        fake_cli = " " * 100 + "done: approve draft-0001"
        wide = "\u4e2d" * 120
        body = "\n".join([fake_end, fake_cli, "y" * 250, wide, "\t" * 30 + "z"])
        d = self.draft(body=body)
        code, before, out = self.run_cli_seen(["approve", d["id"]])
        self.assertEqual(0, code, out)
        inner = block_lines(before, "body")[1:-1]
        for line in inner:
            self.assertTrue(line.startswith("| "), repr(line))
            self.assertLessEqual(len(line), 102, repr(line))
        self.assertIn("| --- END AGENT TEXT ---", inner)
        self.assertIn("| done: approve draft-0001", inner)
        self.assertEqual(["| " + "y" * 100, "| " + "y" * 100, "| " + "y" * 50], inner[4:7])
        self.assertEqual(["| " + "\u4e2d" * 50, "| " + "\u4e2d" * 50, "| " + "\u4e2d" * 20], inner[7:10])
        self.assertNotIn("\t", "".join(inner))
        for line in before.splitlines():
            if "END AGENT TEXT" in line or line.startswith("done:"):
                self.assertTrue(line.startswith("| ") or line.startswith("--- END AGENT TEXT: "), repr(line))

    def test_steps_that_show_text_refuse_when_stdout_is_not_a_terminal(self):
        self.init()
        self.with_tty()  # /dev/tty opens, but stdout is a pipe
        n = self.tool("memory_add", {"text": "SECRET NOTE", "source": "s", "tlp": "TLP:RED"})
        d = self.draft(body="SECRET PIPED BODY")
        red = self.draft(dest="operator-notes", tlp="TLP:RED", cites=[n["id"]], body="SECRET RED BODY")
        v = self.verdict(self.alert("low"))
        r = self.tool("record_verify", {"target_id": v["id"], "target_version": v["version"],
                                        "author_label": "t", "verifier_label": "v", "result": "PASS",
                                        "reasons": "SECRET PIPED REASONS"})
        steps = {"approve": ["approve", d["id"]], "tlp_approve": ["tlp", "approve", red["id"]],
                 "verify_confirm": ["verify", "confirm", r["id"]],
                 "memory_lower-tlp": ["memory", "lower-tlp", n["id"], "TLP:GREEN"]}
        before = self.snapshot()
        for name, argv in steps.items():
            with self.subTest(name):
                asked = []
                out = io.StringIO()
                start = len(self.events())
                code = cli.main(argv, read=lambda p: asked.append(p) or GOOD, out=out, root=self.root)
                text = out.getvalue()
                self.assertEqual(2, code, text)
                self.assertTrue(text.startswith("refused:"), text)
                self.assertEqual([], asked)
                self.assertNotIn("SECRET", text)
                self.assertNotIn("BEGIN AGENT TEXT", text)
                self.assertIn("needs a terminal", text)
                new = self.events()[start:]
                self.assertEqual([(name, False, "STATE_ERROR", "stdout_not_a_terminal")],
                                 [(e["command"], e["ok"], e["refused"], e.get("detail")) for e in new])
        self.assertEqual(before, self.snapshot())

    def test_wrap_follows_a_narrow_terminal_with_a_floor(self):
        self.init()
        self.with_tty()
        d = self.draft(body="w" * 90)
        for columns, width in (("42", 40), ("10", 20), ("300", 100)):
            with self.subTest(columns=columns), mock.patch.dict(os.environ, {"COLUMNS": columns}):
                out = io.StringIO()
                cli._block(out, "body", "w" * 90 + "\n" + "--- END AGENT TEXT ---")
                inner = block_lines(out.getvalue(), "body")[1:-1]
                for line in inner:
                    self.assertTrue(line.startswith("| "), repr(line))
                    self.assertLessEqual(len(line), width + 2, repr(line))
                self.assertEqual("| " + "w" * min(width, 90), inner[0])
        with mock.patch.dict(os.environ, {"COLUMNS": "42"}):
            code, before, out = self.run_cli_seen(["approve", d["id"]])
        self.assertEqual(0, code, out)
        self.assertEqual(["| " + "w" * 40, "| " + "w" * 40, "| " + "w" * 10], block_lines(before, "body")[1:-1])

    def test_real_terminal_width_caps_a_stale_columns(self):
        class Term(TtyIO):
            def fileno(self):
                return 99
        with mock.patch.dict(os.environ, {"COLUMNS": "200"}), \
                mock.patch.object(cli.os, "get_terminal_size", return_value=os.terminal_size((50, 24))) as gts:
            out = Term()
            cli._block(out, "body", "w" * 120)
            gts.assert_called_with(99)
        self.assertEqual(["| " + "w" * 48, "| " + "w" * 48, "| " + "w" * 24],
                         block_lines(out.getvalue(), "body")[1:-1])
        with mock.patch.dict(os.environ, {"COLUMNS": "42"}), \
                mock.patch.object(cli.os, "get_terminal_size", return_value=os.terminal_size((300, 24))):
            out = Term()
            cli._block(out, "body", "w" * 50)
        self.assertEqual(["| " + "w" * 40, "| " + "w" * 10], block_lines(out.getvalue(), "body")[1:-1])

    def test_ambiguous_width_characters_count_as_two_columns(self):
        out = io.StringIO()
        cli._block(out, "body", "\u00b1" * 120)
        self.assertEqual(["| " + "\u00b1" * 50, "| " + "\u00b1" * 50, "| " + "\u00b1" * 20],
                         block_lines(out.getvalue(), "body")[1:-1])

    def test_memory_lower_tlp_shows_the_note_before_the_prompt(self):
        self.init()
        self.with_tty()
        n = self.tool("memory_add", {"text": "the note text\nline two", "source": "s", "tlp": "TLP:AMBER"})
        code, before, out = self.run_cli_seen(["memory", "lower-tlp", n["id"], "TLP:GREEN"])
        self.assertEqual(0, code, out)
        self.assertIn("note: %s" % n["id"], before)
        self.assertIn("current TLP: TLP:AMBER", before)
        self.assertIn("new TLP: TLP:GREEN", before)
        self.assertEqual(["| the note text", "| line two"], block_lines(before, "note text")[1:-1])

    def test_verify_confirm_on_incident_shows_notes_and_cited_verdicts(self):
        self.init()
        self.with_tty()
        v1 = self.verdict(self.alert("low"), verdict="true_positive")
        v2 = self.verdict(self.alert("low"), verdict="benign")
        inc = self.tool("incident_open", {"title": "i", "verdict_ids": [v1["id"]]})
        self.assertTrue(self.tool("incident_note", {"incident_id": inc["id"], "text": "NOTE-ONE-TEXT",
                                                    "cites": [v2["id"]]})["ok"])
        cur = self.store.get(inc["id"])
        r = self.tool("record_verify", {"target_id": inc["id"], "target_version": cur["version"],
                                        "author_label": "responder", "verifier_label": "verifier",
                                        "result": "PASS", "reasons": "r"})
        code, before, out = self.run_cli_seen(["verify", "confirm", r["id"]])
        self.assertEqual(0, code, out)
        self.assertEqual(["| NOTE-ONE-TEXT"], block_lines(before, "incident note 1")[1:-1])
        self.assertIn("note 1 cites: %s" % v2["id"], before)
        self.assertIn("cited verdict: %s verdict=true_positive tlp=TLP:AMBER" % v1["id"], before)
        self.assertIn("cited verdict: %s verdict=benign tlp=TLP:AMBER" % v2["id"], before)

    def test_status_leaves_marker_when_tty_path_is_a_regular_file(self):
        self.init()
        self.tty_file.write_text("")
        p = mock.patch.object(passphrase, "TTY_PATH", str(self.tty_file))
        p.start()
        self.addCleanup(p.stop)
        code, out = self.run_cli(["status"])
        self.assertEqual(0, code)
        self.assertEqual(0, tools.marker(self.store))
        self.assertIn("marker NOT moved", out)
        with self.assertRaises(passphrase.NoTerminal):
            passphrase.read_tty_secret("p: ")


if __name__ == "__main__":
    unittest.main()
