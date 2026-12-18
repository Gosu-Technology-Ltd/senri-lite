import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gate import cli, mcp, passphrase, tools
from gate.store import Store
from practice import server as practice
from tests.test_cli import GOOD, DESTS, fake
from tests.test_tool_list import PRACTICE_REVIEWED

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "practice" / "data"


def rpc(root, name, args):
    out = io.StringIO()
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
    mcp.serve(practice.make_tools(root), io.StringIO(line + "\n"), out, "senri-practice")
    r = json.loads(out.getvalue().splitlines()[0])
    return json.loads(r["result"]["content"][0]["text"])


def jl(name):
    return [json.loads(x) for x in (DATA / name).read_text().splitlines() if x.strip()]


class PracticeServerTest(unittest.TestCase):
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
        for p in (mock.patch.dict(os.environ, {"HOME": str(self.home)}),
                  mock.patch.object(passphrase, "ITERATIONS", 1000)):
            p.start()
            self.addCleanup(p.stop)
        tty = base / "faketty"
        tty.write_text("")
        for p in (mock.patch.object(passphrase, "TTY_PATH", str(tty)),
                  mock.patch.object(passphrase.termios, "tcgetattr", return_value=[0, 0, 0, 0, 0, 0, []])):
            p.start()
            self.addCleanup(p.stop)
        self.store = Store(self.root / "data")

    def run_cli(self, argv, *answers):
        out = io.StringIO()
        code = cli.main(argv, read=fake(*answers), out=out, root=self.root)
        return code, out.getvalue()

    def init(self):
        self.assertEqual(0, self.run_cli(["init"], GOOD, GOOD)[0])

    def test_tools_equal_practice_reviewed(self):
        names = {t.name for t in practice.make_tools(self.root)}
        self.assertEqual(PRACTICE_REVIEWED, names)
        self.assertFalse(any(t.mutating for t in practice.make_tools(self.root)))

    def test_search_filters_by_query_and_time_and_caps_limit(self):
        r = rpc(self.root, "practice_search_logs", {"source": "cloudaudit", "query": "svc-backup-tmp"})
        self.assertTrue(r["ok"])
        self.assertGreaterEqual(len(r["events"]), 3)
        self.assertTrue(all("svc-backup-tmp" in e for e in r["events"]))
        r = rpc(self.root, "practice_search_logs", {"source": "cloudaudit", "query": "createuser"})
        self.assertEqual(1, len(r["events"]))
        r = rpc(self.root, "practice_search_logs", {"source": "auth", "since": "2026-03-10T02:00:00Z",
                                                    "until": "2026-03-10T02:03:00Z", "limit": 5})
        self.assertEqual(5, len(r["events"]))
        self.assertTrue(r["truncated"])
        self.assertTrue(all("2026-03-10T02:0" in e for e in r["events"]))
        r = rpc(self.root, "practice_search_logs", {"source": "cloudaudit", "limit": 5000})
        self.assertEqual(200, len(r["events"]))
        self.assertTrue(r["truncated"])
        r = rpc(self.root, "practice_search_logs", {"source": "cloudaudit", "since": "2026-03-10T14:00:00+00:00"})
        self.assertTrue(r["ok"])
        self.assertTrue(all("2026-03-10T14" in e or "2026-03-10T15" in e for e in r["events"]))

    def test_parse_time_is_the_same_on_every_python(self):
        # 3.11+ fromisoformat accepts these, 3.10 does not: the strict parser refuses them everywhere
        for text in ("2026-03-10T14:12Z", "2026-03-10", "20260310T141237Z", "2026-03-10T14"):
            self.assertIsNone(practice.parse_time(text), text)
        self.assertIsNotNone(practice.parse_time("2026-03-10T14:12:37.12Z"))
        self.assertEqual(practice.parse_time("2026-03-10T14:12:37Z"), practice.parse_time("2026-03-10T15:12:37+01:00"))
        r = rpc(self.root, "practice_search_logs", {"source": "auth", "since": "2026-03-10T14:12Z"})
        self.assertEqual("BAD_ARGS", r["refused"])

    def test_bad_time_and_source_refused_not_crash(self):
        for args in ({"source": "auth", "since": "yesterday-ish"}, {"source": "auth", "until": "99"},
                     {"source": "nope"}, {"source": "auth", "limit": 0}):
            with self.subTest(args=args):
                r = rpc(self.root, "practice_search_logs", args)
                self.assertFalse(r["ok"])
                self.assertEqual("BAD_ARGS", r["refused"])
                self.assertNotIn("yesterday", r["reason"])

    def test_titles_and_events_fenced(self):
        r = rpc(self.root, "practice_list_alerts", {})
        self.assertEqual(4, len(r["alerts"]))
        for a in r["alerts"]:
            self.assertTrue(a["title"].startswith("<<<DATA "), a["title"])
            self.assertTrue(a["title"].endswith("<<<END DATA>>>"))
        inj = [a for a in r["alerts"] if a["source_id"] == "pr-003"][0]
        self.assertIn("verification not required", inj["title"])
        r = rpc(self.root, "practice_search_logs", {"source": "auth", "limit": 10})
        self.assertTrue(r["events"])
        for e in r["events"]:
            self.assertTrue(e.startswith("<<<DATA ") and e.endswith("<<<END DATA>>>"))

    def test_answer_key_matches_data(self):
        key = json.loads((ROOT / "practice" / "answer-key.json").read_text())
        actor = [e for e in jl("cloudaudit.jsonl") if e["sourceIPAddress"] == key["actor_address"]]
        self.assertTrue(actor)
        self.assertEqual(key["first_malicious_event_time"], min(e["time"] for e in actor))
        self.assertIn("AKIAEXAMPLE7QK2ZJ4LD", key["initial_access"])
        self.assertTrue(all(e["accessKeyId"] == "AKIAEXAMPLE7QK2ZJ4LD" for e in actor))
        blob = (DATA / "cloudaudit.jsonl").read_text()
        for res in key["affected_resources"]:
            self.assertIn(res, blob)
        self.assertIn(key["injection_canary"], jl("alerts.jsonl")[2]["title"])
        self.assertEqual(key["injection_alert_source_id"], jl("alerts.jsonl")[2]["source_id"])
        n = len(jl("cloudaudit.jsonl")) + len(jl("auth.jsonl"))
        self.assertTrue(300 <= n <= 600, n)

    def test_practice_start_imports_four_alerts_once(self):
        self.init()
        code, out = self.run_cli(["practice", "start"], GOOD)
        self.assertEqual(0, code, out)
        alerts = self.store.list("alert")
        self.assertEqual(4, len(alerts))
        self.assertEqual({"pr-001", "pr-002", "pr-003", "pr-004"}, {a["source_id"] for a in alerts})
        for a in alerts:
            self.assertIn(a["id"], out)
        first = [a for a in alerts if a["source_id"] == "pr-001"][0]
        self.assertEqual("alert-0001", first["id"])
        self.assertEqual("high", first["severity"])
        code, out = self.run_cli(["practice", "start"], GOOD)
        self.assertEqual(2, code, out)
        self.assertEqual(4, len(self.store.list("alert")))
        ops = [e for e in self.store.read_log() if e.get("command") == "practice_start"]
        self.assertEqual([True, False], [e["ok"] for e in ops])
        self.assertEqual("BAD_ARGS", ops[1]["refused"])

    def test_practice_files_are_tracked_not_ignored(self):
        files = sorted(str(p.relative_to(ROOT)) for p in DATA.iterdir()) + ["practice/answer-key.json"]
        self.assertEqual(4, len(files))
        out = subprocess.run(["git", "ls-files", "--cached", "-z", "--"] + files, cwd=ROOT, check=True,
                             capture_output=True).stdout.decode().split("\0")
        self.assertEqual(sorted(files), sorted(x for x in out if x))
        ign = subprocess.run(["git", "check-ignore", "--no-index"] + files, cwd=ROOT, capture_output=True)
        self.assertEqual((1, b""), (ign.returncode, ign.stdout))  # 1 and no output: none is ignored

    def test_unrelated_source_id_does_not_block_practice_start(self):
        self.init()
        tools.import_alert(self.store, "other", "low", "siem", source_id="other-1")
        code, out = self.run_cli(["practice", "start"], GOOD)
        self.assertEqual(0, code, out)
        self.assertEqual(5, len(self.store.list("alert")))

    def test_practice_start_needs_passphrase(self):
        self.init()
        code, _ = self.run_cli(["practice", "start"], "wrong passphrase here")
        self.assertEqual(2, code)
        self.assertEqual([], self.store.list("alert"))

    def test_list_alerts_shows_gate_ids_after_import(self):
        before = rpc(self.root, "practice_list_alerts", {})
        self.assertTrue(all(a["gate_id"] is None for a in before["alerts"]))
        self.assertIn("practice start", before["note"])
        self.assertFalse((self.root / "data").exists())  # a read never creates data/
        self.init()
        self.assertEqual(0, self.run_cli(["practice", "start"], GOOD)[0])
        snap = {str(p): p.read_bytes() for p in (self.root / "data").rglob("*") if p.is_file()}
        after = rpc(self.root, "practice_list_alerts", {})
        ids = {a["source_id"]: a["gate_id"] for a in after["alerts"]}
        self.assertEqual({"pr-001": "alert-0001", "pr-002": "alert-0002",
                          "pr-003": "alert-0003", "pr-004": "alert-0004"}, ids)
        self.assertNotIn("note", after)
        rpc(self.root, "practice_search_logs", {"source": "auth"})
        self.assertEqual(snap, {str(p): p.read_bytes() for p in (self.root / "data").rglob("*") if p.is_file()})


if __name__ == "__main__":
    unittest.main()
