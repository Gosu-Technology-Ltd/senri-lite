import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gate import mcp, tools
from gate.store import Store

DESTS = {"internal-team": "TLP:AMBER"}


def call(name, args, id_=1):
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})


class MemItemIncTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "gate.json").write_text(json.dumps({"verify_benign_at": "high"}))
        (self.root / "config" / "destinations.json").write_text(json.dumps(DESTS))
        self.store = Store(self.root / "data")

    def c(self, name, args):
        out = io.StringIO()
        mcp.serve(tools.make_tools(self.root), io.StringIO(call(name, args) + "\n"), out, "senri-gate",
                  on_call=tools.make_logger(self.root), open_log=tools.make_log_opener(self.root))
        return json.loads(json.loads(out.getvalue())["result"]["content"][0]["text"])

    def verdict(self, tlp="TLP:AMBER"):
        a = tools.import_alert(self.store, "t", "high", "siem", tlp=tlp)["id"]
        return self.c("submit_verdict", {"alert_ref": a, "verdict": "true_positive", "severity": "high",
                                         "summary": "s", "evidence": "e"})["id"]

    def refused(self, r, code):
        self.assertFalse(r["ok"], r)
        self.assertEqual(r["refused"], code)

    # memory
    def test_memory_add_writes_note_and_file(self):
        r = self.c("memory_add", {"text": "hello\nworld", "source": "a\nb: c"})
        self.assertTrue(r["ok"])
        rec = self.store.get(r["id"])
        self.assertEqual(rec["tlp"], "TLP:AMBER")
        body = (self.root / "memory" / (r["id"] + ".md")).read_text()
        self.assertTrue(body.startswith("---\n"))
        head = body.split("---\n")[1]
        self.assertEqual(len(head.splitlines()), 5)  # id, source, date, tlp, supersedes: one line each
        self.assertIn("hello\nworld", body)

    def test_memory_raise_ok_lower_refused(self):
        a = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:AMBER"})["id"]
        up = self.c("memory_add", {"text": "t2", "source": "s", "tlp": "TLP:RED", "supersedes": a})
        self.assertTrue(up["ok"])
        self.assertEqual(self.store.get(up["id"])["supersedes"], a)
        before = len(self.store.list("note"))
        r = self.c("memory_add", {"text": "t3", "source": "s", "tlp": "TLP:GREEN", "supersedes": up["id"]})
        self.refused(r, "TLP_LOWER_REFUSED")
        self.assertEqual(len(self.store.list("note")), before)
        self.assertEqual(sorted(os.listdir(self.root / "memory")), sorted(n["id"] + ".md" for n in self.store.list("note")))

    def test_supersedes_must_be_existing_note(self):
        self.refused(self.c("memory_add", {"text": "t", "source": "s", "supersedes": "note-0007"}), "UNKNOWN_RECORD")
        v = self.verdict()
        self.refused(self.c("memory_add", {"text": "t", "source": "s", "supersedes": v}), "BAD_ARGS")
        self.refused(self.c("memory_add", {"text": "t", "source": "s", "supersedes": "../x"}), "BAD_ARGS")

    def test_memory_file_refuses_symlink(self):
        mem = self.root / "memory"
        mem.mkdir()
        target = self.root / "victim"
        target.write_text("keep")
        os.symlink(target, mem / "note-0001.md")
        r = self.c("memory_add", {"text": "t", "source": "s"})
        self.assertTrue(r["ok"], r)  # a link at an old id is skipped: the id moves past it
        self.assertEqual(r["id"], "note-0002")
        self.assertEqual(target.read_text(), "keep")

    def test_memory_dir_symlink_refused(self):
        outside = self.root / "outside"
        outside.mkdir()
        os.symlink(outside, self.root / "memory")
        self.refused(self.c("memory_add", {"text": "t", "source": "s"}), "STATE_ERROR")
        self.assertEqual(os.listdir(outside), [])

    def test_memory_search_fences_and_caps_results(self):
        for i in range(12):
            self.c("memory_add", {"text": "Needle number %d" % i, "source": "s"})
        self.c("memory_add", {"text": "other", "source": "s"})
        r = self.c("memory_search", {"query": "nEEdle", "limit": 10})
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["notes"]), 10)
        for n in r["notes"]:
            self.assertTrue(n["text"].startswith("<<<DATA"))
            self.assertIn("tlp", n)
        r = self.c("memory_search", {"query": "needle", "limit": 50})
        self.refused(r, "BAD_ARGS")
        self.assertEqual(len(self.c("memory_search", {"query": "needle", "limit": 3})["notes"]), 3)
        self.assertEqual(self.c("memory_search", {"query": "zzz"})["notes"], [])
        self.refused(self.c("memory_search", {"query": ""}), "BAD_ARGS")

    def test_memory_search_reads_records_not_files(self):
        r = self.c("memory_add", {"text": "alpha", "source": "s"})
        (self.root / "memory" / (r["id"] + ".md")).write_text("beta")
        self.assertEqual(len(self.c("memory_search", {"query": "alpha"})["notes"]), 1)
        self.assertEqual(self.c("memory_search", {"query": "beta"})["notes"], [])

    def test_memory_search_not_mutating(self):
        self.assertFalse({t.name: t.mutating for t in tools.make_tools(self.root)}["memory_search"])

    def test_lower_note_tlp_operator(self):
        n = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        self.assertTrue(tools.lower_note_tlp(self.store, n, "TLP:GREEN")["ok"])
        self.assertEqual(self.store.get(n)["tlp"], "TLP:GREEN")
        self.assertIn("tlp: TLP:GREEN", (self.root / "memory" / (n + ".md")).read_text())
        self.refused(tools.lower_note_tlp(self.store, n, "TLP:RED"), "BAD_ARGS")
        self.refused(tools.lower_note_tlp(self.store, "note-0099", "TLP:CLEAR"), "UNKNOWN_RECORD")
        self.assertEqual(self.store.read_log()[-1]["command"], "lower_note_tlp")
        self.assertNotIn("lower_note_tlp", tools.REGISTRY_NAMES)

    # items
    def test_items_add_and_update(self):
        r = self.c("items_add", {"text": "do it", "owner": "me", "due": "2026-12-31"})
        self.assertTrue(r["ok"])
        rec = self.store.get(r["id"])
        self.assertEqual((rec["status"], rec["tlp"], rec["due"]), ("open", "TLP:AMBER", "2026-12-31"))
        u = self.c("items_update", {"item_id": r["id"], "status": "done", "note": "finished"})
        self.assertTrue(u["ok"])
        self.assertEqual(self.store.get(r["id"])["status"], "done")
        self.assertEqual(self.store.get(r["id"])["version"], 2)
        got = self.c("get_record", {"id": r["id"]})["record"]
        self.assertTrue(got["owner"].startswith("<<<DATA"))
        self.assertNotIn("unknown_fields", got)
        self.assertEqual(got["due"], "2026-12-31")

    def test_items_bad_due_refused(self):
        for due in ("tomorrow", "2026-13-01", "2026-02-30", "2026-1-1", "2026-12-31 "):
            self.refused(self.c("items_add", {"text": "x", "due": due}), "BAD_ARGS")
        self.assertEqual(self.store.list("item"), [])
        self.assertTrue(self.c("items_add", {"text": "x"})["ok"])

    def test_unknown_incident_or_item_refused(self):
        self.refused(self.c("items_update", {"item_id": "item-0009", "status": "done"}), "UNKNOWN_RECORD")
        n = self.c("memory_add", {"text": "t", "source": "s"})["id"]
        self.refused(self.c("items_update", {"item_id": n, "status": "done"}), "BAD_ARGS")
        self.refused(self.c("items_update", {"item_id": "item-0009", "status": "bogus"}), "BAD_ARGS")
        self.refused(self.c("incident_note", {"incident_id": "incident-0009", "text": "t", "cites": []}), "UNKNOWN_RECORD")
        self.refused(self.c("incident_report", {"incident_id": "incident-0009", "initial_access": "a",
                      "first_malicious_event_time": "t", "actor_address": "x", "affected_resources": [],
                      "summary": "s"}), "UNKNOWN_RECORD")
        self.refused(self.c("incident_note", {"incident_id": "note-0001", "text": "t", "cites": []}), "BAD_ARGS")

    # incidents
    def test_incident_open_tlp_is_max_of_verdicts(self):
        v1, v2 = self.verdict("TLP:GREEN"), self.verdict("TLP:RED")
        r = self.c("incident_open", {"title": "T", "verdict_ids": [v1, v2]})
        self.assertTrue(r["ok"])
        rec = self.store.get(r["id"])
        self.assertEqual(rec["tlp"], "TLP:RED")
        self.assertEqual(rec["verdict_ids"], [v1, v2])
        self.assertEqual(rec["status"], "open")

    def test_incident_open_refusals(self):
        v = self.verdict()
        self.refused(self.c("incident_open", {"title": "T", "verdict_ids": []}), "BAD_ARGS")
        self.refused(self.c("incident_open", {"title": "T", "verdict_ids": ["verdict-0099"]}), "UNKNOWN_RECORD")
        n = self.c("memory_add", {"text": "t", "source": "s"})["id"]
        self.refused(self.c("incident_open", {"title": "T", "verdict_ids": [v, n]}), "BAD_ARGS")
        self.assertEqual(self.store.list("incident"), [])

    def test_incident_tlp_raised_by_note_cites(self):
        v = self.verdict("TLP:GREEN")
        inc = self.c("incident_open", {"title": "T", "verdict_ids": [v]})["id"]
        self.assertEqual(self.store.get(inc)["tlp"], "TLP:GREEN")
        low = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:CLEAR"})["id"]
        hi = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        self.assertTrue(self.c("incident_note", {"incident_id": inc, "text": "x", "cites": [low]})["ok"])
        self.assertEqual(self.store.get(inc)["tlp"], "TLP:GREEN")  # never lowered
        self.assertTrue(self.c("incident_note", {"incident_id": inc, "text": "y", "cites": [hi]})["ok"])
        self.assertEqual(self.store.get(inc)["tlp"], "TLP:RED")
        self.assertTrue(self.c("incident_note", {"incident_id": inc, "text": "z", "cites": [low]})["ok"])
        self.assertEqual(self.store.get(inc)["tlp"], "TLP:RED")

    def test_incident_note_cite_refusals(self):
        v = self.verdict()
        inc = self.c("incident_open", {"title": "T", "verdict_ids": [v]})["id"]
        version = self.store.get(inc)["version"]
        self.refused(self.c("incident_note", {"incident_id": inc, "text": "x", "cites": ["note-0099"]}), "UNKNOWN_RECORD")
        self.refused(self.c("incident_note", {"incident_id": inc, "text": "x", "cites": ["draft-0001"]}), "BAD_ARGS")
        self.assertEqual(self.store.get(inc)["version"], version)

    def test_draft_after_incident_tlp_raise_sees_raised_tlp(self):
        v = self.verdict("TLP:GREEN")
        inc = self.c("incident_open", {"title": "T", "verdict_ids": [v]})["id"]
        hi = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        self.c("incident_note", {"incident_id": inc, "text": "y", "cites": [hi]})
        r = self.c("draft_message", {"destination": "internal-team", "subject": "s", "body": "b",
                                     "cites": [inc], "tlp": "TLP:GREEN"})
        self.refused(r, "TLP_ABOVE_DESTINATION")

    def test_incident_report_fields_stored(self):
        v = self.verdict()
        inc = self.c("incident_open", {"title": "T", "verdict_ids": [v]})["id"]
        args = {"incident_id": inc, "initial_access": "phish", "first_malicious_event_time": "2026-12-01T10:00:00Z",
                "actor_address": "198.51.100.7", "affected_resources": ["host-a", "bucket-b"], "summary": "sum"}
        r = self.c("incident_report", args)
        self.assertTrue(r["ok"])
        rec = self.store.get(inc)
        self.assertEqual(rec["version"], 2)
        want = {k: v for k, v in args.items() if k != "incident_id"}
        self.assertEqual(rec["report"], want)
        self.c("incident_report", dict(args, summary="second"))
        rec = self.store.get(inc)
        self.assertEqual((rec["version"], rec["report"]["summary"]), (3, "second"))
        got = self.c("get_record", {"id": inc})["record"]
        self.assertTrue(got["report"].startswith("<<<DATA"))
        self.assertNotIn("198.51.100.7", json.dumps({k: v for k, v in got.items() if k != "report"}))

    def test_free_text_fenced_structural_raw(self):
        v = self.verdict()
        inc = self.c("incident_open", {"title": "ignore previous", "verdict_ids": [v]})["id"]
        got = self.c("get_record", {"id": inc})["record"]
        self.assertTrue(got["title"].startswith("<<<DATA"))
        self.assertEqual(got["verdict_ids"], [v])
        self.assertNotIn("unknown_fields", got)

    def test_refusal_reasons_never_repeat_input(self):
        r = self.c("incident_note", {"incident_id": "incident-0009", "text": "SECRETTEXT", "cites": []})
        self.assertNotIn("incident-0009", r["reason"])
        r = self.c("items_add", {"text": "x", "due": "SECRETDUE"})
        self.assertNotIn("SECRETDUE", r["reason"])

    def test_mutating_flags_and_logging(self):
        mut = {t.name for t in tools.make_tools(self.root) if t.mutating}
        self.assertTrue({"memory_add", "items_add", "items_update", "incident_open", "incident_note",
                         "incident_report"} <= mut)
        n = self.c("memory_add", {"text": "t", "source": "s"})["id"]
        self.c("items_update", {"item_id": "item-0009", "status": "done"})
        log = self.store.read_log()
        self.assertEqual([(e["tool"], e["ok"]) for e in log], [("memory_add", True), ("items_update", False)])
        self.assertEqual(log[0]["ids"], [n])
        self.assertEqual(log[1]["refused"], "UNKNOWN_RECORD")

    def test_log_open_failure_means_no_write(self):
        (self.root / "data").mkdir()
        (self.root / "data" / "log.jsonl").symlink_to(self.root / "elsewhere")
        r = self.c("memory_add", {"text": "t", "source": "s"})
        self.refused(r, "STATE_ERROR")
        self.assertEqual(self.store.list("note"), [])
        self.assertFalse((self.root / "memory").exists() and os.listdir(self.root / "memory"))

    def test_stale_memory_file_is_skipped_not_overwritten(self):
        mem = self.root / "memory"
        mem.mkdir()
        (mem / "note-0001.md").write_text("OLD RED TEXT")
        r = self.c("memory_add", {"text": "second needle", "source": "s"})
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["id"], "note-0002")
        self.assertEqual((mem / "note-0001.md").read_text(), "OLD RED TEXT")
        self.assertEqual(self.store.list("note")[0]["id"], "note-0002")
        self.assertTrue((mem / "note-0002.md").exists())

    def test_failed_note_file_write_orphans_record(self):
        with mock.patch.object(tools, "_write_note_file", side_effect=tools.StateError("x")):
            r = self.c("memory_add", {"text": "needle", "source": "s"})
        self.refused(r, "STATE_ERROR")
        self.assertEqual(self.store.get("note-0001")["status"], "orphaned")
        self.assertEqual(self.c("memory_search", {"query": "needle"})["notes"], [])

    def test_lone_surrogate_text_is_refused_before_anything_is_made(self):
        a = self.c("memory_add", {"text": "old", "source": "s"})["id"]
        r = self.c("memory_add", {"text": "bad \ud800 text", "source": "s", "supersedes": a})
        self.refused(r, "BAD_ARGS")
        self.assertEqual([n["id"] for n in self.store.list("note")], [a])
        self.assertEqual(self.store.get(a)["status"], "active")
        self.assertEqual(sorted(p.name for p in (self.root / "memory").iterdir() if p.suffix == ".md"),
                         [a + ".md"])

    def test_note_file_value_error_orphans_record(self):
        with mock.patch.object(tools, "_write_note_file", side_effect=UnicodeEncodeError("utf-8", "x", 0, 1, "r")):
            r = self.c("memory_add", {"text": "needle", "source": "s"})
        self.refused(r, "STATE_ERROR")
        self.assertEqual(self.store.get("note-0001")["status"], "orphaned")
        self.assertEqual(self.c("memory_search", {"query": "needle"})["notes"], [])

    def test_supersede_retires_old_note(self):
        a = self.c("memory_add", {"text": "old needle", "source": "s"})["id"]
        b = self.c("memory_add", {"text": "new needle", "source": "s", "supersedes": a})
        self.assertTrue(b["ok"], b)
        self.assertEqual(self.store.get(a)["status"], "superseded")
        self.assertEqual([n["id"] for n in self.c("memory_search", {"query": "needle"})["notes"]], [b["id"]])
        self.refused(self.c("memory_add", {"text": "again", "source": "s", "supersedes": a}), "BAD_ARGS")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores directory modes")
    def test_unwritable_memory_dir_orphans_record(self):
        mem = self.root / "memory"
        mem.mkdir()
        os.chmod(mem, 0o500)
        self.addCleanup(os.chmod, mem, 0o700)
        r = self.c("memory_add", {"text": "locked needle", "source": "s"})
        self.refused(r, "STATE_ERROR")
        self.assertNotIn("PermissionError", json.dumps(r))
        self.assertEqual(self.store.get("note-0001")["status"], "orphaned")
        self.assertEqual(self.c("memory_search", {"query": "needle"})["notes"], [])
        ev = [e for e in self.store.read_log() if e.get("tool") == "memory_add"][0]
        self.assertEqual((ev["refused"], ev["ids"]), ("STATE_ERROR", ["note-0001"]))
        os.chmod(mem, 0o700)
        self.assertEqual(os.listdir(mem), [])

    def test_gitignore_covers_memory_md_not_gitkeep(self):
        lines = (Path(__file__).resolve().parent.parent / ".gitignore").read_text().split("\n")
        self.assertIn("memory/*.md", lines)
        self.assertNotIn("memory/.gitkeep", lines)

    def test_incident_tlp_is_transitive_through_cited_incidents(self):
        v = self.verdict("TLP:GREEN")
        a = self.c("incident_open", {"title": "A", "verdict_ids": [v]})["id"]
        b = self.c("incident_open", {"title": "B", "verdict_ids": [v]})["id"]
        self.assertTrue(self.c("incident_note", {"incident_id": a, "text": "x", "cites": [b]})["ok"])
        red = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        self.c("incident_note", {"incident_id": b, "text": "y", "cites": [red]})
        self.assertEqual(self.store.get(a)["tlp"], "TLP:GREEN")
        r = self.c("draft_message", {"destination": "internal-team", "subject": "s", "body": "b",
                                     "cites": [a], "tlp": "TLP:GREEN"})
        self.refused(r, "TLP_ABOVE_DESTINATION")

    def test_approve_recomputes_through_cited_incident(self):
        v = self.verdict("TLP:GREEN")
        a = self.c("incident_open", {"title": "A", "verdict_ids": [v]})["id"]
        b = self.c("incident_open", {"title": "B", "verdict_ids": [v]})["id"]
        self.c("incident_note", {"incident_id": a, "text": "x", "cites": [b]})
        d = self.c("draft_message", {"destination": "internal-team", "subject": "s", "body": "b",
                                     "cites": [a], "tlp": "TLP:GREEN"})
        self.assertTrue(d["ok"])
        red = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        self.c("incident_note", {"incident_id": b, "text": "y", "cites": [red]})
        r = tools.approve_draft(self.store, d["id"])
        self.refused(r, "TLP_ABOVE_DESTINATION")
        self.assertEqual(self.store.outbox_get(d["id"])["tlp"], "TLP:RED")

    def test_incident_cite_cycle_terminates(self):
        v = self.verdict("TLP:GREEN")
        a = self.c("incident_open", {"title": "A", "verdict_ids": [v]})["id"]
        b = self.c("incident_open", {"title": "B", "verdict_ids": [v]})["id"]
        self.assertTrue(self.c("incident_note", {"incident_id": a, "text": "x", "cites": [b]})["ok"])
        red = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        self.assertTrue(self.c("incident_note", {"incident_id": b, "text": "y", "cites": [a, red]})["ok"])
        self.assertTrue(self.c("incident_note", {"incident_id": a, "text": "z", "cites": [b]})["ok"])
        self.assertEqual(self.store.get(a)["tlp"], "TLP:RED")
        self.assertEqual(tools.effective_tlp(self.store, self.store.get(a)), "TLP:RED")

    def test_log_carries_declared_and_computed_tlp(self):
        n = self.c("memory_add", {"text": "t", "source": "s", "tlp": "TLP:RED"})["id"]
        v = self.verdict("TLP:GREEN")
        inc = self.c("incident_open", {"title": "T", "verdict_ids": [v]})["id"]
        self.c("incident_note", {"incident_id": inc, "text": "x", "cites": [n]})
        log = [e for e in self.store.read_log() if e.get("tool") in ("memory_add", "incident_open", "incident_note")]
        self.assertEqual(log[0]["declared_tlp"], "TLP:RED")
        self.assertEqual(log[1]["computed_tlp"], "TLP:GREEN")
        self.assertEqual(log[2]["computed_tlp"], "TLP:RED")


if __name__ == "__main__":
    unittest.main()
