import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from gate import store
from gate.store import BadId, Store, StateError, UnknownRecord


class StoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "data"
        self.root.mkdir()
        self.s = Store(self.root)

    def test_ids_sequential(self):
        self.assertEqual(self.s.new_id("verdict"), "verdict-0001")
        a = self.s.create("verdict", {})
        b = self.s.create("verdict", {})
        self.assertEqual((a["id"], b["id"]), ("verdict-0001", "verdict-0002"))
        self.assertEqual(self.s.new_id("verdict"), "verdict-0003")
        self.assertEqual(self.s.new_id("alert"), "alert-0001")

    def test_new_id_uses_max_plus_one(self):
        self.s.create("note", {})
        (self.root / "records" / "note-0007.json").write_text('{"id": "note-0007"}')
        self.assertEqual(self.s.new_id("note"), "note-0008")

    def test_new_id_limit(self):
        (self.root / "records").mkdir(exist_ok=True)
        (self.root / "records" / "item-9999.json").write_text("{}")
        with self.assertRaises(StateError):
            self.s.new_id("item")

    def test_new_id_bad_kind(self):
        with self.assertRaises(BadId):
            self.s.new_id("bogus")

    def test_create_sets_fields_and_round_trips(self):
        r = self.s.create("alert", {"title": "t", "tlp": "TLP:AMBER"})
        self.assertEqual(r["kind"], "alert")
        self.assertEqual(r["version"], 1)
        self.assertTrue(r["created"].endswith("Z") and r["updated"].endswith("Z"))
        self.assertEqual(self.s.get("alert-0001"), r)

    def test_create_always_version_1(self):
        self.assertEqual(self.s.create("alert", {"version": 5})["version"], 1)

    def test_put_owns_version(self):
        r = self.s.create("alert", {"title": "t"})
        r.pop("version")
        self.assertEqual(self.s.put(r)["version"], 2)
        for want in (3, 4):
            self.assertEqual(self.s.put(dict(r, version=1))["version"], want)
        self.assertEqual(self.s.put(dict(r, version=99))["version"], 5)
        self.assertEqual(self.s.get("alert-0001")["version"], 5)

    def test_deep_json_record_is_state_error(self):
        (self.root / "records").mkdir(exist_ok=True)
        (self.root / "records" / "alert-0001.json").write_text("[" * 200000)
        with self.assertRaises(StateError):
            self.s.get("alert-0001")

    def test_symlinked_log_refused(self):
        target = Path(self._tmp.name) / "elsewhere.jsonl"
        target.write_text("")
        (self.root / "log.jsonl").symlink_to(target)
        with self.assertRaises(BadId):
            self.s.log({"event": "tool"})
        with self.assertRaises(BadId):
            self.s.read_log()
        self.assertEqual(target.read_text(), "")

    def test_dangling_symlinked_log_refused(self):
        target = Path(self._tmp.name) / "new.jsonl"
        (self.root / "log.jsonl").symlink_to(target)
        with self.assertRaises(BadId):
            self.s.log({"event": "tool"})
        self.assertFalse(target.exists())

    def test_put_updates_keeps_version_and_created(self):
        r = self.s.create("alert", {"title": "t"})
        r2 = dict(r, title="u", version=2)
        out = self.s.put(r2)
        got = self.s.get("alert-0001")
        self.assertEqual(got["title"], "u")
        self.assertEqual(got["version"], 2)
        self.assertEqual(got["created"], r["created"])
        self.assertEqual(out, got)

    def test_put_unknown_raises(self):
        with self.assertRaises(UnknownRecord):
            self.s.put({"id": "alert-0001", "kind": "alert"})

    def test_put_bad_id(self):
        with self.assertRaises(BadId):
            self.s.put({"id": "../x"})

    def test_crash_before_replace_keeps_old_file(self):
        r = self.s.create("alert", {"title": "old"})
        with mock.patch("gate.store.os.replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                self.s.put(dict(r, title="new"))
        self.assertEqual(self.s.get("alert-0001")["title"], "old")
        leftovers = [p.name for p in (self.root / "records").iterdir()]
        self.assertEqual(leftovers, ["alert-0001.json"])

    def test_get_missing_is_none(self):
        self.assertIsNone(self.s.get("alert-0001"))

    def test_corrupt_record_raises_state_error(self):
        (self.root / "records").mkdir(exist_ok=True)
        (self.root / "records" / "alert-0001.json").write_text("{bad")
        with self.assertRaises(StateError):
            self.s.get("alert-0001")
        with self.assertRaises(StateError):
            self.s.list("alert")

    def test_list(self):
        self.s.create("note", {"text": "a"})
        self.s.create("note", {"text": "b"})
        self.s.create("alert", {})
        self.assertEqual([r["id"] for r in self.s.list("note")], ["note-0001", "note-0002"])
        self.assertEqual(self.s.list("incident"), [])

    def test_bad_ids(self):
        for bad in ("../../config/gate", "verdict-1", "verdict-0001/../x", "Verdict-0001",
                    "verdict-0001\n", "verdict-٠٠٠١", "", None, 5):
            with self.assertRaises(BadId, msg=repr(bad)):
                self.s.get(bad)
            with self.assertRaises(BadId, msg=repr(bad)):
                self.s.outbox_get(bad)

    def test_check_id(self):
        self.assertTrue(store.check_id("alert-0001", "alert"))
        self.assertFalse(store.check_id("alert-0001", "verdict"))
        self.assertTrue(store.check_id("alert-0001", ("verdict", "alert")))
        self.assertFalse(store.check_id("alert-0001\n", "alert"))
        self.assertFalse(store.check_id("alert-0001", ()))
        self.assertTrue(store.check_id("alert-0001", "alert"))

    def test_symlinked_records_dir_outside_root(self):
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        (outside / "alert-0001.json").write_text('{"id": "alert-0001"}')
        (self.root / "records").symlink_to(outside)
        with self.assertRaises(BadId):
            self.s.get("alert-0001")
        with self.assertRaises(BadId):
            self.s.create("alert", {})
        with self.assertRaises(BadId):
            self.s.list("alert")

    def test_symlinked_file_outside_root(self):
        outside = Path(self._tmp.name) / "secret.json"
        outside.write_text('{"id": "alert-0001"}')
        (self.root / "records").mkdir()
        (self.root / "records" / "alert-0001.json").symlink_to(outside)
        with self.assertRaises(BadId):
            self.s.get("alert-0001")

    def test_outbox(self):
        d = self.s.outbox_create({"body": "x"})
        self.assertEqual(d["id"], "draft-0001")
        self.assertEqual(d["kind"], "draft")
        self.assertTrue((self.root / "outbox" / "draft-0001.json").exists())
        self.assertFalse((self.root / "records" / "draft-0001.json").exists())
        self.assertEqual(self.s.outbox_get("draft-0001"), d)
        self.s.outbox_put(dict(d, body="y", version=2))
        self.assertEqual(self.s.outbox_get("draft-0001")["body"], "y")
        self.s.outbox_create({})
        self.assertEqual([x["id"] for x in self.s.outbox_list()], ["draft-0001", "draft-0002"])
        self.assertEqual(self.s.new_id("draft"), "draft-0003")
        with self.assertRaises(UnknownRecord):
            self.s.outbox_put({"id": "draft-0009"})
        with self.assertRaises(BadId):
            self.s.outbox_get("note-0001")
        self.assertIsNone(self.s.outbox_get("draft-0009"))

    def test_create_retries_on_clash(self):
        real = os.link
        calls = []

        def racing(src, dst, *a, **k):
            if not calls:
                calls.append(1)
                Path(dst).write_text('{"id": "note-0001"}')  # another writer got there first
            return real(src, dst, *a, **k)

        with mock.patch("gate.store.os.link", side_effect=racing):
            r = self.s.create("note", {})
        self.assertEqual(r["id"], "note-0002")
        self.assertEqual(json.loads((self.root / "records" / "note-0001.json").read_text())["id"], "note-0001")
        self.assertEqual(sorted(p.name for p in (self.root / "records").iterdir()),
                         ["note-0001.json", "note-0002.json"])

    def test_concurrent_creates_distinct(self):
        stores = [Store(self.root), Store(self.root)]
        ids, lock = [], threading.Lock()

        def work(st):
            for _ in range(25):
                r = st.create("note", {})
                with lock:
                    ids.append(r["id"])

        ts = [threading.Thread(target=work, args=(st,)) for st in stores]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(ids), 50)
        self.assertEqual(len(set(ids)), 50)
        for i in ids:
            self.assertEqual(self.s.get(i)["id"], i)

    def test_log(self):
        self.s.log({"event": "tool", "tool": "a", "ok": True})
        self.s.log({"event": "tool", "tool": "b", "ok": False})
        ev = self.s.read_log()
        self.assertEqual([e["tool"] for e in ev], ["a", "b"])
        self.assertTrue(all(e["ts"].endswith("Z") for e in ev))

    def test_read_log_skips_bad_lines(self):
        self.s.log({"event": "tool", "tool": "a"})
        with open(self.root / "log.jsonl", "a") as f:
            f.write("\n{broken\n[1]\n")
        self.s.log({"event": "tool", "tool": "b"})
        self.assertEqual([e["tool"] for e in self.s.read_log()], ["a", "b"])

    def test_read_log_missing(self):
        self.assertEqual(self.s.read_log(), [])

    def test_read_log_numbered_counts_every_line(self):
        self.s.log({"event": "tool", "tool": "a"})
        with open(self.root / "log.jsonl", "a") as f:
            f.write("{broken\n[1]\n")
        self.s.log({"event": "tool", "tool": "b"})
        got = self.s.read_log_numbered()
        self.assertEqual([(n, e["tool"]) for n, e in got], [(1, "a"), (4, "b")])
        self.assertEqual(Store(self.root / "none").read_log_numbered(), [])

    def test_read_log_numbered_refuses_symlink(self):
        target = self.root / "elsewhere"
        target.write_text("{}\n")
        os.symlink(target, self.root / "log.jsonl")
        with self.assertRaises(BadId):
            self.s.read_log_numbered()


if __name__ == "__main__":
    unittest.main()
