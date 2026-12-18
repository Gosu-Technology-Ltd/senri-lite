import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gate import passphrase, tools
from gate.store import Store

GOOD = "correct horse battery"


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


class PassphraseBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "repo"
        (self.root / "config").mkdir(parents=True)
        self.home = Path(self._tmp.name) / "home"
        self.home.mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        it = mock.patch.object(passphrase, "ITERATIONS", 1000)
        it.start()
        self.addCleanup(it.stop)
        self.store = Store(self.root / "data")

    def events(self):
        return self.store.read_log()


class PassphraseTest(PassphraseBase):
    def test_iterations_constant_is_600000(self):
        src = Path(passphrase.__file__).read_text()
        self.assertIn("ITERATIONS = 600000", src)
        self.assertEqual(64, len(passphrase.hash_secret("x", b"salt")))

    def test_check_uses_stored_iterations_not_constant(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        self.assertEqual(1000, json.loads(passphrase.hash_path().read_text())["iterations"])
        with mock.patch.object(passphrase, "ITERATIONS", 2000):
            self.assertIsNone(passphrase.check(self.store, fake(GOOD)))
            with self.assertRaises(passphrase.PassphraseError):
                passphrase.check(self.store, fake("wrong passphrase!"))

    def test_bad_stored_iterations_make_the_file_unusable(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        good = json.loads(passphrase.hash_path().read_text())
        for bad in (0, -5, True, "1000", 1.5, None, passphrase.MAX_ITERATIONS + 1, "missing"):
            data = dict(good)
            if bad == "missing":
                del data["iterations"]
            else:
                data["iterations"] = bad
            passphrase.hash_path().write_text(json.dumps(data))
            self.assertIsNone(passphrase._load_hash_file(), bad)
            with self.assertRaises(passphrase.PassphraseError):
                passphrase.check(self.store, fake(GOOD))

    def test_hash_path_follows_home_each_call(self):
        self.assertEqual(self.home / ".config" / "senri-lite" / "passphrase.json", passphrase.hash_path())
        with mock.patch.dict(os.environ, {"HOME": "/nonexistent-home"}):
            self.assertEqual(Path("/nonexistent-home/.config/senri-lite/passphrase.json"), passphrase.hash_path())

    def test_no_terminal_refuses_without_stdin_fallback(self):
        with mock.patch.object(passphrase, "TTY_PATH", str(self._tmp.name) + "/missing-tty"):
            with mock.patch("builtins.input", side_effect=AssertionError("stdin read")):
                with self.assertRaises(passphrase.NoTerminal):
                    passphrase.read_tty_secret("p: ")

    def test_init_then_check_ok(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        self.assertIsNone(passphrase.check(self.store, fake(GOOD)))
        op = json.loads((self.root / "data" / "operator.json").read_text())
        hf = json.loads(passphrase.hash_path().read_text())
        self.assertEqual(op["operator_id"], hf["operator_id"])

    def test_short_passphrase_refused(self):
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, fake("short", "short"))
        self.assertFalse(passphrase.hash_path().exists())

    def test_mismatched_entries_refused(self):
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, fake(GOOD, GOOD + "x"))
        self.assertFalse(passphrase.hash_path().exists())

    def test_init_refused_when_hash_exists_without_old(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        before = passphrase.hash_path().read_text()
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, fake("wrong wrong wrong", "new passphrase long", "new passphrase long"))
        self.assertEqual(before, passphrase.hash_path().read_text())
        # with the old passphrase it is allowed
        passphrase.init(self.store, fake(GOOD, "new passphrase long", "new passphrase long"))
        passphrase.check(self.store, fake("new passphrase long"))
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.check(self.store, fake(GOOD))

    def test_init_refused_when_hash_missing_but_state_present(self):
        self.store.create("note", {"text": "n", "tlp": "TLP:AMBER"})
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, fake(GOOD, GOOD))
        self.assertFalse(passphrase.hash_path().exists())

    def test_init_refused_when_only_operator_json_present(self):
        (self.root / "data").mkdir()
        (self.root / "data" / "operator.json").write_text('{"operator_id": "x"}')
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, fake(GOOD, GOOD))

    def test_init_refused_when_hash_file_appears_during_init(self):
        other = {"operator_id": "o" * 32, "salt": "00", "hash": "ff", "iterations": 1000}
        answers = [GOOD, GOOD]

        def read(prompt):
            if prompt.startswith("New passphrase"):
                hp = passphrase.hash_path()
                hp.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                hp.write_text(json.dumps(other))
            return answers.pop(0)
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, read)
        self.assertEqual(other, json.loads(passphrase.hash_path().read_text()))
        self.assertFalse((self.root / "data" / "operator.json").exists())
        ev = [e for e in self.events() if e.get("command") == "passphrase_init"][-1]
        self.assertFalse(ev["ok"])
        self.assertEqual("hash_file_appeared", ev["detail"])
        self.assertIn("refused", ev)
        self.assertEqual([], [p.name for p in passphrase.hash_path().parent.iterdir() if p.name.startswith(".tmp-")])

    def test_failed_link_leaves_no_hash_file_and_no_temp(self):
        d = self.home / "cfg"
        d.mkdir(mode=0o700, parents=True)
        target = d / "h.json"
        with mock.patch.object(passphrase.os, "link", side_effect=OSError("boom")) as link:
            with self.assertRaises(OSError):
                passphrase._create_private(target, "x")
        link.assert_called_once()
        self.assertFalse(target.exists())
        self.assertEqual([], list(d.iterdir()))

    def test_init_allowed_with_log_only(self):
        self.store.log({"event": "tool", "tool": "status", "ok": False, "refused": "BAD_ARGS", "ids": []})
        (self.root / "data" / ".DS_Store").write_text("x")
        passphrase.init(self.store, fake(GOOD, GOOD))
        init_ev = [e for e in self.events() if e.get("command") == "passphrase_init"][-1]
        self.assertTrue(init_ev["ok"])
        self.assertTrue(init_ev.get("log_only"))

    def test_fresh_init_is_not_log_only(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        init_ev = [e for e in self.events() if e.get("command") == "passphrase_init"][-1]
        self.assertTrue(init_ev["ok"])
        self.assertNotIn("log_only", init_ev)

    def test_other_home_cannot_confirm(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        other = Path(self._tmp.name) / "other"
        other.mkdir()
        with mock.patch.dict(os.environ, {"HOME": str(other)}):
            with self.assertRaises(passphrase.PassphraseError):
                passphrase.init(self.store, fake(GOOD, GOOD))
            with self.assertRaises(passphrase.PassphraseError):
                passphrase.check(self.store, fake(GOOD))
            # a forged hash file with another operator_id is refused too
            passphrase.hash_path().parent.mkdir(parents=True)
            salt = b"0123456789abcdef"
            passphrase.hash_path().write_text(json.dumps({
                "operator_id": "forged", "salt": salt.hex(), "hash": passphrase.hash_secret(GOOD, salt),
                "iterations": passphrase.ITERATIONS}))
            with self.assertRaises(passphrase.PassphraseError):
                passphrase.check(self.store, fake(GOOD))
        last = [e for e in self.events() if e.get("command") == "passphrase_check"][-1]
        self.assertEqual("operator_id_mismatch", last["detail"])

    def test_check_refused_when_hash_missing(self):
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.check(self.store, fake(GOOD))
        self.assertEqual("no_hash_file", self.events()[-1]["detail"])

    def test_wrong_passphrase_logged(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.check(self.store, fake("not the passphrase"))
        ev = self.events()[-1]
        self.assertEqual(("operator", "passphrase_check", False), (ev["event"], ev["command"], ev["ok"]))
        self.assertEqual("wrong_passphrase", ev["detail"])
        self.assertNotIn("not the passphrase", json.dumps(self.events()))

    def test_no_terminal_logged_and_flagged(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        with self.assertRaises(passphrase.PassphraseError) as cm:
            passphrase.check(self.store, fake(passphrase.NoTerminal))
        self.assertEqual("no_terminal", cm.exception.detail)
        self.assertEqual("no_terminal", self.events()[-1]["detail"])

    def test_successful_check_and_init_logged(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        passphrase.check(self.store, fake(GOOD))
        cmds = [(e["command"], e["ok"]) for e in self.events() if e.get("event") == "operator"]
        self.assertEqual([("passphrase_init", True), ("passphrase_check", True)], cmds)

    def test_hash_file_mode_0600(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(passphrase.hash_path()).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.stat(passphrase.hash_path().parent).st_mode))

    def test_hash_file_holds_no_plaintext(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        self.assertNotIn(GOOD, passphrase.hash_path().read_text())
        self.assertNotIn(GOOD, json.dumps(self.events()))

    def test_init_refused_without_terminal(self):
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(self.store, fake(passphrase.NoTerminal))
        self.assertEqual("no_terminal", self.events()[-1]["detail"])


    def checkout(self, name):
        root = Path(self._tmp.name) / name
        (root / "config").mkdir(parents=True)
        return Store(root / "data")

    def test_reinit_in_other_checkout_with_state_is_refused(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        y = self.checkout("repoY")
        y.create("note", {"text": "n", "tlp": "TLP:AMBER"})
        (y.root / "operator.json").write_text('{"operator_id": "someone-else"}')
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(y, fake(GOOD, "another long phrase", "another long phrase"))
        self.assertEqual({"operator_id": "someone-else"}, json.loads((y.root / "operator.json").read_text()))
        self.assertIsNone(passphrase.check(self.store, fake(GOOD)))
        last = [e for e in y.read_log() if e.get("command") == "passphrase_init"][-1]
        self.assertEqual("operator_id_mismatch", last["detail"])

    def test_reinit_in_other_checkout_with_state_but_no_operator_json_refused(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        y = self.checkout("repoY")
        y.create("note", {"text": "n", "tlp": "TLP:AMBER"})
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.init(y, fake(GOOD, GOOD, GOOD))
        self.assertFalse((y.root / "operator.json").exists())
        self.assertIsNone(passphrase.check(self.store, fake(GOOD)))

    def test_fresh_checkout_with_existing_hash_gets_same_operator_id(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        oid = json.loads(passphrase.hash_path().read_text())["operator_id"]
        y = self.checkout("repoY")
        passphrase.init(y, fake(GOOD, GOOD, GOOD))
        self.assertEqual(oid, json.loads((y.root / "operator.json").read_text())["operator_id"])
        self.assertEqual(oid, json.loads(passphrase.hash_path().read_text())["operator_id"])
        self.assertIsNone(passphrase.check(y, fake(GOOD)))
        self.assertIsNone(passphrase.check(self.store, fake(GOOD)))

    def test_rotation_in_same_checkout_keeps_operator_id(self):
        passphrase.init(self.store, fake(GOOD, GOOD))
        self.store.create("note", {"text": "n", "tlp": "TLP:AMBER"})
        oid = json.loads(passphrase.hash_path().read_text())["operator_id"]
        new = "a brand new phrase"
        passphrase.init(self.store, fake(GOOD, new, new))
        self.assertEqual(oid, json.loads(passphrase.hash_path().read_text())["operator_id"])
        self.assertEqual(oid, json.loads((self.root / "data" / "operator.json").read_text())["operator_id"])
        self.assertIsNone(passphrase.check(self.store, fake(new)))
        with self.assertRaises(passphrase.PassphraseError):
            passphrase.check(self.store, fake(GOOD))

    def test_regular_file_tty_is_not_a_terminal(self):
        f = Path(self._tmp.name) / "plain"
        f.write_text("")
        with mock.patch.object(passphrase, "TTY_PATH", str(f)):
            self.assertFalse(passphrase.tty_available())
            with self.assertRaises(passphrase.NoTerminal):
                passphrase.read_tty_secret("p: ")


if __name__ == "__main__":
    unittest.main()
