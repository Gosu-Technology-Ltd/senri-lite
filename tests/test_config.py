import json
import tempfile
import unittest
from pathlib import Path

from gate import config

REPO = Path(__file__).resolve().parent.parent


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "config").mkdir()

    def gate(self, text):
        (self.root / "config" / "gate.json").write_text(text)

    def dests(self, obj):
        (self.root / "config" / "destinations.json").write_text(json.dumps(obj))

    def test_value_read(self):
        self.gate('{"verify_benign_at": "medium"}')
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "medium")

    def test_fail_closed(self):
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "info")
        self.gate('{"verify_benign_at": "severe"}')
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "info")
        self.gate("not json")
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "info")
        self.gate('["x"]')
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "info")
        self.gate('{"verify_benign_at": 3}')
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "info")

    def test_escalation_only_destinations(self):
        key = "escalation_only_destinations"
        self.gate('{"verify_benign_at": "high"}')
        self.assertEqual(config.load_gate_config(self.root)[key], [])
        self.gate('{"escalation_only_destinations": []}')
        self.assertEqual(config.load_gate_config(self.root)[key], [])
        self.gate('{"escalation_only_destinations": ["public", "internal-team"]}')
        self.assertEqual(config.load_gate_config(self.root)[key], ["public", "internal-team"])
        for bad in ('"public"', '3', 'null', '{"a": 1}', '[1]', '["bad name"]', '[["x"]]', '[""]'):
            self.gate('{"escalation_only_destinations": %s}' % bad)
            self.assertIsNone(config.load_gate_config(self.root)[key], bad)
        for text in ("not json", '["x"]', "[" * 200000):
            self.gate(text)
            self.assertIsNone(config.load_gate_config(self.root)[key], text[:10])

    def test_deep_json_fails_closed(self):
        self.gate("[" * 200000)
        self.assertEqual(config.load_gate_config(self.root)["verify_benign_at"], "info")
        (self.root / "config" / "destinations.json").write_text("[" * 200000)
        self.assertEqual(config.load_destinations(self.root), {})

    def test_shipped(self):
        self.assertEqual(config.load_gate_config(REPO)["escalation_only_destinations"], [])
        self.assertEqual(config.load_gate_config(REPO)["verify_benign_at"], "high")
        self.assertEqual(
            config.load_destinations(REPO),
            {"operator-notes": "TLP:RED", "internal-team": "TLP:AMBER",
             "partner-share": "TLP:GREEN", "public": "TLP:CLEAR"},
        )

    def test_destinations_drop_bad(self):
        self.dests({"ok": "TLP:GREEN", "bad-tlp": "TLP:PURPLE", "num": 3,
                    "bad name!": "TLP:RED", "": "TLP:RED", "x" * 65: "TLP:RED"})
        self.assertEqual(config.load_destinations(self.root), {"ok": "TLP:GREEN"})

    def test_destinations_missing_or_invalid(self):
        self.assertEqual(config.load_destinations(self.root), {})
        (self.root / "config" / "destinations.json").write_text("{nope")
        self.assertEqual(config.load_destinations(self.root), {})
        self.dests(["a"])
        self.assertEqual(config.load_destinations(self.root), {})


if __name__ == "__main__":
    unittest.main()
