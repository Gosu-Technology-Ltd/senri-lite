import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "connectors" / "examples"
README = ROOT / "connectors" / "README.md"
NAMES = ("siem-search", "edr-read", "cloud-audit", "ticket-read")
HEADINGS = (
    "Adding an MCP server",
    "Checking that a connector is read-only",
    "Restricting a connector to one agent",
    "Allowing read tools by exact name",
    "Supply-chain check before adding a server",
    "Broad allow rules in other settings files",
    "Connector output is not fenced",
)


class ExampleTests(unittest.TestCase):
    def test_four_examples_exist(self):
        self.assertEqual(sorted(p.stem for p in EXAMPLES.glob("*.json")), sorted(NAMES))

    def test_each_example_is_a_fragment(self):
        for name in NAMES:
            with self.subTest(name=name):
                data = json.loads((EXAMPLES / (name + ".json")).read_text(encoding="utf-8"))
                self.assertEqual(data["_note"], "untested example")
                self.assertEqual(list(data["mcpServers"]), [name])
                server = data["mcpServers"][name]
                self.assertTrue(server["command"].startswith("/path/to/"))
                self.assertIsInstance(server["args"], list)

    def test_examples_have_no_install_lines(self):
        for name in NAMES:
            text = (EXAMPLES / (name + ".json")).read_text(encoding="utf-8")
            for bad in ("npx", "uvx", "pip", "@"):
                self.assertNotIn(bad, text)


class ReadmeTests(unittest.TestCase):
    def setUp(self):
        self.text = README.read_text(encoding="utf-8")

    def test_seven_topic_headings(self):
        found = re.findall(r"^## (.+)$", self.text, re.M)
        self.assertEqual(found, list(HEADINGS))

    def test_key_statements(self):
        for phrase in ("operator", "mcp__", "tools:", "~/.claude/settings.json", "managed settings",
                       "raw text", "prose", "permission", "bypassPermissions", "enableAllProjectMcpServers",
                       "settings.local.json", "tool descriptions", "<your-read-tool>"):
            self.assertIn(phrase, self.text)

    def test_no_wildcard_tool_token(self):
        self.assertEqual(re.findall(r"mcp__[^\s`\"]*\*", self.text), [])

    def test_edit_denied_claim_is_labelled_permission(self):
        paragraphs = [p for p in self.text.split("\n\n") if "Edit-denied" in p]
        self.assertEqual(len(paragraphs), 1)
        self.assertIn("**permission**", paragraphs[0])
        self.assertIn("manual", paragraphs[0])
        self.assertIn("bypassPermissions", paragraphs[0])


if __name__ == "__main__":
    unittest.main()
