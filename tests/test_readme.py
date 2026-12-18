"""README structure: headings in order, links resolve, senri section names what it must."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HEADINGS = [
    "What senri-lite is",
    "Ten-minute start",
    "The agents",
    "The rules and their labels",
    "Running on a local model",
    "Adding connectors",
    "What senri adds",
    "Licence",
]


def readme():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def sections(text):
    parts = re.split(r"^## (.+)$", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


class ReadmeTest(unittest.TestCase):
    def test_headings_in_order(self):
        found = re.findall(r"^## (.+)$", readme(), flags=re.M)
        self.assertEqual(found, HEADINGS)

    def test_relative_links_resolve(self):
        links = re.findall(r"\]\(([^)]+)\)", readme())
        self.assertTrue(links)
        for link in links:
            if re.match(r"^[a-z]+:", link) or link.startswith("#"):
                continue
            target = link.split("#")[0]
            path = (ROOT / target).resolve()
            self.assertTrue(path.is_file() and ROOT.resolve() in path.parents, link)

    def test_required_links_present(self):
        text = readme()
        for rel in ("docs/rules.md", "docs/local-model.md", "connectors/README.md",
                    "practice/WALKTHROUGH.md", "CHANGELOG.md"):
            self.assertIn("(" + rel, text)

    def test_senri_section_names_what_is_missing(self):
        body = sections(readme())["What senri adds"].lower()
        self.assertIn("tamper-evident state", body)
        self.assertIn("confirm queue", body)

    def test_rules_section_leads_with_nothing_is_sent(self):
        body = sections(readme())["The rules and their labels"].strip().lower()
        self.assertTrue(body.startswith("nothing is sent by the kit"))

    def test_terminals_match_walkthrough(self):
        walk = (ROOT / "practice" / "WALKTHROUGH.md").read_text(encoding="utf-8")
        self.assertIn("Run every operator step in the second terminal", walk)
        body = sections(readme())["Ten-minute start"]
        self.assertIn("first terminal is for Claude Code and the second is for operator steps", body)
        self.assertIn("runs in the second terminal", body)
        self.assertNotIn("first terminal.", body.replace("In the first terminal, run", ""))

    def test_intro_not_stronger_than_labels(self):
        intro = sections(readme())["What senri-lite is"]
        self.assertNotIn("cannot send anything", intro)
        self.assertNotIn("second agent", intro)

    def test_contact_line(self):
        text = readme()
        self.assertNotIn("CONTACT_ADDRESS_TBD", text)
        self.assertIn("hello@gosutechnology.com", sections(text)["What senri adds"])

    def test_changelog_has_release(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("0.1.0", text)
        self.assertNotIn("Practice runs: pending", text)
        self.assertIn("Practice runs:", text)
        self.assertIn("100 of 100", text)
        self.assertIn("It was 70 when the run finished", text)
        self.assertIn("60 of 100", text)
        self.assertIn("not comparable", text)
        self.assertNotIn("lower bound", text)


if __name__ == "__main__":
    unittest.main()
