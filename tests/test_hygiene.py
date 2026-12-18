"""Repo hygiene checks. Later tasks get these for free: every tracked or new file is scanned."""
import ipaddress
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {".superpowers"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
OK_IPS = {"127.0.0.1", "0.0.0.0"}


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def repo_files():
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT, check=True, capture_output=True,
    ).stdout.decode("utf-8")
    for rel in sorted(set(p for p in out.split("\0") if p)):
        if rel.split("/")[0] in SKIP_DIRS:
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        try:
            yield rel, data.decode("utf-8")
        except UnicodeDecodeError:
            continue


class Hygiene(unittest.TestCase):
    def test_ipv4_only_documentation_ranges(self):
        for rel, text in repo_files():
            for m in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.]*\d)", text):
                lit = m.group(1)
                if lit in OK_IPS:
                    continue
                try:
                    ip = ipaddress.ip_address(lit)
                except ValueError:
                    continue  # not an IPv4 literal (e.g. a version string with a field over 255)
                self.assertTrue(any(ip in n for n in DOC_NETS), "IPv4 %s in %s" % (lit, rel))

    def test_aws_key_ids_are_fake(self):
        for rel, text in repo_files():
            for m in re.finditer(r"AKIA[0-9A-Z]{4,}", text):
                self.assertTrue(m.group(0).startswith("AKIAEXAMPLE"), "key id in %s" % rel)

    def test_notice_names_copyright_holder(self):
        self.assertIn("Copyright 2026 Gosu Technology Ltd", read("NOTICE"))

    def test_data_dir_is_ignored(self):
        self.assertIn("/data/", read(".gitignore").splitlines())

    def test_local_settings_and_env_files_are_ignored(self):
        lines = read(".gitignore").splitlines()
        for entry in (".claude/settings.local.json", ".env", ".env.*"):
            self.assertIn(entry, lines)
        listed = subprocess.run(["git", "check-ignore", "--no-index", ".claude/settings.local.json", ".env",
                                 ".env.local"], cwd=ROOT, capture_output=True, text=True).stdout.split()
        self.assertEqual([".claude/settings.local.json", ".env", ".env.local"], listed)


if __name__ == "__main__":
    unittest.main()
