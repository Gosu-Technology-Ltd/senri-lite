"""A file at the repo root must not shadow a standard-library module in the servers, the CLI or the eval
runner. Each case copies the code to a temp folder, plants a module there that exits with a marker code,
and runs the entry point."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
COPY = ("gate", "practice", "bin", "config", "evals")
PLANT = "import sys\nsys.exit(%d)\n"
ENTRY = {
    "gate server": ["-I", "gate/server.py"],
    "practice server": ["-I", "practice/server.py"],
    "cli status": ["bin/senri-lite", "status"],  # no -I: the CLI must make itself isolated
    "eval runner": ["-I", "evals/run.py", "--help"],
}


class ImportPathTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.root = base / "repo"
        self.root.mkdir()
        for name in COPY:
            shutil.copytree(REPO / name, self.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        home = base / "home"
        home.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        self.env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")})
        self.extra = base / "extra"
        self.extra.mkdir()

    def run_entry(self, args, env=None):
        # a new session has no controlling terminal, so /dev/tty cannot open and nothing waits on it
        return subprocess.run([sys.executable] + args, cwd=self.root, env=env or self.env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
                              start_new_session=True)

    def assert_not_loaded(self, code, env=None):
        for name, args in ENTRY.items():
            p = self.run_entry(args, env)
            self.assertNotEqual(code, p.returncode, "%s loaded the planted module: %s" % (name, p.stderr))
            self.assertEqual(0, p.returncode, "%s: %s" % (name, p.stderr))
            if name == "cli status":
                self.assertIn("records:", p.stdout)

    def test_root_module_does_not_shadow_json(self):
        (self.root / "json.py").write_text(PLANT % 7)
        self.assert_not_loaded(7)

    def test_root_package_does_not_shadow_json(self):
        (self.root / "json").mkdir()
        (self.root / "json" / "__init__.py").write_text(PLANT % 9)
        self.assert_not_loaded(9)

    def test_root_module_does_not_shadow_a_cli_only_module(self):
        (self.root / "hmac.py").write_text(PLANT % 6)  # imported only by the CLI, through gate/passphrase.py
        p = self.run_entry(ENTRY["cli status"])
        self.assertNotEqual(6, p.returncode, p.stderr)
        self.assertEqual(0, p.returncode, p.stderr)

    def test_cli_ignores_pythonpath(self):
        (self.extra / "json.py").write_text(PLANT % 8)
        env = dict(self.env, PYTHONPATH=str(self.extra))
        p = self.run_entry(ENTRY["cli status"], env)
        self.assertNotEqual(8, p.returncode, p.stderr)
        self.assertEqual(0, p.returncode, p.stderr)
        self.assertIn("records:", p.stdout)


if __name__ == "__main__":
    unittest.main()
