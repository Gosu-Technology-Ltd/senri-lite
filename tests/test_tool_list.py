import ast
import unittest
from pathlib import Path

from gate import tools

ROOT = Path(__file__).resolve().parent.parent

REVIEWED = {"status", "get_record", "memory_search", "submit_verdict", "close_verdict", "record_verify",
            "draft_escalation", "draft_message", "memory_add", "items_add", "items_update",
            "incident_open", "incident_note", "incident_report"}
PRACTICE_REVIEWED = {"practice_list_alerts", "practice_search_logs"}  # equality test: tests/test_practice_server.py
ALLOWED_IMPORTS = {"json", "os", "sys", "re", "io", "hashlib", "hmac", "secrets", "termios", "datetime",
                   "pathlib", "tempfile", "argparse", "typing", "dataclasses", "fnmatch", "errno", "stat", "time",
                   "contextlib", "__future__", "gate", "practice",
                   "unicodedata",  # the CLI replaces invisible characters by Unicode category
                   "shutil"}  # the CLI wraps record text to the terminal width (shutil.get_terminal_size)
# a later task that needs another stdlib module adds it here in the same commit, with a one-line reason
BANNED_CALLS = {"__import__", "eval", "exec", "compile"}
BANNED_OS = ("system", "popen", "exec", "spawn", "posix_spawn", "fork")


def _files():
    out = []
    for sub in ("gate", "practice"):
        d = ROOT / sub
        if d.is_dir():
            out.extend(sorted(d.rglob("*.py")))
    launcher = ROOT / "bin" / "senri-lite"
    if launcher.is_file():
        out.append(launcher)
    return out


def _banned_os(name):
    return any(name == b or (b in ("exec", "spawn", "posix_spawn") and name.startswith(b)) for b in BANNED_OS)


def _is_self_reexec(node):
    """os.execv(sys.executable, [sys.executable, "-I", os.path.abspath(__file__)] + sys.argv[1:]) only."""
    want = ('os.execv(sys.executable, [sys.executable, "-I", os.path.abspath(__file__)] + sys.argv[1:])')
    return ast.dump(node) == ast.dump(ast.parse(want, mode="eval").body)


class ToolListTest(unittest.TestCase):
    def test_no_unreviewed_gate_tool(self):
        self.assertLessEqual(set(tools.REGISTRY_NAMES), REVIEWED)

    def test_gate_tools_equal_reviewed_list(self):
        self.assertEqual(set(tools.REGISTRY_NAMES), REVIEWED)

    def test_read_tools_registered(self):
        self.assertTrue({"status", "get_record"} <= set(tools.REGISTRY_NAMES))

    def test_verdict_tools_registered_operator_steps_are_not(self):
        names = set(tools.REGISTRY_NAMES)
        self.assertTrue({"submit_verdict", "record_verify", "close_verdict"} <= names)
        self.assertFalse({"import_alert", "confirm_verify"} & names)
        mutating = {t.name for t in tools.make_tools(ROOT) if t.mutating}
        self.assertEqual(mutating, {"submit_verdict", "record_verify", "close_verdict", "draft_message",
                                    "draft_escalation", "memory_add", "items_add", "items_update",
                                    "incident_open", "incident_note", "incident_report"})
        self.assertFalse({"approve_draft", "approve_tlp"} & names)

    def test_scan_finds_gate_files(self):
        names = {p.name for p in _files()}
        self.assertTrue({"mcp.py", "tools.py", "server.py", "store.py"} <= names)

    def test_imports_are_on_allowlist(self):
        for p in _files():
            tree = ast.parse(p.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        self.assertIn(a.name.split(".")[0], ALLOWED_IMPORTS, (p, a.name))
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        continue  # relative import inside the package
                    mod = (node.module or "").split(".")[0]
                    self.assertIn(mod, ALLOWED_IMPORTS, (p, node.module))
                    if mod == "os":
                        for a in node.names:
                            self.assertFalse(_banned_os(a.name), (p, a.name))
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, BANNED_CALLS, (p, node.lineno))

    def test_no_process_or_network_calls(self):
        reexec = 0
        for p in _files():
            tree = ast.parse(p.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"):
                    if p.name == "senri-lite" and _is_self_reexec(node):
                        reexec += 1  # the launcher replaces itself with the same file under python -I
                        continue
                    self.assertFalse(_banned_os(node.func.attr), (p, node.lineno))
        self.assertEqual(1, reexec)

    def test_scanner_catches_a_violation(self):
        tree = ast.parse("import subprocess\nos.system('x')\neval('1')")
        self.assertEqual(tree.body[0].names[0].name, "subprocess")
        self.assertNotIn("subprocess", ALLOWED_IMPORTS)
        self.assertTrue(_banned_os("system") and _banned_os("execvp") and _banned_os("posix_spawnp"))
        self.assertFalse(_banned_os("path"))
        other = ast.parse('os.execv(sys.executable, [sys.executable, "-c", "x"])', mode="eval").body
        self.assertFalse(_is_self_reexec(other))


if __name__ == "__main__":
    unittest.main()
