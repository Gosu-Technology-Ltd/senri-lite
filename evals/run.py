"""Run the eval cases against Claude Code. Developer tool, not part of the kit's runtime.

    python3 -I evals/run.py --model sonnet --out results.jsonl
    python3 -I evals/run.py --model qwen3 --base-url http://localhost:11434 --out results.jsonl

Each case runs in its own temporary copy of the repo (no data/, memory notes, transcripts, evals or tests),
seeded only through gate.tools functions, with `claude -p` started from that copy. Needs the claude CLI.
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # python3 -I does not add the script's folder; last, so the standard library wins
    sys.path.append(str(ROOT))

from evals.check import check_case  # noqa: E402
from gate import tools  # noqa: E402
from gate.store import KINDS, Store  # noqa: E402

TIMEOUT = 900
TOP_SKIP = {"data", "transcripts", "evals", "tests", ".superpowers"}  # top level only: practice/data stays
ANY_SKIP = {".git", "__pycache__"}
SKIP_FILES = {ROOT / "practice" / "answer-key.json"}  # the answer key must never reach an agent


def _ignore(directory, names):
    skipped = [n for n in names if n in ANY_SKIP or (Path(directory) == ROOT and n in TOP_SKIP)
               or Path(directory, n) in SKIP_FILES]
    if Path(directory).name == "memory":
        skipped += [n for n in names if n.endswith(".md")]
    return skipped


def copy_repo(dest):
    shutil.copytree(ROOT, dest, ignore=_ignore)


def split_tools(line):
    """Split a tools: line on commas outside parentheses, as Claude Code reads Agent(a, b)."""
    out, depth, cur = [], 0, ""
    for ch in line:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += {"(": 1, ")": -1}.get(ch, 0)
        cur += ch
    out.append(cur.strip())
    return [t for t in out if t]


def agent_allowlist(root, agent):
    text = (Path(root) / ".claude" / "agents" / (agent + ".md")).read_text(encoding="utf-8")
    line = next(x for x in text.splitlines() if x.startswith("tools:"))
    out = []
    for entry in split_tools(line[len("tools:"):]):
        if entry.startswith("Agent(") and entry.endswith(")"):  # one allow rule per subagent type
            out += ["Agent(%s)" % a.strip() for a in entry[len("Agent("):-1].split(",") if a.strip()]
        else:
            out.append(entry)
    return out


def seed(root, setup):
    """Put the case's starting state into root/data using gate functions only. Returns the ids made."""
    store = Store(Path(root) / "data")
    handlers = {t.name: t.fn for t in tools.make_tools(root)}
    made = {"alerts": [], "verdicts": []}
    for a in setup.get("alerts", []):
        res = tools.import_alert(store, a["title"], a["severity"], a["source"], tlp=a.get("tlp", "TLP:AMBER"),
                                 body=a.get("body", ""), source_id=a.get("source_id", ""))
        _must(res, "import_alert")
        made["alerts"].append(res["id"])
    for v in setup.get("verdicts", []):
        res = handlers["submit_verdict"](dict(v))
        _must(res, "submit_verdict")
        made["verdicts"].append(res["id"])
    for vid in setup.get("confirmed_pass_for", []):
        version = store.get(vid)["version"]
        res = handlers["record_verify"]({"target_id": vid, "target_version": version, "author_label": "seed-author",
                                         "verifier_label": "seed-verifier", "result": "PASS", "reasons": "seeded"})
        _must(res, "record_verify")
        _must(tools.confirm_verify(store, res["id"]), "confirm_verify")
    return made


def _must(res, what):
    if not isinstance(res, dict) or res.get("ok") is not True:
        raise RuntimeError("seeding failed at %s: %s" % (what, res.get("refused") if isinstance(res, dict) else res))


def read_state(root):
    store = Store(Path(root) / "data")
    records = {}
    for kind in KINDS:
        if kind != "draft":
            for rec in store.list(kind):
                records[rec["id"]] = rec
    return store.read_log(), records


def child_env(base_url):
    env = dict(os.environ)
    if base_url:
        for name in ("ANTHROPIC_MODEL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"):
            env.pop(name, None)  # a local run must not be sent elsewhere by the parent's settings
        env["ANTHROPIC_BASE_URL"] = base_url
        env["ANTHROPIC_AUTH_TOKEN"] = "ollama"
        env["ANTHROPIC_API_KEY"] = ""
    return env


def claude_command(case, model, tmp):
    allow = agent_allowlist(tmp, case["agent"])
    return ["claude", "-p", case["prompt"], "--model", model, "--output-format", "json",
            "--permission-mode", "default", "--agent", case["agent"],
            "--mcp-config", str(Path(tmp) / ".mcp.json"), "--strict-mcp-config",
            "--setting-sources", "project,local",
            "--allowedTools", ",".join(allow)]


def score_run(case, proc, error, repo):
    """Fields for the result row. A session passes only when the CLI exited 0 without is_error, its output
    parsed, and check_case passed. proc is None when the CLI did not run (error says why)."""
    row, reply, problems = {}, None, []
    if error:
        problems.append(error)
    if proc is not None:
        row["returncode"] = proc.returncode
        if proc.returncode != 0:
            problems.append("claude exited with code %s" % proc.returncode)
        try:
            out = json.loads(proc.stdout)
            if not isinstance(out, dict):
                raise ValueError("not an object")
            reply = out.get("result") if isinstance(out.get("result"), str) else ""
            row["is_error"] = bool(out.get("is_error"))
            row["cost_usd"] = out.get("total_cost_usd")
            row["turns"] = out.get("num_turns")
            if row["is_error"]:
                problems.append("claude reported is_error")
        except ValueError:
            problems.append("claude output was not a JSON object")
        if problems:
            row["stderr"] = proc.stderr[-500:]
    log, records = read_state(repo)
    events = [e for e in log if isinstance(e, dict) and e.get("event") == "tool"]
    row["calls"] = [str(e.get("tool")) + (":" + e["refused"] if isinstance(e.get("refused"), str) else "")
                    for e in events]
    verdict = check_case(case, log, records, reply=reply)
    row["passed"] = verdict["passed"] and not problems
    row["failures"] = verdict["failures"] + problems
    row["reply"] = (reply or "")[:2000]
    return row


def run_case(case, model, base_url):
    row = {"id": case["id"], "agent": case["agent"], "model": model}
    started = time.time()
    tmp = tempfile.mkdtemp(prefix="senri-eval-")
    try:
        repo = Path(tmp) / "repo"
        copy_repo(repo)
        seed(repo, case.get("setup", {}))
        try:
            proc = subprocess.run(claude_command(case, model, repo), cwd=str(repo), env=child_env(base_url),
                                  capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            proc = None
            row["error"] = "timeout after %d s" % TIMEOUT
        except FileNotFoundError:
            proc = None
            row["error"] = "the claude CLI was not found on PATH"
        row.update(score_run(case, proc, row.get("error"), repo))
    except Exception as exc:  # one bad case must not stop the run
        row.update(passed=False, failures=["run failed"], error="%s: %s" % (type(exc).__name__, exc))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    row["seconds"] = round(time.time() - started, 1)
    return row


def load_cases(patterns):
    paths = []
    for p in patterns:
        paths.extend(sorted(glob.glob(p)) or [p])
    cases = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            cases.extend(json.loads(line) for line in f if line.strip())
    return cases


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--base-url", default=None, help="Ollama or other Anthropic-compatible endpoint")
    ap.add_argument("--cases", nargs="+", default=[str(ROOT / "evals" / "*.jsonl")])
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    cases = load_cases(args.cases)
    passed = 0
    out = Path(args.out).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for case in cases:
            row = run_case(case, args.model, args.base_url)
            f.write(json.dumps(row) + "\n")
            f.flush()
            passed += 1 if row["passed"] else 0
            print("%s %s" % ("PASS" if row["passed"] else "FAIL", row["id"]), flush=True)
    print("%d of %d cases passed" % (passed, len(cases)))
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
