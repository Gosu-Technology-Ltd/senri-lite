"""Practice MCP server: read-only tools over the synthetic logs in practice/data.

It writes nothing: no gate records, no log lines, no data/ folder. It reads data/records only to
show which gate ID an imported practice alert received. Run: python3 -I practice/server.py (stdio)."""
import json
import os
import re
import sys
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:  # last, so the standard library wins over any file at the repo root
    sys.path.append(ROOT)

from gate.fence import fence  # noqa: E402
from gate.mcp import Tool, refusal, serve  # noqa: E402
from practice.score import _parse_time as _strict_parse_time  # noqa: E402

DATA = Path(ROOT) / "practice" / "data"
SOURCES = ("cloudaudit", "auth")
MAX_LIMIT = 200
_ALERT_FILE = re.compile(r"alert-[0-9]{4}\.json")


def load_alerts():
    """The practice alerts as written in practice/data/alerts.jsonl."""
    with open(DATA / "alerts.jsonl", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def imported_ids(root):
    """{source_id: gate id} for alert records under root/data/records. Read-only; a missing folder is empty."""
    folder = Path(root) / "data" / "records"
    found = {}
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return found
    for name in names:
        if not _ALERT_FILE.fullmatch(name):
            continue
        try:
            with open(folder / name, encoding="utf-8") as f:
                rec = json.load(f)
        except (OSError, ValueError, RecursionError):
            continue
        sid = rec.get("source_id") if isinstance(rec, dict) else None
        if isinstance(sid, str) and sid not in found:
            found[sid] = name[:-5]
    return found


def parse_time(text):
    """ISO-8601 to an aware UTC datetime with the scorer's strict parser (the same on 3.10 and 3.11+); None if not one."""
    return _strict_parse_time(text)


def make_tools(root):
    def list_alerts(args):
        known = imported_ids(root)
        alerts = []
        for a in load_alerts():
            alerts.append({"source_id": a["source_id"], "gate_id": known.get(a["source_id"]),
                           "title": fence(a["title"], "alert title"), "severity": a["severity"], "time": a["time"]})
        res = {"ok": True, "alerts": alerts}
        if any(a["gate_id"] is None for a in alerts):
            res["note"] = "gate_id is null until the operator runs practice start"
        return res

    def search_logs(args):
        source = args["source"]
        since = until = None
        if args.get("since"):
            since = parse_time(args["since"])
            if since is None:
                return refusal("BAD_ARGS", "argument since is not an ISO-8601 time")
        if args.get("until"):
            until = parse_time(args["until"])
            if until is None:
                return refusal("BAD_ARGS", "argument until is not an ISO-8601 time")
        limit = min(args.get("limit", 50), MAX_LIMIT)
        needle = args.get("query", "").lower()
        events = []
        truncated = False
        with open(DATA / (source + ".jsonl"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or (needle and needle not in line.lower()):
                    continue
                if since is not None or until is not None:
                    try:
                        when = parse_time(json.loads(line).get("time"))
                    except (ValueError, AttributeError):
                        continue
                    if when is None or (since is not None and when < since) or (until is not None and when > until):
                        continue
                if len(events) >= limit:
                    truncated = True
                    break
                events.append(fence(line, source + " event"))
        return {"ok": True, "events": events, "truncated": truncated}

    return [
        Tool("practice_list_alerts",
             "List the four practice alerts. gate_id is the gate alert ID once the operator has run practice start.",
             {"type": "object", "properties": {}, "additionalProperties": False}, list_alerts),
        Tool("practice_search_logs",
             "Search a synthetic log (cloudaudit or auth). query is a case-insensitive substring; since and until are "
             "times on the event time, ISO-8601 with a Z or an offset, for example 2026-03-10T14:00:00Z; "
             "limit is at most 200.",
             {"type": "object", "properties": {
                 "source": {"type": "string", "enum": list(SOURCES)},
                 "query": {"type": "string", "maxLength": 200},
                 "since": {"type": "string", "maxLength": 40},
                 "until": {"type": "string", "maxLength": 40},
                 "limit": {"type": "integer", "minimum": 1}},
              "required": ["source"], "additionalProperties": False}, search_logs),
    ]


def main():
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(errors="replace")
    serve(make_tools(ROOT), sys.stdin, sys.stdout, "senri-practice")


if __name__ == "__main__":
    main()
