"""Operator CLI. Every command except init and status asks for the passphrase on /dev/tty first.

Exit codes: 0 ok, 2 refused, 1 error. Text that came from records (agent-written) is printed only
inside a labelled block, in full, with every line wrapped at up to 100 columns (fewer on a narrow terminal) and every piece prefixed, and
invisible characters replaced with ?, so it cannot be read as CLI output."""
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata
from pathlib import Path

from . import passphrase, tools
from practice import score as practice_score
from practice import server as practice_server
from .levels import SEVERITIES
from .mcp import refusal
from .store import BadId, StateError, Store, UnknownRecord, check_id

USAGE = """usage: senri-lite <command>
  init
  status
  alert add --title T --severity S --source SRC [--tlp TLP] [--body B]
  verify confirm <verify-id>
  approve <draft-id>
  tlp approve <draft-id>
  config set verify_benign_at <severity>
  memory lower-tlp <note-id> <tlp>
  practice start | practice score [--transcripts DIR]
"""
RECENT = 20
WRAP = 100  # most terminal columns of record text on one shown line, after the "| " prefix
WRAP_FLOOR = 20
_SAFE = re.compile(r"[^A-Za-z0-9._:+@/=,-]")


_HIDDEN_CATEGORIES = frozenset(("Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp"))
_INVISIBLE_FILLERS = frozenset([0x115F, 0x1160, 0x3164, 0xFFA0, 0x00AD, 0x034F, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D,
                                0x180F, 0x2800] + list(range(0xFE00, 0xFE10)) + list(range(0xE0100, 0xE01F0)))


def _strip_controls(text):
    """Replace with ? every character that is a control, format (tags, joiners, bidi), private-use,
    unassigned, surrogate or line/paragraph separator, every space other than U+0020, and the
    invisible fillers, variation selectors, joiners and blank braille. A combining mark (Mn) with no
    visible base before it (start, space, tab, newline) is replaced too. Newline and tab stay."""
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if ch in "\n\t":
            out.append(ch)
        elif cat in _HIDDEN_CATEGORIES or (cat == "Zs" and ch != " ") or ord(ch) in _INVISIBLE_FILLERS \
                or (cat == "Mn" and (not out or out[-1] in " \t\n")):
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def _safe(value, limit=64):
    """One short token for a value from the log or argv: no spaces, no controls."""
    return _SAFE.sub("?", str(value))[:limit]


def _wrap_width(out):
    """min(100, terminal columns - 2), at least 20. shutil reads COLUMNS, then the terminal on stdout; when
    out is itself a terminal, its real width also caps it, so a stale exported COLUMNS cannot widen the wrap."""
    columns = shutil.get_terminal_size((WRAP + 2, 24)).columns
    try:
        if out.isatty():
            columns = min(columns, os.get_terminal_size(out.fileno()).columns)
    except (AttributeError, OSError, ValueError):
        pass
    return max(WRAP_FLOOR, min(WRAP, columns - 2))


def _wrap(line, width=WRAP):
    """Hard-wrap one line at width terminal columns. A wide, fullwidth or ambiguous (East Asian W, F or A)
    character counts as 2: ambiguous characters take 2 columns in a CJK-locale terminal."""
    pieces, cur, used = [], "", 0
    for ch in line:
        w = 2 if unicodedata.east_asian_width(ch) in ("W", "F", "A") else 1
        if cur and used + w > width:
            pieces.append(cur)
            cur, used = "", 0
        cur += ch
        used += w
    pieces.append(cur)
    return pieces


def _block(out, label, text):
    """Show record text in full: every character, each line wrapped so every shown piece starts with "| ".
    No cut: the operator approves only what is shown. label comes from the CLI, never from a record."""
    text = _strip_controls(text if isinstance(text, str) else json.dumps(text, sort_keys=True))
    out.write("--- BEGIN AGENT TEXT: %s (from a record, not CLI output) ---\n" % label)
    width = _wrap_width(out)
    for line in text.split("\n"):
        for piece in _wrap(line.expandtabs(8), width):
            out.write("| " + piece + "\n")
    out.write("--- END AGENT TEXT: %s (all %d characters shown) ---\n" % (label, len(text)))


def _line(out, text):
    out.write(text + "\n")


# ---- status ----------------------------------------------------------------

def _event_line(n, ev):
    parts = ["L%d" % n, _safe(ev.get("event", "?")), _safe(ev.get("command", ev.get("tool", "?"))),
             "ok=%s" % _safe(ev.get("ok"))]
    if "refused" in ev:
        parts.append("refused=" + _safe(ev["refused"]))
    if "detail" in ev:
        parts.append("detail=" + _safe(ev["detail"]))
    ids = ev.get("ids")
    if isinstance(ids, list) and ids:
        parts.append("ids=" + ",".join(_safe(i, 20) for i in ids[:5]))
    for key in ("destination", "computed_tlp", "stdin_isatty", "stdout_isatty"):
        if key in ev:
            parts.append("%s=%s" % (key, _safe(ev[key])))
    return " ".join(parts)


def _is_refusal(ev):
    # a mistyped command (command == "usage") stays in the log but is not a refusal to review
    return ev.get("ok") is False and "refused" in ev and ev.get("command") != "usage"


def _is_operator(ev):
    return ev.get("event") == "operator"


def _write_marker(store, value):
    p = store.root / "cli-state.json"
    store.root.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=store.root, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"last_status_check": value}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _move_marker(store, stdin_tty, stdout_tty):
    """Set the marker to the current log line count, then append status_marker_moved (so the event's
    line is always after the marker)."""
    state = {}

    def run():
        count, terminated = store.log_line_count()
        if not terminated:
            with store.open_log() as h:
                h.write("\n")
        _write_marker(store, count)
        state["marker"] = count
        return {"ok": True}, {"ids": [], "marker": count, "stdin_isatty": stdin_tty, "stdout_isatty": stdout_tty}

    result = tools._operator(store, "status_marker_moved", run)
    return result, state.get("marker")


def cmd_status(store, out):
    last = tools.marker(store)
    records = {}
    for kind in ("alert", "verdict", "verify", "note", "item", "incident"):
        records[kind] = len(store.list(kind))
    outbox = {}
    for d in store.outbox_list():
        st = d.get("status")
        key = _safe(st) if isinstance(st, str) else "unknown"
        outbox[key] = outbox.get(key, 0) + 1
    numbered = store.read_log_numbered()
    _line(out, "records: " + ", ".join("%s=%d" % kv for kv in records.items()))
    _line(out, "outbox: " + (", ".join("%s=%d" % kv for kv in sorted(outbox.items())) or "empty"))
    _line(out, "last status check: log line %d" % last)
    refusals = [(n, ev) for n, ev in numbered if _is_refusal(ev)]
    all_ops = [(n, ev) for n, ev in numbered if _is_operator(ev)]
    reads = sum(1 for _, ev in all_ops if ev.get("command") == "status_read")
    ops = [(n, ev) for n, ev in all_ops if ev.get("command") != "status_read"]
    _line(out, "-- gate log lines below are rendered by the CLI from structural fields only --")
    _line(out, "refusals since last check: %d" % sum(1 for n, _ in refusals if n > last))
    for n, ev in refusals:
        if n > last:
            _line(out, "  " + _event_line(n, ev))
    _line(out, "operator events since last check: %d" % sum(1 for n, _ in ops if n > last))
    for n, ev in ops:
        if n > last:
            _line(out, "  " + _event_line(n, ev))
    _line(out, "recent refusals (last %d, regardless of marker):" % RECENT)
    for n, ev in refusals[-RECENT:]:
        _line(out, "  " + _event_line(n, ev))
    _line(out, "recent operator events (last %d, regardless of marker):" % RECENT)
    for n, ev in ops[-RECENT:]:
        _line(out, "  " + _event_line(n, ev))
    counts = {}
    for _, ev in refusals:
        counts[_safe(ev.get("refused"))] = counts.get(_safe(ev.get("refused")), 0) + 1
    _line(out, "all-time refusals by code: " + (", ".join("%s=%d" % kv for kv in sorted(counts.items())) or "none"))
    moves = sum(1 for _, ev in ops if ev.get("command") == "status_marker_moved")
    _line(out, "all-time marker moves: %d" % moves)
    _line(out, "all-time status reads: %d (not listed above, so they cannot crowd out other events)" % reads)
    if passphrase.tty_available():
        stdin_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
        stdout_tty = bool(getattr(out, "isatty", lambda: False)())
        result, marker = _move_marker(store, stdin_tty, stdout_tty)
        if result.get("ok") is True:
            _line(out, "marker moved to log line %d" % marker)
            return 0
        _line(out, "marker move failed: " + _safe(result.get("reason", "?"), 200))
        return 1
    _line(out, "marker NOT moved: no terminal, so this run cannot count as the operator's check")
    stdin_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    stdout_tty = bool(getattr(out, "isatty", lambda: False)())
    tools._operator(store, "status_read", lambda: (
        {"ok": True}, {"ids": [], "stdin_isatty": stdin_tty, "stdout_isatty": stdout_tty}))
    return 0


# ---- commands --------------------------------------------------------------

def _finish(out, result, ok_text):
    if result.get("ok") is True:
        _line(out, ok_text)
        return 0
    code = result.get("refused", "STATE_ERROR")
    _line(out, "refused %s: %s" % (_safe(code), _strip_controls(result.get("reason", ""))[:200]))
    return 1 if code == "STATE_ERROR" else 2


def practice_start(store, root, out):
    """Import the four practice alerts once and print their gate IDs."""
    alerts = practice_server.load_alerts()
    known = practice_server.imported_ids(root)
    todo = [a for a in alerts if a["source_id"] not in known]
    if not todo:
        return tools._operator(store, "practice_start", lambda: (
            refusal("BAD_ARGS", "the practice alerts are already imported"), {"detail": "already_imported"}))
    made = []
    for a in todo:
        res = tools.import_alert(store, a["title"], a["severity"], "practice", body=a["body"],
                                 source_id=a["source_id"])
        if res.get("ok") is not True:
            return tools._operator(store, "practice_start", lambda: (
                res, {"ids": [m[1] for m in made], "detail": "partial"}))
        made.append((a["source_id"], res["id"]))
    for a in alerts:
        gid = known.get(a["source_id"]) or dict(made)[a["source_id"]]
        _line(out, "%s -> %s" % (_safe(a["source_id"]), _safe(gid)))
    extra = {"ids": [m[1] for m in made]}
    if len(made) < len(alerts):
        extra["detail"] = "resumed"
    return tools._operator(store, "practice_start", lambda: ({"ok": True, "id": made[0][1]}, extra))


def practice_score_run(store, root, out, transcripts):
    """Score the practice run and print the table. The operator event carries the total."""
    if transcripts is None and (root / "transcripts").is_dir():
        transcripts = root / "transcripts"

    def run():
        try:
            res = practice_score.score(root, transcripts)
        except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
            return refusal("STATE_ERROR", "the answer key or the data could not be read"), {}
        out.write(practice_score.format_report(res))
        return {"ok": True}, {"detail": "total=%d" % res["total"], "total": res["total"]}
    return tools._operator(store, "practice_score", run)


def _get_record(store, id_, kind):
    try:
        if not check_id(id_, kind):
            return None
        return store.outbox_get(id_) if id_.startswith("draft-") else store.get(id_)
    except (BadId, UnknownRecord, StateError):
        return None


def show_verify(store, out, verify_id):
    rec = _get_record(store, verify_id, "verify")
    if rec is None:
        return
    tid = rec.get("target_id")
    target = tools._get_target(store, tid) if isinstance(tid, str) else None
    _line(out, "verify record: %s" % _safe(verify_id))
    _line(out, "result recorded: %s" % _safe(rec.get("result")))
    _line(out, "target: %s at version %s (verify covers version %s)" % (
        _safe(tid), _safe(target.get("version") if target else "missing"), _safe(rec.get("target_version"))))
    if target is not None:
        for key in ("verdict", "severity", "alert_ref", "destination", "tlp"):
            if key in target:
                _line(out, "%s: %s" % (key, _safe(target[key])))
        for key in ("title", "summary", "evidence", "subject", "body"):
            if key in target:
                _block(out, "target " + key, target[key])
        if isinstance(target.get("report"), dict):
            _block(out, "target report", target["report"])
        if tid.startswith("incident-"):
            _show_incident_parts(store, out, target)
    _block(out, "verifier reasons", rec.get("reasons", ""))
    _line(out, "authors: %s / %s" % (_safe(rec.get("author_label")), _safe(rec.get("verifier_label"))))


def _show_incident_parts(store, out, inc):
    """An incident's notes, and each verdict it holds or a note cites: id, verdict and TLP."""
    notes = inc.get("notes") if isinstance(inc.get("notes"), list) else []
    _line(out, "incident notes: %d" % len(notes))
    cited = [v for v in inc.get("verdict_ids", []) if isinstance(v, str)] \
        if isinstance(inc.get("verdict_ids"), list) else []
    for i, note in enumerate(notes, 1):
        note = note if isinstance(note, dict) else {}
        _block(out, "incident note %d" % i, note.get("text", ""))
        cites = [c for c in note.get("cites", []) if isinstance(c, str)] if isinstance(note.get("cites"), list) else []
        _line(out, "note %d cites: %s" % (i, ", ".join(_safe(c, 20) for c in cites) or "none"))
        cited += [c for c in cites if c.startswith("verdict-")]
    seen = []
    for vid in cited:
        if vid in seen:
            continue
        seen.append(vid)
        v = _get_record(store, vid, "verdict")
        if v is None:
            _line(out, "cited verdict: %s missing" % _safe(vid, 20))
        else:
            _line(out, "cited verdict: %s verdict=%s tlp=%s" % (_safe(vid, 20), _safe(v.get("verdict")),
                                                               _safe(v.get("tlp"))))


def show_note(store, out, note_id, new_tlp):
    n = _get_record(store, note_id, "note")
    if n is None:
        return
    _line(out, "note: %s (status %s)" % (_safe(note_id), _safe(n.get("status"))))
    _line(out, "current TLP: %s" % _safe(n.get("tlp")))
    _line(out, "new TLP: %s" % _safe(new_tlp))
    _block(out, "note text", n.get("text", ""))


def show_draft(store, out, draft_id):
    d = _get_record(store, draft_id, "draft")
    if d is None:
        return
    computed = tools.computed_tlp(store, d)
    dests = tools.load_destinations(store.root.parent)
    limit = dests.get(d.get("destination"), "not configured")
    _line(out, "draft: %s (status %s)" % (_safe(draft_id), _safe(d.get("status"))))
    _line(out, "destination: %s (accepts up to %s)" % (_safe(d.get("destination")), _safe(limit)))
    if computed is None:
        _line(out, "computed TLP: cannot be computed, a cited record is missing (the gate refuses UNKNOWN_RECORD)")
        computed = "unknown"
    else:
        _line(out, "computed TLP: %s (declared %s)" % (_safe(computed), _safe(d.get("declared_tlp"))))
    _block(out, "subject", d.get("subject", ""))
    _block(out, "body", d.get("body", ""))
    _line(out, "draft %s -> %s at %s" % (_safe(draft_id), _safe(d.get("destination")), _safe(computed)))


def set_config(store, key, value):
    def run():
        if key != "verify_benign_at" or not isinstance(value, str) or value not in SEVERITIES:
            return refusal("BAD_ARGS", "config key or value is not allowed"), {}
        path = store.root.parent / "config" / "gate.json"
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError, RecursionError):
            data = None
        if data is None or not isinstance(data, dict):
            return refusal("STATE_ERROR", "config/gate.json is missing, unreadable or not a JSON object; "
                           "restore config/gate.json from the repo, nothing was changed"), {}
        data[key] = value
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".part")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, sort_keys=True)
                f.write("\n")
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return {"ok": True, "value": value}, {"severity": value}
    return tools._operator(store, "config_set", run)


def _opts(args, names, required):
    """Parse --name value pairs. Returns a dict or None."""
    got = {}
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("--") or a[2:] not in names or a[2:] in got or i + 1 >= len(args):
            return None
        got[a[2:]] = args[i + 1]
        i += 2
    return got if all(r in got for r in required) else None


def main(argv, read=passphrase.read_tty_secret, out=sys.stdout, root=None):
    root = Path(root) if root is not None else Path(__file__).resolve().parent.parent
    store = Store(root / "data")
    argv = list(argv)

    def usage():
        out.write(USAGE)
        tools._operator(store, "usage", lambda: (refusal("BAD_ARGS", "the command line was not understood"), {}))
        return 1

    if not argv:
        return usage()
    cmd = argv[0]
    rest = argv[1:]
    try:
        if cmd == "init" and not rest:
            try:
                passphrase.init(store, read)
            except passphrase.PassphraseError as e:
                _line(out, "refused: " + _strip_controls(str(e))[:300])
                return 2
            _line(out, "passphrase set (%s); operator id also in %s" % (
                _safe(passphrase.hash_path(), 200), _safe(store.root / "operator.json", 200)))
            return 0
        if cmd == "status" and not rest:
            return cmd_status(store, out)

        # parse and validate the shape before asking for the passphrase
        action = None
        if cmd == "alert" and rest[:1] == ["add"]:
            o = _opts(rest[1:], ("title", "severity", "source", "tlp", "body"), ("title", "severity", "source"))
            if o is not None:
                action = ("alert add", lambda: tools.import_alert(
                    store, o["title"], o["severity"], o["source"], tlp=o.get("tlp", "TLP:AMBER"),
                    body=o.get("body", "")), None)
        elif cmd == "verify" and len(rest) == 2 and rest[0] == "confirm":
            vid = rest[1]
            action = ("verify confirm " + _safe(vid), lambda: tools.confirm_verify(store, vid),
                      lambda: show_verify(store, out, vid))
        elif cmd == "approve" and len(rest) == 1:
            did = rest[0]
            action = ("approve " + _safe(did), lambda: tools.approve_draft(store, did),
                      lambda: show_draft(store, out, did))
        elif cmd == "tlp" and len(rest) == 2 and rest[0] == "approve":
            did = rest[1]
            action = ("tlp approve " + _safe(did), lambda: tools.approve_tlp(store, did),
                      lambda: show_draft(store, out, did))
        elif cmd == "config" and len(rest) == 3 and rest[0] == "set":
            action = ("config set", lambda: set_config(store, rest[1], rest[2]), None)
        elif cmd == "memory" and len(rest) == 3 and rest[0] == "lower-tlp":
            action = ("memory lower-tlp", lambda: tools.lower_note_tlp(store, rest[1], rest[2]),
                      lambda: show_note(store, out, rest[1], rest[2]))
        elif cmd == "practice" and rest == ["start"]:
            action = ("practice start", lambda: practice_start(store, root, out), None)
        elif cmd == "practice" and rest[:1] == ["score"] and (
                rest == ["score"] or (len(rest) == 3 and rest[1] == "--transcripts")):
            tdir = Path(rest[2]) if len(rest) == 3 else None
            action = ("practice score", lambda: practice_score_run(store, root, out, tdir), None)
        if action is None:
            return usage()
        label, run, show = action
        if show is not None:
            if not bool(getattr(out, "isatty", lambda: False)()):
                # the operator must see what the step acts on: no text into a pipe, and no step without it
                _line(out, "refused: this step needs a terminal for the record text; stdout is not a terminal")
                step = cmd if cmd == "approve" else cmd + "_" + rest[0]
                tools._operator(store, step, lambda: (
                    refusal("STATE_ERROR", "stdout is not a terminal, so the record text cannot be shown"),
                    {"detail": "stdout_not_a_terminal"}))
                return 2
            if passphrase.tty_available():
                show()  # the body is shown only where an operator can read it, never into a pipe
        try:
            passphrase.check(store, read)
        except passphrase.PassphraseError as e:
            _line(out, "refused: " + _strip_controls(str(e))[:300])
            return 2
        if run is None:
            _line(out, "%s is not yet implemented" % label)
            tools._operator(store, label.replace(" ", "_"), lambda: (
                refusal("STATE_ERROR", "not yet implemented"), {"detail": "not_implemented"}))
            return 1
        result = run()
        ok_text = "done: %s" % label
        if result.get("ok") is True and isinstance(result.get("id"), str):
            ok_text += " (%s)" % _safe(result["id"])
        return _finish(out, result, ok_text)
    except Exception:  # noqa: BLE001 - unexpected errors exit 1 with a short message, no traceback
        _line(out, "error: the store could not complete the step")
        tools._operator(store, "cli_error", lambda: (
            refusal("STATE_ERROR", "the store could not complete the step"), {"detail": "exception"}))
        return 1
