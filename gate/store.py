"""File store: records, outbox drafts and the JSON-lines log. Standard library only."""
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ID_RE = re.compile(r"(alert|verdict|verify|draft|note|item|incident)-[0-9]{4}")
KINDS = ("alert", "verdict", "verify", "draft", "note", "item", "incident")
MAX_N = 9999


class StateError(Exception):
    pass


class BadId(Exception):
    pass


class UnknownRecord(Exception):
    pass


def check_id(value, kind):
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        return False
    kinds = (kind,) if isinstance(kind, str) else tuple(kind)
    return value.rsplit("-", 1)[0] in kinds


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    """root is the data directory: records/, outbox/ and log.jsonl live under it."""

    def __init__(self, root):
        self.root = Path(root)

    # paths
    def _dir(self, name):
        d = self.root / name
        real_root = Path(os.path.realpath(self.root))
        real = Path(os.path.realpath(d))
        if real == real_root or real_root not in real.parents:
            raise BadId("path outside root")
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _path(self, id_, kind, folder):
        if not check_id(id_, kind):
            raise BadId("bad id")
        d = self._dir(folder)
        p = d / (id_ + ".json")
        real = Path(os.path.realpath(p))
        if real.parent != Path(os.path.realpath(d)):
            raise BadId("path outside root")
        return p

    @staticmethod
    def _folder(kind):
        return "outbox" if kind == "draft" else "records"

    @staticmethod
    def _kind_of(id_):
        return id_.rsplit("-", 1)[0]

    # ids
    def new_id(self, kind):
        if not isinstance(kind, str) or kind not in KINDS:
            raise BadId("bad kind")
        return "%s-%04d" % (kind, self._next_n(kind))

    def _next_n(self, kind, floor=0):
        d = self._dir(self._folder(kind))
        best = floor
        for name in os.listdir(d):
            stem = name[:-5] if name.endswith(".json") else None
            if stem and check_id(stem, kind):
                best = max(best, int(stem[-4:]))
        if best >= MAX_N:
            raise StateError("record limit reached for " + kind)
        return best + 1

    # io
    def _read(self, p):
        try:
            with open(p, encoding="utf-8") as f:
                rec = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError):
            raise StateError("record file is not valid JSON")
        if not isinstance(rec, dict):
            raise StateError("record file is not a JSON object")
        return rec

    def _tmp_write(self, d, rec):
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-", suffix=".part")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(rec, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            os.unlink(tmp)
            raise
        return tmp

    def _create(self, kind, record, floor=0):
        folder = self._folder(kind)
        d = self._dir(folder)
        for _ in range(MAX_N):
            n = self._next_n(kind, floor)
            id_ = "%04d" % n
            id_ = "%s-%s" % (kind, id_)
            now = _now()
            rec = dict(record)
            rec.update(id=id_, kind=kind, created=now, updated=now, version=1)
            tmp = self._tmp_write(d, rec)
            try:
                os.link(tmp, self._path(id_, kind, folder))
            except FileExistsError:
                continue
            finally:
                os.unlink(tmp)
            return rec
        raise StateError("could not allocate an id")

    def _put(self, record, kinds, folder):
        if not isinstance(record, dict):
            raise BadId("bad record")
        id_ = record.get("id")
        p = self._path(id_, kinds, folder)
        old = self._read(p)
        if old is None:
            raise UnknownRecord("no such record")
        rec = dict(record)
        rec["kind"] = self._kind_of(id_)
        rec["created"] = old.get("created", rec.get("created", _now()))
        rec["updated"] = _now()
        stored = old.get("version")
        rec["version"] = (stored if isinstance(stored, int) and not isinstance(stored, bool) else 0) + 1
        tmp = self._tmp_write(p.parent, rec)
        try:
            os.replace(tmp, p)
        except BaseException:
            os.unlink(tmp)
            raise
        return rec

    # records
    def create(self, kind, record, floor=0):
        """floor: ids at or below this number are never allocated (files held outside the store)."""
        if not isinstance(kind, str) or kind not in KINDS or kind == "draft":
            raise BadId("bad kind")
        return self._create(kind, record, floor)

    def put(self, record):
        return self._put(record, tuple(k for k in KINDS if k != "draft"), "records")

    def get(self, id_):
        return self._read(self._path(id_, tuple(k for k in KINDS if k != "draft"), "records"))

    def list(self, kind):
        if not isinstance(kind, str) or kind not in KINDS or kind == "draft":
            raise BadId("bad kind")
        return self._list(kind, "records")

    def _list(self, kind, folder):
        d = self._dir(folder)
        out = []
        for name in sorted(os.listdir(d)):
            stem = name[:-5] if name.endswith(".json") else None
            if stem and check_id(stem, kind):
                rec = self._read(self._path(stem, kind, folder))
                if rec is not None:
                    out.append(rec)
        return out

    # outbox
    def outbox_create(self, record):
        return self._create("draft", record)

    def outbox_put(self, record):
        return self._put(record, "draft", "outbox")

    def outbox_get(self, id_):
        return self._read(self._path(id_, "draft", "outbox"))

    def outbox_list(self):
        return self._list("draft", "outbox")

    # log
    def _log_path(self):
        self.root.mkdir(parents=True, exist_ok=True)
        p = self.root / "log.jsonl"
        if Path(os.path.realpath(p)).parent != Path(os.path.realpath(self.root)) or p.is_symlink():
            raise BadId("log path outside root")
        return p

    def open_log(self):
        """Open the log for append (no symlink, inside root). Raises BadId when that is not safe."""
        p = self._log_path()
        try:
            fd = os.open(p, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o644)
        except OSError:
            raise BadId("log path not writable safely")
        return os.fdopen(fd, "a", encoding="utf-8")

    @staticmethod
    def write_log(handle, event):
        line = json.dumps(dict({"ts": _now()}, **{k: v for k, v in event.items() if k != "ts"}))
        handle.write(line + "\n")
        handle.flush()

    def log(self, event):
        with self.open_log() as f:
            self.write_log(f, event)

    def read_log_numbered(self):
        """(1-based line number, event) for each parseable line; unparseable lines still count."""
        p = self._log_path()
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return []
        except OSError:
            raise BadId("log path not readable safely")
        with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
        out = []
        for n, line in enumerate(lines, 1):
            try:
                ev = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(ev, dict):
                out.append((n, ev))
        return out

    def log_line_count(self):
        """(lines, terminated): newline-terminated lines plus one for an unterminated tail."""
        p = self._log_path()
        try:
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return 0, True
        except OSError:
            raise BadId("log path not readable safely")
        with os.fdopen(fd, "rb") as f:
            data = f.read()
        n = data.count(b"\n")
        if data and not data.endswith(b"\n"):
            return n + 1, False
        return n, True

    def read_log(self):
        return [ev for _, ev in self.read_log_numbered()]
