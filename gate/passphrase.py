"""Operator passphrase: read only from /dev/tty, kept as a PBKDF2 hash outside the repo.

Limit (see docs/rules.md): operator_id is not secret, so an agent with approved Bash can forge a hash
file and fake a terminal; nothing stops that, but every step it then takes is logged and shows in
`status` as an operator step."""
import hashlib
import hmac
import json
import os
import secrets
import termios
from pathlib import Path

from . import tools
from .mcp import refusal
from .store import BadId, StateError

TTY_PATH = "/dev/tty"
ITERATIONS = 600000
MIN_LENGTH = 12
MAX_READ = 1024
MAX_ITERATIONS = 100000000


class NoTerminal(Exception):
    pass


class PassphraseError(Exception):
    def __init__(self, message, detail="refused"):
        super().__init__(message)
        self.detail = detail


def hash_path():
    return Path.home() / ".config" / "senri-lite" / "passphrase.json"


def _open_terminal():
    """(fd, saved attributes) when TTY_PATH opens and is a terminal; NoTerminal otherwise."""
    try:
        fd = os.open(TTY_PATH, os.O_RDWR | os.O_NOCTTY)
    except OSError:
        raise NoTerminal("no terminal")
    try:
        return fd, termios.tcgetattr(fd)
    except (termios.error, OSError):
        os.close(fd)
        raise NoTerminal("no terminal")


def tty_available():
    """True when a usable terminal exists (the same test read_tty_secret applies). Reads nothing."""
    try:
        fd, _ = _open_terminal()
    except NoTerminal:
        return False
    os.close(fd)
    return True


def read_tty_secret(prompt):
    """Prompt on the controlling terminal with echo off. Never falls back to stdin."""
    fd, old = _open_terminal()
    try:
        new = list(old)
        new[3] = new[3] & ~termios.ECHO
        termios.tcsetattr(fd, termios.TCSAFLUSH, new)
        try:
            os.write(fd, prompt.encode("utf-8", "replace"))
            buf = b""
            while len(buf) < MAX_READ:
                ch = os.read(fd, 1)
                if not ch or ch == b"\n":
                    break
                buf += ch
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, old)
            try:
                os.write(fd, b"\n")
            except OSError:
                pass
    finally:
        os.close(fd)
    return buf.decode("utf-8", "replace").rstrip("\r")


def hash_secret(secret, salt, iterations=None):
    n = ITERATIONS if iterations is None else iterations
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, n).hex()


def _load_hash_file():
    """The parsed hash file, or None when it is missing or unusable."""
    try:
        fd = os.open(hash_path(), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    for key in ("operator_id", "salt", "hash"):
        if not isinstance(data.get(key), str):
            return None
    try:
        bytes.fromhex(data["salt"])
    except ValueError:
        return None
    n = data.get("iterations")
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= MAX_ITERATIONS:
        return None
    return data


def _operator_json_id(store):
    try:
        fd = os.open(store.root / "operator.json", os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError):
        return None
    value = data.get("operator_id") if isinstance(data, dict) else None
    return value if isinstance(value, str) else None


def _matches(data, secret):
    stored = hash_secret(secret, bytes.fromhex(data["salt"]), data["iterations"])
    return hmac.compare_digest(stored, data["hash"])


def _has_state(store):
    """Any file under data/ other than a top-level log.jsonl, the CLI's cli-state.json and dotfiles."""
    root = str(store.root)
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if name.startswith("."):
                continue
            if dirpath == root and name in ("log.jsonl", "cli-state.json"):
                continue
            return True
    return False


def _write_private(path, text):
    tmp = path.with_name(".tmp-" + path.name + "-" + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _create_private(path, text):
    """Create path with O_EXCL. Return False if it already exists."""
    tmp = path.with_name(".tmp-" + path.name + "-" + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, path)  # fails if path exists, and the file shows up complete
    except FileExistsError:
        return False
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return True


def _deny(detail, reason, **extra):
    extra["detail"] = detail
    return refusal("STATE_ERROR", reason), extra


def _run_init(store, read, had_log=False):
    hp = hash_path()
    existing = hp.exists() or hp.is_symlink()
    extra = {}
    if existing:
        data = _load_hash_file()
        if data is None:
            return _deny("hash_file_unusable", "the hash file exists but cannot be read, so the old passphrase "
                         "cannot be checked")
        try:
            old = read("Current passphrase: ")
        except NoTerminal:
            return _deny("no_terminal", "no terminal: the passphrase is read only from /dev/tty")
        if not _matches(data, old):
            return _deny("wrong_passphrase", "the current passphrase is wrong")
        extra["replaced"] = True
        operator_id = data["operator_id"]
        held = _operator_json_id(store)
        if held is not None and not hmac.compare_digest(held.encode(), operator_id.encode()):
            return _deny("operator_id_mismatch", "data/operator.json belongs to another passphrase file; "
                         "nothing was changed", **extra)
        if held is None and _has_state(store):
            return _deny("state_present", "data/ holds state but no operator id for this passphrase file; "
                         "move data/ away to start clean", **extra)
    else:
        operator_id = None
        if _has_state(store):
            return _deny("state_present", "data/ already holds state and there is no passphrase file; move data/ "
                         "away to start clean")
        if had_log:
            extra["log_only"] = True
    try:
        first = read("New passphrase (at least %d characters): " % MIN_LENGTH)
        if len(first) < MIN_LENGTH:
            return _deny("too_short", "the passphrase is shorter than %d characters" % MIN_LENGTH, **extra)
        second = read("Repeat passphrase: ")
    except NoTerminal:
        return _deny("no_terminal", "no terminal: the passphrase is read only from /dev/tty", **extra)
    if first != second:
        return _deny("mismatch", "the two entries differ", **extra)
    if operator_id is None:
        operator_id = secrets.token_hex(16)
    salt = secrets.token_bytes(16)
    hp.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(hp.parent, 0o700)
    text = json.dumps({"operator_id": operator_id, "salt": salt.hex(),
                       "hash": hash_secret(first, salt), "iterations": ITERATIONS})
    if existing:
        _write_private(hp, text)
    elif not _create_private(hp, text):
        return _deny("hash_file_appeared", "another init created the passphrase file while this one ran; "
                     "run init again to replace it", **extra)
    store.root.mkdir(parents=True, exist_ok=True)
    _write_private(store.root / "operator.json", json.dumps({"operator_id": operator_id}))
    return {"ok": True}, extra


def init(store, read=read_tty_secret):
    """Set the passphrase. Raises PassphraseError when refused; every call is logged."""
    had_log = (store.root / "log.jsonl").exists()  # before the step's own log line creates it
    result = tools._operator(store, "passphrase_init", lambda: _run_init(store, read, had_log))
    if result.get("ok") is not True:
        raise PassphraseError(result.get("reason", "refused"), "init")


def _run_check(store, read):
    try:
        secret = read("Operator passphrase: ")
    except NoTerminal:
        return _deny("no_terminal", "no terminal: the passphrase is read only from /dev/tty")
    data = _load_hash_file()
    if data is None:
        return _deny("no_hash_file", "no usable passphrase file: run init in a terminal")
    oid = _operator_json_id(store)
    if oid is None or not hmac.compare_digest(oid.encode(), data["operator_id"].encode()):
        return _deny("operator_id_mismatch", "the passphrase file does not belong to this data directory")
    if not _matches(data, secret):
        return _deny("wrong_passphrase", "the passphrase is wrong")
    return {"ok": True}, {}


def check(store, read=read_tty_secret):
    """Return None when the operator passphrase checks out; raise PassphraseError otherwise."""
    result = tools._operator(store, "passphrase_check", lambda: _run_check(store, read))
    if result.get("ok") is not True:
        reason = result.get("reason", "refused")
        raise PassphraseError(reason, "no_terminal" if reason.startswith("no terminal") else "check")
