"""Load gate.json and destinations.json. Any problem falls to the strictest value."""
import json
import re
from pathlib import Path

from .levels import SEVERITIES, TLPS

NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError, RecursionError):
        return None


def load_gate_config(root):
    data = _load(Path(root) / "config" / "gate.json")
    value = data.get("verify_benign_at") if isinstance(data, dict) else None
    if not isinstance(value, str) or value not in SEVERITIES:
        value = "info"
    return {"verify_benign_at": value, "escalation_only_destinations": _escalation_only(data)}


def _escalation_only(data):
    """The list of escalation-only destination names; [] when the key is absent. A key that is present
    but malformed returns None, which the gate reads as every destination (strictest). So does a
    gate.json that is unreadable or not an object."""
    if not isinstance(data, dict):
        return None
    if "escalation_only_destinations" not in data:
        return []
    names = data["escalation_only_destinations"]
    if not isinstance(names, list):
        return None
    if not all(isinstance(n, str) and NAME_RE.fullmatch(n) for n in names):
        return None
    return list(names)


def load_destinations(root):
    data = _load(Path(root) / "config" / "destinations.json")
    if not isinstance(data, dict):
        return {}
    return {
        name: tlp
        for name, tlp in data.items()
        if isinstance(name, str) and NAME_RE.fullmatch(name)
        and isinstance(tlp, str) and tlp in TLPS
    }
