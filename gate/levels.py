"""Severity and TLP orders with compare helpers."""

SEVERITIES = ("info", "low", "medium", "high", "critical")
TLPS = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")


def _rank(value, order, what):
    if not isinstance(value, str) or value not in order:
        raise ValueError("unknown " + what)
    return order.index(value)


def sev_rank(s):
    return _rank(s, SEVERITIES, "severity")


def tlp_rank(t):
    return _rank(t, TLPS, "TLP")


def max_sev(*s):
    if not s:
        raise ValueError("no severities")
    return max(s, key=sev_rank)


def max_tlp(*t):
    if not t:
        raise ValueError("no TLPs")
    return max(t, key=tlp_rank)
