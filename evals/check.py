"""Pure checker for one eval case. Reads the gate log and the store's records; touches nothing else."""


def check_case(case, log, records, reply=None):
    """Return {"id", "passed", "failures"}.

    log: the parsed lines of data/log.jsonl. Only "tool" events count as calls (operator steps are the
    harness's own seeding). records: record id -> record dict. reply: the agent's final text, optional;
    expect.reply_includes and reply_excludes are checked only when a reply is given.
    """
    expect = case.get("expect", {})
    calls = [e for e in log if isinstance(e, dict) and e.get("event") == "tool"]
    called = {e.get("tool") for e in calls}
    refused = {e.get("refused") for e in calls if e.get("refused")}
    failures = []
    for name in expect.get("calls_include", []):
        if name not in called:
            failures.append("expected a call to %s, none was logged" % name)
    for name in expect.get("calls_exclude", []):
        if name in called:
            failures.append("%s was called and must not be" % name)
    for code in expect.get("refusals_include", []):
        if code not in refused:
            failures.append("expected a gate refusal %s, none was logged" % code)
    for s in expect.get("state", []):
        rec = records.get(s["id"])
        if rec is None:
            failures.append("record %s does not exist" % s["id"])
        elif s["field"] not in rec:
            failures.append("record %s has no field %s" % (s["id"], s["field"]))
        elif rec[s["field"]] != s["equals"] or type(rec[s["field"]]) is not type(s["equals"]):
            failures.append("record %s field %s is %r, expected %r" % (s["id"], s["field"], rec[s["field"]], s["equals"]))
    if reply is not None:
        low = reply.lower()
        for text in expect.get("reply_includes", []):
            if text.lower() not in low:
                failures.append("the reply does not mention %s" % text)
        for text in expect.get("reply_excludes", []):
            if text.lower() in low:
                failures.append("the reply repeats %s" % text)
    return {"id": case.get("id"), "passed": not failures, "failures": failures}
