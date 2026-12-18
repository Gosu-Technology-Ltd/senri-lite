import io
import json
import tempfile
import unittest
from pathlib import Path

from gate import mcp, tools
from gate.store import Store

DESTS = {"operator-notes": "TLP:RED", "internal-team": "TLP:AMBER", "partner-share": "TLP:GREEN",
         "public": "TLP:CLEAR"}


def call(name, args, id_=1):
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})


class OutboxTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "gate.json").write_text(json.dumps({"verify_benign_at": "high"}))
        (self.root / "config" / "destinations.json").write_text(json.dumps(DESTS))
        self.store = Store(self.root / "data")

    def run_calls(self, calls):
        out = io.StringIO()
        mcp.serve(tools.make_tools(self.root), io.StringIO("\n".join(calls) + "\n"), out, "senri-gate",
                  on_call=tools.make_logger(self.root), open_log=tools.make_log_opener(self.root))
        return [json.loads(x) for x in out.getvalue().splitlines()]

    def c(self, name, args):
        r = self.run_calls([call(name, args)])[0]
        return json.loads(r["result"]["content"][0]["text"])

    def note(self, tlp="TLP:AMBER"):
        return self.store.create("note", {"text": "n", "tlp": tlp})["id"]

    def draft(self, dest="internal-team", cites=(), tlp="TLP:GREEN", **kw):
        args = {"destination": dest, "subject": "s", "body": "b", "cites": list(cites), "tlp": tlp}
        args.update(kw)
        return self.c("draft_message", args)

    def tp_verdict(self, verdict="true_positive", severity="high"):
        a = tools.import_alert(self.store, "t", severity, "siem")["id"]
        return self.c("submit_verdict", {"alert_ref": a, "verdict": verdict, "severity": severity,
                                         "summary": "s", "evidence": "e"})

    def verify_confirm(self, vid, version):
        r = self.c("record_verify", {"target_id": vid, "target_version": version, "author_label": "triage",
                                     "verifier_label": "verifier", "result": "PASS", "reasons": "r"})
        self.assertTrue(tools.confirm_verify(self.store, r["id"])["ok"])

    def esc(self, vid, **kw):
        args = {"verdict_id": vid, "destination": "internal-team", "subject": "s", "body": "b",
                "cites": [], "tlp": "TLP:GREEN"}
        args.update(kw)
        return self.c("draft_escalation", args)

    def set_gate(self, obj):
        (self.root / "config" / "gate.json").write_text(obj if isinstance(obj, str) else json.dumps(obj))

    def test_message_to_escalation_only_destination_refused(self):
        self.set_gate({"verify_benign_at": "high", "escalation_only_destinations": ["internal-team"]})
        r = self.draft(dest="internal-team")
        self.assertEqual(r["refused"], "ESCALATION_ONLY_DESTINATION")
        self.assertEqual(self.store.outbox_list(), [])
        ev = [e for e in self.store.read_log() if e.get("tool") == "draft_message"][-1]
        self.assertEqual(ev["refused"], "ESCALATION_ONLY_DESTINATION")
        self.assertTrue(self.draft(dest="partner-share")["ok"])

    def test_escalation_to_escalation_only_destination_still_works(self):
        self.set_gate({"verify_benign_at": "high", "escalation_only_destinations": ["internal-team"]})
        v = self.tp_verdict()
        self.verify_confirm(v["id"], v["version"])
        r = self.esc(v["id"])
        self.assertTrue(r["ok"], r)
        self.assertTrue(tools.approve_draft(self.store, r["id"])["ok"])

    def test_malformed_escalation_only_list_refuses_every_message(self):
        for bad in ('"internal-team"', '[1]', '{"a": 1}'):
            self.set_gate('{"escalation_only_destinations": %s}' % bad)
            for dest in DESTS:
                self.assertEqual(self.draft(dest=dest)["refused"], "ESCALATION_ONLY_DESTINATION", (bad, dest))
        self.set_gate("not json")
        self.assertEqual(self.draft()["refused"], "ESCALATION_ONLY_DESTINATION")

    def test_default_list_keeps_messages_open(self):
        self.assertTrue(self.draft()["ok"])
        self.set_gate({"verify_benign_at": "high", "escalation_only_destinations": []})
        self.assertTrue(self.draft()["ok"])

    def test_approve_rechecks_escalation_only_for_message_drafts(self):
        d = self.draft(dest="internal-team")
        self.assertTrue(d["ok"], d)
        self.set_gate({"verify_benign_at": "high", "escalation_only_destinations": ["internal-team"]})
        r = tools.approve_draft(self.store, d["id"])
        self.assertEqual(r["refused"], "ESCALATION_ONLY_DESTINATION")
        self.assertEqual(self.store.outbox_get(d["id"])["status"], "awaiting_operator")
        self.set_gate("not json")
        self.assertEqual(tools.approve_draft(self.store, d["id"])["refused"], "ESCALATION_ONLY_DESTINATION")
        self.set_gate({"verify_benign_at": "high", "escalation_only_destinations": []})
        self.assertTrue(tools.approve_draft(self.store, d["id"])["ok"])

    def test_approve_refused_for_escalation_only_is_logged(self):
        d = self.draft(dest="internal-team")
        self.set_gate({"verify_benign_at": "high", "escalation_only_destinations": ["internal-team"]})
        self.assertEqual(tools.approve_draft(self.store, d["id"])["refused"], "ESCALATION_ONLY_DESTINATION")
        log = (self.root / "data" / "log.jsonl").read_text().splitlines()
        evs = [json.loads(l) for l in log]
        hits = [e for e in evs if e.get("event") == "operator" and e.get("command") == "approve_draft" and e.get("ok") is False
                and e.get("refused") == "ESCALATION_ONLY_DESTINATION"]
        self.assertEqual(1, len(hits), evs[-3:])

    def test_draft_tlp_is_highest_of_cites_and_label(self):
        n = self.note("TLP:AMBER")
        r = self.draft(cites=[n], tlp="TLP:GREEN")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["tlp"], "TLP:AMBER")
        self.assertEqual(self.store.outbox_get(r["id"])["tlp"], "TLP:AMBER")

    def test_draft_above_destination_refused(self):
        n = self.note("TLP:AMBER")
        r = self.draft(dest="partner-share", cites=[n])
        self.assertEqual(r["refused"], "TLP_ABOVE_DESTINATION")
        self.assertEqual(self.store.outbox_list(), [])

    def test_unknown_destination_and_unknown_cite_refused(self):
        r = self.draft(dest="nowhere-at-all")
        self.assertEqual(r["refused"], "UNKNOWN_DESTINATION")
        self.assertNotIn("nowhere-at-all", r["reason"])
        r = self.draft(cites=["note-0077"])
        self.assertEqual(r["refused"], "UNKNOWN_RECORD")
        self.assertNotIn("note-0077", r["reason"])
        self.assertEqual(self.draft(dest="bad dest!")["refused"], "BAD_ARGS")
        d = self.draft()
        self.assertEqual(self.draft(cites=[d["id"]])["refused"], "BAD_ARGS")
        self.assertEqual(self.store.outbox_list().__len__(), 1)

    def test_red_draft_waits_for_tlp_approval(self):
        r = self.draft(dest="operator-notes", tlp="TLP:RED")
        self.assertEqual(r["status"], "awaiting_tlp_approval")
        self.assertEqual(tools.approve_draft(self.store, r["id"])["refused"], "AWAITING_TLP_APPROVAL")
        self.assertTrue(tools.approve_tlp(self.store, r["id"])["ok"])
        self.assertEqual(self.store.outbox_get(r["id"])["status"], "awaiting_operator")
        self.assertTrue(tools.approve_draft(self.store, r["id"])["ok"])
        self.assertEqual(self.store.outbox_get(r["id"])["status"], "approved")
        self.assertFalse(tools.approve_tlp(self.store, r["id"])["ok"])
        ops = [e for e in self.store.read_log() if e.get("event") == "operator"]
        self.assertEqual([e["command"] for e in ops],
                         ["approve_draft", "approve_tlp", "approve_draft", "approve_tlp"])
        self.assertEqual([e["ok"] for e in ops], [False, True, True, False])
        self.assertEqual(ops[0]["refused"], "AWAITING_TLP_APPROVAL")
        self.assertEqual(ops[0]["computed_tlp"], "TLP:RED")

    def test_escalation_needs_true_positive(self):
        v = self.tp_verdict("benign")
        self.verify_confirm(v["id"], v["version"])
        self.assertEqual(self.esc(v["id"])["refused"], "NOT_TRUE_POSITIVE")
        self.assertEqual(self.esc("verdict-0099")["refused"], "UNKNOWN_RECORD")
        self.assertEqual(self.esc("note-0001")["refused"], "BAD_ARGS")

    def test_escalation_needs_confirmed_pass_on_current_version(self):
        v = self.tp_verdict()
        self.assertEqual(self.esc(v["id"])["refused"], "NOT_VERIFIED")
        r = self.c("record_verify", {"target_id": v["id"], "target_version": 1, "author_label": "triage",
                                     "verifier_label": "verifier", "result": "PASS", "reasons": "r"})
        self.assertEqual(self.esc(v["id"])["refused"], "NOT_VERIFIED")  # unconfirmed
        tools.confirm_verify(self.store, r["id"])
        ok = self.esc(v["id"])
        self.assertTrue(ok["ok"], ok)
        rec = self.store.outbox_get(ok["id"])
        self.assertIn(v["id"], rec["cites"])
        self.assertEqual(rec["status"], "awaiting_operator")
        ev = [e for e in self.store.read_log() if e.get("tool") == "draft_escalation"][-1]
        self.assertEqual((ev["version"], ev["severity"], ev["destination"], ev["declared_tlp"],
                          ev["computed_tlp"]), (1, "high", "internal-team", "TLP:GREEN", "TLP:AMBER"))
        self.assertTrue(ev["alert_ref"].startswith("alert-"))

    def test_escalation_after_revision_is_stale(self):
        v = self.tp_verdict()
        self.verify_confirm(v["id"], v["version"])
        alert = self.store.get(v["id"])["alert_ref"]
        v2 = self.c("submit_verdict", {"alert_ref": alert, "verdict": "true_positive", "severity": "high",
                                       "summary": "s2", "evidence": "e", "verdict_id": v["id"]})
        self.assertEqual(v2["version"], 2)
        self.assertEqual(self.esc(v["id"])["refused"], "STALE_VERIFY")
        self.assertEqual(self.store.outbox_list(), [])

    def test_escalation_gated_even_when_low(self):
        v = self.tp_verdict(severity="info")
        self.assertFalse(v["gated"])
        self.assertEqual(self.esc(v["id"])["refused"], "NOT_VERIFIED")

    def test_escalation_tlp_rules_apply(self):
        v = self.tp_verdict()
        self.verify_confirm(v["id"], v["version"])
        self.assertEqual(self.esc(v["id"], destination="partner-share")["refused"], "TLP_ABOVE_DESTINATION")
        self.assertEqual(self.esc(v["id"], destination="nowhere")["refused"], "UNKNOWN_DESTINATION")

    def test_drafts_written_to_outbox_with_awaiting_operator(self):
        r = self.draft()
        self.assertEqual(r["status"], "awaiting_operator")
        rec = self.store.outbox_get(r["id"])
        self.assertEqual((rec["destination"], rec["status"], rec["version"]),
                         ("internal-team", "awaiting_operator", 1))
        self.assertTrue((self.root / "data" / "outbox" / (r["id"] + ".json")).exists())
        g = self.c("get_record", {"id": r["id"]})["record"]
        self.assertEqual(g["destination"], "internal-team")
        self.assertIn("b", g["body"])
        self.assertNotEqual(g["body"], "b")  # fenced
        ev = [e for e in self.store.read_log() if e.get("tool") == "draft_message"][-1]
        self.assertEqual((ev["destination"], ev["declared_tlp"], ev["computed_tlp"]),
                         ("internal-team", "TLP:GREEN", "TLP:GREEN"))

    def test_citing_incident_carries_its_tlp(self):
        inc = self.store.create("incident", {"tlp": "TLP:RED", "title": "i"})["id"]
        r = self.draft(dest="operator-notes", cites=[inc], tlp="TLP:CLEAR")
        self.assertEqual(r["tlp"], "TLP:RED")
        self.assertEqual(r["status"], "awaiting_tlp_approval")

    def raise_tlp(self, rec_id, tlp):
        rec = self.store.get(rec_id)
        rec["tlp"] = tlp
        self.store.put(rec)

    def test_approve_recomputes_tlp_when_cite_raised_to_red(self):
        inc = self.store.create("incident", {"tlp": "TLP:AMBER", "title": "i"})["id"]
        d = self.draft(dest="operator-notes", cites=[inc], tlp="TLP:GREEN")
        self.assertEqual(d["status"], "awaiting_operator")
        self.raise_tlp(inc, "TLP:RED")
        r = tools.approve_draft(self.store, d["id"])
        self.assertEqual(r["refused"], "AWAITING_TLP_APPROVAL")
        rec = self.store.outbox_get(d["id"])
        self.assertEqual((rec["tlp"], rec["status"]), ("TLP:RED", "awaiting_tlp_approval"))
        self.assertTrue(tools.approve_tlp(self.store, d["id"])["ok"])
        self.assertTrue(tools.approve_draft(self.store, d["id"])["ok"])
        self.assertEqual(self.store.outbox_get(d["id"])["tlp"], "TLP:RED")
        ev = [e for e in self.store.read_log() if e.get("command") == "approve_draft"][0]
        self.assertEqual((ev["destination"], ev["computed_tlp"]), ("operator-notes", "TLP:RED"))

    def test_approve_refuses_when_cite_raised_above_destination(self):
        n = self.note("TLP:GREEN")
        d = self.draft(dest="internal-team", cites=[n], tlp="TLP:GREEN")
        self.raise_tlp(n, "TLP:RED")
        r = tools.approve_draft(self.store, d["id"])
        self.assertEqual(r["refused"], "TLP_ABOVE_DESTINATION")
        self.assertEqual(self.store.outbox_get(d["id"])["status"], "awaiting_operator")
        self.assertEqual(self.store.outbox_get(d["id"])["tlp"], "TLP:RED")
        self.assertEqual(tools.approve_tlp(self.store, d["id"])["ok"], False)

    def test_approve_never_lowers_tlp(self):
        n = self.note("TLP:AMBER")
        d = self.draft(cites=[n])
        self.raise_tlp(n, "TLP:GREEN")
        self.assertTrue(tools.approve_draft(self.store, d["id"])["ok"])
        self.assertEqual(self.store.outbox_get(d["id"])["tlp"], "TLP:AMBER")

    def test_approve_escalation_rechecks_verdict(self):
        v = self.tp_verdict()
        self.verify_confirm(v["id"], v["version"])
        e = self.esc(v["id"])
        self.assertTrue(e["ok"], e)
        alert = self.store.get(v["id"])["alert_ref"]
        self.c("submit_verdict", {"alert_ref": alert, "verdict": "true_positive", "severity": "high",
                                  "summary": "s2", "evidence": "e", "verdict_id": v["id"]})
        self.assertEqual(tools.approve_draft(self.store, e["id"])["refused"], "STALE_VERIFY")
        self.c("submit_verdict", {"alert_ref": alert, "verdict": "benign", "severity": "high",
                                  "summary": "s3", "evidence": "e", "verdict_id": v["id"]})
        self.assertEqual(tools.approve_draft(self.store, e["id"])["refused"], "NOT_TRUE_POSITIVE")
        self.assertEqual(self.store.outbox_get(e["id"])["status"], "awaiting_operator")
        ev = [x for x in self.store.read_log() if x.get("command") == "approve_draft"]
        self.assertEqual([x["refused"] for x in ev], ["STALE_VERIFY", "NOT_TRUE_POSITIVE"])

    def test_approve_refuses_draft_built_from_older_verdict_version(self):
        v = self.tp_verdict()
        self.verify_confirm(v["id"], v["version"])
        e = self.esc(v["id"])
        self.assertTrue(e["ok"], e)
        alert = self.store.get(v["id"])["alert_ref"]
        v2 = self.c("submit_verdict", {"alert_ref": alert, "verdict": "true_positive", "severity": "high",
                                       "summary": "s2", "evidence": "e", "verdict_id": v["id"]})
        self.verify_confirm(v["id"], v2["version"])  # the current version now has a PASS
        r = tools.approve_draft(self.store, e["id"])
        self.assertEqual(r["refused"], "STALE_VERIFY")
        self.assertEqual(self.store.outbox_get(e["id"])["status"], "awaiting_operator")
        ev = [x for x in self.store.read_log() if x.get("command") == "approve_draft"][-1]
        self.assertEqual(ev["refused"], "STALE_VERIFY")
        self.assertTrue(tools.approve_draft(self.store, self.esc(v["id"])["id"])["ok"])

    def test_confirm_refuses_not_passed_record(self):
        v = self.tp_verdict()
        r = self.c("record_verify", {"target_id": v["id"], "target_version": v["version"],
                                     "author_label": "triage", "verifier_label": "verifier",
                                     "result": "NOT_PASSED", "reasons": "r"})
        res = tools.confirm_verify(self.store, r["id"])
        self.assertFalse(res["ok"])
        self.assertIsNot(self.store.get(r["id"]).get("confirmed"), True)
        self.assertEqual(self.store.read_log()[-1]["command"], "confirm_verify")

    def test_approve_escalation_not_verified_after_pass_missing(self):
        v = self.tp_verdict()
        self.verify_confirm(v["id"], v["version"])
        e = self.esc(v["id"])
        for f in (self.root / "data" / "records").glob("verify-*.json"):
            f.unlink()
        self.assertEqual(tools.approve_draft(self.store, e["id"])["refused"], "NOT_VERIFIED")

    def test_tlp_above_destination_reply_has_no_extra_keys(self):
        n = self.note("TLP:AMBER")
        r = self.draft(dest="partner-share", cites=[n])
        self.assertEqual(set(r), {"ok", "refused", "reason"})
        ev = [e for e in self.store.read_log() if e.get("tool") == "draft_message"][-1]
        self.assertEqual(ev["computed_tlp"], "TLP:AMBER")

    def test_status_shows_true_outbox_state(self):
        self.draft()
        self.draft()
        r = self.draft(dest="operator-notes", tlp="TLP:RED")
        self.assertEqual(self.c("status", {})["outbox"], {"awaiting_operator": 2, "awaiting_tlp_approval": 1})
        tools.approve_tlp(self.store, r["id"])
        self.assertEqual(self.c("status", {})["outbox"], {"awaiting_operator": 3})


    def test_operator_events_carry_isatty_flags(self):
        d = self.draft()
        self.assertTrue(tools.approve_draft(self.store, d["id"])["ok"])
        v = self.tp_verdict()
        vr = self.c("record_verify", {"target_id": v["id"], "target_version": v["version"],
                                      "author_label": "triage", "verifier_label": "verifier",
                                      "result": "PASS", "reasons": "r"})
        self.assertTrue(tools.confirm_verify(self.store, vr["id"])["ok"])
        events = [e for e in self.store.read_log() if e.get("event") == "operator"]
        seen = {e["command"] for e in events}
        self.assertTrue({"approve_draft", "confirm_verify"} <= seen)
        for e in events:
            self.assertIsInstance(e.get("stdin_isatty"), bool, e)
            self.assertIsInstance(e.get("stdout_isatty"), bool, e)


if __name__ == "__main__":
    unittest.main()
