import io
import json
import unittest

from gate import mcp

PV = "2025-06-18"


def echo(args):
    return {"ok": True, "echo": args}


def boom(args):
    raise ValueError("secret detail")


SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string", "pattern": "(alert|note)-[0-9]{4}"},
        "n": {"type": "integer"},
        "flag": {"type": "boolean"},
        "kind": {"type": "string", "enum": ["a", "b"]},
        "text": {"type": "string"},
        "ids": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["id"],
    "additionalProperties": False,
}
TOOLS = [
    mcp.Tool("echo", "echo args", SCHEMA, echo),
    mcp.Tool("boom", "always raises", {"type": "object", "properties": {}, "additionalProperties": False}, boom),
]


def run(lines, tools=TOOLS, **kw):
    out = io.StringIO()
    mcp.serve(tools, io.StringIO("\n".join(lines) + "\n"), out, "test-server", **kw)
    return [json.loads(x) for x in out.getvalue().splitlines()]


def call(name, args, id_=1):
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})


def payload(reply):
    return json.loads(reply["result"]["content"][0]["text"])


class McpTest(unittest.TestCase):
    def test_initialize_echoes_protocol_version(self):
        r = run([json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                             "params": {"protocolVersion": "2031-01-01"}})])[0]
        self.assertEqual(r["result"]["protocolVersion"], "2031-01-01")
        self.assertEqual(r["result"]["capabilities"], {"tools": {}})
        self.assertEqual(r["result"]["serverInfo"]["name"], "test-server")

    def test_tools_list_names_match_registry(self):
        r = run([json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})])[0]
        self.assertEqual([t["name"] for t in r["result"]["tools"]], ["echo", "boom"])
        self.assertIn("inputSchema", r["result"]["tools"][0])

    def test_not_json_line_gives_parse_error_and_server_continues(self):
        replies = run(["{not json", json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})])
        self.assertEqual(replies[0]["error"]["code"], -32700)
        self.assertIsNone(replies[0]["id"])
        self.assertEqual(replies[1]["id"], 2)

    def test_unknown_method_is_32601(self):
        r = run([json.dumps({"jsonrpc": "2.0", "id": 3, "method": "nope/x"})])[0]
        self.assertEqual(r["error"]["code"], -32601)

    def test_notification_gets_no_reply(self):
        self.assertEqual(run([json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled"}),
                              json.dumps({"jsonrpc": "2.0", "method": "tools/list"}),
                              json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})]), [])

    def test_ping(self):
        r = run([json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"})])[0]
        self.assertEqual(r["result"], {})

    def test_call_success(self):
        r = run([call("echo", {"id": "alert-0001"})])[0]
        self.assertFalse(r["result"]["isError"])
        self.assertEqual(payload(r)["echo"], {"id": "alert-0001"})

    def test_unknown_tool_is_error_result(self):
        r = run([call("nope", {})])[0]
        self.assertTrue(r["result"]["isError"])
        self.assertEqual(payload(r)["refused"], "BAD_ARGS")

    def _bad(self, args):
        r = run([call("echo", args)])[0]
        self.assertTrue(r["result"]["isError"], args)
        p = payload(r)
        self.assertEqual((p["ok"], p["refused"]), (False, "BAD_ARGS"), args)
        return p

    def test_extra_arg_missing_arg_wrong_type_and_oversize_are_bad_args(self):
        self._bad({"id": "alert-0001", "extra": 1})
        self._bad({})
        self._bad({"id": 5})
        self._bad({"id": "alert-0001", "kind": "c"})
        self._bad({"id": "alert-0001", "text": "x" * 20001})
        self._bad({"id": "alert-0001x"})
        r = run([call("echo", {"id": "alert-0001", "text": "x" * 20000})])[0]
        self.assertFalse(r["result"]["isError"])
        r = run([json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "echo", "arguments": []}})])[0]
        self.assertTrue(r["result"]["isError"])

    def test_bool_for_integer_and_bad_array_items_are_bad_args(self):
        self._bad({"id": "alert-0001", "n": True})
        self._bad({"id": "alert-0001", "flag": 1})
        self._bad({"id": "alert-0001", "ids": [1]})
        self._bad({"id": "alert-0001", "ids": "x"})
        self._bad({"id": "alert-0001", "ids": ["a"] * 51})
        r = run([call("echo", {"id": "alert-0001", "n": 3, "ids": ["a"] * 50})])[0]
        self.assertFalse(r["result"]["isError"])

    def test_bad_args_reason_does_not_repeat_agent_values(self):
        p = self._bad({"id": "INJECTED-VALUE", "INJECTED-KEY": 1})
        self.assertNotIn("INJECTED", p["reason"])

    def test_tool_exception_is_state_error_and_server_continues(self):
        replies = run([call("boom", {}, 1), json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})])
        p = payload(replies[0])
        self.assertTrue(replies[0]["result"]["isError"])
        self.assertEqual(p["refused"], "STATE_ERROR")
        self.assertIn("ValueError", p["reason"])
        self.assertNotIn("secret", p["reason"])
        self.assertEqual(replies[1]["id"], 2)

    def test_non_object_message_is_invalid_request(self):
        r = run(["[1]", "5"])
        self.assertEqual([x["error"]["code"] for x in r], [-32600, -32600])

    def test_on_call_hook_sees_every_call(self):
        seen = []
        run([call("echo", {"id": "alert-0001"}), call("echo", {}), call("boom", {}), call("zzz", {})],
            on_call=lambda name, args, res: seen.append((name, res.get("refused"))))
        self.assertEqual(seen, [("echo", None), ("echo", "BAD_ARGS"), ("boom", "STATE_ERROR"), ("unknown", "BAD_ARGS")])

    def test_on_call_hook_failure_fails_closed(self):
        import contextlib
        def bad(*a):
            raise OSError("LEAKY-TEXT")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            r = run([call("echo", {"id": "alert-0001", "text": "AGENT-TEXT"})], on_call=bad)
        p = payload(r[0])
        self.assertTrue(r[0]["result"]["isError"])
        self.assertEqual(p["refused"], "STATE_ERROR")
        self.assertNotIn("echo", p)
        self.assertNotIn("AGENT-TEXT", json.dumps(r))
        line = err.getvalue()
        self.assertEqual(len(line.splitlines()), 1)
        self.assertIn("OSError", line)
        self.assertNotIn("AGENT-TEXT", line)
        self.assertNotIn("LEAKY", line)


if __name__ == "__main__":
    unittest.main()
