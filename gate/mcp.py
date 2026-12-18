"""Minimal MCP server over stdio: one JSON-RPC object per line. Standard library only."""
import json
import re
import sys
from dataclasses import dataclass
from typing import Callable

MAX_ITEMS = 50
MAX_STRING = 20000
DEFAULT_PROTOCOL = "2025-06-18"


@dataclass
class Tool:
    name: str
    description: str
    schema: dict
    fn: Callable
    mutating: bool = False


def refusal(code, reason):
    return {"ok": False, "refused": code, "reason": reason}


def _is_type(value, kind):
    if kind == "string":
        return isinstance(value, str)
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "array":
        return isinstance(value, list)
    if kind == "object":
        return isinstance(value, dict)
    return False


def _check_value(name, value, spec):
    """Return a reason string naming the argument, or None. Never repeats the value."""
    kind = spec.get("type")
    if kind is not None and not _is_type(value, kind):
        return "argument %s has the wrong type" % name
    if "enum" in spec and (not isinstance(value, (str, int)) or isinstance(value, bool) or value not in spec["enum"]):
        return "argument %s is not an allowed value" % name
    if isinstance(value, int) and not isinstance(value, bool):
        if value < spec.get("minimum", value) or value > spec.get("maximum", value):
            return "argument %s is out of range" % name
    if isinstance(value, str):
        if len(value) > spec.get("maxLength", MAX_STRING):
            return "argument %s is too long" % name
        if "pattern" in spec and re.fullmatch(spec["pattern"], value) is None:
            return "argument %s has the wrong format" % name
    if isinstance(value, list):
        if len(value) > min(spec.get("maxItems", MAX_ITEMS), MAX_ITEMS):
            return "argument %s has too many items" % name
        item = spec.get("items")
        if item:
            for el in value:
                bad = _check_value(name, el, item)
                if bad:
                    return bad
    return None


def check_args(schema, args):
    if not isinstance(args, dict):
        return "arguments must be an object"
    props = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in args:
            return "argument %s is required" % req
    for key, value in args.items():
        if key not in props:
            if schema.get("additionalProperties", True) is False:
                return "an unexpected argument was supplied"
            continue
        bad = _check_value(key, value, props[key])
        if bad:
            return bad
    return None


def _call(tool, args):
    bad = check_args(tool.schema, args)
    if bad:
        return refusal("BAD_ARGS", bad)
    try:
        result = tool.fn(args)
    except Exception as exc:  # any tool failure becomes a refusal; the loop goes on
        return refusal("STATE_ERROR", "the tool failed with %s" % type(exc).__name__)
    if not isinstance(result, dict) or "ok" not in result:
        return refusal("STATE_ERROR", "the tool returned a malformed result")
    return result


def _warn(server_name, text):
    try:
        sys.stderr.write("%s: %s\n" % (server_name, text))
        sys.stderr.flush()
    except Exception:
        pass


def _error(id_, code, message):
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": message}}


def _handle(msg, tools, by_name, server_name, on_call, open_log=None):
    if not isinstance(msg, dict):
        return _error(None, -32600, "invalid request")
    if "id" not in msg:
        return None  # notification: never replied to
    id_ = msg["id"]
    method = msg.get("method")
    params = msg.get("params")
    if method == "initialize":
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        if not isinstance(version, str):
            version = DEFAULT_PROTOCOL
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": server_name, "version": "0.1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [{"name": t.name, "description": t.description, "inputSchema": t.schema}
                            for t in tools]}
    elif method == "tools/call":
        if not isinstance(params, dict):
            return _error(id_, -32602, "invalid params")
        name = params.get("name")
        args = params.get("arguments", {})
        tool = by_name.get(name) if isinstance(name, str) else None
        res = None
        handle = None
        skip_log = False
        if tool is None:
            res = refusal("BAD_ARGS", "no such tool")
            logged = "unknown"
        else:
            logged = tool.name
            if tool.mutating and open_log is not None:
                try:
                    handle = open_log()
                except Exception:
                    skip_log = True
                    res = refusal("STATE_ERROR", "the log could not be opened, so the call was not run")
                    _warn(server_name, "log open failed; call not run")
            if res is None:
                res = _call(tool, args)
        if on_call is not None and not skip_log:
            try:
                if handle is not None:
                    on_call(logged, args if isinstance(args, dict) else {}, res, handle)
                else:
                    on_call(logged, args if isinstance(args, dict) else {}, res)
            except Exception as exc:
                # fail closed: an action that cannot be logged is not reported as done
                _warn(server_name, "log write failed (%s); call refused" % type(exc).__name__)
                res = refusal("STATE_ERROR", "the call could not be logged, so no result is returned")
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass
        result = {"content": [{"type": "text", "text": json.dumps(res)}], "isError": res.get("ok") is not True}
    else:
        return _error(id_, -32601, "method not found")
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def serve(tools, instream, outstream, server_name, on_call=None, open_log=None):
    by_name = {t.name: t for t in tools}
    for line in instream:
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except (ValueError, RecursionError):
            reply = _error(None, -32700, "parse error")
        else:
            try:
                reply = _handle(msg, tools, by_name, server_name, on_call, open_log)
            except Exception:
                reply = _error(msg.get("id") if isinstance(msg, dict) else None, -32603, "internal error")
        if reply is not None:
            outstream.write(json.dumps(reply) + "\n")
            outstream.flush()
