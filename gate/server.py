"""Entry point of the gate MCP server: python3 -I gate/server.py (stdio)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:  # last, so the standard library wins over any file at the repo root
    sys.path.append(ROOT)

from gate import mcp, tools  # noqa: E402


def main():
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(errors="replace")
    mcp.serve(tools.make_tools(ROOT), sys.stdin, sys.stdout, "senri-gate", on_call=tools.make_logger(ROOT),
              open_log=tools.make_log_opener(ROOT))


if __name__ == "__main__":
    main()
