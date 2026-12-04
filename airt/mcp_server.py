"""Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0), stdlib only.

Run: `airt mcp` (via the launcher). Register it with any MCP client; the tools are the
model-callable AIRT ops from airt.bridge. Logs go to stderr; stdout carries only protocol messages.
"""
from __future__ import annotations

import json
import sys

from . import __version__, bridge

SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")
INSTRUCTIONS = ("AIRT: checklist-driven web security assessment of AUTHORIZED targets only. Read AGENTS.md "
                "in the kit for the rules. Passive tools run freely; ACTIVE tools need the analyst's "
                "one-time authorization popup. You cannot approve anything.")


def _result(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def handle(msg: dict) -> dict | None:
    """One JSON-RPC message in, one response out (None for notifications)."""
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:                                   # notification (e.g. notifications/initialized)
        return None
    params = msg.get("params") or {}
    if method == "initialize":
        from . import guard
        guard.CLIENT = guard.client_host((params.get("clientInfo") or {}).get("name")) or guard.host_from_env()
        want = params.get("protocolVersion")
        return _result(mid, {"protocolVersion": want if want in SUPPORTED else SUPPORTED[0],
                             "capabilities": {"tools": {"listChanged": False}},
                             "serverInfo": {"name": "airt", "version": __version__},
                             "instructions": INSTRUCTIONS})
    if method == "ping":
        return _result(mid, {})
    if method == "tools/list":
        return _result(mid, {"tools": [{"name": s["name"], "description": s["description"],
                                        "inputSchema": s["input_schema"]} for s in bridge.tool_specs()]})
    if method == "tools/call":
        ok, payload = bridge.invoke(params.get("name", ""), params.get("arguments") or {})
        return _result(mid, {"content": [{"type": "text", "text": bridge.dumps(payload)}], "isError": not ok})
    return _err(mid, -32601, f"method not found: {method}")


def serve(stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            resp = _err(None, -32700, "parse error")
        else:
            try:
                resp = handle(msg) if isinstance(msg, dict) else _err(None, -32600, "invalid request")
            except Exception as e:  # keep serving; report without traceback
                resp = _err(msg.get("id"), -32603, f"internal error: {type(e).__name__}")
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
    return 0
