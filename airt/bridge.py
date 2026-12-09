"""Model-facing bridge: the op registry as tool specs, plus a safe invoke.

Used by the MCP server (any MCP client: Claude Code, Codex, Claude Desktop, ...) and the API chat
client. Exposes exactly the ops a model may call: human-only ops (approval popups, trust status)
are never offered, so a model can request an approval but never grant one.
"""
from __future__ import annotations

import contextlib
import inspect
import json
import sys

from . import brief, ops, progress, redact
from .common import OpError

_OBJECT_KEYS = {"column_map", "headers"}           # JSON objects
_BOOL_KEYS = {"headed", "decline", "overwrite", "tls_verify", "full_page", "allow_fixture", "follow_redirects"}
_INT_KEYS = {"body_offset", "body_length"}
_ENUM_KEYS = {"shell": ["powershell", "cmd", "none"]}


def _bool_params(o) -> set[str]:
    """Inputs the op's function declares with a True/False default: typed boolean for the model ("true" still works,
    the ops read them with a tolerant truthy check)."""
    try:
        return {k for k, p in inspect.signature(o.fn).parameters.items() if isinstance(p.default, bool)}
    except (TypeError, ValueError):
        return set()


def _prop(key: str, bools=()) -> dict:
    if key == "items":
        return {"type": "array", "items": {"type": "object"}, "description": "inputs for each item in order"}
    if key == "argv":
        return {"type": "array", "items": {"type": "string"},
                "description": "program and arguments, run directly with shell 'none' (no quoting layer)"}
    if key in _ENUM_KEYS:
        return {"type": "string", "enum": _ENUM_KEYS[key], "description": key.replace("_", " ")}
    if key in _INT_KEYS:
        return {"type": "integer", "minimum": 0, "description": key.replace("_", " ")}
    if key in _OBJECT_KEYS:
        return {"type": "object", "description": key.replace("_", " ")}
    if key in _BOOL_KEYS or key in bools:
        return {"type": "boolean", "description": key.replace("_", " ")}
    return {"type": "string", "description": key.replace("_", " ")}


def tool_specs() -> list[dict]:
    """[{name, description, input_schema}] for every model-callable op, sorted (stable for caching)."""
    specs = []
    for name in ops.model_callable_ops():
        o = ops.OPS[name]
        doc = o.doc or name
        if o.exposure == "active":
            doc += (" [ACTIVE: sends attack or state-changing traffic; blocked until the analyst approves "
                    "`authorize_active --run-id <RUN>` in the popup, or the manifest sets active_testing: auto]")
        keys = list(o.required) + list(o.optional)
        bools = _bool_params(o)
        props = {k: _prop(k, bools) for k in keys}
        if name in brief.VIEWS:
            props["view"] = {"type": "string", "enum": ["brief", "full"],
                             "description": "brief (default) returns the compact shape; full returns everything."}
        specs.append({"name": name, "description": doc, "input_schema": {
            "type": "object", "properties": props,
            "required": list(o.required), "additionalProperties": False}})
    return specs


EMPTY_CALL = ("This call arrived with {what}. A client that loads tool schemas on demand sends a call without them "
              "when the schema is not loaded: load this tool's schema first (Claude Code: ToolSearch with "
              "\"select:mcp__airt__{name}\"), then send the call again with every argument it needs. A very long "
              "argument can be lost the same way: send smaller batches.")


def invoke(name: str, args: dict | None) -> tuple[bool, dict]:
    """Run one model-callable op. Returns (ok, payload). Never raises, never writes to stdout."""
    if name not in ops.model_callable_ops():
        return False, {"error": f"'{name}' is not available to the model", "code": "not_model_callable"}
    call_args = dict(args or {})
    view = call_args.pop("view", None)                    # the op never sees it
    sent = set(call_args)
    if view not in (None, "brief", "full"):
        return False, {"error": "view must be 'brief' or 'full'", "code": "bad_input"}
    try:
        with contextlib.redirect_stdout(sys.stderr):      # stdout may be a protocol channel
            result = ops.call(name, call_args)
        shaped = result if view == "full" else brief.shape(name, result)
        return True, progress.attach(name, call_args, shaped)         # a due progress note rides on the result
    except OpError as e:
        msg = redact.scrub(str(e))
        if e.code == "bad_input" and sent <= {"run_id"}:
            msg += " " + EMPTY_CALL.format(what="no arguments" if not sent else "only run_id", name=name)
        return False, {"error": msg, "code": e.code,
                       **({"next": redact.scrub(e.next_step)} if e.next_step else {})}
    except Exception as e:  # never leak a traceback with possible secrets
        return False, {"error": redact.scrub(f"{type(e).__name__}: {e}"), "code": "internal_error"}


def dumps(payload: dict) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)
