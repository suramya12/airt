"""CLI: python -m airt [--data-root PATH] <op> --input-key value ... | --args-json '{...}' | worker --run RUN ..."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import brief, ops, redact
from .common import OpError, data_root, projects_dir

JSON_KEYS = {"column_map", "argv"}
FLAG_KEYS = {"headed", "decline", "allow_fixture", "follow_redirects"}
MAX_ARG_FILE = 1024 * 1024


def _emit(obj, code=0):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return code


def _error(msg, code="error"):
    return _emit({"error": redact.scrub(str(msg)), "code": code}, 2)


def _read_arg_file(path: str) -> str:
    """UTF-8 text of an @file / --args-file argument. AIRT's own data and credential folders are
    refused so a file reference cannot carry them into a request or command."""
    try:
        p = Path(path).expanduser().resolve()
        for root in (data_root().resolve(), projects_dir().resolve()):
            if p == root or root in p.parents:
                if root == data_root().resolve() or "credentials" in p.relative_to(root).parts:
                    raise OpError("argument files cannot come from AIRT's data or credential folders", "bad_input")
        if p.stat().st_size > MAX_ARG_FILE:
            raise OpError(f"argument file is larger than {MAX_ARG_FILE} bytes", "bad_input")
        return p.read_text(encoding="utf-8-sig")
    except (OSError, ValueError) as exc:
        raise OpError(f"cannot read UTF-8 argument file '{path}': {exc}", "bad_input") from exc


def _split_header(text: str) -> tuple[str, str]:
    name, sep, value = text.partition(":")
    if not sep or not name.strip():
        raise OpError("--header needs 'Name: value'", "bad_input")
    return name.strip(), value.strip()


def _parse_op_args(tokens: list[str], op_name: str = "") -> dict:
    """--key value pairs. A value `@path` is replaced by that UTF-8 file's content (`@@x` is the
    literal `@x`); --args-file F / --args-json J (or `-` for stdin) load a JSON object of inputs;
    --header 'Name: value' is repeatable and fills the headers object."""
    args: dict = {}
    header_lines: list[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if not t.startswith("--"):
            raise OpError(f"unexpected argument '{t}'; inputs are --key value", "bad_input")
        key = t[2:].replace("-", "_")
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if key in FLAG_KEYS and (nxt is None or nxt.startswith("--")):
            args[key] = True
            i += 1
            continue
        if nxt is None:
            raise OpError(f"{t} needs a value", "bad_input")
        i += 2
        if key == "args_file":
            nxt, key = _read_arg_file(nxt), "args_json"
        elif key == "args_json" and nxt == "-":
            nxt = sys.stdin.read()
        elif nxt.startswith("@@"):
            nxt = nxt[1:]
        elif nxt.startswith("@"):
            nxt = _read_arg_file(nxt[1:])
        if key == "args_json":
            try:
                extra = json.loads(nxt)
            except ValueError as e:
                raise OpError(f"{t} is not valid JSON: {e}", "bad_input")
            if not isinstance(extra, dict):
                raise OpError(f"{t} must be a JSON object", "bad_input")
            args.update(extra)
        elif key == "header":
            header_lines.append(nxt)
        else:
            if key in JSON_KEYS:
                try:
                    nxt = json.loads(nxt)
                except ValueError as e:
                    raise OpError(f"--{key.replace('_', '-')} must be JSON: {e}", "bad_input")
            args[key] = nxt
    if header_lines:
        headers = args.get("headers") or {}
        if isinstance(headers, str):
            try:
                headers = json.loads(headers)
            except ValueError as e:
                raise OpError(f"--headers must be a JSON object: {e}", "bad_input")
        if not isinstance(headers, dict):
            raise OpError("--headers must be a JSON object", "bad_input")
        args["headers"] = {**headers, **dict(_split_header(h) for h in header_lines)}
    return args


def _worker_cmd(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="airt worker")
    p.add_argument("--run", required=True)
    p.add_argument("--foreground", action="store_true")
    p.add_argument("--until-idle", action="store_true")
    p.add_argument("--headed", action="store_true")
    a = p.parse_args(argv)
    if a.foreground:
        from .worker import main_worker

        return main_worker(a.run, headed=a.headed, until_idle=a.until_idle)
    return _emit(ops.call("run_worker", {"run_id": a.run, "headed": a.headed}))


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    try:
        if "--data-root" in argv:
            i = argv.index("--data-root")
            if i + 1 >= len(argv):
                raise OpError("--data-root needs a path", "bad_input")
            os.environ["AIRT_DATA_ROOT"] = argv[i + 1]
            del argv[i:i + 2]
        if not argv or argv[0] == "start":
            from .launcher import start
            return start(argv[1:])
        if argv[0] == "ui":
            from .ui import serve
            if argv[1:]:
                raise OpError("Usage: airt ui", "bad_input")
            return serve()
        if argv[0] in ("-h", "--help"):
            return _emit({"operations": {n: {"required": list(o.required), "optional": list(o.optional),
                                             "doc": o.doc} for n, o in sorted(ops.OPS.items())},
                          "also": ["start [--menu | --builtin]", "ui (local chat)", "worker --run RUN [--foreground] [--until-idle] [--headed]", "mcp  (MCP server over stdio)", "chat (terminal chat)",
                          "integrate [--into FOLDER]  (wire the kit into Claude Code, or into another project folder)",
                          "hook-stop  (Claude Code Stop hook: the coverage gate)",
                          "hook-guard --host claude|codex  (PreToolUse hook: AIRT is the only route to the target)"]})
        name, rest = argv[0], argv[1:]
        if name == "worker":
            return _worker_cmd(rest)
        if name == "mcp":                      # MCP server over stdio for Claude Code, Codex, other clients
            from .mcp_server import serve
            return serve()
        if name == "integrate":                # wire into Claude Code / Codex (run by setup); --into <folder>
            from .integrate import main as integrate_main
            return integrate_main(rest)
        if name == "hook-stop":                # Claude Code Stop hook: the coverage gate (never traps on errors)
            try:
                from .coverage import hook_stop_main
                return hook_stop_main()
            except Exception:
                return 0
        if name == "hook-guard":               # normally answered in __main__ before this module loads
            from .guard import hook_main
            return hook_main(rest)
        if name == "chat":                     # terminal chat over the Anthropic API
            from .chat import main as chat_main
            return chat_main()
        op_args = _parse_op_args(rest, name)
        view = op_args.pop("view", "full")                 # the launcher prints everything unless asked for the brief
        if view not in ("brief", "full"):
            raise OpError("--view must be brief or full", "bad_input")
        result = ops.call(name, op_args)
        if view == "brief":
            result = brief.shape(name, result)
        # An unconfirmed decision is not a success: exit 2 so scripts cannot mistake it for an approval.
        return _emit(result, 2 if name == "decide" and result.get("status") == "pending" else 0)
    except OpError as e:
        return _error(e, e.code)
    except Exception as e:  # never leak a traceback with possible secrets
        return _error(f"{type(e).__name__}: {e}", "internal_error")


if __name__ == "__main__":
    raise SystemExit(main())
