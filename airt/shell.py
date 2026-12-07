"""`run_shell`: autonomous mode only. The model runs a shell command or pentest tool on this
computer; its web traffic is forced through AIRT's scope proxy.

Needs `autonomy: full` in the manifest and the run's popup approval (which names this power);
after that it runs without asking. Per call AIRT: refuses while the run is paused/stopped,
enforces a command budget and timeout (kills the process tree), runs in a per-run work folder
with a minimal environment (no inherited secrets) and HTTP(S)_PROXY set to the scope proxy,
records the command, output, and every allowed/blocked connection as evidence and events.
Limit: a program that ignores proxy settings (raw sockets, some scanners) is not blocked on
plain Windows. See docs/TRUST-BOUNDARY.md.
Sealed runner (config `runner.mode: docker`, airt/runner.py): the command runs in a container whose only network
path is the scope proxy; if docker mode is configured (or the manifest sets `autonomy.isolation: required`) but not
available, nothing runs (`isolation_unavailable`), never a silent fall back to the host.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

from . import authz, evidence, redact, runner, sessions, toolbelt
from .adapters.burp import chain_active
from .common import OpError, data_root, data_root_flag
from .ops import op
from .proxy import ScopeProxy
from .scope import load_manifest
from .store import Store
from .traffic import TrafficRecorder

KEEP_ENV = ("SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP", "USERPROFILE", "HOME",
            "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH", "PROCESSOR_ARCHITECTURE",
            "NUMBER_OF_PROCESSORS", "OS", "LANG", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA")
HEAD, TAIL = 2000, 6000


def _env(proxy_url: str) -> dict:
    env = {k: os.environ[k] for k in KEEP_ENV if k in os.environ}
    env["PATH"] = toolbelt.search_path()               # <kit>/tools, its sub folders and the venv scripts first
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[k] = env[k.lower()] = proxy_url
    env["NO_PROXY"] = env["no_proxy"] = ""
    env["PYTHONIOENCODING"] = "utf-8"
    return env


SHELLS = ("powershell", "cmd", "none")


def _argv(command: str):
    """Process arguments for a command string. `cmd` returns one raw string: cmd.exe has its own
    quoting rules, so the list-to-command-line conversion must not add a second layer."""
    if sys.platform == "win32":
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command]
    return ["/bin/sh", "-c", command]


def _launch(shell, command, argv):
    """What to pass to Popen, and the text recorded as the command. shell=None: platform default."""
    if shell == "none":
        return argv, subprocess.list2cmdline(argv)
    if shell == "cmd":
        if sys.platform != "win32":
            raise OpError("shell 'cmd' is only available on Windows", "bad_input")
        return f'cmd.exe /d /s /c "{command}"', command
    if shell == "powershell" and sys.platform != "win32":
        raise OpError("shell 'powershell' is only available on Windows; omit shell to use /bin/sh", "bad_input")
    return _argv(command), command


def _argv_list(argv) -> list[str]:
    if isinstance(argv, str):
        try:
            argv = json.loads(argv)
        except ValueError as e:
            raise OpError(f"argv must be a JSON array of strings: {e}", "bad_input")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv) or not argv[0].strip():
        raise OpError("argv must be a non-empty JSON array of strings (program first)", "bad_input")
    if sum(len(a) for a in argv) > 8000 or any("\x00" in a for a in argv):
        raise OpError("argv is too long (8000 characters) or contains a NUL byte", "bad_input")
    return argv


def _kill_tree(p: subprocess.Popen) -> None:
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
    else:
        p.kill()


def _run_sealed(rt, run_id, px, plan, shell, command, argv, work, timeout):
    """One command in the sealed container runner. Returns (exit code, output bytes, timed_out, recorded command,
    container facts). The docker CLI inherits the host environment; the container gets only the `-e` values."""
    with runner.Sealed(rt, run_id, px.port) as sealed:
        if plan is not None:
            argv = plan.final_argv(sealed.proxy_url)
            command = subprocess.list2cmdline(argv)
            inner = argv
        elif shell == "none":
            inner = argv
        else:
            inner = ["/bin/sh", "-c", command]
        name = sealed.new_name()
        call = sealed.popen_argv(inner, work, name)
        p = subprocess.Popen(call, cwd=str(work), env=dict(os.environ), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        timed_out = False
        try:
            out, _ = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            sealed.kill(name)                                  # docker kill; --rm then removes the container
            _kill_tree(p)
            out, _ = p.communicate()
            sealed.remove(name)
        info = {"image": rt.image, "network": sealed.network, "relay": sealed.relay, "name": name,
                "proxy_bind": rt.bind, "proxy_port": px.port, "limits": {"memory": rt.cfg["memory"], "cpus": rt.cfg["cpus"],
                                                  "pids": rt.cfg["pids"]}}
    return p.returncode, out, timed_out, command, info


def _excerpt(text: str) -> tuple[str, bool]:
    if len(text) <= HEAD + TAIL:
        return text, False
    return text[:HEAD] + f"\n... [{len(text) - HEAD - TAIL} characters omitted] ...\n" + text[-TAIL:], True


@op(("run_id",), ("command", "purpose", "timeout_s", "row_id", "shell", "argv"),
    "AUTONOMOUS MODE. Run a shell command or pentest tool (PowerShell on Windows, sh elsewhere) "
    "in the run's work folder. shell is powershell (default on Windows), cmd, or none: with none, argv "
    "(a JSON array of strings, program first) runs directly with no shell and no quoting layer; command "
    "is then not used. HTTP(S) traffic goes through AIRT's scope proxy: out-of-scope hosts "
    "and redirects are refused (403, X-AIRT-Blocked). Use proxy-aware tools; tell TLS tools to accept "
    "the target's certificate if the manifest disables TLS verification. Returns exit code and output.",
    exposure="active")
def run_shell(run_id, command=None, purpose=None, timeout_s=None, row_id=None, shell=None, argv=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"], run_started_at=run["created_at"])
        if not scope.autonomous:
            raise OpError("shell commands need autonomous mode; the analyst must set `autonomy: full` in the "
                          "manifest (a new run then needs approval)", "autonomy_off")
        ok, reason, _ = authz.is_authorized(store, run, "active")
        if not ok:
            raise OpError(f"autonomous mode needs the analyst's run approval ({reason}); ask them to run "
                          f"`authorize_active --run-id {run_id}{data_root_flag()}`", "active_not_authorized")
        if run["status"] in ("paused", "stopping", "stopped"):
            raise OpError(f"run {run_id} is {run['status']}; nothing runs until it is resumed", "run_not_active")
        ok, why = scope.check_window()
        if not ok:
            raise OpError(why, "out_of_window")
        shell = None if shell in (None, "") else str(shell).strip().lower()
        if shell is not None and shell not in SHELLS:
            raise OpError(f"shell must be one of {list(SHELLS)}", "bad_input")
        rt = runner.preflight(scope, run_id, store)             # None: host mode (as before); else the sealed runtime
        if rt is not None and shell in ("powershell", "cmd"):
            raise OpError(f"shell '{shell}' is host-mode only; the sealed runner runs commands with /bin/sh (omit "
                          "shell) or an argv array (shell 'none')", "bad_input")
        if shell == "none":
            if command not in (None, ""):
                raise OpError("shell 'none' runs argv; do not pass command", "bad_input")
            argv = _argv_list(argv)
            command = subprocess.list2cmdline(argv)
        else:
            if argv not in (None, "", []):
                raise OpError("argv needs shell 'none'", "bad_input")
            command = str(command or "").strip()
            if not command or len(command) > 8000:
                raise OpError("command must be 1 to 8000 characters", "bad_input")
        if redact.contains(command):
            raise OpError("command contains a registered secret; AIRT will not run it", "secret_in_request")
        work = store.data_root / "workspace" / run_id
        work.mkdir(parents=True, exist_ok=True)
        plan = None
        try:
            if shell == "none":
                plan = toolbelt.screen(argv, scope, work, container=rt is not None)
            else:
                known = toolbelt.invokes_known_tool(command)
                if known:
                    raise toolbelt.use_argv_error(known[0], known[1], command)
        except OpError as e:
            if e.code in ("tool_flag_forbidden", "out_of_scope", "use_argv", "tool_file_outside_work"):
                store.emit(run_id, "toolbelt.refused", {"code": e.code, "reason": str(e)[:300]})
            raise
        au = scope.autonomy
        used = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='shell.run'",
                                  (run_id,)).fetchone()[0]
        if used >= au["max_shell_commands"]:
            raise OpError(f"shell command budget used up ({used}/{au['max_shell_commands']})", "budget_exhausted")
        try:
            timeout = max(1, min(int(timeout_s or au["shell_timeout_s"]), au["shell_timeout_s"]))
        except ValueError:
            raise OpError("timeout_s must be an integer", "bad_input")

        recorder = TrafficRecorder(scope, run_id)
        values = sessions.redaction_values(store, run_id)

        def safe_block(block):
            return {k: redact.output(v, values)[0] if isinstance(v, str) else v for k, v in block.items()}

        def log(kind, data):
            recorder(kind, data)                       # allowed requests become `traffic` surfaces (best effort)
            if kind == "blocked":
                store_ev = Store(data_root())
                try:
                    store_ev.emit(run_id, "scope.blocked", {"via": "shell_proxy", **safe_block(data)})
                finally:
                    store_ev.close()

        mr = scope.budgets.get("max_requests")
        left = None if mr is None else max(0, int(mr) - int(run["requests_used"]))
        burp = chain_active()          # Burp chaining: the scope proxy still checks first
        container = None
        with ScopeProxy(scope, on_event=log, max_requests=left, upstream=burp["proxy"] if burp else None,
                        bind=rt.bind if rt else "127.0.0.1") as px:
            if rt is not None:
                rc, out, timed_out, command, container = _run_sealed(rt, run_id, px, plan, shell, command, argv,
                                                                     work, timeout)
            else:
                if plan is not None:
                    argv = plan.final_argv(px.url)
                    command = subprocess.list2cmdline(argv)
                popen_args, command = _launch(shell, command, argv)
                p = subprocess.Popen(popen_args, cwd=str(work), env=_env(px.url), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                timed_out = False
                try:
                    out, _ = p.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _kill_tree(p)
                    out, _ = p.communicate()
                rc = p.returncode
        recorder.flush()
        values.update(sessions.redaction_values(store, run_id))
        text, withheld = redact.output((out or b"").decode("utf-8", "replace"), values)
        safe_command, _ = redact.output(command, values)
        safe_purpose, _ = redact.output(str(purpose or ""), values)
        excerpt, truncated = _excerpt(text)
        blocked = [safe_block(record) for record in px.blocked[:50]]
        observation = {"command": safe_command, "shell": shell or "default", "purpose": safe_purpose,
                       "exit_code": rc, "isolation": "docker" if rt else "host",
                       "timed_out": timed_out, "timeout_s": timeout, "output": excerpt,
                       "output_chars": len(text), "output_truncated": truncated, "work_dir": str(work),
                       "proxy": {"allowed": px.allowed, "blocked": blocked}, "via_burp": bool(burp)}
        if container is not None:
            observation["container"] = container
        if plan is not None:
            observation["toolbelt"] = {"tool": plan.tool, "injected": plan.injected + plan.clamped,
                                       "direct_connection": plan.direct, "proxy_mode": plan.proxy_mode,
                                       "notes": plan.notes}
        rec = evidence.store_json(store.data_root, observation, adapter="run_shell", run_id=run_id,
                                  row_id=row_id or "", environment=scope.environment, build=run["build"],
                                  account_alias="anonymous", extra={"author": "model", "secrets_withheld": withheld})
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter",
                                                          "run_id", "row_id", "ts_utc")}, replace=True)
            store.charge_requests(run_id, px.count)
            store.emit(run_id, "shell.run", {"command": safe_command[:500], "exit_code": rc,
                                             "isolation": "docker" if rt else "host",
                                             "timed_out": timed_out, "evidence": rec["id"],
                                             "proxy_allowed": px.allowed, "proxy_blocked": len(px.blocked),
                                             "purpose": safe_purpose[:200], "secrets_withheld": withheld})
            if plan is not None:
                store.emit(run_id, "toolbelt.injected", {"tool": plan.tool, "injected": plan.injected + plan.clamped,
                                                        "direct_connection": plan.direct, "evidence": rec["id"]})
        out = {"run_id": run_id, "evidence_id": rec["id"], "exit_code": rc, "timed_out": timed_out,
               "isolation": "docker" if rt else "host",
                "output": excerpt, "output_truncated": truncated, "secrets_withheld": withheld, "work_dir": str(work),
                "proxy": {"allowed": px.allowed, "blocked": blocked[:20]}, "via_burp": bool(burp),
                "budget": {"used": used + 1, "max": au["max_shell_commands"]}}
        if plan is not None:
            out["toolbelt"] = {"tool": plan.tool, "injected": plan.injected + plan.clamped,
                               "direct_connection": plan.direct, "notes": plan.notes}
            if plan.direct:
                out["direct_connection"] = True
        return out
    finally:
        store.close()
