"""The harness guard: AIRT operations are the only route to the target in Claude Code and Codex.

Both clients run a command before every tool call (a PreToolUse hook) and hand it the call as JSON on stdin.
`airt hook-guard --host claude|codex` is that command. While the session has an AIRT run that is not finished, it
refuses the client's own shell (except this kit's launcher), web fetch, browser tools, and edits to AIRT's own
files. The refusal is exit code 2 with the reason on stderr, which both clients treat as "do not run this call".

The hook also proves that it runs: every AIRT call it sees leaves a heartbeat. `start_engagement` and `branch_run`
refuse to start a run from Claude Code or Codex without a fresh heartbeat of their own call (check_start), and say
how to install the guard.

This module is imported on every tool call of the client, so it imports nothing heavy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sqlite3
import sys
import time
from pathlib import Path

from .common import OpError, data_root, kit_root

HEARTBEAT_SECONDS = 120
DONE = ("finished", "stopped")
HOSTS = {"claude": "Claude Code", "codex": "Codex"}
SHELL_TOOLS = {"bash", "powershell", "shell", "local_shell", "exec_command", "shell_command", "unified_exec"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit", "apply_patch"}
FETCH_TOOLS = {"webfetch", "web_fetch", "fetch", "fetch_url", "open_url"}
# The client's own tools that cannot reach a target: reading, searching, planning, asking, starting a subagent
# (its calls pass this guard too). Writing is checked separately. While a run is open every tool that is not
# here, not a write and not an AIRT operation is refused, known or not.
HARMLESS_TOOLS = {"read", "glob", "grep", "ls", "notebookread", "read_file", "list_dir", "grep_files", "view_image",
                  "todowrite", "todoread", "taskcreate", "taskupdate", "tasklist", "taskget", "update_plan",
                  "task", "agent", "askuserquestion", "enterplanmode", "exitplanmode", "skill", "toolsearch",
                  "websearch", "web_search", "killshell"}
# The desktop app's own bookkeeping: the task list under a reply, the closing summary, a chapter mark. They reach
# nothing outside the app, so a run does not close them.
APP_TOOLS = {"mcp__ccd_turn__update_plan", "mcp__ccd_turn__wrap_up", "mcp__ccd_session__mark_chapter"}
# Names of MCP servers that are a second route to a target. Used only to report them in a Codex configuration.
BROWSER = re.compile(r"(?i)browser|chrome|playwright|puppeteer|selenium|webdriver|fetch|curl|http")
LAUNCHERS = ("airt.sh", "airt.ps1", "airt.cmd")
# The guard's own configuration: where the hook and the MCP server are declared. No session writes these, with or
# without a run; `airt integrate` does, and the analyst.
CONFIG_DIRS = (".claude", ".codex")
CONFIG_FILES = (*LAUNCHERS, ".mcp.json")
PROTECTED_DIRS = ("airt", "runner", ".claude", ".codex", ".agents", "projects")
PROTECTED_FILES = (*LAUNCHERS, "config.yaml", ".mcp.json", "AGENTS.md", "CLAUDE.md")
# Operations only the analyst runs, in their own terminal (the approval popup, a visible browser, a file attach).
HUMAN_ONLY = ("amend_scope", "attach_artifact", "authorize_active", "browser_login", "cleanup_runs",
              "confirm_secret_status",
              "decide", "decide_retest", "import_detections", "import_secret_queue", "leave_marker",
              "record_detection", "review_finding", "trust_status")
ROUTE = ("During an AIRT run the only route to the target is an AIRT operation. Use the airt tools "
         "(mcp__airt__<operation>) or this kit's launcher with one operation; run commands and pentest tools with "
         "the run_shell operation, which sends their traffic through the scope proxy.")

# A shell command that sets a guard switch or names the guard's state file. Refused in every session, run or not.
SWITCH = re.compile(r"(?i)AIRT_GUARD\w*['\"\]\s]*=|env:AIRT_GUARD|\b(?:setx?|export|declare|unset)\s+(?:-\w+\s+)*"
                    r"['\"]?AIRT_GUARD|guard[\\/]+heartbeat\.json|guard[\\/]+session-")

# A shell command that names the guard's configuration. Refused in every session, like the write tools.
CONFIG_SHELL = re.compile(r"(?i)\.claude[\\/]+settings(?:\.local)?\.json|\.codex[\\/]+(?:hooks\.json|config\.toml)|\.mcp\.json")

CLIENT: str | None = None          # set by the MCP server from the client's name at initialize


# ----------------------------------------------------------------------------- which client is driving AIRT
def client_host(name: str | None) -> str | None:
    n = str(name or "").lower()
    if "claude" in n and ("code" in n or "desktop" in n or n.strip() in ("claude", "claude-ai")):
        return "claude"
    if "codex" in n:
        return "codex"
    return None


def host_from_env(env=None) -> str | None:
    """Best effort for the launcher route: the variables these clients set for the commands they start."""
    env = os.environ if env is None else env
    if env.get("CLAUDECODE") or env.get("CLAUDE_CODE_ENTRYPOINT"):
        return "claude"
    if any(k.startswith(("CODEX_SANDBOX", "CODEX_THREAD", "CODEX_SESSION")) for k in env):
        return "codex"
    return None


def current_host(env=None) -> str | None:
    return CLIENT or host_from_env(env)


# ----------------------------------------------------------------------------- state
def _dir() -> Path:
    d = data_root() / "guard"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _session_file(session_id: str) -> Path:
    return _dir() / ("session-" + hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:20] + ".json")


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path: Path, data: dict) -> None:
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, path)


def _runs() -> list[dict]:
    db = data_root() / "airt.db"
    if not db.is_file():
        return []
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=5)
    try:
        return [{"run_id": r[0], "status": r[1], "created_at": r[2]} for r in
                conn.execute("SELECT run_id, status, created_at FROM runs")]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def active_runs(session: dict) -> list[str]:
    """The session's runs that are not finished: the runs it named, and the runs created since it first started one."""
    named, since = set(session.get("runs") or []), session.get("first_start")
    out = []
    for r in _runs():
        mine = r["run_id"] in named or bool(since and str(r["created_at"] or "")[:19] >= since[:19])
        if mine and r["status"] not in DONE:
            out.append(r["run_id"])
    return out


def heartbeat() -> dict:
    return _read(_dir() / "heartbeat.json")


# ----------------------------------------------------------------------------- reading one tool call
def _tokens(command: str, powershell: bool) -> list[str] | None:
    """Words of ONE simple command, or None when the text is anything more: an operator, a substitution, a second
    line. Quotes are honoured, so a URL with & inside quotes stays one word."""
    text = command.strip()
    if not text or "\n" in text or "\r" in text or "`" in text or "$(" in text or "<(" in text:
        return None
    if powershell:
        text = re.sub(r"^&\s*", "", text).replace("\\", "/")
        if re.search(r"(?<![\w/.:-])@\(|\$\{", text):
            return None
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words = list(lex)
    except ValueError:
        return None
    if any(w and set(w) <= set("();<>|&") for w in words):
        return None
    return words


def _same(a: Path, b: Path) -> bool:
    x, y = str(a), str(b)
    return x.lower() == y.lower() if os.name == "nt" else x == y


def _resolve(text: str, cwd: str) -> Path | None:
    t = text.strip().strip('"').strip("'")
    if not t or "$" in t or "%" in t or "~" in t:
        return None
    m = re.match(r"^/([A-Za-z])/(.*)$", t)                 # Git Bash drive path
    if m and os.name == "nt":
        t = f"{m.group(1).upper()}:/{m.group(2)}"
    p = Path(t)
    try:
        return (p if p.is_absolute() else Path(cwd or ".") / p).resolve()
    except (OSError, ValueError):
        return None


def launcher_call(command: str, cwd: str, powershell: bool = False) -> dict | None:
    """{op, run_id} when the command is exactly one call of this kit's own launcher, else None."""
    words = _tokens(command, powershell)
    if not words:
        return None
    if words[0] in ("sh", "bash", "pwsh", "powershell", "powershell.exe", "pwsh.exe"):
        words = words[1:]
        while words and words[0].lower() in ("-file", "-f", "-noprofile", "-nologo", "-executionpolicy", "bypass"):
            words = words[1:]
    if len(words) < 2 or "=" in words[0]:
        return None
    path = _resolve(words[0], cwd)
    kit = kit_root()
    if path is None or not any(_same(path, (kit / name).resolve()) for name in LAUNCHERS):
        return None
    args = words[1:]
    if args[0] == "--data-root":                           # another data folder would be another set of runs
        return None
    run_id = None
    for i, a in enumerate(args):
        if a in ("--run-id", "--run_id", "--run") and i + 1 < len(args):
            run_id = args[i + 1]
    return {"op": args[0], "run_id": run_id}


def _patch_paths(text: str) -> list[tuple[str, str]]:
    return re.findall(r"(?m)^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$", text or "")


def written_paths(tool: str, tool_input: dict) -> list[str]:
    out = [str(tool_input[k]) for k in ("file_path", "notebook_path", "path") if tool_input.get(k)]
    if tool == "apply_patch":
        for value in tool_input.values():
            if isinstance(value, str):
                out += [a or b for a, b in _patch_paths(value)]
    return out


def _parts_under(p: Path, base: Path) -> tuple[str, ...] | None:
    """Path parts of p below base, () for base itself, None when p is elsewhere."""
    a, b = str(p), str(base)
    if os.name == "nt":
        a, b = a.lower(), b.lower()
    if a == b:
        return ()
    b = b.rstrip("/" + os.sep) + os.sep
    return tuple(Path(a[len(b):]).parts) if a.startswith(b) else None


def protected(path_text: str, cwd: str) -> str | None:
    """Why this path may not be written during a run, or None."""
    p = _resolve(path_text, cwd)
    if p is None:
        return "its path cannot be resolved"
    if _parts_under(p, data_root().resolve()) is not None:
        return "it is inside AIRT's data folder"
    parts = _parts_under(p, kit_root().resolve())
    if parts and (parts[0].lower() in PROTECTED_DIRS or
                  (len(parts) == 1 and parts[0].lower() in tuple(f.lower() for f in PROTECTED_FILES))):
        return "it is part of AIRT itself (source, skills, manifests, launcher or guard configuration)"
    return None


def guard_config(path_text: str, cwd: str) -> bool:
    """True when the path is part of the guard's configuration, in the kit or in the session's project folder."""
    p = _resolve(path_text, cwd)
    if p is None:
        return False
    for base in {kit_root().resolve(), Path(cwd).resolve() if cwd else kit_root().resolve()}:
        parts = _parts_under(p, base)
        if parts and (parts[0].lower() in CONFIG_DIRS or (len(parts) == 1 and parts[0].lower() in CONFIG_FILES)):
            return True
    return False


def _allowed_by_analyst(tool: str, env) -> bool:
    extra = str(env.get("AIRT_GUARD_TOOL_ALLOW") or "")
    try:
        return bool(extra and re.fullmatch(extra, tool))
    except re.error:
        return False


# ----------------------------------------------------------------------------- the decision
def decide(event: dict, host: str, env=None) -> tuple[bool, str]:
    """(allow, reason). Also keeps the session's state and the heartbeat."""
    env = os.environ if env is None else env
    tool = str(event.get("tool_name") or "")
    low = tool.lower()
    given = event.get("tool_input")
    tool_input: dict = given if isinstance(given, dict) else {}
    session_id = str(event.get("session_id") or "unknown")
    cwd = str(event.get("cwd") or os.getcwd())
    is_shell = low in SHELL_TOOLS
    command = tool_input.get("command")
    if isinstance(command, list):
        command = " ".join(shlex.quote(str(c)) for c in command)
    command = str(command or "")

    airt_call = None
    if low.startswith("mcp__airt__"):
        airt_call = {"op": tool[len("mcp__airt__"):], "run_id": tool_input.get("run_id")}
    elif is_shell:
        airt_call = launcher_call(command, cwd, powershell=low == "powershell")
        if SWITCH.search(command):
            return False, ("The guard's switches (AIRT_GUARD, AIRT_GUARD_SHELL_ALLOW) and its state files belong "
                           "to the analyst: they are set in the analyst's own environment, never from a session.")
        if CONFIG_SHELL.search(command) and str(env.get("AIRT_GUARD") or "").lower() != "off":
            return False, ("This command names the guard's configuration (the hook settings or the MCP server file). "
                           "A session does not touch it from its shell, with or without a run: read it with the "
                           "file tools; `airt integrate` writes it, and the analyst.")

    if low in WRITE_TOOLS:                                  # the guard's own state is never a session's to write
        for target in written_paths(low, tool_input):
            p = _resolve(target, cwd)
            if p is not None and _parts_under(p, _dir().resolve()) is not None:
                return False, f"{target} is the guard's own state; only AIRT writes it."
            if guard_config(target, cwd) and str(env.get("AIRT_GUARD") or "").lower() != "off":
                return False, (f"{target} is the guard's configuration (the hook, the MCP server, the launcher). "
                               "A session does not change it, with or without a run: `airt integrate` writes it, "
                               "and the analyst.")
    path = _session_file(session_id)
    session = _read(path)
    if airt_call:
        if is_shell and airt_call["op"] in HUMAN_ONLY:
            return False, (f"{airt_call['op']} is run by the analyst in their own terminal, not from this session. "
                           "Ask them to run it, then check authz_status or waiting.")
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        session.update({"session_id": session_id, "host": host, "cwd": cwd, "seen_at": now,
                        "data_root": str(data_root())})
        if airt_call.get("run_id"):
            session["runs"] = sorted(set(session.get("runs") or []) | {str(airt_call["run_id"])})[-50:]
        if airt_call["op"] in STARTS and not session.get("first_start"):
            session["first_start"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 5))
        _write(path, session)
        _write(_dir() / "heartbeat.json", {"ts": time.time(), "host": host, "op": airt_call["op"], "cwd": cwd,
                                           "session": session_id[:64], "route": "shell" if is_shell else "mcp",
                                           "permission_mode": event.get("permission_mode")})
        return True, "AIRT operation"
    if not session:
        return True, "no AIRT run in this session"
    if str(env.get("AIRT_GUARD") or "").lower() == "off":
        return True, "the analyst turned the guard off (AIRT_GUARD=off)"
    runs = active_runs(session)
    if not runs:
        return True, "no unfinished AIRT run in this session"

    def no(why: str) -> tuple[bool, str]:
        _log(runs[-1], tool, why, command or json.dumps(tool_input)[:300], host)
        return False, f"{why} {ROUTE} (run {runs[-1]} is not finished; finish it with complete_run or stop.)"

    if is_shell:
        extra = str(env.get("AIRT_GUARD_SHELL_ALLOW") or "")
        if extra and _tokens(command, low == "powershell") and re.fullmatch(extra, command.strip()):
            return True, "allowed by the analyst (AIRT_GUARD_SHELL_ALLOW)"
        return no("The client's own shell is closed while an AIRT run is open.")
    if low in FETCH_TOOLS:
        return no("Web fetch is closed while an AIRT run is open.")
    if low in WRITE_TOOLS:
        for target in written_paths(low, tool_input):
            why = protected(target, cwd)
            if why:
                return no(f"{target} cannot be changed during a run: {why}.")
        return True, "a write outside AIRT's own files"
    if low in HARMLESS_TOOLS or low in APP_TOOLS:
        return True, "not a route to the target"
    if _allowed_by_analyst(tool, env):
        return True, "allowed by the analyst (AIRT_GUARD_TOOL_ALLOW)"
    if low.startswith("mcp__"):
        return no("Tools of other MCP servers (browser, fetch, shell, desktop control and the rest) are closed "
                  "while an AIRT run is open.")
    return no(f"{tool} is not on the guard's list of tools that cannot reach a target, so it is closed while an "
              "AIRT run is open.")


def _log(run_id: str, tool: str, why: str, detail: str, host: str) -> None:
    """A refusal goes into the run's audit log. Never let logging change the decision."""
    try:
        from . import redact
        from .store import Store
        store = Store(data_root())
        try:
            store.emit(run_id, "guard.blocked", {"host": host, "tool": tool, "reason": why,
                                                 "call": redact.scrub(detail)[:300]})
        finally:
            store.close()
    except Exception:                                      # noqa: BLE001 (the refusal itself still stands)
        pass


def hook_main(argv: list[str], stdin=None, stderr=None) -> int:
    """`airt hook-guard --host claude|codex`. 0 lets the call run, 2 refuses it. A broken guard has the same
    default as a working one: it lets AIRT's operations and the harmless tools run and refuses everything else."""
    stdin, stderr = stdin or sys.stdin, stderr or sys.stderr
    host = argv[argv.index("--host") + 1] if "--host" in argv[:-1] else "claude"
    event: dict = {}
    try:
        raw = stdin.read()
        loaded = json.loads(raw) if raw.strip() else {}
        event = loaded if isinstance(loaded, dict) else {}
        allow, reason = decide(event, host)
    except Exception as e:                                 # noqa: BLE001
        low = str(event.get("tool_name") or "").lower()
        safe = low.startswith("mcp__airt__") or low in HARMLESS_TOOLS
        allow, reason = safe, f"the AIRT guard failed ({type(e).__name__}), so this call is refused. {ROUTE}"
    if allow:
        return 0
    stderr.write("AIRT guard: " + reason + "\n")
    return 2


# ----------------------------------------------------------------------------- the startup self-test
def install_hint(host: str) -> str:
    launcher = ".\\airt.cmd" if os.name == "nt" else "./airt.sh"
    name = HOSTS.get(host, host)
    extra = (" Codex must also trust this project folder and its hooks (it asks once), and run without full access."
             if host == "codex" else " Claude Code must be restarted in this folder so it loads the hook.")
    return (f"Install it with `{launcher} integrate` (for another project folder: `{launcher} integrate --into "
            f"<folder>`), then restart {name}.{extra} `guard_status` shows what is missing. See docs/GUARD.md.")


STARTS = ("start_engagement", "branch_run")         # the operations that create a run


def check_start(env=None, op: str = "start_engagement") -> dict:
    """Called by start_engagement and by branch_run (with its own name). In Claude Code or Codex a run starts only
    when the guard hook has just seen this very call. Other clients, the built-in chat and a plain terminal need no
    guard."""
    env = os.environ if env is None else env
    host = current_host(env)
    if host is None:
        return {"host": "other", "guard": "not_required"}
    if str(env.get("AIRT_GUARD") or "").lower() == "off":
        return {"host": host, "guard": "disabled_by_analyst"}
    hb = heartbeat()
    age = time.time() - float(hb.get("ts") or 0)
    if hb.get("op") != op or age > HEARTBEAT_SECONDS or age < -5:
        raise OpError(f"guard_missing: AIRT is being driven from {HOSTS[host]}, and its guard hook did not see this "
                      "call. Without the guard the model could reach the target outside AIRT (its own shell, web "
                      "fetch, a browser tool), so no run is started. " + install_hint(host), "guard_missing")
    if hb.get("host") == "codex":
        problems = codex_problems(Path(str(hb.get("cwd") or ".")), env)
        if hb.get("permission_mode") == "bypassPermissions":
            problems.insert(0, "Codex runs in full-access mode, which turns its sandbox off")
        if problems:
            raise OpError("guard_missing: the Codex sandbox does not close the network outside AIRT: "
                          + "; ".join(problems) + ". " + install_hint("codex"), "guard_missing")
    return {"host": host, "guard": "verified", "hook_seen_seconds_ago": round(age, 1), "route": hb.get("route")}


# ----------------------------------------------------------------------------- configuration checks
GUARD_COMMAND_MARK = "hook-guard"
ASK_RULES = ["WebFetch", "Bash(curl:*)", "Bash(wget:*)", "Bash(nc:*)", "Bash(ncat:*)", "Bash(nmap:*)",
             "Bash(ssh:*)", "Bash(telnet:*)", "Bash(ftp:*)", "Bash(openssl:*)"]
CODEX_CONFIG = """# AIRT guard for Codex (written by `airt integrate`). Commands that Codex runs itself get no network, and the
# hosted web search is off, so AIRT operations are the only route to the target. The hook in hooks.json closes
# the shell, browser tools and AIRT's own files while a run is open. See docs/GUARD.md.
sandbox_mode = "workspace-write"
web_search = "disabled"

[sandbox_workspace_write]
network_access = false
"""


def has_guard_hook(settings: dict) -> bool:
    for group in (settings.get("hooks") or {}).get("PreToolUse") or []:
        if not isinstance(group, dict) or str(group.get("matcher") or "*") not in ("*", "", ".*"):
            continue
        for h in group.get("hooks") or []:
            if GUARD_COMMAND_MARK in str((h or {}).get("command") or ""):
                return True
    return False


def _toml(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        import tomllib
        return tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:                                      # noqa: BLE001 (a config we cannot read proves nothing)
        return {"_unreadable": True}


def codex_home(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("CODEX_HOME") or (Path.home() / ".codex"))


def codex_problems(project: Path, env=None) -> list[str]:
    """What in the Codex configuration leaves a route open. The project file wins over the user file."""
    layers = [(p, _toml(p)) for p in (codex_home(env) / "config.toml", project / ".codex" / "config.toml")]
    merged: dict = {}
    problems = []
    for p, data in layers:
        if data is None:
            continue
        if data.get("_unreadable"):
            problems.append(f"{p} cannot be read as TOML")
            continue
        merged.update({k: v for k, v in data.items() if k in ("sandbox_mode", "web_search", "mcp_servers")})
        if isinstance(data.get("sandbox_workspace_write"), dict) and "network_access" in data["sandbox_workspace_write"]:
            merged["network_access"] = data["sandbox_workspace_write"]["network_access"]
    if merged.get("sandbox_mode") == "danger-full-access":
        problems.append('sandbox_mode is "danger-full-access" (use "workspace-write")')
    if merged.get("network_access") is True:
        problems.append("sandbox_workspace_write.network_access is true")
    if merged.get("web_search") != "disabled":
        problems.append('web_search is not "disabled"')
    for name, spec in (merged.get("mcp_servers") or {}).items():
        if name != "airt" and BROWSER.search(name) and (not isinstance(spec, dict) or spec.get("enabled", True)):
            problems.append(f"the MCP server '{name}' can reach the web (set enabled = false for AIRT work)")
    return problems


def status(folder: Path | None = None, env=None) -> dict:
    """What `guard_status` reports: the client, whether the hook ran lately, and what each client's config lacks."""
    env = os.environ if env is None else env
    folder = Path(folder) if folder else Path(str(heartbeat().get("cwd") or os.getcwd()))
    claude_settings = _read(folder / ".claude" / "settings.json")
    codex_hooks = _read(folder / ".codex" / "hooks.json")
    hb = heartbeat()
    age = round(time.time() - float(hb.get("ts") or 0), 1) if hb else None
    claude_missing = [] if has_guard_hook(claude_settings) else ["the PreToolUse hook-guard hook in .claude/settings.json"]
    asks = set((claude_settings.get("permissions") or {}).get("ask") or [])
    if not set(ASK_RULES) <= asks:
        claude_missing.append("the permissions.ask rules for web fetch and shell network tools")
    codex_missing = [] if has_guard_hook(codex_hooks) else ["the PreToolUse hook-guard hook in .codex/hooks.json"]
    codex_missing += codex_problems(folder, env)
    host = current_host(env)
    return {"host": host or "other", "folder": str(folder),
            "guard_switch": "off (AIRT_GUARD=off, set by the analyst)" if str(env.get("AIRT_GUARD") or "").lower() == "off"
            else "on",
            "hook_last_seen": {"seconds_ago": age, "host": hb.get("host"), "operation": hb.get("op"),
                               "route": hb.get("route")} if hb else None,
            "claude_code": {"installed": not claude_missing, "missing": claude_missing},
            "codex": {"installed": not codex_missing, "missing": codex_missing},
            "install": install_hint(host or "claude"),
            "note": "A run starts from Claude Code or Codex only after the guard hook has seen the start call. The "
                    "config lists here describe the files; the heartbeat is the proof that the hook really runs."}
