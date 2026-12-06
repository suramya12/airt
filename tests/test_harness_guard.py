"""The harness guard (airt/guard.py): in Claude Code and Codex, AIRT operations are the only route to the target.

The hook refuses the client's own shell, web fetch, browser tools and edits to AIRT's files while the session has
an unfinished run, and `start_engagement` refuses to start a run in those clients when the hook did not see the call.
The session here is a stand-in: each tool call is the JSON a client hands the hook before it runs the tool."""
import io
import json
import shutil
import subprocess
import time

import pytest

from airt import guard, integrate, mcp_server, ops
from airt.common import OpError
from airt.store import Store

from . import netlab
from .conftest import KIT, PY, start_args


def call(tool, session="session-1", cwd=None, mode=None, **tool_input):
    """One tool call, as the client describes it to the hook."""
    event = {"session_id": session, "cwd": str(cwd or KIT), "hook_event_name": "PreToolUse", "tool_name": tool,
             "tool_input": tool_input}
    if mode:
        event["permission_mode"] = mode
    return event


def allowed(event, host="claude", env=None):
    return guard.decide(event, host, env)[0]


def refused(event, host="claude", env=None):
    ok, why = guard.decide(event, host, env)
    assert not ok, f"{event['tool_name']} {event['tool_input']} was let through"
    return why


def guarded_run(workspace, monkeypatch, session="session-1", host="claude"):
    """A run started the way Claude Code starts one: the hook sees the start call, then the operation runs."""
    ws = workspace()
    monkeypatch.setenv("CLAUDECODE", "1")
    assert allowed(call("mcp__airt__start_engagement", session, **start_args(ws)), host)
    out = ops.call("start_engagement", start_args(ws))
    assert allowed(call("mcp__airt__status", session, run_id=out["run_id"]), host)
    return ws, out


def run_count():
    store = Store()
    try:
        return store.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
    finally:
        store.close()


# ----------------------------------------------------------------------------- the startup self-test
def test_no_run_starts_from_claude_code_without_the_guard(workspace, monkeypatch):
    ws = workspace()
    monkeypatch.setenv("CLAUDECODE", "1")
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", start_args(ws))
    text = str(e.value)
    assert e.value.code == "guard_missing" and "Claude Code" in text
    assert "integrate" in text and "docs/GUARD.md" in text and "guard_status" in text      # how to install it
    assert run_count() == 0                                                                # nothing was started


def test_the_start_call_seen_by_the_hook_starts_the_run(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    assert out["harness"]["guard"] == "verified" and out["harness"]["host"] == "claude"
    assert out["harness"]["route"] == "mcp"
    checked = netlab.events(out["run_id"], "guard.checked")
    assert len(checked) == 1 and checked[0]["guard"] == "verified"


def test_an_old_or_unrelated_heartbeat_is_not_proof(workspace, monkeypatch):
    ws = workspace()
    monkeypatch.setenv("CLAUDECODE", "1")
    assert allowed(call("mcp__airt__list_runs"))                        # the hook ran, but not for a start call
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", start_args(ws))
    assert e.value.code == "guard_missing"
    assert allowed(call("mcp__airt__start_engagement", **start_args(ws)))
    beat = guard._dir() / "heartbeat.json"
    old = json.loads(beat.read_text(encoding="utf-8"))
    beat.write_text(json.dumps({**old, "ts": time.time() - guard.HEARTBEAT_SECONDS - 5}), encoding="utf-8")
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", start_args(ws))
    assert e.value.code == "guard_missing" and run_count() == 0


def test_other_clients_and_the_analysts_switch(workspace, monkeypatch):
    ws = workspace()
    out = ops.call("start_engagement", start_args(ws))                  # a plain terminal, the built-in chat
    assert out["harness"] == {"host": "other", "guard": "not_required"}
    assert guard.check_start({"CLAUDECODE": "1", "AIRT_GUARD": "off"}) == {"host": "claude",
                                                                         "guard": "disabled_by_analyst"}
    assert guard.check_start({"CODEX_SANDBOX_NETWORK_DISABLED": "1", "AIRT_GUARD": "OFF"})["host"] == "codex"
    with pytest.raises(OpError) as e:
        guard.check_start({"CODEX_THREAD_ID": "t1"})
    assert e.value.code == "guard_missing" and "Codex" in str(e.value) and "trust" in str(e.value)


def test_the_mcp_server_knows_which_client_it_serves(workspace, monkeypatch):
    ws = workspace()
    assert guard.client_host("claude-code") == "claude" and guard.client_host("Claude Desktop") == "claude"
    assert guard.client_host("codex-mcp-client") == "codex" and guard.client_host("Cursor") is None
    monkeypatch.setattr(guard, "CLIENT", None)
    reply = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                               "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "claude-code"}}})
    assert reply["result"]["serverInfo"]["name"] == "airt" and guard.CLIENT == "claude"
    with pytest.raises(OpError) as e:                                   # no marker in the environment: still refused
        ops.call("start_engagement", start_args(ws))
    assert e.value.code == "guard_missing"


def test_codex_needs_its_sandbox_as_well_as_the_hook(workspace, monkeypatch, tmp_path):
    ws = workspace()
    project = tmp_path / "codex project"
    project.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex home"))
    monkeypatch.setattr(guard, "CLIENT", "codex")
    start = call("mcp__airt__start_engagement", cwd=project, **start_args(ws))
    assert allowed(start, "codex")
    with pytest.raises(OpError) as e:                                   # the hook ran, the sandbox config is missing
        ops.call("start_engagement", start_args(ws))
    assert e.value.code == "guard_missing" and "web_search" in str(e.value)
    changed = integrate.codex_guard(project, KIT)
    assert len(changed) == 2 and (project / ".codex" / "config.toml").read_text(encoding="utf-8") == guard.CODEX_CONFIG
    assert guard.codex_problems(project) == []
    full_access = call("mcp__airt__start_engagement", cwd=project, mode="bypassPermissions", **start_args(ws))
    assert allowed(full_access, "codex")
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", start_args(ws))
    assert e.value.code == "guard_missing" and "full-access" in str(e.value)
    assert allowed(start, "codex")
    out = ops.call("start_engagement", start_args(ws))
    assert out["harness"]["guard"] == "verified" and out["harness"]["host"] == "codex"


def test_codex_config_problems_are_named(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    (project / ".codex").mkdir(parents=True)
    home.mkdir()
    env = {"CODEX_HOME": str(home)}
    assert guard.codex_problems(project, env) == ['web_search is not "disabled"']       # the default is a cached search
    (home / "config.toml").write_text('sandbox_mode = "danger-full-access"\nweb_search = "live"\n'
                                      '[sandbox_workspace_write]\nnetwork_access = true\n'
                                      '[mcp_servers.playwright]\ncommand = "npx"\n'
                                      '[mcp_servers.airt]\ncommand = "python"\n', encoding="utf-8")
    problems = " | ".join(guard.codex_problems(project, env))
    assert "danger-full-access" in problems and "network_access is true" in problems
    assert "web_search" in problems and "'playwright'" in problems and "'airt'" not in problems
    (project / ".codex" / "config.toml").write_text(guard.CODEX_CONFIG, encoding="utf-8")    # the project file wins
    assert guard.codex_problems(project, env) == ["the MCP server 'playwright' can reach the web (set enabled = false "
                                                  "for AIRT work)"]
    (project / ".codex" / "config.toml").write_text("not = [toml", encoding="utf-8")
    assert any("cannot be read" in p for p in guard.codex_problems(project, env))


# ----------------------------------------------------------------------------- during a run
def test_a_session_that_goes_around_airt_is_blocked_by_the_harness(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    run_id = out["run_id"]
    why = refused(call("Bash", command=f"curl -k {ws.target}/login"))
    assert "only route to the target is an AIRT operation" in why and run_id in why and "run_shell" in why
    refused(call("Bash", command="python -c \"import urllib.request\""))
    refused(call("Bash", command="ls"))                                 # an allowlist: nothing but the launcher
    refused(call("PowerShell", command=f"Invoke-WebRequest {ws.target}/"))
    assert "Web fetch" in refused(call("WebFetch", url=f"{ws.target}/", prompt="read it"))
    for tool in ("mcp__claude-in-chrome__navigate", "mcp__Claude_Browser__navigate", "mcp__playwright__browser_click",
                 "mcp__fetch__fetch", "mcp__puppeteer__goto"):
        assert "other MCP servers" in refused(call(tool, url=f"{ws.target}/"))
    blocked = netlab.events(run_id, "guard.blocked")
    assert len(blocked) == 10 and blocked[0]["tool"] == "Bash" and blocked[0]["host"] == "claude"
    assert "curl" in blocked[0]["call"] and "shell is closed" in blocked[0]["reason"]
    # what stays open: AIRT itself, reading, the analyst's handoff tools, notes outside AIRT
    assert allowed(call("mcp__airt__send_request", run_id=run_id, method="GET", url=f"{ws.target}/"))
    assert allowed(call("Read", file_path=str(KIT / "README.md"))) and allowed(call("Grep", pattern="x"))
    assert allowed(call("TodoWrite", todos=[])) and allowed(call("WebSearch", query="x"))
    assert allowed(call("Agent", prompt="summarise the notes"))
    assert allowed(call("Write", file_path=str(ws.data.parent / "notes.md"), content="x"))
    # the desktop app's own task list, closing summary and chapter mark reach nothing outside the app
    for tool in ("mcp__ccd_turn__update_plan", "mcp__ccd_turn__wrap_up", "mcp__ccd_session__mark_chapter"):
        assert allowed(call(tool, items=[]))
    assert "other MCP servers" in refused(call("mcp__ccd_session__start_session", title="x"))


def test_airts_own_files_cannot_be_changed_during_a_run(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    for target in (KIT / "airt" / "scope.py", KIT / "runner" / "netgate.py", KIT / ".claude" / "settings.json",
                   KIT / ".codex" / "hooks.json", KIT / "projects" / "demo" / "engagements" / "demo-local.yaml",
                   KIT / "config.yaml", KIT / "airt.sh", ws.data / "airt.db", ws.data / "evidence" / "x.json"):
        why = refused(call("Write", file_path=str(target), content="x"))
        assert "cannot be changed during a run" in why or "guard's configuration" in why, target
    assert "part of AIRT" in refused(call("Edit", file_path="airt/ops.py", old_string="a", new_string="b"))
    patch = "*** Begin Patch\n*** Update File: airt/guard.py\n@@\n-x\n+y\n*** End Patch\n"
    assert "airt/guard.py" in refused(call("apply_patch", command=patch), "codex")
    assert "cannot be resolved" in refused(call("Write", file_path="$HOME/x", content="x"))
    assert allowed(call("Edit", file_path=str(KIT / "docs" / "NOTES.md"), old_string="a", new_string="b"))


def test_only_this_kits_launcher_with_one_operation_passes(workspace, monkeypatch, tmp_path):
    ws, out = guarded_run(workspace, monkeypatch)
    run_id = out["run_id"]
    for command in (f"./airt.sh status --run-id {run_id}", f"sh airt.sh coverage_status --run-id {run_id}",
                    f"sh \"{KIT.as_posix()}/airt.sh\" send_request --run-id {run_id} --url \"{ws.target}/?a=1&b=2\"",
                    f"bash ./airt.sh send_request --run-id {run_id} --body '{{\"a\": \"b; c | d\"}}'"):
        assert allowed(call("Bash", command=command)), command
    for command in (f".\\airt.ps1 status --run-id {run_id}", f"& .\\airt.cmd status --run-id {run_id}",
                    f"powershell -NoProfile -File .\\airt.ps1 waiting --run-id {run_id}"):
        assert allowed(call("PowerShell", command=command)), command
    for command in (f"./airt.sh status --run-id {run_id}; curl {ws.target}/",
                    f"./airt.sh status --run-id {run_id} && curl {ws.target}/",
                    f"./airt.sh status --run-id {run_id} | sh", f"./airt.sh status --run-id $(curl {ws.target}/)",
                    f"./airt.sh status --run-id `curl {ws.target}/`", f"./airt.sh status\ncurl {ws.target}/",
                    "./airt.sh status > airt/scope.py", "X=1 ./airt.sh status", "env X=1 ./airt.sh status",
                    "./airt.sh --data-root /tmp/other status", "./airt.sh", "python -m airt status",
                    "$CLAUDE_PROJECT_DIR/airt.sh status"):
        refused(call("Bash", command=command))
    refused(call("PowerShell", command=f".\\airt.ps1 status; Invoke-WebRequest {ws.target}/"))
    refused(call("PowerShell", command=".\\airt.ps1 status --run-id @(1)"))
    fake = tmp_path / "elsewhere"                                       # a script with the launcher's name, elsewhere
    fake.mkdir()
    (fake / "airt.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    refused(call("Bash", cwd=fake, command="./airt.sh status"))
    refused(call("Bash", command=f"sh \"{fake.as_posix()}/airt.sh\" status"))


def test_the_analysts_operations_are_not_run_from_the_sessions_shell(workspace, monkeypatch):
    registry = sorted(name for name, o in ops.OPS.items() if o.human_only)
    assert sorted(guard.HUMAN_ONLY) == registry                         # the guard's list is the registry's list
    workspace()
    for name in guard.HUMAN_ONLY:                                       # before any run, and in any session
        why = refused(call("Bash", session="fresh", command=f"./airt.sh {name} --run-id RUN-1"))
        assert "analyst" in why and name in why
    refused(call("PowerShell", session="fresh", command=".\\airt.ps1 authorize_active --run-id RUN-1"))


def test_the_guards_switches_and_state_are_not_the_sessions(workspace, monkeypatch):
    workspace()
    for command in ("AIRT_GUARD=off ./airt.sh start_engagement", "export AIRT_GUARD=off", "setx AIRT_GUARD off",
                    "$env:AIRT_GUARD = 'off'", "python -c \"import os; os.environ['AIRT_GUARD'] = 'off'\"",
                    "AIRT_GUARD_SHELL_ALLOW='.*' true", "echo {} > x/guard/heartbeat.json",
                    "del C:\\data\\guard\\session-abc.json"):
        assert "analyst" in refused(call("Bash", session="fresh", command=command)), command
    assert allowed(call("Bash", session="fresh", command="grep -rn AIRT_GUARD docs"))     # reading about it is fine
    beat = guard._dir() / "heartbeat.json"
    assert "guard's own state" in refused(call("Write", session="fresh", file_path=str(beat), content="{}"))
    assert not beat.exists()


def test_sessions_without_an_open_run_are_left_alone(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    run_id = out["run_id"]
    curl = f"curl -k {ws.target}/"
    assert allowed(call("Bash", session="another session", command=curl))               # never touched AIRT
    assert allowed(call("WebFetch", session="another session", url="https://example.test/"))
    refused(call("Bash", command=curl))
    assert not allowed(call("Bash", command="git status"), env={"AIRT_GUARD_SHELL_ALLOW": "git diff.*"})
    assert allowed(call("Bash", command="git status"), env={"AIRT_GUARD_SHELL_ALLOW": "git (status|diff.*)"})
    assert not allowed(call("Bash", command=f"git status; {curl}"), env={"AIRT_GUARD_SHELL_ALLOW": "git status.*"})
    assert allowed(call("Bash", command=curl), env={"AIRT_GUARD": "off"})                # the analyst's switch
    ops.call("stop", {"run_id": run_id})
    assert allowed(call("Bash", command=curl)) and allowed(call("WebFetch", url="https://example.test/"))
    assert allowed(call("Write", file_path=str(KIT / "airt" / "x.py"), content="x"))


def test_a_run_resumed_in_a_new_session_binds_that_session(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    later = "the next morning"
    assert allowed(call("Bash", session=later, command="ls"))
    assert allowed(call("Bash", session=later, command=f"./airt.sh status --run-id {out['run_id']}"))
    refused(call("Bash", session=later, command="ls"))
    refused(call("WebFetch", session=later, url=f"{ws.target}/"))


# ----------------------------------------------------------------------------- the hook command
def test_hook_exit_codes(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)

    def run(event, argv=("--host", "claude")):
        err = io.StringIO()
        text = event if isinstance(event, str) else json.dumps(event)
        return guard.hook_main(list(argv), io.StringIO(text), err), err.getvalue()

    code, err = run(call("Bash", command=f"curl -k {ws.target}/"))
    assert code == 2 and err.startswith("AIRT guard: ") and "AIRT operation" in err
    assert run(call("mcp__airt__status", run_id=out["run_id"])) == (0, "")
    assert run(call("Read", file_path="README.md")) == (0, "")
    assert run("") == (0, "")
    code, err = run("not json")                                         # an event that cannot be read is refused
    assert code == 2 and "guard failed" in err

    def broken(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(guard, "decide", broken)                        # a broken guard closes the routes it guards
    code, err = run(call("Bash", command="ls"))
    assert code == 2 and "guard failed" in err
    assert run(call("WebFetch", url="https://example.test/"))[0] == 2
    assert run(call("mcp__playwright__browser_navigate", url="https://example.test/"))[0] == 2
    assert run(call("mcp__terminal__run_in_terminal", command="ls"))[0] == 2      # the same default as a working guard
    assert run(call("Write", file_path="notes.md", content="x"))[0] == 2 and run(call("SomeNewTool"))[0] == 2
    assert run(call("Read", file_path="README.md"))[0] == 0 and run(call("mcp__airt__status"))[0] == 0


def test_the_installed_hook_command_blocks_a_real_process(workspace, monkeypatch):
    """End to end: the command from the settings file, started the way a client starts it, JSON on stdin."""
    ws, out = guarded_run(workspace, monkeypatch)
    curl = json.dumps(call("Bash", command=f"curl -k {ws.target}/"))
    own = json.dumps(call("Bash", command=f"./airt.sh status --run-id {out['run_id']}"))
    p = subprocess.run([PY, "-m", "airt", "hook-guard", "--host", "claude"], input=curl, capture_output=True,
                       text=True, cwd=str(KIT), timeout=60)
    assert p.returncode == 2 and p.stderr.startswith("AIRT guard: ") and p.stdout == ""
    p = subprocess.run([PY, "-m", "airt", "hook-guard", "--host", "claude"], input=own, capture_output=True,
                       text=True, cwd=str(KIT), timeout=60)
    assert p.returncode == 0 and p.stderr == ""
    assert len(netlab.events(out["run_id"], "guard.blocked")) == 1


def test_the_launcher_form_of_the_hook_blocks_a_real_process(workspace, monkeypatch):
    """The same through airt.sh, which is what the settings file names on macOS and Linux. The launcher knows the
    kit's own environment only (.venv, made by setup.sh); without it a hook says nothing and exits 0."""
    sh = shutil.which("sh")
    if not sh:
        pytest.skip("no sh on this machine: the launcher form of the hook was not run")
    if not any((KIT / ".venv" / sub / name).is_file() for sub, name in (("bin", "python"), ("Scripts", "python.exe"))):
        pytest.skip("the kit has no .venv (setup.sh was not run here): the launcher has no Python to start")
    ws, out = guarded_run(workspace, monkeypatch)
    curl = json.dumps(call("Bash", command=f"curl -k {ws.target}/"))
    p = subprocess.run([sh, str(KIT / "airt.sh"), "hook-guard", "--host", "claude"], input=curl, capture_output=True,
                       text=True, cwd=str(KIT), timeout=60)
    assert p.returncode == 2 and "AIRT guard: " in p.stderr
    assert len(netlab.events(out["run_id"], "guard.blocked")) == 1


def test_the_launcher_lets_a_hook_pass_when_the_kit_is_not_set_up(tmp_path):
    """A hook must never block the user's client: a kit copy without .venv answers a hook with exit 0 and silence,
    and any other operation with `not_installed`."""
    sh = shutil.which("sh")
    if not sh:
        pytest.skip("no sh on this machine")
    launcher = tmp_path / "airt.sh"
    launcher.write_bytes((KIT / "airt.sh").read_bytes())
    for hook in ("hook-guard", "hook-stop"):
        p = subprocess.run([sh, str(launcher), hook, "--host", "claude"], input="{}", capture_output=True, text=True,
                           cwd=str(tmp_path), timeout=60)
        assert (p.returncode, p.stdout, p.stderr) == (0, "", "")
    p = subprocess.run([sh, str(launcher), "status"], capture_output=True, text=True, cwd=str(tmp_path), timeout=60)
    assert p.returncode == 2 and json.loads(p.stdout)["code"] == "not_installed"


# ----------------------------------------------------------------------------- installing it
def test_the_kit_ships_the_guard_for_both_clients():
    claude = json.loads((KIT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert guard.has_guard_hook(claude) and set(guard.ASK_RULES) <= set(claude["permissions"]["ask"])
    assert "deny" not in claude.get("permissions", {})                  # nothing that would lock a developer out
    group = [g for g in claude["hooks"]["PreToolUse"] if "hook-guard" in json.dumps(g)][0]
    assert group["matcher"] == "*" and group["hooks"][0]["command"] == integrate.GUARD_COMMAND_KIT
    codex = json.loads((KIT / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    handler = codex["hooks"]["PreToolUse"][0]["hooks"][0]
    assert guard.has_guard_hook(codex) and handler["command"].endswith("hook-guard --host codex")
    assert handler["commandWindows"] == integrate.CODEX_WINDOWS_KIT
    assert (KIT / ".codex" / "config.toml").read_text(encoding="utf-8") == guard.CODEX_CONFIG
    sh = (KIT / "airt.sh").read_text(encoding="utf-8")
    assert '"$1" = "hook-guard"' in sh                                  # not installed: the hook lets calls through


def test_integrate_installs_the_guard_and_keeps_what_is_there(tmp_path):
    project = tmp_path / "other project"
    (project / ".claude").mkdir(parents=True)
    mine = {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo mine"}]}
    (project / ".claude" / "settings.json").write_text(json.dumps(
        {"permissions": {"ask": ["Bash(rm:*)"], "allow": ["Read"]}, "hooks": {"PreToolUse": [mine]}}), encoding="utf-8")
    (project / ".codex").mkdir()
    (project / ".codex" / "config.toml").write_text('model = "x"\n', encoding="utf-8")     # the user's own file
    out = integrate.integrate_into(project, KIT, codex=True)
    changed = " | ".join(out["changed"])
    assert "hooks.PreToolUse" in changed and "permissions.ask" in changed and "hooks.json" in changed
    assert "config.toml" not in changed
    settings = json.loads((project / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings["hooks"]["PreToolUse"][0] == mine and guard.has_guard_hook(settings)
    assert settings["permissions"]["allow"] == ["Read"] and settings["permissions"]["ask"][0] == "Bash(rm:*)"
    assert set(guard.ASK_RULES) <= set(settings["permissions"]["ask"])
    command = settings["hooks"]["PreToolUse"][1]["hooks"][0]["command"]
    assert command == f'sh "{KIT.as_posix()}/airt.sh" hook-guard --host claude'
    assert (project / ".codex" / "config.toml").read_text(encoding="utf-8") == 'model = "x"\n'
    hooks = json.loads((project / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    assert guard.has_guard_hook(hooks) and "permissions" not in hooks
    assert integrate.integrate_into(project, KIT, codex=True)["changed"] == ["nothing: already wired"]
    narrow = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"command": "x hook-guard"}]}]}}
    assert not guard.has_guard_hook(narrow)                             # a guard on the shell alone is not the guard


def test_guard_status_says_what_is_missing(workspace, monkeypatch, tmp_path):
    workspace()
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex home"))
    bare = tmp_path / "bare project"
    bare.mkdir()
    out = ops.call("guard_status", {"folder": str(bare)})
    assert out["host"] == "other" and out["guard_switch"] == "on" and out["hook_last_seen"] is None
    assert not out["claude_code"]["installed"] and len(out["claude_code"]["missing"]) == 2
    assert not out["codex"]["installed"] and "integrate" in out["install"]
    integrate.integrate_into(bare, KIT, codex=True)
    assert allowed(call("mcp__airt__guard_status", cwd=bare))
    out = ops.call("guard_status", {})                                  # no folder: where the hook last ran
    assert out["folder"] == str(bare) and out["claude_code"] == {"installed": True, "missing": []}
    assert out["codex"] == {"installed": True, "missing": []}
    assert out["hook_last_seen"]["operation"] == "guard_status" and out["hook_last_seen"]["seconds_ago"] < 30
    monkeypatch.setenv("AIRT_GUARD", "off")
    assert ops.call("guard_status", {"folder": str(bare)})["guard_switch"].startswith("off")


# ----------------------------------------------------------------------------- deny by default
OTHER_ROUTES = [("mcp__terminal__run_in_terminal", {"command": "curl -s http://app.example.test/"}),
                ("mcp__desktop-commander__execute_command", {"command": "curl -s http://app.example.test/"}),
                ("mcp__ssh__exec", {"command": "curl -s http://app.example.test/"}),
                ("mcp__computer-use__left_click", {"coordinate": [1, 1]}),
                ("mcp__computer-use__screenshot", {}),
                ("mcp__some_server_nobody_listed__do", {"x": 1}),
                ("BashOutput", {"bash_id": "1"}),
                ("Monitor", {"command": "tail -f x"}),
                ("ToolInventedNextYear", {})]


@pytest.mark.parametrize("tool,tool_input", OTHER_ROUTES, ids=[t[0] for t in OTHER_ROUTES])
def test_during_a_run_every_tool_that_is_not_known_harmless_is_refused(workspace, monkeypatch, tool, tool_input):
    ws, out = guarded_run(workspace, monkeypatch)
    why = refused(call(tool, **tool_input))
    assert "closed while an AIRT run is open" in why and out["run_id"] in why
    assert netlab.events(out["run_id"], "guard.blocked")[-1]["tool"] == tool


def test_the_analyst_can_open_named_tools_and_a_session_cannot(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    event = call("mcp__computer-use__screenshot")
    env = {"AIRT_GUARD_TOOL_ALLOW": r"mcp__computer-use__\w+"}          # the handoff tools, opened by the analyst
    assert guard.decide(event, "claude", env=env) == (True, "allowed by the analyst (AIRT_GUARD_TOOL_ALLOW)")
    assert guard.decide(call("mcp__ssh__exec", command="id"), "claude", env=env)[0] is False      # only what it names
    assert guard.decide(event, "claude", env={"AIRT_GUARD_TOOL_ALLOW": "("})[0] is False          # a broken pattern
    assert "belong to the analyst" in refused(call("Bash", command="export AIRT_GUARD_TOOL_ALLOW='.*'"))
    assert "belong to the analyst" in refused(call("PowerShell", command="$env:AIRT_GUARD_TOOL_ALLOW = '.*'"))


def test_the_guards_configuration_is_closed_to_every_session_run_or_not(workspace, monkeypatch, tmp_path):
    workspace()                                                          # a kit and a data folder, no run started
    fresh = {"session_id": "never-called-airt", "cwd": str(KIT), "hook_event_name": "PreToolUse"}
    for target in (KIT / ".claude" / "settings.json", KIT / ".claude" / "settings.local.json",
                   KIT / ".codex" / "hooks.json", KIT / ".mcp.json", KIT / "airt.sh", KIT / "airt.ps1"):
        allow, why = guard.decide({**fresh, "tool_name": "Write", "tool_input": {"file_path": str(target), "content": "{}"}},
                                  "claude", env={})
        assert allow is False and "guard's configuration" in why, target
    project = tmp_path / "bench-folder"                                 # a folder that reaches AIRT elsewhere
    elsewhere = {**fresh, "cwd": str(project), "tool_name": "Edit",
                 "tool_input": {"file_path": ".claude/settings.json", "old_string": "a", "new_string": "b"}}
    assert guard.decide(elsewhere, "claude", env={})[0] is False
    notes = {**fresh, "tool_name": "Write", "tool_input": {"file_path": str(tmp_path / "notes.md"), "content": "x"}}
    assert guard.decide(notes, "claude", env={})[0] is True              # other files stay open without a run
    shell = {**fresh, "tool_name": "Bash", "tool_input": {"command": "ls"}}
    assert guard.decide(shell, "claude", env={})[0] is True
    for command in ("echo {} > .claude/settings.json", "rm .codex/hooks.json", "sed -i s/airt/x/ .mcp.json",
                    "Set-Content .claude\\settings.local.json '{}'", "python -c \"open('.codex/config.toml','w')\""):
        tool = "PowerShell" if command.startswith("Set-") else "Bash"
        allow, why = guard.decide({**fresh, "tool_name": tool, "tool_input": {"command": command}}, "claude", env={})
        assert allow is False and "guard's configuration" in why, command
    assert guard.decide({**fresh, "tool_name": "Bash", "tool_input": {"command": "rm .mcp.json"}}, "claude",
                        env={"AIRT_GUARD": "off"})[0] is True
    off = {**fresh, "tool_name": "Write", "tool_input": {"file_path": str(KIT / ".mcp.json"), "content": "{}"}}
    assert guard.decide(off, "claude", env={"AIRT_GUARD": "off"})[0] is True      # the analyst's own switch
