"""CLI argument passing on Windows: @file values, --args-file, --args-json -, repeatable --header,
and the run_shell `shell: none` argv mode."""
import io
import json
import subprocess
import sys
import time

import pytest

from airt import bridge, chat, cli, ops, shell
from airt.common import OpError

from .conftest import start_args
from .test_authz import authorize


def test_at_file_reads_utf8_content(tmp_path):
    f = tmp_path / "cmd.txt"
    f.write_bytes("﻿echo 'café' & \"x\"\n".encode("utf-8"))
    args = cli._parse_op_args(["--command", f"@{f}", "--run-id", "R1"], "run_shell")
    assert args == {"command": "echo 'café' & \"x\"\n", "run_id": "R1"}
    body = tmp_path / "body.json"
    body.write_text('{"a": "b"}', encoding="utf-8")
    assert cli._parse_op_args(["--body", f"@{body}"], "send_request") == {"body": '{"a": "b"}'}
    assert cli._parse_op_args(["--column-map", f"@{body}"], "start_engagement") == {"column_map": {"a": "b"}}


def test_double_at_is_a_literal(tmp_path):
    assert cli._parse_op_args(["--body", "@@x"], "send_request") == {"body": "@x"}
    assert cli._parse_op_args(["--body", "no-at"], "send_request") == {"body": "no-at"}


def test_missing_or_oversized_file_is_bad_input(tmp_path):
    with pytest.raises(OpError) as err:
        cli._parse_op_args(["--body", f"@{tmp_path / 'nope.txt'}"], "send_request")
    assert err.value.code == "bad_input"
    big = tmp_path / "big.txt"
    big.write_bytes(b"a" * (cli.MAX_ARG_FILE + 1))
    with pytest.raises(OpError) as err:
        cli._parse_op_args(["--body", f"@{big}"], "send_request")
    assert err.value.code == "bad_input" and "larger" in str(err.value)


def test_data_and_credential_folders_cannot_be_read(workspace):
    ws = workspace()
    secret = ws.data / "evidence.json"
    secret.write_text("x", encoding="utf-8")
    cred = ws.projects / "demo" / "credentials" / "demo-local.yaml"
    for path in (secret, cred):
        with pytest.raises(OpError) as err:
            cli._parse_op_args(["--body", f"@{path}"], "send_request")
        assert err.value.code == "bad_input" and "credential" in str(err.value)
    manifest = ws.manifest                       # other project files are fine
    assert cli._parse_op_args(["--body", f"@{manifest}"], "send_request")["body"].startswith("#")


def test_args_file_and_args_json_stdin(tmp_path, monkeypatch):
    f = tmp_path / "args.json"
    f.write_text(json.dumps({"run_id": "R9", "method": "POST", "headers": {"X-A": "1"}}), encoding="utf-8")
    assert cli._parse_op_args(["--args-file", str(f), "--url", "http://x/"], "send_request") == {
        "run_id": "R9", "method": "POST", "headers": {"X-A": "1"}, "url": "http://x/"}
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"run_id": "R8", "argv": ["a", "b"]}'))
    assert cli._parse_op_args(["--args-json", "-"], "run_shell") == {"run_id": "R8", "argv": ["a", "b"]}
    for bad in ("[1]", "{nope"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(bad))
        with pytest.raises(OpError) as err:
            cli._parse_op_args(["--args-json", "-"], "run_shell")
        assert err.value.code == "bad_input"


def test_header_option_is_repeatable_and_merges(tmp_path):
    args = cli._parse_op_args(["--header", "Content-Type: application/json", "--header", "X-Test:  a: b ",
                               "--url", "http://x/"], "send_request")
    assert args["headers"] == {"Content-Type": "application/json", "X-Test": "a: b"}
    merged = cli._parse_op_args(["--headers", '{"X-One": "1"}', "--header", "X-Two: 2"], "send_request")
    assert merged["headers"] == {"X-One": "1", "X-Two": "2"}
    with pytest.raises(OpError):
        cli._parse_op_args(["--header", "no colon"], "send_request")


def test_argv_is_json_and_flags_still_work():
    args = cli._parse_op_args(["--shell", "none", "--argv", '["py", "-c", "print(1)"]', "--follow-redirects"],
                              "run_shell")
    assert args == {"shell": "none", "argv": ["py", "-c", "print(1)"], "follow_redirects": True}


def test_main_runs_an_op_from_args_file(workspace, tmp_path, capsys):
    workspace()
    f = tmp_path / "a.json"
    f.write_text("{}", encoding="utf-8")
    assert cli.main(["verify_log", "--args-file", str(f)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_chat_slash_command_passes_the_op_name(workspace):
    workspace()
    assert "ok" in json.loads(chat._human_op("/airt verify_log"))


def test_bridge_schema_for_new_inputs():
    specs = {s["name"]: s["input_schema"]["properties"] for s in bridge.tool_specs()}
    shell = specs["run_shell"]
    assert shell["argv"] == {"type": "array", "items": {"type": "string"}, "description": shell["argv"]["description"]}
    assert shell["shell"]["enum"] == ["powershell", "cmd", "none"]
    req = specs["send_request"]
    assert req["follow_redirects"]["type"] == "boolean" and req["body_offset"]["type"] == "integer"
    assert "match" in req and "command" in shell
    required = {s["name"]: s["input_schema"]["required"] for s in bridge.tool_specs()}
    assert required["run_shell"] == ["run_id"]


# ---- run_shell shell modes
def _full(ws):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 9, shell_timeout_s: 60}\n", encoding="utf-8")


def _code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_shell_none_runs_argv_without_a_shell(workspace):
    ws = workspace()
    _full(ws)
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    tricky = 'a "quoted" & b | c \'d\' $e `f`'
    out = ops.call("run_shell", {"run_id": run_id, "shell": "none",
                                 "argv": [sys.executable, "-c", "import sys; print(sys.argv[1])", tricky]})
    assert out["exit_code"] == 0 and out["output"].strip() == tricky
    ev = ops.call("get_evidence", {"evidence_id": out["evidence_id"]})["evidence"]["observation"]
    assert ev["shell"] == "none" and "quoted" in ev["command"]
    as_json = ops.call("run_shell", {"run_id": run_id, "shell": "none",       # argv may arrive as JSON text
                                     "argv": json.dumps([sys.executable, "-c", "print(7*6)"])})
    assert as_json["output"].strip() == "42"


def test_shell_modes_are_validated(workspace):
    ws = workspace()
    _full(ws)
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    base = {"run_id": run_id}
    assert _code(lambda: ops.call("run_shell", {**base, "shell": "none"})) == "bad_input"           # no argv
    assert _code(lambda: ops.call("run_shell", {**base, "shell": "none", "argv": []})) == "bad_input"
    assert _code(lambda: ops.call("run_shell", {**base, "shell": "none", "argv": ["a", 3]})) == "bad_input"
    assert _code(lambda: ops.call("run_shell", {**base, "shell": "none", "argv": ["a"], "command": "b"})) == "bad_input"
    assert _code(lambda: ops.call("run_shell", {**base, "command": "echo", "argv": ["a"]})) == "bad_input"
    assert _code(lambda: ops.call("run_shell", {**base, "shell": "zsh", "command": "echo"})) == "bad_input"
    assert _code(lambda: ops.call("run_shell", base)) == "bad_input"                                 # nothing to run


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe is Windows only")
def test_shell_cmd_and_powershell_modes(workspace):
    ws = workspace()
    _full(ws)
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    out = ops.call("run_shell", {"run_id": run_id, "shell": "cmd", "command": 'echo "a & b" && echo done'})
    assert out["exit_code"] == 0 and '"a & b"' in out["output"] and "done" in out["output"]
    out = ops.call("run_shell", {"run_id": run_id, "shell": "powershell", "command": "Write-Output 'x & y'"})
    assert (out["exit_code"], out["timed_out"], out["output"].strip()) == (0, False, "x & y"), (
        _why_silent("Write-Output 'x & y'") if out["timed_out"] else out["output"])


def _why_silent(command, limit=90):
    """A PowerShell that printed nothing before run_shell's time limit, started again with AIRT out of the way: once
    under the environment run_shell gives a command and once under this process's own. The failure then says whether
    the machine was slow to start PowerShell at all, or only run_shell's environment was."""
    took = []
    for name, env in (("run_shell's environment", shell._env("http://127.0.0.1:9")), ("the full environment", None)):
        began = time.monotonic()
        try:
            end = "exit code %d" % subprocess.run(
                shell._argv(command), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, timeout=limit).returncode
        except subprocess.TimeoutExpired:
            end = "no end"
        took.append(f"{name}: {time.monotonic() - began:.1f} s, {end}")
    return "run_shell timed out. The same PowerShell started directly, " + "; ".join(took)


@pytest.mark.skipif(sys.platform != "win32", reason="powershell.exe is Windows only")
def test_a_powershell_that_stays_silent_is_timed_with_airt_out_of_the_way(monkeypatch):
    why = _why_silent("Write-Output 1")
    assert why.count("exit code 0") == 2 and "run_shell's environment: " in why and "the full environment: " in why

    def never(argv, timeout, **kw):
        raise subprocess.TimeoutExpired(argv, timeout)
    monkeypatch.setattr(subprocess, "run", never)
    assert _why_silent("Write-Output 1", limit=1).count("no end") == 2


def test_the_launcher_prints_the_full_result_and_the_brief_one_on_request(workspace, capsys):
    workspace()
    assert cli.main(["doctor"]) == 0
    full = capsys.readouterr().out
    assert "view" not in json.loads(full)
    assert cli.main(["doctor", "--view", "brief"]) == 0
    short = capsys.readouterr().out
    assert json.loads(short)["view"] == "brief" and len(short) < len(full)
    assert cli.main(["doctor", "--view", "tiny"]) == 2
    assert json.loads(capsys.readouterr().out)["code"] == "bad_input"
