"""The data folder is named wherever the analyst needs it.

A client that runs inside a packaged desktop app writes below %LOCALAPPDATA% into the package's own folder, and
the analyst's terminal reads the plain path: two folders, one name. AIRT resolves the folder a write really
lands in, puts it in every command it prints for the analyst, and names the folder it searched when a run or a
finding is not there. No network."""
import os
import subprocess
import sys

import pytest

from airt import common, login, ops, review, scope_amend
from airt.common import OpError

from .conftest import KIT, start_args
from .test_decisions import FakeProvider


def redirect(monkeypatch, tmp_path):
    """A stand-in for the packaged app: <local>/AIRT is really <local>/Packages/App/LocalCache/Local/AIRT."""
    local = tmp_path / "Local"
    plain, real = local / "AIRT", local / "Packages" / "App" / "LocalCache" / "Local" / "AIRT"
    real.mkdir(parents=True)
    monkeypatch.delenv("AIRT_DATA_ROOT", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    monkeypatch.setattr(common, "default_data_root", lambda: plain)
    monkeypatch.setattr(common, "real_path", lambda p: str(real) if os.path.normcase(str(p)) ==
                        os.path.normcase(str(plain)) else str(p))
    return plain, real


def test_a_redirected_folder_is_resolved_and_carried_in_the_command(workspace, monkeypatch, tmp_path):
    workspace()
    plain, real = redirect(monkeypatch, tmp_path)
    assert common.data_root() == real
    command = common.approval_command("RUN-1")
    assert command == f'{common.launcher()} authorize_active --run-id RUN-1 --data-root "{real}"'


def test_a_plain_folder_needs_no_flag(workspace, monkeypatch, tmp_path):
    workspace()
    plain = tmp_path / "Local" / "AIRT"
    monkeypatch.delenv("AIRT_DATA_ROOT", raising=False)
    monkeypatch.setattr(common, "default_data_root", lambda: plain)
    assert common.data_root() == plain and common.data_root_flag() == ""
    assert common.approval_command("RUN-1") == f"{common.launcher()} authorize_active --run-id RUN-1"


def test_every_analyst_command_carries_the_folder(workspace):
    ws = workspace()                                                # AIRT_DATA_ROOT is set: a plain terminal lacks it
    flag = f' --data-root "{ws.data}"'
    started = ops.call("start_engagement", start_args(ws))
    run_id = started["run_id"]
    assert f"authorize_active --run-id {run_id}{flag}" in started["next_action"]
    assert ops.call("authz_status", {"run_id": run_id})["next_action"] == f"authorize_active --run-id {run_id}{flag}"
    with pytest.raises(OpError) as e:
        ops._require_active_authorization(run_id)
    assert f"authorize_active --run-id {run_id}{flag}" in str(e.value)
    assert login._command(run_id, "sso", "https://x.test/").endswith(flag)
    assert scope_amend._command(run_id, "AM-1").endswith(f"--amendment-id AM-1{flag}")
    assert common.analyst_op("decide --decision-id D-1") == f"decide --decision-id D-1{flag}"


def test_an_unknown_run_names_the_folder_searched(workspace):
    ws = workspace()
    known = ops.call("start_engagement", start_args(ws))["run_id"]
    with pytest.raises(OpError) as e:
        ops.call("authz_status", {"run_id": "RUN-nope"})
    text = str(e.value)
    assert e.value.code == "run_not_found" and str(ws.data) in text and "--data-root" in text
    assert "1 run" in text and known in text                        # what the folder does hold


def test_an_unknown_finding_names_the_folder_searched(workspace):
    ws = workspace()
    with pytest.raises(OpError) as e:
        review.review_finding_with_provider(FakeProvider("approved"), "F-nope", "confirmed")
    assert e.value.code == "finding_not_found" and str(ws.data) in str(e.value) and "--data-root" in str(e.value)


def test_a_missing_or_wrong_choice_names_the_valid_values(workspace):
    workspace()
    for args in ({"finding_id": "F-1"}, {"finding_id": "F-1", "decision": "yes"}):
        with pytest.raises(OpError) as e:
            ops.call("review_finding", args)
        assert e.value.code == "bad_input" and "confirmed | false_positive | reopen" in str(e.value)
    with pytest.raises(OpError) as e:
        ops.call("authz_status", {})                                # any op: the error says what the op is for
    assert "missing required input(s) ['run_id']" in str(e.value) and "Whether active testing" in str(e.value)


def test_the_launcher_exits_zero_with_a_data_root(workspace, tmp_path):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    assert ops.authorize_active_with_provider(FakeProvider("approved"), run_id)["status"] == "approved"
    env = {k: v for k, v in os.environ.items() if k != "AIRT_DATA_ROOT"}
    for argv in (["--data-root", str(ws.data), "authz_status", "--run-id", run_id],
                 ["authz_status", "--run-id", run_id, "--data-root", str(ws.data)]):
        done = subprocess.run([sys.executable, "-m", "airt", *argv], cwd=str(KIT), env=env, capture_output=True,
                              text=True, encoding="utf-8", timeout=120)
        assert done.returncode == 0 and '"authorized": true' in done.stdout, (done.stdout, done.stderr)
    if os.name == "nt" and (KIT / ".venv" / "Scripts" / "python.exe").is_file():   # the launcher needs setup.ps1 to have run
        done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                               str(KIT / "airt.ps1"), "--data-root", str(ws.data), "authz_status", "--run-id",
                               run_id], env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
        assert done.returncode == 0 and '"authorized": true' in done.stdout, (done.stdout, done.stderr)
    wrong = subprocess.run([sys.executable, "-m", "airt", "--data-root", str(tmp_path / "empty"), "authz_status",
                            "--run-id", run_id], cwd=str(KIT), env=env, capture_output=True, text=True,
                           encoding="utf-8", timeout=120)
    assert wrong.returncode == 2 and "run_not_found" in wrong.stdout and "empty" in wrong.stdout   # loud, never quiet
