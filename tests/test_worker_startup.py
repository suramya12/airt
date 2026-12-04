import json
import subprocess

import pytest

from airt import credentials, ops, redact
from airt.browser.explore import resolve_url
from airt.common import OpError
from airt.scope import load_manifest
from airt.store import Store
from airt.worker import Worker

from .conftest import KIT, PY, start_args


@pytest.mark.live
def test_open_worker_reaches_verdict(workspace):
    ws = workspace(build="b1")
    ops.call("create_manifest", {"project": "public", "scope_id": "open", "origins": ws.target,
                                 "authorization_ref": "demo-test", "environment": "test",
                                 "tls_verify": False, "policies": {"hsts": {"route": "/"}}})
    run = ops.call("start_engagement", dict(start_args(ws), scope_id="open", credential_profile="none"))["run_id"]
    proc = subprocess.run([PY, "-m", "airt", "worker", "--run", run, "--foreground", "--until-idle"],
                          cwd=KIT, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = ops.call("status", {"run_id": run})
    assert result["run_status"] == "finished" and result["by_verdict"]["fail"] == result["rows_tested"] == 1
    assert result["worker"]["last_error"] is None


def test_profile_is_bound_to_each_run(workspace):
    ws = workspace()
    assert credentials.load_profile("none", ws.projects) == {}
    signed = ops.call("start_engagement", start_args(ws))["run_id"]
    public = ops.call("start_engagement", dict(start_args(ws), credential_profile="none"))["run_id"]
    store = Store(ws.data)
    try:
        assert store.get_run(signed)["account_alias"] == "user-a"
        assert store.get_run(public)["account_alias"] is None
        assert {r["check_id"] for r in store.list_rows(public) if r["route"] == "live"} == {"hsts"}
    finally:
        store.close()


def test_early_crash_is_visible(workspace, monkeypatch):
    from airt import worker as worker_module
    monkeypatch.setattr(worker_module, "START_WAIT", 60.0)  # a loaded machine starts Python slowly; the wait ends at exit
    ws = workspace()
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    profile = ws.projects / "demo" / "credentials" / "demo-local.yaml"
    profile.rename(profile.with_suffix(".unavailable"))
    result = ops.call("run_worker", {"run_id": run})
    assert result["status"] == "crashed" and result["error"]["code"] == "credentials_not_found"
    for op in ("status", "waiting"):
        worker = ops.call(op, {"run_id": run})["worker"]
        assert worker == {"alive": False, "pid": None, "last_error": result["error"]}
    assert ops.call("verify_log")["ok"]


def test_unexpected_worker_exception_is_scrubbed(workspace, monkeypatch):
    ws = workspace()
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    def crash(*args):
        raise RuntimeError("test secret in error")

    monkeypatch.setattr(Worker, "_run", crash)
    monkeypatch.setattr(redact, "_secrets", {"test secret"})
    worker = Worker(run)
    try:
        assert worker.run() == 2
        payload, = worker.store.conn.execute("SELECT payload_json FROM events WHERE type='worker.crashed'").fetchone()
        assert json.loads(payload) == {"code": "worker_error", "message": "[REDACTED] in error"}
    finally:
        worker.store.close()


def test_git_bash_path_diagnostic(workspace):
    ws = workspace()
    scope = load_manifest(ws.manifest)
    for path in ("C:/Program Files/Git/login.jsp", r"D:\msys64\login.jsp", "E:/MINGW/home"):
        with pytest.raises(OpError) as err:
            resolve_url(scope, path)
        assert err.value.code == "msys_path_conversion" and "MSYS_NO_PATHCONV=1" in str(err.value)
    assert resolve_url(scope, "login") == ws.target + "/login"
    for path in ("admin/panel", "//other.invalid/path", "file:///etc/passwd"):
        with pytest.raises(OpError) as err:
            resolve_url(scope, path)
        assert err.value.code == "out_of_scope"
