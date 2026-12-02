"""Autonomous mode: one toggle + one popup, then shell/pentest tools and own payloads run without
asking. Hard stops (scope, out-of-scope redirects, pause, budgets) hold; shell traffic goes through
the scope proxy; no inherited secrets."""
import json
import os
import sys
from pathlib import Path

import pytest

from airt import ops
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

FETCH = r'''
import ssl, sys, urllib.request, urllib.error
ctx = ssl._create_unverified_context()
op = urllib.request.build_opener(urllib.request.ProxyHandler(), urllib.request.HTTPSHandler(context=ctx))
for url in sys.argv[1:]:
    try:
        r = op.open(url, timeout=15); print("STATUS", url, r.status)
    except urllib.error.HTTPError as e:
        print("STATUS", url, e.code, e.headers.get("X-AIRT-Blocked", ""))
    except Exception as e:
        print("ERROR", url, type(e).__name__)
'''


def _full(ws, extra=""):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n" + extra,
                           encoding="utf-8")


def _run(ws):
    return ops.call("start_engagement", start_args(ws))["run_id"]


def _code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def _sh(run_id, command, **kw):
    return ops.call("run_shell", {"run_id": run_id, "command": command, **kw})


def test_off_by_default(workspace):
    ws = workspace()
    run_id = _run(ws)
    authorize(run_id)
    assert _code(lambda: _sh(run_id, "echo hi")) == "autonomy_off"


def test_auto_still_needs_the_one_popup(workspace):
    ws = workspace()
    _full(ws, "active_testing: auto\n")
    run_id = _run(ws)
    assert _code(lambda: _sh(run_id, "echo hi")) == "active_not_authorized"
    assert authorize(run_id)["status"] == "approved"
    store = Store(ws.data)
    text = store.conn.execute("SELECT action_text FROM authorizations WHERE run_id=?", (run_id,)).fetchone()[0]
    assert "AUTONOMOUS MODE" in text and "shell commands" in text and "own requests" in text
    st = ops.call("authz_status", {"run_id": run_id})
    assert st["authorized"] and st["autonomy"] == "full" and st["model_requests"] is True


def test_autonomous_shell_through_scope_proxy(workspace, monkeypatch):
    ws = workspace(build="b1")
    _full(ws)
    run_id = _run(ws)
    authorize(run_id)
    work = Path(ws.data) / "workspace" / run_id
    work.mkdir(parents=True, exist_ok=True)
    (work / "fetch.py").write_text(FETCH, encoding="utf-8")
    py = sys.executable
    cmd = (f"& '{py}' fetch.py {ws.target}/login https://example.com/ http://example.com/ "
           f"{ws.target}/admin {ws.target}/go-via")
    r = _sh(run_id, cmd, purpose="proxy check")
    out = r["output"]
    assert r["exit_code"] == 0, out
    assert f"STATUS {ws.target}/login 200" in out                       # in scope: through the tunnel
    assert "ERROR https://example.com/ URLError" in out             # CONNECT refused: tunnel fails
    assert "STATUS http://example.com/ 403" in out and "not in approved scope" in out
    assert any("example.com:443" in b["target"] for b in r["proxy"]["blocked"])
    assert f"ERROR {ws.target}/go-via URLError" in out                # 2-hop redirect out of scope: stopped
    assert any("out-of-scope.example.invalid" in b["target"] for b in r["proxy"]["blocked"])
    assert r["proxy"]["allowed"] >= 1 and len(r["proxy"]["blocked"]) == 3
    # /admin is path_deny: HTTPS hides the path from the proxy (documented limit)
    ev = ops.call("get_evidence", {"evidence_id": r["evidence_id"]})["evidence"]
    assert ev["author"] == "model" and ev["observation"]["command"] == cmd
    # own payloads come with autonomy
    sr = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/login?x=%27"})
    assert sr["status"] == 200

    monkeypatch.setenv("AIRT_TEST_SECRET", "hunter2-should-not-leak")
    r = _sh(run_id, "Write-Output \"[$env:AIRT_TEST_SECRET]\"; Write-Output $env:HTTPS_PROXY")
    assert "[]" in r["output"] and "127.0.0.1" in r["output"]

    r = _sh(run_id, "Start-Sleep -Seconds 30", timeout_s=2)
    assert r["timed_out"] is True

    ops.call("pause", {"run_id": run_id})
    assert _code(lambda: _sh(run_id, "echo hi")) == "run_not_active"
    ops.call("resume", {"run_id": run_id})
    _sh(run_id, "echo 4")
    _sh(run_id, "echo 5")
    assert _code(lambda: _sh(run_id, "echo 6")) == "budget_exhausted"
    store = Store(ws.data)
    blocked = [json.loads(e["payload_json"]) for e in
               store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='scope.blocked'", (run_id,))]
    assert any(b.get("via") == "shell_proxy" for b in blocked)
    assert ops.call("verify_log", {})["ok"] is True


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell syntax in the test command")
def test_windows_shell_is_powershell(workspace):
    ws = workspace()
    _full(ws)
    run_id = _run(ws)
    authorize(run_id)
    assert "7" in _sh(run_id, "3 + 4")["output"]
    assert os.environ.get("AIRT_DATA_ROOT")


def test_ui_screenshot_and_attack_surface(workspace):
    ws = workspace(build="b1")
    run_id = _run(ws)
    shot = ops.call("browser_screenshot", {"run_id": run_id, "path": "/login"})
    assert shot["evidence_id"].startswith("EV-") and Path(shot["png_path"]).read_bytes()[:4] == b"\x89PNG"
    assert ops.call("get_evidence", {"evidence_id": shot["evidence_id"]})["kind"] == "png"
    s = ops.call("browser_attack_surface", {"run_id": run_id, "path": "/login"})
    assert s["forms"] and s["forms"][0]["fields"] and s["forms"][0]["action_in_scope"] is True
    assert "strict-transport-security" in s["security_headers"]
    assert all(set(c) == {"name", "http_only", "secure", "same_site", "path"} for c in s["cookies"])
