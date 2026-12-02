"""send_request: model-written requests. Off by default, needs the run popup even under `auto`,
then runs autonomously inside hard limits (scope, methods, headers, budget, pause), with evidence."""
import pytest

from airt import ops
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize


def _enable(ws, extra=""):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nmodel_requests: {enabled: true, max_requests: 3}\n"
                           + extra, encoding="utf-8")


def _run(ws):
    return ops.call("start_engagement", start_args(ws))["run_id"]


def _send(run_id, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": kw.pop("url", None), **kw})


def _code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_off_by_default(workspace):
    ws = workspace()
    run_id = _run(ws)
    authorize(run_id)
    assert _code(lambda: _send(run_id, url=ws.target + "/")) == "model_requests_disabled"


def test_auto_does_not_cover_model_requests(workspace):
    ws = workspace()
    _enable(ws, "active_testing: auto\n")
    run_id = _run(ws)
    assert _code(lambda: _send(run_id, url=ws.target + "/")) == "active_not_authorized"
    st = ops.call("authz_status", {"run_id": run_id})
    assert st["authorized"] is False and st["model_requests"] is True


def test_popup_names_capability_then_runs_autonomously(workspace):
    ws = workspace(build="b1")
    _enable(ws)
    run_id = _run(ws)
    out = authorize(run_id)
    assert out["status"] == "approved"
    store = Store(ws.data)
    a = store.conn.execute("SELECT action_text FROM authorizations WHERE run_id=?", (run_id,)).fetchone()
    assert "write and send its own requests" in a["action_text"] and "up to 3" in a["action_text"]

    r = _send(run_id, url=ws.target + "/login?q=%27%22%3E", headers={"X-Test": "1"}, purpose="reflection probe")
    assert r["status"] == 200 and r["evidence_id"].startswith("EV-") and r["budget"] == {"used": 1, "max": 3}
    ev = ops.call("get_evidence", {"evidence_id": r["evidence_id"]})["evidence"]
    assert ev["author"] == "model" and ev["observation"]["request"]["headers"] == {"X-Test": "1"}

    r2 = _send(run_id, url=ws.target + "/go-elsewhere")            # redirect reported, not followed
    assert 300 <= r2["status"] < 400 and r2["redirect"]["followed"] is False
    assert r2["redirect"]["in_scope"] is False
    assert all("value withheld" in v for k, v in r2["headers"] if k.lower() == "set-cookie")

    assert _code(lambda: _send(run_id, url="https://example.com/")) == "out_of_scope"
    assert _code(lambda: _send(run_id, url=ws.target + "/admin")) == "out_of_scope"
    assert _code(lambda: _send(run_id, url=ws.target + "/", method="DELETE")) == "method_blocked"
    assert _code(lambda: _send(run_id, url=ws.target + "/", headers={"Cookie": "sid=x"})) == "header_blocked"
    assert _code(lambda: _send(run_id, url=ws.target + "/", headers={"X-A": "1\r\nX-B: 2"})) == "bad_input"

    ops.call("pause", {"run_id": run_id})
    assert _code(lambda: _send(run_id, url=ws.target + "/")) == "run_not_active"
    ops.call("resume", {"run_id": run_id})
    _send(run_id, url=ws.target + "/")                               # 3rd of 3
    assert _code(lambda: _send(run_id, url=ws.target + "/")) == "budget_exhausted"
    assert ops.call("verify_log", {})["ok"] is True


def test_declined_blocks(workspace):
    ws = workspace()
    _enable(ws)
    run_id = _run(ws)
    authorize(run_id, "declined")
    assert _code(lambda: _send(run_id, url=ws.target + "/")) == "active_not_authorized"
