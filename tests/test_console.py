"""Console basics: assessor name, effort presets, findings list, run controls and the activity viewer.
Local server only; no target traffic."""
import json
import re
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

import pytest
import yaml

from airt import bridge, findings, intake, ops, ui
from airt.common import OpError, data_root
from airt.store import Store

from .test_builtin_chat import http, running

BASE = {"authorization_ref": "Case 314", "environment": "test"}
NEW_ROUTES = (("GET", "/findings?run_id=RUN-x"), ("GET", "/events?run_id=RUN-x"),
              ("POST", "/run/pause"), ("POST", "/run/resume"), ("POST", "/run/stop"))


def call(server, path, body=None, **kw):
    status, output = http(server, path, body, **kw)
    return status, json.loads(output)


def make_run(server, ws, **extra):
    status, run = call(server, "/intake", {"origins": [ws.target], **BASE, **extra})
    assert status == 200, run
    return run


def run_status(run_id):
    store = Store(data_root())
    try:
        return store.get_run(run_id)["status"]
    finally:
        store.close()


def emit(run_id, type_, payload):
    store = Store(data_root())
    try:
        return store.emit(run_id, type_, payload)
    finally:
        store.close()


# ---------------------------------------------------------------- routes are guarded like the others
@pytest.mark.parametrize("method,path", NEW_ROUTES)
def test_new_routes_need_token_and_local_host(workspace, method, path):
    workspace()
    body = {"run_id": "RUN-x"} if method == "POST" else None
    with running(ui.LocalServer()) as server:
        assert http(server, path, body, auth=False)[0] == 401
        assert http(server, path, body, headers={"Authorization": "Bearer wrong"})[0] == 401
        assert http(server, path, body, headers={"Host": "evil.example"})[0] == 403
        assert http(server, path, body, headers={"Origin": "https://elsewhere.example"})[0] == 403
        assert http(server, path, body)[0] != 401


def test_run_controls_reach_only_three_operations(workspace, monkeypatch):
    ws = workspace()
    seen = []
    invoke = bridge.invoke

    def spy(name, args):
        seen.append(name)
        return invoke(name, args)

    monkeypatch.setattr(bridge, "invoke", spy)
    with running(ui.LocalServer()) as server:
        run = make_run(server, ws)
        seen.clear()
        for name in ("pause", "resume", "stop"):
            assert call(server, "/run/" + name, {"run_id": run["run_id"], "op": "authorize_active"})[0] == 200
        assert seen == ["pause", "resume", "stop"]
        for path in ("/run/authorize_active", "/run/decide", "/run/amend_scope", "/run/review_finding"):
            assert call(server, path, {"run_id": run["run_id"]})[0] == 404
        assert seen == ["pause", "resume", "stop"]
    page = (Path(ui.__file__).with_name("index.html")).read_text(encoding="utf-8")
    for name in ("authorize_active", "amend_scope", "review_finding", "decide_retest", "decide"):
        assert name not in page
    assert set(re.findall(r'api\("/run/" \+ name', page)) and "/run/" not in page.replace('"/run/" + name', "")


# ---------------------------------------------------------------- run controls
def test_pause_resume_stop_change_the_run(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        status, out = call(server, "/run/pause", {"run_id": run_id})
        assert (status, out["status"]) == (200, "paused") and run_status(run_id) == "paused"
        status, out = call(server, "/run/resume", {"run_id": run_id})
        assert (status, out["status"]) == (200, "running") and run_status(run_id) == "running"
        status, out = call(server, "/run/stop", {"run_id": run_id})
        assert (status, out["status"]) == (200, "stopped") and run_status(run_id) == "stopped"


def test_run_control_on_unknown_run_changes_nothing(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        before = run_status(run_id)
        for path in ("/run/pause", "/run/resume", "/run/stop"):
            for body in ({"run_id": "RUN-does-not-exist"}, {"run_id": 7}, {}, {"run_id": "../x"}):
                status, out = call(server, path, body)
                assert status == 400 and out["error"] and out["code"] == "bad_input"
        assert run_status(run_id) == before
        store = Store(data_root())
        try:
            assert store.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
        finally:
            store.close()


# ---------------------------------------------------------------- findings
def test_findings_route_returns_reduced_fields_only(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        assert call(server, "/findings?run_id=" + run_id) == (200, {"run_id": run_id, "findings": []})
        store = Store(data_root())
        try:
            f = findings.record_finding(store, run_id, source="model", adapter="send_request", live_or_fixture="live",
                                        title="Reflected XSS", severity="high", cwe="CWE-79",
                                        url=ws.target + "/search?q=1", param="q", tool_ref="planted-tool-ref")
            findings.add_instance(store, f["id"], url=ws.target + "/other?q=1", param="q")
        finally:
            store.close()
        status, out = call(server, "/findings?run_id=" + run_id)
        assert status == 200 and len(out["findings"]) == 1
        item = out["findings"][0]
        assert item == {"id": f["id"], "title": "Reflected XSS", "severity": "high", "status": "proposed", "urls": 2}
        assert "planted-tool-ref" not in json.dumps(out) and "/search" not in json.dumps(out)
        assert call(server, "/findings?run_id=RUN-nope")[0] == 400
        assert call(server, "/findings")[0] == 400


# ---------------------------------------------------------------- events
def test_events_page_with_after_and_limit(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        ids = [emit(run_id, "probe.sent", {"method": "GET", "url": f"{ws.target}/p{i}", "status": 200})
               for i in range(7)]
        status, first = call(server, f"/events?run_id={run_id}&limit=3")
        assert status == 200 and len(first["events"]) == 3 and first["last_id"] == first["events"][-1]["id"]
        seen = list(first["events"])
        while True:
            status, more = call(server, f"/events?run_id={run_id}&after={seen[-1]['id']}&limit=3")
            assert status == 200
            if not more["events"]:
                assert more["last_id"] == seen[-1]["id"]
                break
            seen += more["events"]
        assert [e["id"] for e in seen] == sorted({e["id"] for e in seen})
        assert set(ids) <= {e["id"] for e in seen}
        sent = [e for e in seen if e["type"] == "probe.sent"]
        assert sent[0]["summary"] == f"GET {ws.target}/p0 200"
        assert set(sent[0]) == {"id", "ts_utc", "type", "summary"}
        assert first["run_status"] == "created" and first["budget"]["requests_used"] == 0
        assert first["budget"]["max_requests"] == 5000
        assert call(server, f"/events?run_id={run_id}&after=x")[0] == 400


def test_events_limit_default_and_cap(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        store = Store(data_root())
        try:
            with store.tx():
                for i in range(520):
                    store.emit(run_id, "probe.sent", {"method": "GET", "url": f"{ws.target}/{i}"})
        finally:
            store.close()
        assert len(call(server, f"/events?run_id={run_id}")[1]["events"]) == ui.EVENTS_DEFAULT == 100
        assert len(call(server, f"/events?run_id={run_id}&limit=9999")[1]["events"]) == ui.EVENTS_MAX == 500
        assert len(call(server, f"/events?run_id={run_id}&limit=0")[1]["events"]) == 1
        assert call(server, "/events?run_id=RUN-nope")[0] == 400


def test_events_never_carry_payload_hashes_or_unlisted_values(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        emit(run_id, "probe.sent", {"method": "GET", "url": ws.target + "/a?session=QUERYSECRET#frag",
                                    "status": 200, "cookie": "sid=COOKIEVALUE0123", "headers": {"X-Api": "HDRVALUE0123"},
                                    "note": "PLANTED0123456789", "authorization": "Bearer BEARERVALUE0123"})
        emit(run_id, "mystery.type", {"method": "GET", "url": "https://x.example/", "note": "PLANTED0123456789"})
        emit(run_id, "probe.blocked", {"method": "POST", "url": ws.target + "/x", "reason": "r" * 400})
        store = Store(data_root())
        try:
            hashes = [r[0] for r in store.conn.execute("SELECT hash FROM events")] + \
                     [r[0] for r in store.conn.execute("SELECT prev_hash FROM events")]
        finally:
            store.close()
        status, raw = http(server, f"/events?run_id={run_id}")
        assert status == 200
        text = raw.decode()
        for forbidden in ("payload_json", "prev_hash", "COOKIEVALUE", "HDRVALUE", "PLANTED", "BEARERVALUE",
                          "QUERYSECRET", "frag", *hashes):
            assert forbidden not in text, forbidden
        events = json.loads(text)["events"]
        by_type = {e["type"]: e for e in events}
        assert by_type["probe.sent"]["summary"] == f"GET {ws.target}/a?... 200"
        assert by_type["mystery.type"]["summary"] == "mystery.type"
        assert "r" * 160 in by_type["probe.blocked"]["summary"] and "r" * 161 not in by_type["probe.blocked"]["summary"]


def test_events_route_changes_nothing(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        store = Store(data_root())
        try:
            before = store.conn.execute("SELECT COUNT(*), MAX(id) FROM events").fetchone()[:]
        finally:
            store.close()
        call(server, f"/events?run_id={run_id}")
        call(server, f"/findings?run_id={run_id}")
        store = Store(data_root())
        try:
            assert store.conn.execute("SELECT COUNT(*), MAX(id) FROM events").fetchone()[:] == before
        finally:
            store.close()


# ---------------------------------------------------------------- assessor
def test_create_manifest_stores_a_valid_assessor(workspace):
    ws = workspace()
    ok, out = bridge.invoke("create_manifest", {"project": "demo", "scope_id": "assessor-ok", "origins": [ws.target],
                                               **BASE, "assessor": "  Ada Lovelace  "})
    assert ok, out
    assert yaml.safe_load(Path(out["path"]).read_text(encoding="utf-8"))["assessor"] == "Ada Lovelace"
    ok, out = bridge.invoke("create_manifest", {"project": "demo", "scope_id": "assessor-none", "origins": [ws.target],
                                               **BASE})
    assert ok and "assessor" not in yaml.safe_load(Path(out["path"]).read_text(encoding="utf-8"))
    ok, out = bridge.invoke("create_manifest", {"project": "demo", "scope_id": "assessor-max", "origins": [ws.target],
                                               **BASE, "assessor": "a" * 120})
    assert ok, out


@pytest.mark.parametrize("bad", ["a" * 121, "Ada\nLovelace", "Ada\x00", "Ada\tL", "Ada\x1b[31m", 12, ["Ada"]])
def test_create_manifest_rejects_bad_assessor(workspace, bad):
    ws = workspace()
    ok, out = bridge.invoke("create_manifest", {"project": "demo", "scope_id": "assessor-bad", "origins": [ws.target],
                                               **BASE, "assessor": bad})
    assert not ok and out["code"] == "bad_input"
    assert not (ws.projects / "demo" / "engagements" / "assessor-bad.yaml").exists()
    with pytest.raises(OpError):
        intake._assessor(bad)


def test_intake_passes_assessor_and_report_shows_it(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run = make_run(server, ws, assessor="Ada Lovelace")
        status, out = call(server, "/intake", {"origins": [ws.target], **BASE, "assessor": "x" * 121})
        assert status == 400 and out["code"] == "bad_input"
        out_dir = data_root() / "exports" / run["run_id"]
        result = ops.call("build_report", {"run_id": run["run_id"], "formats": "md,html,json"})
        assert result["run_id"] == run["run_id"]
        assert "- Assessor: Ada Lovelace" in (out_dir / "report.md").read_text(encoding="utf-8")
        assert "Assessor" in (out_dir / "report.html").read_text(encoding="utf-8")
        assert "Ada Lovelace" in (out_dir / "report.html").read_text(encoding="utf-8")
        assert json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))["header"]["assessor"] == "Ada Lovelace"
        plain = make_run(server, ws)
        ops.call("build_report", {"run_id": plain["run_id"], "formats": "md,json"})
        plain_dir = data_root() / "exports" / plain["run_id"]
        assert "Assessor" not in (plain_dir / "report.md").read_text(encoding="utf-8")
        assert "assessor" not in json.loads((plain_dir / "findings.json").read_text(encoding="utf-8"))["header"]


# ---------------------------------------------------------------- effort presets
@pytest.mark.parametrize("effort,preset", [("minimal", "light"), ("medium", "standard"), ("maximum", "deep")])
def test_intake_effort_writes_the_preset_budgets(workspace, effort, preset):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run = make_run(server, ws, effort=effort)
        ok, scope = bridge.invoke("describe_scope", {"scope_id": run["scope_id"]})
        assert ok and scope["budgets"] == intake.BUDGET_PRESETS[preset]["budgets"]


def test_intake_effort_custom_and_bad_values(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run = make_run(server, ws, effort="custom", max_requests=12, max_minutes=5, max_concurrency=1)
        ok, scope = bridge.invoke("describe_scope", {"scope_id": run["scope_id"]})
        assert scope["budgets"] == {"max_requests": 12, "max_minutes": 5, "max_concurrency": 1}
        for body in ({"effort": "extreme"}, {"effort": "medium", "max_requests": 12}, {"effort": "custom", "max_requests": 0},
                     {"effort": 3}):
            status, out = call(server, "/intake", {"origins": [ws.target], **BASE, **body})
            assert status == 400 and out["code"] == "bad_input", body


def test_state_carries_the_preset_numbers(workspace):
    workspace()
    with running(ui.LocalServer()) as server:
        status, state = call(server, "/state")
        assert status == 200
        assert set(state["efforts"]) == {"minimal", "medium", "maximum"}
        for name, preset in ui.EFFORTS.items():
            assert state["efforts"][name] == {"preset": preset, **intake.BUDGET_PRESETS[preset]["budgets"]}


# ---------------------------------------------------------------- page and CSP
def test_page_csp_has_no_unsafe_inline_and_page_loads(workspace):
    workspace()
    with running(ui.LocalServer()) as server:
        with closing(HTTPConnection(server.host, timeout=5)) as conn:
            conn.request("GET", "/app", headers={"Authorization": "Bearer " + server.token})
            response = conn.getresponse()
            page = response.read().decode()
            csp = response.getheader("Content-Security-Policy")
        assert response.status == 200 and 'id="consoleBox"' in page and 'id="effort"' in page
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "http" not in csp
        js = re.search(r"<script>(.*?)</script>", page, re.S)[1]
        css = re.search(r"<style>(.*?)</style>", page, re.S)[1]
        assert ui._hash(js) in csp and ui._hash(css) in csp
        assert "innerHTML" not in js
