"""Console basics: assessor name, effort presets, findings list, run controls and the activity viewer.
Local server only; no target traffic."""
import ast
import json
import re
import threading
import time
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

import pytest
import yaml
from playwright.sync_api import expect, sync_playwright

from airt import assets, bridge, findings, intake, ops, recon_stage, scope_amend, ui
from airt.common import OpError, data_root
from airt.store import Store

from . import netlab
from .test_builtin_chat import http, running
from .test_intake_ui import StubEngine, pilot_env, progress, wait_for  # noqa: F401  (pilot_env is a fixture)

BASE = {"authorization_ref": "Case 314", "environment": "test"}
NEW_ROUTES = (("GET", "/findings?run_id=RUN-x"), ("GET", "/events?run_id=RUN-x"), ("GET", "/command?run_id=RUN-x"),
              ("POST", "/export/activity"), ("POST", "/export/secrets"),
              ("POST", "/run/pause"), ("POST", "/run/resume"), ("POST", "/run/stop"), ("POST", "/report/ticket"),
              ("GET", "/inventory?run_id=RUN-x"), ("POST", "/scope/request"), ("POST", "/recon/discover"),
              ("POST", "/recon/map"), ("GET", "/recon/progress?run_id=RUN-x"))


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
    for name in ("authorize_active", "amend_scope", "review_finding", "decide_retest", "decide", "record_detection",
                 "record_secret_status", "record_marker_cleanup", "check_secret", "plan_marker"):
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
        assert item == {"id": f["id"], "title": "Reflected XSS", "severity": "high", "status": "proposed", "urls": 2,
                        "claim": "discovered"}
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


# ---------------------------------------------------------------- in-page report view
REPORT_HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox",
                  "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


def view(server, path, headers=None):
    """GET without the Bearer header, as a new browser tab does."""
    with closing(HTTPConnection(server.host, timeout=5)) as conn:
        conn.request("GET", path, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read(), response


def built_run(server, ws, **extra):
    run_id = make_run(server, ws, **extra)["run_id"]
    ops.call("build_report", {"run_id": run_id, "formats": "html"})
    return run_id


def test_report_ticket_needs_a_built_report(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        status, out = call(server, "/report/ticket", {"run_id": run_id})
        assert status == 404 and out["code"] == "not_found" and "Build the report" in out["error"]
        assert server.tickets == {}
        for body in ({"run_id": "RUN-nope"}, {"run_id": "../x"}, {}):
            assert call(server, "/report/ticket", body)[0] == 400


def test_report_ticket_serves_the_report_once_with_a_sealed_policy(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        first = built_run(server, ws, assessor="Ada Lovelace")
        second = built_run(server, ws, assessor="Grace Hopper")
        t1 = call(server, "/report/ticket", {"run_id": first})[1]["ticket"]
        t2 = call(server, "/report/ticket", {"run_id": second})[1]["ticket"]
        assert t1 != t2 and re.fullmatch(r"[A-Za-z0-9_-]{43}", t1)
        status, body, response = view(server, "/report/view/" + t1)           # no Authorization header
        assert status == 200 and response.getheader("Content-Type") == "text/html; charset=utf-8"
        for name, value in REPORT_HEADERS.items():
            assert response.getheader(name) == value, name
        assert b"Ada Lovelace" in body and b"Grace Hopper" not in body       # bound to the run it was issued for
        assert body == (data_root() / "exports" / first / "report.html").read_bytes()
        status, body, response = view(server, "/report/view/" + t1)           # single use
        assert status == 404 and b"Ada Lovelace" not in body
        assert response.getheader("Content-Security-Policy") == server.csp
        assert b"Grace Hopper" in view(server, "/report/view/" + t2)[1]
        assert view(server, "/report/view/" + "A" * 43)[0] == 404            # well formed, unknown


def test_report_ticket_expires_and_is_refused_on_odd_requests(workspace, monkeypatch):
    ws = workspace()
    clock = [1000.0]
    monkeypatch.setattr(ui, "_now", lambda: clock[0])
    with running(ui.LocalServer()) as server:
        run_id = built_run(server, ws)
        old = call(server, "/report/ticket", {"run_id": run_id})[1]["ticket"]
        clock[0] += ui.TICKET_TTL + 1
        assert view(server, "/report/view/" + old)[0] == 404
        ticket = call(server, "/report/ticket", {"run_id": run_id})[1]["ticket"]
        path = "/report/view/" + ticket
        assert view(server, path + "/extra")[0] == 401
        assert view(server, path + "?x=1")[0] == 401
        assert view(server, "/report/view/" + ticket[:-1])[0] == 401
        assert view(server, "/report/view/../state")[0] == 401
        assert view(server, path, {"Host": "evil.example"})[0] == 403
        assert view(server, path, {"Origin": "https://elsewhere.example"})[0] == 403
        assert http(server, path, {"run_id": run_id})[0] != 200                # POST is not a view
        clock[0] += ui.TICKET_TTL - 1
        assert view(server, path)[0] == 200                                    # refusals did not spend it


def test_report_tickets_are_capped(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = built_run(server, ws)
        issued = [call(server, "/report/ticket", {"run_id": run_id})[1]["ticket"] for _ in range(ui.MAX_TICKETS + 1)]
        assert len(server.tickets) == ui.MAX_TICKETS == 20
        assert view(server, "/report/view/" + issued[0])[0] == 404
        assert view(server, "/report/view/" + issued[-1])[0] == 200


def test_report_page_has_a_view_button():
    page = Path(ui.__file__).with_name("index.html").read_text(encoding="utf-8")
    assert 'id="viewReport"' in page and 'window.open("/report/view/" + encodeURIComponent(t.ticket), "_blank", "noopener")' in page


# ---------------------------------------------------------------- stop run also stops the pilot
def test_run_stop_stops_a_running_pilot(pilot_env):  # noqa: F811
    ws, _ = pilot_env
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        assert call(server, "/pilot/start", {"run_id": run_id})[0] == 200
        wait_for(lambda: progress(server, run_id)["running"])
        status, out = call(server, "/run/stop", {"run_id": run_id})
        assert status == 200 and out["status"] == "stopped"
        done = wait_for(lambda: (lambda v: v if v["summary"] else None)(progress(server, run_id)))
        assert done["summary"]["stopped"] == "cancelled" and done["running"] is False
        assert run_status(run_id) == "stopped"
        assert call(server, "/run/stop", {"run_id": run_id})[0] == 200          # nothing to stop the second time


# ---------------------------------------------------------------- word report
def test_docx_title_table_shows_the_assessor(workspace):
    docx = pytest.importorskip("docx")
    ws = workspace()
    with running(ui.LocalServer()) as server:
        named = make_run(server, ws, assessor="Ada Lovelace")["run_id"]
        plain = make_run(server, ws)["run_id"]
        cells = {}
        for run_id in (named, plain):
            ops.call("build_report", {"run_id": run_id, "formats": "docx"})
            doc = docx.Document(str(data_root() / "exports" / run_id / "report.docx"))
            cells[run_id] = [[c.text for c in row.cells] for t in doc.tables for row in t.rows]
        assert ["Assessor", "Ada Lovelace"] in cells[named]
        assert not any(row[0] == "Assessor" for row in cells[plain])


# ---------------------------------------------------------------- console panels without a chat
def test_browser_console_panels_follow_the_run_select_without_a_chat(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        run_id = make_run(server, ws)["run_id"]
        emit(run_id, "probe.sent", {"method": "GET", "url": ws.target + "/browser-check", "status": 200})
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1100, "height": 800})
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            expect(page.locator("#consoleBox")).to_be_hidden()                  # no run chosen, no chat open
            page.locator("#run").select_option(run_id)
            expect(page.locator("#consoleBox")).to_be_visible()
            expect(page.get_by_role("heading", name="Run control")).to_be_visible()
            expect(page.locator("#activityLog")).to_contain_text(f"GET {ws.target}/browser-check 200")
            expect(page.locator("#activityBudget")).to_contain_text("Requests 0 / 5000")
            page.get_by_role("button", name="Pause run").click()
            expect(page.locator("#runControlNote")).to_contain_text("Run paused")
            assert run_status(run_id) == "paused"
            expect(page.get_by_role("button", name="View report")).to_be_enabled()
            page.locator("#run").select_option("")
            expect(page.locator("#consoleBox")).to_be_hidden()
        finally:
            browser.close()


# ---------------------------------------------------------------- discovered hosts and scope requests
def discovered(workspace, monkeypatch):
    """A run on the lab manifest whose inventory holds two hosts awaiting approval (one behind a CDN), one in
    scope and one excluded. No traffic is sent."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch, authorize=False)
    store = Store(data_root())
    try:
        assets.note_target(store, run_id, "www.example.test", "203.0.113.100", "certificate_transparency", "EV-aaaaaaaaaaaa")
        assets.note_target(store, run_id, "staging.example.test", netlab.CDN_ADDRESS, "certificate_transparency")
        assets.note_target(store, run_id, netlab.HOST, netlab.ADDRESS, "dns_lookup")
        assets.note_target(store, run_id, "payroll.corp.example.test", "203.0.113.60", "certificate_transparency")
    finally:
        store.close()
    return ws, run_id


def manifest_state(run_id):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        path = Path(store.get_engagement(run["engagement_id"])["manifest_path"])
        return run["manifest_digest"], path, path.read_bytes()
    finally:
        store.close()


def test_inventory_route_returns_only_the_reduced_view(workspace, monkeypatch):
    ws, run_id = discovered(workspace, monkeypatch)
    with running(ui.LocalServer()) as server:
        assert http(server, "/inventory?run_id=" + run_id, auth=False)[0] == 401
        assert call(server, "/inventory")[0] == 400 and call(server, "/inventory?run_id=RUN-nope")[0] == 400
        status, out = call(server, "/inventory?run_id=" + run_id)
        assert status == 200
        assert set(out) == {"run_id", "counts", "hosts_total", "recon_complete", "hosts", "can_discover", "can_map", "domains"}
        assert out["counts"] == {"in_scope": 1, "discovered_unapproved": 2, "out_of_scope": 1} and out["hosts_total"] == 4
        for host in out["hosts"]:
            assert set(host) == {"host", "state", "reason", "source", "evidence", "addresses", "third_party"}
        by_host = {h["host"]: h for h in out["hosts"]}
        assert by_host["www.example.test"]["state"] == "discovered_unapproved"
        assert by_host["www.example.test"]["addresses"] == ["203.0.113.100"] and by_host["www.example.test"]["third_party"] == []
        assert by_host["www.example.test"]["evidence"] == ["EV-aaaaaaaaaaaa"]
        assert by_host["staging.example.test"]["third_party"] and all(
            isinstance(p, str) for p in by_host["staging.example.test"]["third_party"])
        assert by_host[netlab.HOST]["state"] == "in_scope"
        assert by_host["payroll.corp.example.test"]["state"] == "out_of_scope"
        text = json.dumps(out)
        for forbidden in ("scan_profile", "web_services", "web_applications", "\"ports\"", "\"scanned\"", "\"unapproved\""):
            assert forbidden not in text, forbidden


def test_scope_request_refuses_bad_input_and_records_nothing(workspace, monkeypatch):
    ws, run_id = discovered(workspace, monkeypatch)
    digest, path, raw = manifest_state(run_id)
    good = {"run_id": run_id, "hosts": ["www.example.test"], "authorization_ref": "Case 400"}
    with running(ui.LocalServer()) as server:
        bad = [{**good, "hosts": []}, {**good, "hosts": ["www.example.test", "www.example.test"]},
               {**good, "hosts": [netlab.HOST]}, {**good, "hosts": ["payroll.corp.example.test"]},
               {**good, "hosts": ["www.example.test", "unknown.example.test"]}, {**good, "hosts": "www.example.test"},
               {**good, "hosts": [7]}, {**good, "hosts": [f"h{i}.example.test" for i in range(51)]},
               {**good, "origins": ["https://www.example.test"]}, {**good, "reason": "mine"},
               {**good, "addresses": ["203.0.113.100"]}, {k: v for k, v in good.items() if k != "authorization_ref"},
               {**good, "authorization_ref": "   "}, {**good, "authorization_ref": "x" * 201},
               {**good, "authorization_ref": "Case\n400"}, {**good, "authorization_ref": 5},
               {**good, "run_id": "RUN-nope"}, {k: v for k, v in good.items() if k != "hosts"}]
        for body in bad:
            status, out = call(server, "/scope/request", body)
            assert status == 400 and out["code"] == "bad_input", body
        status, out = call(server, "/scope/request", {**good, "hosts": ["www.example.test", "unknown.example.test"]})
        assert "unknown.example.test" in out["error"]
    store = Store(data_root())
    try:
        assert scope_amend.open_scope_amendments(store, run_id) == []
    finally:
        store.close()
    assert manifest_state(run_id) == (digest, path, raw)


def test_scope_request_records_one_waiting_amendment_and_changes_no_scope(workspace, monkeypatch):
    ws, run_id = discovered(workspace, monkeypatch)
    digest, path, raw = manifest_state(run_id)
    seen = []
    invoke = bridge.invoke
    monkeypatch.setattr(bridge, "invoke", lambda name, args: (seen.append(name), invoke(name, args))[1])
    with running(ui.LocalServer()) as server:
        status, out = call(server, "/scope/request", {"run_id": run_id, "authorization_ref": "  Case 400  ",
                                                     "hosts": ["www.example.test", "staging.example.test"]})
    assert status == 200 and set(out) == {"amendment_id", "command"}
    assert "amend_scope" in out["command"] and out["amendment_id"] in out["command"] and run_id in out["command"]
    assert seen == ["inventory", "request_scope_amendment"]
    store = Store(data_root())
    try:
        waiting = scope_amend.open_scope_amendments(store, run_id)
        assert [w["id"] for w in waiting] == [out["amendment_id"]]
        assert waiting[0]["hosts"] == ["www.example.test", "staging.example.test"]
        assert waiting[0]["reason"] == ui.SCOPE_REASON and waiting[0]["authorization_ref"] == "Case 400"
        assert waiting[0]["origins"] == [] and waiting[0]["paths"] == [] and not waiting[0]["addresses"]
        events = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='scope.amendment_requested'",
                                    (run_id,)).fetchone()[0]
        assert events == 1
    finally:
        store.close()
    assert manifest_state(run_id) == (digest, path, raw)                         # nothing was approved or written


def test_ui_source_never_passes_an_approving_operation_to_the_bridge():
    forbidden = {"amend_scope", "authorize_active", "decide", "review_finding", "decide_retest", "record_detection",
                 "record_secret_status", "record_marker_cleanup", "check_secret", "plan_marker"}
    tree = ast.parse(Path(ui.__file__).read_text(encoding="utf-8"))
    invoked, routes = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("invoke", "review_op"):
            args = node.args[:1] if node.func.attr == "invoke" else node.args[1:2]
            for arg in args:
                invoked |= {n.value for n in ast.walk(arg) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Attribute) and node.left.attr == "path":
            routes |= {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                       and n.value.startswith("/")}
    assert {"/scope/request", "/report/ticket", "/settings", "/intake", "/panel"} <= routes
    assert not any(word in route for route in routes for word in forbidden)
    assert not (invoked | set(ui.RUN_CONTROLS.values())) & forbidden
    assert {"inventory", "request_scope_amendment", "discover_hosts"} <= invoked
    assert "/command" in routes and set(ui.EXPORTS) == {"/export/activity", "/export/secrets"}
    assert {op for op, _ in ui.EXPORTS.values()} == {"export_activity", "export_secret_queue"}
    assert {"detection_scorecard", "list_paths", "list_secrets", "list_markers"} <= {
        n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    allowed_recon = {"discover_hosts", "resolve_dns", "scan_ports", "identify_service", "audit_tls", "probe_web"}
    never = {"discover_content", "scan_templates", "check_default_credentials", "check_cloud_exposure", "guess_hosts"}
    stage = ast.parse(Path(recon_stage.__file__).read_text(encoding="utf-8"))
    for tree_ in (tree, stage):      # across the console and the Map hosts stage, in code and in plain strings
        words = {n.value for n in ast.walk(tree_) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        assert not words & never and not words & forbidden
    stage_words = {n.value for n in ast.walk(stage) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert not invoked & never and (invoked | stage_words) & {"scan_ports", "identify_service", "audit_tls", "probe_web",
                                                              "resolve_dns", "discover_hosts"} == allowed_recon
    assert {"/recon/discover", "/recon/map", "/recon/progress"} <= routes
    source = Path(ui.__file__).read_text(encoding="utf-8")
    assert not re.search(r"""invoke\(\s*["'](amend_scope|authorize_active|decide\w*|review_finding)["']""", source)
    assert "innerHTML" not in Path(ui.__file__).with_name("index.html").read_text(encoding="utf-8")



# ---------------------------------------------------------------- attack path mode
ATTACK = {**BASE, "mode": "attack_path", "domain": "lab.example.test"}


def attack_run(server, **extra):
    status, run = call(server, "/intake", {**ATTACK, "effort": "medium", **extra})
    assert status == 200, run
    return run


def manifest_yaml(run_id):
    return yaml.safe_load(manifest_state(run_id)[1].read_text(encoding="utf-8"))


@pytest.mark.parametrize("effort,preset", [("minimal", "light"), ("medium", "standard"), ("maximum", "deep")])
def test_intake_attack_path_writes_the_recon_block_for_the_effort(workspace, effort, preset):
    workspace()
    with running(ui.LocalServer()) as server:
        run = attack_run(server, effort=effort)
        data = manifest_yaml(run["run_id"])
        assert data["origins"] == ["https://lab.example.test"]
        assert data["network"]["hosts"] == ["lab.example.test"] and "addresses" not in data["network"]
        assert data["network"]["recon"] == intake.RECON_PRESETS[preset]["recon"]
        assert data["network"]["ports"] == intake.RECON_PRESETS[preset]["ports"]
        assert data["budgets"] == intake.BUDGET_PRESETS[preset]["budgets"]
        assert run["approval_command"].endswith(f"authorize_active --run-id {run['run_id']}")
        chat_id = call(server, "/sessions", {"run_id": run["run_id"]})[1]["id"]
        assert call(server, "/panel", {"id": chat_id, "action": "authz_status"})[1]["authorized"] is False


def test_intake_attack_path_flags_and_explicit_origins(workspace):
    workspace()
    with running(ui.LocalServer()) as server:
        run = attack_run(server, recon_default_credentials=True, recon_cloud_checks=True,
                         origins=["https://www.lab.example.test"])
        data = manifest_yaml(run["run_id"])
        assert data["origins"] == ["https://www.lab.example.test"]
        assert data["network"]["recon"]["default_credentials"] is True and data["network"]["recon"]["cloud_checks"] is True
        plain = manifest_yaml(attack_run(server)["run_id"])
        assert "default_credentials" not in plain["network"]["recon"] and "cloud_checks" not in plain["network"]["recon"]


def test_intake_attack_path_and_assessment_refusals(workspace):
    ws = workspace()
    refused = [{"effort": "custom"}, {"effort": ""}, {"effort": "medium", "max_requests": 9}, {"effort": "extreme"},
               {"domain": ""}, {"domain": "   "}, {"domain": 5}, {"domain": "lab"},
               {"domain": "*.example.test"}, {"domain": "203.0.113.7"}, {"domain": "a b.example.test"},
               {"recon_cloud_checks": "yes"}, {"recon_default_credentials": 1}, {"mode": "attack"},
               {"origins": ["https://lab.example.test/path"]}]
    with running(ui.LocalServer()) as server:
        for extra in refused:
            body = {**ATTACK, "effort": "medium", **extra}
            if extra.get("effort") == "":
                body.pop("effort")
            status, out = call(server, "/intake", body)
            assert status == 400 and out["code"] == "bad_input", extra
        status, out = call(server, "/intake", {**{k: v for k, v in ATTACK.items() if k != "domain"}, "effort": "medium"})
        assert status == 400 and out["code"] == "bad_input"
        assert "effort preset" in call(server, "/intake", {**ATTACK, "effort": "custom"})[1]["error"]
        for extra in ({"domain": "lab.example.test"}, {"recon_cloud_checks": False},
                      {"recon_default_credentials": True}, {"mode": "assessment", "domain": "lab.example.test"}):
            status, out = call(server, "/intake", {"origins": [ws.target], **BASE, **extra})
            assert status == 400 and out["code"] == "bad_input", extra
        status, run = call(server, "/intake", {"origins": [ws.target], **BASE, "mode": "assessment"})
        assert status == 200 and "network" not in manifest_yaml(run["run_id"])


def test_state_carries_the_recon_presets(workspace):
    workspace()
    with running(ui.LocalServer()) as server:
        status, state = call(server, "/state")
        assert status == 200 and set(state["recon_presets"]) == {"minimal", "medium", "maximum"}
        for name, preset in ui.EFFORTS.items():
            assert state["recon_presets"][name] == {"powers": list(intake.RECON_PRESETS[preset]["recon"]),
                                                    "ports": intake.RECON_PRESETS[preset]["ports"]}
        assert "port_scan" in state["recon_presets"]["medium"]["powers"]
        assert "port_scan" not in state["recon_presets"]["minimal"]["powers"]


def set_hosts(run_id, hosts):
    """Rewrite the network.hosts of a run's manifest on disk (the console reads it, nothing re-checks the digest)."""
    path = manifest_state(run_id)[1]
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["network"]["hosts"] = hosts
    path.write_text(yaml.safe_dump(data), encoding="utf-8")


def test_inventory_says_whether_hosts_can_be_discovered(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        out = call(server, "/inventory?run_id=" + attack_run(server)["run_id"])[1]
        assert out["can_discover"] is True and out["domains"] == ["lab.example.test"]
        plain = call(server, "/inventory?run_id=" + make_run(server, ws)["run_id"])[1]
        assert plain["can_discover"] is False and plain["domains"] == []
        run_id = attack_run(server)["run_id"]
        set_hosts(run_id, ["*.lab.example.test", "lab.example.test", "www.lab.example.test", "b.example.test",
                           "c.example.test", "d.example.test", "e.example.test", "f.example.test"])
        out = call(server, "/inventory?run_id=" + run_id)[1]
        assert out["domains"] == ["lab.example.test", "b.example.test", "c.example.test", "d.example.test",
                                  "e.example.test"] and out["can_discover"] is True
        data = manifest_yaml(run_id)
        data["network"]["recon"].pop("passive_discovery")
        manifest_state(run_id)[1].write_text(yaml.safe_dump(data), encoding="utf-8")
        assert call(server, "/inventory?run_id=" + run_id)[1]["can_discover"] is False


def test_recon_discover_refuses_bad_input_and_runs_without_hosts(workspace, monkeypatch):
    ws = workspace()
    seen = []
    invoke = bridge.invoke
    monkeypatch.setattr(bridge, "invoke", lambda name, args: (seen.append(name), invoke(name, args))[1])
    with running(ui.LocalServer()) as server:
        run_id = attack_run(server)["run_id"]
        plain = make_run(server, ws)["run_id"]
        seen.clear()
        for body in ({}, {"run_id": "RUN-nope"}, {"run_id": 7}, {"run_id": run_id, "domain": "lab.example.test"},
                     {"run_id": run_id, "domains": ["lab.example.test"]}, {"run_id": plain}):
            status, out = call(server, "/recon/discover", body)
            assert status == 400 and out["code"] == "bad_input", body
        assert "discover_hosts" not in seen


def test_recon_discover_passes_exactly_the_manifest_domains_and_returns_counts(workspace, monkeypatch):
    workspace()
    calls = []
    invoke = bridge.invoke

    def fake(name, args):
        if name != "discover_hosts":
            return invoke(name, args)
        calls.append(args)
        return True, {"run_id": args["run_id"], "found": 3, "in_scope": ["secret-a.lab.example.test"],
                      "discovered_unapproved": ["secret-b.lab.example.test"], "evidence_id": "EV-x"}

    monkeypatch.setattr(bridge, "invoke", fake)
    with running(ui.LocalServer()) as server:
        run_id = attack_run(server)["run_id"]
        status, out = call(server, "/recon/discover", {"run_id": run_id})
        assert status == 200 and out == {"domains": ["lab.example.test"], "names": 3}
        assert calls == [{"run_id": run_id, "domain": "lab.example.test"}]
        set_hosts(run_id, ["*.lab.example.test", "other.example.test"])
        calls.clear()
        status, raw = http(server, "/recon/discover", {"run_id": run_id})
        assert status == 200 and json.loads(raw) == {"domains": ["lab.example.test", "other.example.test"], "names": 6}
        assert [c["domain"] for c in calls] == ["lab.example.test", "other.example.test"]
        assert b"secret-" not in raw


def test_recon_discover_runs_one_lookup_at_a_time_and_does_not_hold_the_server_lock(workspace, monkeypatch):
    workspace()
    seen, held = [], []
    invoke = bridge.invoke

    def fake(name, args):
        if name != "discover_hosts":
            return invoke(name, args)
        seen.append(name)
        free = server.lock.acquire(blocking=False)       # the lookup runs on another thread: Stop must get the lock
        held.append(not free)
        if free:
            server.lock.release()
        return True, {"found": 1}

    monkeypatch.setattr(bridge, "invoke", fake)
    with running(ui.LocalServer()) as server:
        run_id = attack_run(server)["run_id"]
        assert server.discovering.acquire(blocking=False)
        status, out = call(server, "/recon/discover", {"run_id": run_id})
        assert status == 400 and out["code"] == "busy" and not seen
        server.discovering.release()
        assert call(server, "/recon/discover", {"run_id": run_id})[0] == 200
        assert held == [False] and server.discovering.acquire(blocking=False)


def test_recon_discover_stops_at_the_first_failure_with_the_ops_own_error(workspace, monkeypatch):
    workspace()
    calls = []
    invoke = bridge.invoke

    def fake(name, args):
        if name == "discover_hosts":
            calls.append(args["domain"])
            return False, {"error": "The run is not authorized for this.", "code": "active_not_authorized"}
        return invoke(name, args)

    monkeypatch.setattr(bridge, "invoke", fake)
    with running(ui.LocalServer()) as server:
        run_id = attack_run(server)["run_id"]
        set_hosts(run_id, ["lab.example.test", "other.example.test"])
        status, out = call(server, "/recon/discover", {"run_id": run_id})
        assert status == 400 and out == {"error": "The run is not authorized for this.", "code": "active_not_authorized"}
        assert calls == ["lab.example.test"]


def test_recon_discover_on_an_unapproved_run_returns_the_ops_refusal(workspace):
    workspace()
    with running(ui.LocalServer()) as server:
        run_id = attack_run(server)["run_id"]
        ok, refusal = bridge.invoke("discover_hosts", {"run_id": run_id, "domain": "lab.example.test"})
        assert not ok
        status, out = call(server, "/recon/discover", {"run_id": run_id})
        assert status == 400 and out == {"error": refusal["error"], "code": refusal["code"]}


def test_browser_attack_path_mode_shows_the_domain_and_the_approval_command(workspace):
    workspace()
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 900, "height": 900})
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            page.get_by_role("button", name="New engagement").click()
            expect(page.locator("#domain")).to_be_hidden()
            page.locator("#effort").select_option("custom")
            page.locator("#engagementMode").select_option("attack_path")
            expect(page.locator("#domain")).to_be_visible()
            assert page.locator("#effort option[value=custom]").is_disabled()
            assert page.locator("#effort").input_value() == "medium"
            expect(page.locator("#reconNote")).to_contain_text("port scan")
            expect(page.locator("#reconNote")).to_contain_text("You approve each power in the popup.")
            expect(page.get_by_label("Try vendor default sign-ins")).not_to_be_checked()
            expect(page.get_by_label("Check cloud storage exposure")).not_to_be_checked()
            page.locator("#domain").fill("lab.example.test")
            page.get_by_label("Authorization reference").fill("Case 314")
            page.get_by_label("Environment").fill("test")
            page.get_by_role("button", name="Create engagement").click()
            expect(page.locator("#approvalStatus")).to_contain_text("authorize_active --run-id RUN-")
            find = page.get_by_role("button", name="Find hosts")
            expect(find).to_be_visible()
            find.click()                                  # the run is not approved, so the op's refusal reaches the page
            expect(page.locator("#notice")).to_have_class(re.compile("error"))
            expect(page.locator("#notice")).not_to_be_empty()
        finally:
            browser.close()



# ---------------------------------------------------------------- Map hosts: the console's recon stage
def with_map_stage(monkeypatch, fake):
    monkeypatch.setattr(recon_stage, "map_hosts", fake)


def wait_idle(server, run_id, seconds=5):
    for _ in range(int(seconds * 50)):
        view = call(server, "/recon/progress?run_id=" + run_id)[1]
        if not view["running"]:
            return view
        time.sleep(0.02)
    raise AssertionError("the map job did not finish")


def test_map_routes_refuse_bad_input(workspace, monkeypatch):
    ws = workspace()
    with_map_stage(monkeypatch, lambda run_id, emit, cancelled: {"run_id": run_id, "hosts": 0, "steps_run": 0,
                                                                  "refused": 0, "stopped": None})
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        for body in ({}, {"run_id": "RUN-nope"}, {"run_id": 7}, {"run_id": run_id, "hosts": ["a.example.test"]},
                     {"run_id": run_id, "domain": "lab.example.test"}):
            status, out = call(server, "/recon/map", body)
            assert status == 400 and out["code"] == "bad_input", body
        assert call(server, "/recon/progress")[0] == 400 and call(server, "/recon/progress?run_id=nope")[0] == 400
        assert call(server, "/recon/progress?run_id=" + run_id + "&after=x")[0] == 400
        assert call(server, "/recon/progress?run_id=" + run_id)[1] == {"running": False, "events": [], "next": 0,
                                                                      "counters": None, "summary": None}


def test_map_job_runs_the_stage_and_reports_progress(workspace, monkeypatch):
    ws = workspace()
    seen = []

    def fake(run_id, emit, cancelled):
        seen.append(run_id)
        emit({"host": "lab.example.test", "step": "resolve_dns", "ok": True, "code": None})
        emit({"host": "lab.example.test", "step": "scan_ports", "ok": False, "code": "power_not_granted"})
        return {"run_id": run_id, "hosts": 1, "steps_run": 2, "refused": 1, "stopped": None}

    with_map_stage(monkeypatch, fake)
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        assert call(server, "/recon/map", {"run_id": run_id}) == (200, {"running": True})
        view = wait_idle(server, run_id)
        assert seen == [run_id] and view["summary"] == {"run_id": run_id, "hosts": 1, "steps_run": 2, "refused": 1,
                                                       "stopped": None}
        assert view["events"][:2] == [{"host": "lab.example.test", "step": "resolve_dns", "ok": True, "code": None},
                                      {"host": "lab.example.test", "step": "scan_ports", "ok": False,
                                       "code": "power_not_granted"}]
        assert call(server, "/recon/progress?run_id=" + run_id + "&after=" + str(view["next"]))[1]["events"] == []
        assert call(server, "/recon/map", {"run_id": run_id})[0] == 200               # a finished job may be started again
        wait_idle(server, run_id)


def test_map_job_that_fails_says_so_without_a_traceback(workspace, monkeypatch):
    ws = workspace()

    def fake(run_id, emit, cancelled):
        raise RuntimeError("boom")

    with_map_stage(monkeypatch, fake)
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        call(server, "/recon/map", {"run_id": run_id})
        summary = wait_idle(server, run_id)["summary"]
        assert summary["stopped"] == "error" and "boom" in summary["detail"] and "Traceback" not in summary["detail"]


def test_map_refuses_a_second_start_and_a_live_pilot_and_stop_cancels(workspace, monkeypatch):
    ws = workspace()
    started, release = threading.Event(), threading.Event()

    def fake(run_id, emit, cancelled):
        started.set()
        while not cancelled() and not release.is_set():
            time.sleep(0.01)
        return {"run_id": run_id, "hosts": 0, "steps_run": 0, "refused": 0, "stopped": "cancelled" if cancelled() else None}

    with_map_stage(monkeypatch, fake)
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        other = make_run(server, ws)["run_id"]
        try:
            assert call(server, "/recon/map", {"run_id": run_id})[0] == 200 and started.wait(5)
            status, out = call(server, "/recon/map", {"run_id": run_id})
            assert status == 400 and out["code"] == "busy"
            assert call(server, "/recon/progress?run_id=" + run_id)[1]["running"] is True
            status, out = call(server, "/run/stop", {"run_id": other})                # another run's stop changes nothing
            assert status == 200 and call(server, "/recon/progress?run_id=" + run_id)[1]["running"] is True
            status, out = call(server, "/run/stop", {"run_id": run_id})
            assert status == 200
            view = wait_idle(server, run_id)
            assert view["summary"]["stopped"] == "cancelled"
        finally:
            release.set()
        hold = threading.Event()
        pilot_job = ui.PilotJob(other)
        pilot_job.thread = threading.Thread(target=hold.wait, daemon=True)
        pilot_job.thread.start()
        server.pilots[other] = pilot_job
        try:
            status, out = call(server, "/recon/map", {"run_id": other})
            assert status == 400 and out["code"] == "pilot_running"
        finally:
            hold.set()
            pilot_job.thread.join()


def test_inventory_says_whether_hosts_can_be_mapped(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        for effort in ("minimal", "medium", "maximum"):
            assert call(server, "/inventory?run_id=" + attack_run(server, effort=effort)["run_id"])[1]["can_map"] is True
        assert call(server, "/inventory?run_id=" + make_run(server, ws)["run_id"])[1]["can_map"] is False
        run_id = attack_run(server)["run_id"]
        data = manifest_yaml(run_id)
        data["network"]["recon"] = {"passive_discovery": True}
        manifest_state(run_id)[1].write_text(yaml.safe_dump(data), encoding="utf-8")
        out = call(server, "/inventory?run_id=" + run_id)[1]
        assert out["can_map"] is False and out["can_discover"] is True


def test_browser_map_hosts_shows_the_final_line(workspace, monkeypatch):
    workspace()

    def fake(run_id, emit, cancelled):
        emit({"host": "lab.example.test", "step": "resolve_dns", "ok": True, "code": None})
        return {"run_id": run_id, "hosts": 2, "steps_run": 5, "refused": 1, "stopped": None}

    with_map_stage(monkeypatch, fake)
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 900, "height": 900})
            run_id = attack_run(server)["run_id"]
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            page.locator("#run").select_option(run_id)
            map_button = page.get_by_role("button", name="Map hosts")
            expect(map_button).to_be_visible()
            map_button.click()
            expect(page.locator("#discoverNote")).to_have_text("Mapped 2 hosts: 5 steps, 1 refused.")
            expect(map_button).to_be_enabled()
        finally:
            browser.close()


def go_source():
    """The page's Go flow: the button handler and every function it calls."""
    page = Path(ui.__file__).with_name("index.html").read_text(encoding="utf-8")
    names = ("mapWatch", "mapStart", "scopeRequestFor", "goWaitForScope", "startPilot", "hostsLoad")
    parts = [re.search(r"async function " + name + r"\(.*?\n}\n", page, re.S).group(0) for name in names]
    parts.append(re.search(r'on\("goAll".*?\n}\);\n', page, re.S).group(0))
    return page, "\n".join(parts)


def test_go_button_posts_only_the_scope_map_and_pilot_routes_and_has_named_limits():
    page, source = go_source()
    assert '<button class="primary" id="goAll" hidden>Go</button>' in page
    assert set(re.findall(r'api\("(/[a-z/]+)', source)) == {"/scope/request", "/recon/map", "/recon/progress",
                                                           "/pilot/start", "/inventory"}
    assert "fetch(" not in source
    for word in ("amend_scope", "authorize_active", "decide", "review_finding", "decide_retest"):
        assert word not in source and word not in page          # the page issues no approving route or command
    assert re.search(r"const GO_POLL_MS = 3000, GO_WAIT_LIMIT_MS = 15 \* 60 \* 1000;", page)
    assert "setTimeout(done, GO_POLL_MS)" in source and "Date.now() + GO_WAIT_LIMIT_MS" in source
    assert "Waiting for your approval: run the command under the host list" in source
    assert "goAsked !== asked" in source                 # a second press for the same hosts files no second request
    assert 'for (const id of ["goAll", "mapHosts", "scopeRequest"])' in source
    assert "if (goRunning) return;" in source and re.search(r"finally \{\s*goRunning = false;", source)


def test_browser_go_maps_then_starts_the_pilot_and_stops_at_a_map_stop(pilot_env, monkeypatch):  # noqa: F811
    ws, _ = pilot_env
    stopped = []

    def fake(run_id, emit, cancelled):
        emit({"host": "lab.example.test", "step": "resolve_dns", "ok": True, "code": None})
        return {"run_id": run_id, "hosts": 1, "steps_run": 2, "refused": 0, "stopped": stopped[0] if stopped else None}

    with_map_stage(monkeypatch, fake)
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 900, "height": 900})
            plain = make_run(server, ws)["run_id"]
            run_id = attack_run(server)["run_id"]
            page.goto(f"http://{server.host}/#{server.token}")
            go = page.get_by_role("button", name="Go", exact=True)      # settings exist here: no first-run dialog
            page.locator("#run").select_option(plain)
            expect(page.locator("#hostCounts")).to_contain_text("in scope")
            expect(go).to_be_hidden()                                    # a run that cannot map hosts has no Go
            page.locator("#run").select_option(run_id)
            expect(go).to_be_visible()
            stopped.append("active_not_authorized")
            go.click()
            expect(page.locator("#discoverNote")).to_have_text("Stopped: the run is not approved yet.")
            expect(go).to_be_enabled()
            assert not StubEngine.instances                              # a stopped map never starts the pilot
            stopped.clear()
            go.click()
            expect(page.locator("#discoverNote")).to_have_text("Hosts mapped. The pilot started.")
            expect(go).to_be_enabled()
            assert [e.run_id for e in StubEngine.instances] == [run_id]
        finally:
            browser.close()


def test_browser_go_files_one_scope_request_and_waits_for_the_approval_it_cannot_give(pilot_env, monkeypatch):  # noqa: F811
    ws, _ = pilot_env
    name, approved, requests = "www.lab.example.test", [], []
    with_map_stage(monkeypatch, lambda run_id, emit, cancelled: {"run_id": run_id, "hosts": 1, "steps_run": 1,
                                                                 "refused": 0, "stopped": None})
    real_view, real_invoke = ui.run_inventory, bridge.invoke

    def view(run_id):                       # stands in for the analyst's popup approval, which the page cannot give
        out = real_view(run_id)
        for h in out["hosts"]:
            if approved and h["host"] == name:
                h["state"] = "in_scope"
        return out

    def invoke(op, args):
        if op == "request_scope_amendment":
            requests.append(args["hosts"])
        return real_invoke(op, args)

    monkeypatch.setattr(ui, "run_inventory", view)
    monkeypatch.setattr(bridge, "invoke", invoke)
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 900, "height": 900})
            run_id = attack_run(server)["run_id"]
            store = Store(data_root())
            try:
                assets.note_target(store, run_id, name, "203.0.113.100", "certificate_transparency")
            finally:
                store.close()
            page.goto(f"http://{server.host}/#{server.token}")
            page.locator("#run").select_option(run_id)
            go = page.get_by_role("button", name="Go", exact=True)
            expect(page.locator("#hostList label").filter(has_text=name).locator("input")).to_be_checked()
            go.click()
            expect(page.locator("#scopeNote")).to_contain_text("Enter the reference")      # no reference, no request
            expect(go).to_be_enabled()
            assert requests == []
            page.locator("#scopeRef").fill("Case 400")
            go.click()
            expect(page.locator("#discoverNote")).to_contain_text("Waiting for your approval")
            expect(page.locator("#scopeCommand")).to_contain_text("amend_scope")           # the analyst's own command
            expect(go).to_be_disabled()
            page.wait_for_timeout(3500)                                 # one poll: still waiting, nothing mapped
            expect(page.locator("#discoverNote")).to_contain_text("Waiting for your approval")
            assert requests == [[name]] and not StubEngine.instances
            approved.append(True)
            expect(page.locator("#discoverNote")).to_have_text("Hosts mapped. The pilot started.", timeout=10000)
            assert requests == [[name]] and [e.run_id for e in StubEngine.instances] == [run_id]
        finally:
            browser.close()


def test_browser_discovered_hosts_default_ticks_and_button(workspace, monkeypatch):
    ws, run_id = discovered(workspace, monkeypatch)
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1100, "height": 900})
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            page.locator("#run").select_option(run_id)
            expect(page.locator("#hostCounts")).to_contain_text("1 in scope · 2 discovered, not approved · 1 out of scope")
            plain = page.locator("#hostList label").filter(has_text="www.example.test").locator("input")
            cdn = page.locator("#hostList label").filter(has_text="staging.example.test").locator("input")
            expect(plain).to_be_checked()
            expect(cdn).not_to_be_checked()
            expect(page.locator("#hostList")).to_contain_text("third party:")
            assert page.locator("#hostList input[type=checkbox]").count() == 2              # in-scope and excluded: none
            expect(page.get_by_role("button", name="Request scope for selected hosts")).to_be_enabled()
            plain.uncheck()
            expect(page.get_by_role("button", name="Request scope for selected hosts")).to_be_disabled()
            plain.check()
            page.locator("#scopeRef").fill("Case 400")
            page.get_by_role("button", name="Request scope for selected hosts").click()
            expect(page.locator("#scopeNote")).to_contain_text("recorded. To approve it, run this in your terminal:")
            expect(page.locator("#scopeCommand")).to_contain_text("amend_scope")
        finally:
            browser.close()


# ---------------------------------------------------------------- command view
COMMAND_KEYS = {"run_id", "scorecard", "paths", "secrets", "markers", "errors"}
PLANTED = {
    "detection_scorecard": {"run_id": "R", "actions": 3, "reviewed": 1, "note": "planted-note",
                            "by_verdict": {"not_reviewed": 2, "detected": 1, "detected_late": 0, "not_detected": 0,
                                           "telemetry_unavailable": 0},
                            "by_technique": [{"attack_id": "T1190", "technique": "Exploit Public-Facing Application",
                                              "actions": 3, "blocked_by_control": 1, "first_ts": "planted-ts",
                                              "verdicts": {"not_reviewed": 2, "detected": 1, "detected_late": 0,
                                                           "not_detected": 0, "telemetry_unavailable": 0}}],
                            "by_class": [{"test_class": "planted-class"}]},
    "list_paths": {"run_id": "R", "count": 1, "note": "planted-note", "controls": {"waf": None},
                   "paths": [{"steps": [{"hop": 0, "finding_id": "F-1", "title": "SQL injection", "severity": "high",
                                         "claim_level": "demonstrated", "evidence_ids": ["EV-planted"], "url": "planted-url"}],
                              "stop_lines": [{"stop_id": "SL-1", "finding_id": "F-1", "asset": "db.example.test",
                                              "next_step": "Read the user table", "tier": "observed",
                                              "why_stopped": "stop_line", "establishes": "access", "opens": "planted-opens",
                                              "evidence_ids": ["EV-planted"], "performed": False}]}]},
    "list_secrets": {"run_id": "R", "count": 1, "note": "planted-note",
                     "by_validation": {"untested": 1, "suspected": 0, "client_confirmed": 0, "invalid": 0},
                     "leads": [{"kind": "aws_key", "rule": "planted-rule", "masked": "AKIA...20", "fingerprint": "planted-fp",
                                "opens": "planted-opens", "seen": ["https://a.test/x", "https://a.test/y"],
                                "evidence_ids": ["EV-planted"], "validation": "untested",
                                "identity_check": {"outcome": "valid", "provider": "aws", "identity": {"arn": "planted-arn"},
                                                   "proves": "planted-proves", "at": "planted-at"}}]},
    "list_markers": {"run_id": "R", "count": 1, "open": 1, "open_ids": ["M-1"], "note": "planted-note",
                     "markers": [{"marker_id": "M-1", "finding_id": "F-1", "destination": "sandbox", "status": "placed",
                                  "placed_at": "2026-12-05T10:00:00Z", "expires_at": "2026-12-06T10:00:00Z",
                                  "owner": "planted-owner", "url": "planted-url", "decision_id": "planted-decision"}]},
}


def plant(monkeypatch, **override):
    invoke = bridge.invoke

    def fake(name, args):
        if name in override:
            return override[name]
        if name in PLANTED:
            return True, PLANTED[name]
        return invoke(name, args)

    monkeypatch.setattr(bridge, "invoke", fake)


def test_command_route_needs_the_token_and_returns_the_exact_shape_for_an_empty_run(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        assert http(server, "/command?run_id=" + run_id, auth=False)[0] == 401
        status, out = call(server, "/command?run_id=" + run_id)
        assert status == 200 and set(out) == COMMAND_KEYS and out["errors"] == {} and out["run_id"] == run_id
        assert out["scorecard"] == {"actions": 0, "reviewed": 0, "techniques": [], "by_verdict": dict.fromkeys(ui.COMMAND_VERDICTS, 0)}
        assert out["paths"] == []
        assert out["secrets"] == {"count": 0, "by_validation": {"untested": 0, "suspected": 0, "client_confirmed": 0,
                                                                 "invalid": 0}, "leads": []}
        assert out["markers"] == {"count": 0, "open": 0, "markers": []}
        assert call(server, "/command")[0] == 400 and call(server, "/command?run_id=../x")[0] == 400
        status, unknown = call(server, "/command?run_id=RUN-nope")           # each operation refuses: null plus its code
        assert status == 200 and [unknown[k] for k in ("scorecard", "paths", "secrets", "markers")] == [None] * 4
        assert set(unknown["errors"]) == {"scorecard", "paths", "secrets", "markers"} and all(unknown["errors"].values())


def test_command_route_maps_the_fields_and_drops_everything_else(workspace, monkeypatch):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        plant(monkeypatch)
        status, out = call(server, "/command?run_id=" + run_id)
    assert status == 200 and set(out) == COMMAND_KEYS and out["errors"] == {}
    assert out["scorecard"] == {"actions": 3, "reviewed": 1, "by_verdict": PLANTED["detection_scorecard"]["by_verdict"],
                                "techniques": [{"technique": "Exploit Public-Facing Application", "attack": "T1190",
                                                "actions": 3, "blocked_by_control": 1,
                                                "verdicts": PLANTED["detection_scorecard"]["by_technique"][0]["verdicts"]}]}
    assert out["paths"] == [{"title": "SQL injection", "steps": [{"finding_id": "F-1", "title": "SQL injection",
                                                                "severity": "high", "claim_level": "demonstrated"}],
                             "stop_lines": [{"asset": "db.example.test", "next_step": "Read the user table",
                                             "tier": "observed", "establishes": "access", "why_stopped": "stop_line"}]}]
    assert out["secrets"]["leads"] == [{"kind": "aws_key", "masked": "AKIA...20", "seen": 2, "validation": "untested",
                                        "identity_check": {"outcome": "valid", "provider": "aws"}}]
    assert out["markers"]["markers"] == [{"marker_id": "M-1", "finding_id": "F-1", "destination": "sandbox",
                                          "status": "placed", "placed_at": "2026-12-05T10:00:00Z",
                                          "expires_at": "2026-12-06T10:00:00Z"}]
    text = json.dumps(out)
    assert "planted" not in text
    for lead in out["secrets"]["leads"]:
        assert not {"fingerprint", "evidence_ids", "opens"} & lead.keys()


def test_command_route_reports_a_failed_operation_as_null_with_its_code(workspace, monkeypatch):
    ws = workspace()
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        plant(monkeypatch, list_secrets=(False, {"error": "No.", "code": "boom"}))
        status, out = call(server, "/command?run_id=" + run_id)
    assert status == 200 and out["secrets"] is None and out["errors"] == {"secrets": "boom"}
    assert out["scorecard"] and out["markers"] == {"count": 1, "open": 1, "markers": out["markers"]["markers"]}


def test_command_route_caps_its_lists(workspace, monkeypatch):
    ws = workspace()
    many = {**PLANTED["list_secrets"], "leads": [{**PLANTED["list_secrets"]["leads"][0], "fingerprint": str(i)} for i in range(80)]}
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        plant(monkeypatch, list_secrets=(True, many), list_paths=(True, {"paths": PLANTED["list_paths"]["paths"] * 40}))
        out = call(server, "/command?run_id=" + run_id)[1]
    assert len(out["secrets"]["leads"]) == 50 and len(out["paths"]) == 30


def test_export_routes_take_the_operation_from_the_table(workspace, monkeypatch):
    ws = workspace()
    seen = []
    invoke = bridge.invoke

    def spy(name, args):
        seen.append((name, args.get("format")))
        return invoke(name, args)

    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)["run_id"]
        monkeypatch.setattr(bridge, "invoke", spy)
        for path in ("/export/activity", "/export/secrets"):
            assert http(server, path, {"run_id": run_id}, auth=False)[0] == 401
        assert seen == []
        hostile = {"run_id": run_id, "op": "authorize_active", "operation": "decide", "format": "csv", "path": "/etc/x"}
        status, activity = call(server, "/export/activity", hostile)
        assert status == 200 and set(activity) == {"run_id", "path", "count"} and activity["count"] >= 0
        assert Path(activity["path"]).name == "activity.jsonl" and Path(activity["path"]).is_file()
        status, queue = call(server, "/export/secrets", hostile)
        assert status == 200 and set(queue) == {"run_id", "path", "count"} and queue["count"] == 0
        assert Path(queue["path"]).name == "secret-queue.csv" and Path(queue["path"]).is_file()
        assert seen == [("export_activity", "jsonl"), ("export_secret_queue", "csv")]
        assert call(server, "/export/other", {"run_id": run_id})[0] == 404
        for body in ({}, {"run_id": 7}, {"run_id": "RUN-does-not-exist"}):
            assert call(server, "/export/activity", body)[0] == 400
        assert [name for name, _ in seen] == ["export_activity", "export_secret_queue"]


def test_browser_command_view_shows_the_four_records_and_the_export_paths(workspace, monkeypatch):
    ws = workspace()
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        run_id = make_run(server, ws)["run_id"]
        plant(monkeypatch)
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1400, "height": 900})
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            expect(page.locator("#commandBox")).to_be_hidden()
            page.locator("#run").select_option(run_id)
            expect(page.get_by_role("heading", name="Command view")).to_be_visible()
            expect(page.locator("#commandTiles")).to_contain_text("Actions sent")
            expect(page.locator("#commandTiles")).to_contain_text("No telemetry")
            assert page.locator("#commandTiles .tile b").first.evaluate("e => parseFloat(getComputedStyle(e).fontSize)") >= 28
            expect(page.locator("#commandTechniques")).to_contain_text("T1190")
            expect(page.locator("#commandPaths")).to_contain_text("Stopped before: Read the user table on db.example.test")
            expect(page.locator("#commandPaths")).to_contain_text("shows access")
            expect(page.locator("#commandSecrets")).to_contain_text("AKIA...20")
            expect(page.locator("#commandMarkerCount")).to_contain_text("1 open of 1")
            expect(page.locator("#commandMarkers")).to_contain_text("sandbox")
            page.get_by_role("button", name="Export activity for the alert queue").click()
            expect(page.locator("#exportNote")).to_contain_text("activity.jsonl")
            page.get_by_role("button", name="Export credential queue").click()
            expect(page.locator("#exportNote")).to_contain_text("secret-queue.csv")
        finally:
            browser.close()
