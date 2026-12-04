"""Console basics: assessor name, effort presets, findings list, run controls and the activity viewer.
Local server only; no target traffic."""
import json
import re
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

import pytest
import yaml
from playwright.sync_api import expect, sync_playwright

from airt import bridge, findings, intake, ops, ui
from airt.common import OpError, data_root
from airt.store import Store

from .test_builtin_chat import http, running
from .test_intake_ui import StubEngine, pilot_env, progress, wait_for  # noqa: F401  (pilot_env is a fixture)

BASE = {"authorization_ref": "Case 314", "environment": "test"}
NEW_ROUTES = (("GET", "/findings?run_id=RUN-x"), ("GET", "/events?run_id=RUN-x"),
              ("POST", "/run/pause"), ("POST", "/run/resume"), ("POST", "/run/stop"), ("POST", "/report/ticket"))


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
