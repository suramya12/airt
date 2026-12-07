"""Loopback browser and API tests for model-free engagement intake."""
import json
import os
import threading
import time

import pytest
from playwright.sync_api import expect, sync_playwright

from airt import bridge, ui
from airt.common import data_root_flag
from airt.store import Store

from .test_builtin_chat import http, running


def test_intake_creates_run_without_model_or_target_traffic(workspace, monkeypatch):
    ws = workspace()
    invoke = bridge.invoke
    calls = []

    def local_only(name, args):
        assert name in {"create_manifest", "start_engagement", "authz_status"}
        calls.append(name)
        return invoke(name, args)

    def unexpected_provider(*args, **kwargs):
        pytest.fail("Intake must not construct a provider")

    monkeypatch.setattr(bridge, "invoke", local_only)
    monkeypatch.setattr(ui, "Provider", unexpected_provider)
    reference = "  Approved by Example Security · case #314  "
    body = {"origins": [ws.target, "https://second.example"], "authorization_ref": reference,
            "environment": "staging"}
    with running(ui.LocalServer()) as server:
        status, output = http(server, "/intake", body)
        assert status == 200, output
        run = json.loads(output)
        assert run["target"] == ws.target and run["account_alias"] is None
        assert run["checklist"]["name"] == "checklist-wstg-blackbox.csv"
        assert run["rows"]["total"] > 0
        launcher = ".\\airt.cmd" if os.name == "nt" else "./airt.sh"
        command = f"{launcher} authorize_active --run-id {run['run_id']}{data_root_flag()}"
        assert run["approval_command"] == command
        ok, manifest = invoke("describe_scope", {"scope_id": run["scope_id"]})
        assert ok and manifest["authorization_ref"] == reference
        assert manifest["origins"] == [ws.target, "https://second.example:443"]
        assert manifest["budgets"] == {"max_requests": 5000, "max_minutes": 240, "max_concurrency": 2}
        assert manifest["active_testing"] == "approve"
        chat = json.loads(http(server, "/sessions", {"run_id": run["run_id"]})[1])
        status, output = http(server, "/panel", {"id": chat["id"], "action": "authz_status"})
        assert status == 200, output
        approval = json.loads(output)
        assert approval["run_id"] == run["run_id"] and not approval["authorized"]
        assert approval["autonomy"] == "off" and not approval["model_requests"]
        assert approval["approval_command"] == command
    assert calls == ["create_manifest", "start_engagement", "authz_status"]


def test_intake_uses_selected_profile_and_checklist(workspace):
    ws = workspace()
    body = {"origins": [ws.target], "authorization_ref": "Case 314", "environment": "test", "project": "demo",
            "credential_profile": "demo-local", "account_alias": "user-a", "max_requests": 12,
            "checklist_path": str(ui.kit_root() / "examples" / "checklist-synthetic.csv")}
    with running(ui.LocalServer()) as server:
        status, output = http(server, "/intake", body)
        assert status == 200, output
        run = json.loads(output)
        assert run["checklist"]["name"] == "checklist-synthetic.csv"
        assert run["account_alias"] == "user-a"
        ok, scope = bridge.invoke("describe_scope", {"scope_id": run["scope_id"]})
        assert ok and scope["project"] == "demo"
        assert scope["accounts"] == {"user-a": "user"} and scope["budgets"]["max_requests"] == 12


def test_intake_rejects_invalid_authority_and_input(workspace, monkeypatch):
    ws = workspace()
    calls = []
    monkeypatch.setattr(bridge, "invoke", lambda *args: calls.append(args))
    body = {"origins": [ws.target], "authorization_ref": "Case 314", "environment": "test"}
    with running(ui.LocalServer()) as server:
        assert http(server, "/intake", body, auth=False)[0] == 401
        assert http(server, "/intake", body, headers={"Host": "other.example"})[0] == 403
        assert http(server, "/intake", body, headers={"Origin": "http://other.example"})[0] == 403
        missing_reference = {"origins": body["origins"], "environment": body["environment"]}
        cases = [{**body, **fields} for fields in (
            {"authorization_ref": "   "}, {"authorization_ref": "Case 314\n"},
            {"authorization_ref": "Case 314\u2028extra"}, {"origins": [ws.target + "/path"]},
            {"max_concurrency": True}, {"active_testing": "sometimes"}, {"autonomy": "full"},
            {"autonomy_full": "yes"}, {"autonomy_full": 1},
        )]
        for invalid in [missing_reference, *cases]:
            status, output = http(server, "/intake", invalid)
            assert status == 400 and json.loads(output)["code"] == "bad_input", output
    assert calls == []


def test_browser_intake_and_collapsed_tool_results(workspace):
    ws = workspace()
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 375, "height": 760})
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            page.get_by_role("button", name="New engagement").click()
            page.get_by_label("Authorized target origins").fill(ws.target)
            page.get_by_label("Authorization reference").fill("Case 314")
            page.get_by_label("Environment").fill("test")
            assert page.get_by_role("dialog", name="New engagement").evaluate("el => el.scrollWidth <= el.clientWidth")
            page.get_by_role("button", name="Create engagement").click()
            approval = page.locator("#approvalStatus")
            expect(approval).to_contain_text("authorize_active --run-id RUN-")
            with page.expect_response(lambda res: res.url.endswith("/panel") and res.request.method == "POST") as check:
                page.get_by_role("button", name="Check approval").click()
            assert check.value.ok and check.value.json()["authorized"] is False

            page.evaluate("event => display(event)", {"type": "tool", "name": "get_row", "args": {"row": "R018"},
                                                       "result": {"row_id": "R018", "verdict": "pass",
                                                                  "observation": "<b>Raw evidence</b>"}})
            card = page.locator("#thread details")
            expect(card.locator("summary")).to_have_text("get_row · ok · row id R018 · verdict pass")
            expect(card.locator("pre")).to_be_hidden()
            card.locator("summary").click()
            expect(card.locator("pre")).to_contain_text("<b>Raw evidence</b>")
            expect(card.locator("b")).to_have_count(0)
            assert page.locator("html").evaluate("el => el.scrollWidth <= innerWidth")
        finally:
            browser.close()


# --------------------------------------------------------------------------- autonomy and active testing choices
def test_intake_accepts_autonomy_full_and_auto_active_testing(workspace):
    ws = workspace()
    body = {"origins": [ws.target], "authorization_ref": "Case 315", "environment": "test",
            "active_testing": "auto", "autonomy_full": True}
    with running(ui.LocalServer()) as server:
        status, output = http(server, "/intake", body)
        assert status == 200, output
        run = json.loads(output)
        ok, scope = bridge.invoke("describe_scope", {"scope_id": run["scope_id"]})
        assert ok and scope["active_testing"] == "auto"
        chat = json.loads(http(server, "/sessions", {"run_id": run["run_id"]})[1])
        approval = json.loads(http(server, "/panel", {"id": chat["id"], "action": "authz_status"})[1])
        # the analyst still has to approve the run in the popup: nothing is authorized by the form
        assert approval["autonomy"] == "full" and approval["model_requests"] and not approval["authorized"]
        assert approval["approval_command"].endswith(f"authorize_active --run-id {run['run_id']}{data_root_flag()}")


# --------------------------------------------------------------------------- pilot panel endpoints
class StubEngine:
    """Stands in for pilot.PilotEngine: emits two events, then waits to be stopped or released."""
    instances = []
    release = threading.Event()

    def __init__(self, run_id, provider, config, emit, cancelled):
        self.run_id, self.emit, self.cancelled = run_id, emit, cancelled
        StubEngine.instances.append(self)

    def run(self):
        self.emit({"type": "pilot", "stage": "counters", "cells_done": 1, "cells_open": 2, "findings": 0,
                   "requests": 3, "model_calls": 4, "spend": None})
        self.emit({"type": "pilot", "stage": "family", "line": "sqli · GET /s · q · error_based -> clean (EV-1)"})
        while not self.cancelled() and not StubEngine.release.is_set():
            time.sleep(0.01)
        return {"run_id": self.run_id, "stopped": "cancelled" if self.cancelled() else None}


@pytest.fixture
def pilot_env(workspace, monkeypatch):
    ws = workspace()
    StubEngine.instances, StubEngine.release = [], threading.Event()
    monkeypatch.setattr(ui.pilot, "PilotEngine", StubEngine)
    monkeypatch.setattr(ui, "Provider", lambda config: object())
    cfg = {"chat": {"provider": "openrouter", "model": "m"}}
    monkeypatch.setattr(ui, "load_config", lambda: cfg)
    yield ws, cfg
    StubEngine.release.set()


def make_run(server, ws):
    status, output = http(server, "/intake", {"origins": [ws.target], "authorization_ref": "Case 316",
                                              "environment": "test"})
    assert status == 200, output
    return json.loads(output)["run_id"]


def progress(server, run_id, after=0):
    status, output = http(server, f"/pilot/progress?run_id={run_id}&after={after}")
    assert status == 200, output
    return json.loads(output)


def wait_for(check, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        value = check()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("timed out")


def test_pilot_endpoints_start_one_engine_per_run_then_stop(pilot_env):
    ws, _ = pilot_env
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)
        assert progress(server, run_id) == {"running": False, "events": [], "next": 0, "counters": None,
                                            "summary": None}
        status, output = http(server, "/pilot/start", {"run_id": run_id})
        assert status == 200 and json.loads(output) == {"running": True}
        view = wait_for(lambda: (lambda v: v if len(v["events"]) >= 2 else None)(progress(server, run_id)))
        assert view["running"] and view["counters"]["cells_open"] == 2 and "error_based" in view["events"][1]["line"]
        assert progress(server, run_id, after=view["next"])["events"] == []      # polling continues where it left off
        status, output = http(server, "/pilot/start", {"run_id": run_id})        # one engine per run at a time
        assert status == 400 and json.loads(output)["code"] == "pilot_running"
        assert len(StubEngine.instances) == 1 and StubEngine.instances[0].run_id == run_id
        assert json.loads(http(server, "/pilot/stop", {"run_id": run_id})[1])["stopping"] is True
        done = wait_for(lambda: (lambda v: v if v["summary"] else None)(progress(server, run_id)))
        assert done["summary"]["stopped"] == "cancelled" and done["running"] is False
        assert http(server, "/pilot/start", {"run_id": run_id})[0] == 200        # a new engine may start after it ended
        assert len(StubEngine.instances) == 2


def test_pilot_pause_pauses_the_run_and_start_resumes_it(pilot_env):
    ws, _ = pilot_env
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)
        assert http(server, "/pilot/pause", {"run_id": run_id})[0] == 200
        store = Store(ws.data)
        try:
            assert store.get_run(run_id)["status"] == "paused"
        finally:
            store.close()
        assert http(server, "/pilot/start", {"run_id": run_id})[0] == 200
        store = Store(ws.data)
        try:
            assert store.get_run(run_id)["status"] != "paused"
        finally:
            store.close()


def test_pilot_endpoints_enforce_token_host_origin_and_inputs(pilot_env, monkeypatch):
    ws, cfg = pilot_env
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)
        body = {"run_id": run_id}
        for path in ("/pilot/start", "/pilot/pause", "/pilot/stop"):
            assert http(server, path, body, auth=False)[0] == 401
            assert http(server, path, body, headers={"Host": "other.example"})[0] == 403
            assert http(server, path, body, headers={"Origin": "http://other.example"})[0] == 403
            assert http(server, path, {"run_id": "RUN-nope"})[0] == 400
        assert http(server, f"/pilot/progress?run_id={run_id}", auth=False)[0] == 401
        assert http(server, f"/pilot/progress?run_id={run_id}", headers={"Host": "other.example"})[0] == 403
        assert http(server, "/pilot/progress?run_id=bad")[0] == 400
        assert StubEngine.instances == []
        cfg["chat"] = {"provider": "openrouter"}                                 # no model chosen
        status, output = http(server, "/pilot/start", body)
        assert status == 400 and json.loads(output)["code"] == "setup_required"
        cfg["chat"] = {"provider": "openrouter", "model": "m", "mode": "agent"}   # agent mode is the old chat
        status, output = http(server, "/pilot/start", body)
        assert status == 400 and json.loads(output)["code"] == "wrong_mode"
        assert StubEngine.instances == []


def test_real_engine_on_an_unapproved_run_reports_the_analyst_command(workspace, monkeypatch):
    ws = workspace()
    monkeypatch.setattr(ui, "Provider", lambda config: pytest.fail("preflight must not need the model"))
    monkeypatch.setattr(ui, "load_config", lambda: {"chat": {"provider": "openrouter", "model": "m"}})
    with running(ui.LocalServer()) as server:
        run_id = make_run(server, ws)
        monkeypatch.setattr(ui, "Provider", lambda config: object())
        assert http(server, "/pilot/start", {"run_id": run_id})[0] == 200
        done = wait_for(lambda: (lambda v: v if v["summary"] else None)(progress(server, run_id)))
        assert done["summary"]["stopped"] == "preflight"
        assert done["summary"]["command"].endswith(f"authorize_active --run-id {run_id}{data_root_flag()}")
        assert any(e["stage"] == "preflight" and not e["ok"] for e in done["events"])


def test_mode_defaults_to_pilot_and_is_saved(tmp_path, monkeypatch):
    monkeypatch.setenv("AIRT_KIT_ROOT", str(tmp_path))
    monkeypatch.setenv("AIRT_DATA_ROOT", str(tmp_path / "data"))
    with running(ui.LocalServer()) as server:
        assert json.loads(http(server, "/state")[1])["chat"]["mode"] == "pilot"
        assert http(server, "/mode", {"mode": "agent"})[0] == 200
        assert json.loads(http(server, "/state")[1])["chat"]["mode"] == "agent"
        assert http(server, "/mode", {"mode": "pilot"})[0] == 200
        assert json.loads(http(server, "/state")[1])["chat"]["mode"] == "pilot"
        assert http(server, "/mode", {"mode": "robot"})[0] == 400
        assert http(server, "/mode", {"mode": "agent"}, auth=False)[0] == 401


def test_browser_pilot_panel_and_settings(workspace, monkeypatch):
    ws = workspace()
    StubEngine.instances, StubEngine.release = [], threading.Event()
    monkeypatch.setattr(ui.pilot, "PilotEngine", StubEngine)
    monkeypatch.setattr(ui, "Provider", lambda config: object())
    monkeypatch.setattr(ui, "load_config", lambda: {"chat": {"provider": "openrouter", "model": "m"}})
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            run_id = make_run(server, ws)
            page = browser.new_page(viewport={"width": 375, "height": 760})
            page.goto(f"http://{server.host}/#{server.token}")
            expect(page.locator("#pilotBox")).to_be_hidden()                    # no run chosen yet
            page.locator("#run").select_option(run_id)
            page.get_by_role("button", name="New chat").click()
            expect(page.locator("#pilotBox")).to_be_visible()
            page.get_by_role("button", name="Start pilot").click()
            expect(page.locator("#pilotLog")).to_contain_text("error_based -> clean")
            expect(page.locator("#pilotCounters")).to_contain_text("1 cells done, 2 open")
            expect(page.get_by_role("button", name="Start pilot")).to_be_disabled()
            page.get_by_role("button", name="Stop", exact=True).click()
            expect(page.get_by_role("button", name="Start pilot")).to_be_enabled()
            assert page.locator("html").evaluate("el => el.scrollWidth <= innerWidth")
            page.get_by_role("button", name="Settings").click()                  # the mode switch lives in Settings
            expect(page.locator("#mode")).to_have_value("pilot")
        finally:
            StubEngine.release.set()
            browser.close()


def test_page_has_no_inline_style_or_handler_attributes():
    """The page's CSP allows only the hashed stylesheet and scripts: an inline style= or on*= attribute is blocked."""
    import re
    from pathlib import Path
    html = (Path(__file__).resolve().parents[1] / "airt" / "ui" / "index.html").read_text(encoding="utf-8")
    body = re.sub(r"(?s)<script.*?</script>|<style.*?</style>", "", html)
    assert not re.search(r"<[^>]+\sstyle\s*=", body)
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", body)
