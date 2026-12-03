"""Offline tests for P12a evidence redaction, metadata and browser scope."""
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from airt import authz, evidence, evidence_shot, probe, redact, sessions, shell
from airt.bridge import invoke
from airt.browser.adapter import BrowserSession
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args


def call(name, **args):
    ok, response = invoke(name, args)
    assert ok, response
    return response


def make_run(workspace):
    ws = workspace()
    with ws.manifest.open("a", encoding="utf-8") as manifest:
        manifest.write("\nautonomy: full\n")
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    store = Store(ws.data)
    try:
        a = authz.ensure_proposal(store, store.get_run(run_id), load_manifest(ws.manifest))
        authz.approve(store, a["id"], authz.auth_digest(a))
    finally:
        store.close()
    return ws, run_id


def test_shell_output_and_evidence_withhold_headers_and_jar_values(workspace, monkeypatch):
    monkeypatch.setattr(redact, "_secrets", set())
    ws, run_id = make_run(workspace)
    store = Store(ws.data)
    try:
        jar = sessions.open_jar(store, run_id, "manual:sample")
        jar.jar.set_cookie(sessions._make_cookie({"name": "custom", "value": "j!4", "domain": "localhost"}))
        jar.save()
        assert not redact.contains("j!4")
    finally:
        store.close()
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6MX0.j9eD"
    terminal = ("ordinary text\nAuthorization: Bearer auth-example\nCookie: custom=one; another=two\n"
                "Set-Cookie: session=three; Secure\nJSESSIONID=java PHPSESSID=php sid=short\n"
                f"log token {jwt}\nlog token ABCDEFGHIJKLMNopqrstuvwxyz123456+=\njar value j!4")
    popen = Mock(return_value=Mock(returncode=0, communicate=Mock(return_value=(terminal.encode(), None))))
    monkeypatch.setattr(shell.subprocess, "Popen", popen)
    monkeypatch.setattr(shell.runner, "preflight", lambda *_: None)
    proxy = MagicMock()
    proxy.__enter__.return_value = SimpleNamespace(url="http://127.0.0.1:9", allowed=0, blocked=[], count=0)
    monkeypatch.setattr(shell, "ScopeProxy", lambda *a, **k: proxy)
    result = call("run_shell", run_id=run_id, command="version")
    saved = call("get_evidence", evidence_id=result["evidence_id"])["evidence"]
    assert result["secrets_withheld"] == saved["secrets_withheld"] == 9
    assert saved["observation"]["output"] == result["output"]
    assert result["output"].count("[withheld]") == 9
    assert "ordinary text" in result["output"]
    for value in ("auth-example", "custom=one", "session=three", "java", "php", "short", jwt, "j!4"):
        assert value not in result["output"]


@pytest.mark.parametrize("size", [25, probe.EXCERPT + 1, probe.MAX_READ + 1])
def test_body_excerpt_lengths(workspace, monkeypatch, size):
    ws, run_id = make_run(workspace)
    monkeypatch.setattr(probe, "_fetch", lambda *_: (200, Message(), b"z" * size, 1))
    out = call("send_request", run_id=run_id, method="GET", url=ws.target + "/")
    assert out["body_truncated"] == (size > probe.EXCERPT)
    assert out["excerpt_chars"] == len(out["body_excerpt"]) == min(size, probe.EXCERPT)
    assert out["body_length_total"] == (size if size <= probe.MAX_READ else None)
    assert out["body_capture_truncated"] == (size > probe.MAX_READ)
    stored = call("get_evidence", evidence_id=out["evidence_id"])
    assert Path(stored["path"]).is_file()
    assert stored["evidence"]["observation"]["response"]["body_truncated"] == out["body_truncated"]


def test_excerpt_and_slice_redact_secrets_before_cutting(workspace, monkeypatch):
    ws, run_id = make_run(workspace)
    monkeypatch.setattr(redact, "_secrets", {"hidden-credential"})
    body = b"z" * (probe.EXCERPT - 4) + b"hidden-credential" + b" end"
    monkeypatch.setattr(probe, "_fetch", lambda *_: (200, Message(), body, 1))
    out = call("send_request", run_id=run_id, method="GET", url=ws.target + "/",
               body_offset=probe.EXCERPT - 4, body_length=10)
    assert out["body_excerpt"].endswith("[RED")
    assert out["body_slice"] == "[REDACTED]"


@pytest.mark.parametrize("session,header", [("manual:sample", "[jar manual:sample, values withheld]"),
                                          ("token:sample", "[token jar token:sample, withheld]")])
def test_screenshot_checks_run_and_displays_jar_alias(workspace, monkeypatch, session, header):
    ws, run_id = make_run(workspace)
    store = Store(ws.data)
    try:
        req = {"method": "GET", "url": ws.target, "session": session}
        rec = evidence.store_json(ws.data, {"request": req, "response": {"status": 200}}, adapter="send_request",
                                  run_id=run_id, row_id="", environment="test", build=None, account_alias=session)
        store.insert("evidence", rec)
    finally:
        store.close()
    render = Mock(return_value=(b"image", 0))
    monkeypatch.setattr(evidence_shot, "render_png", render)
    ok, refusal = invoke("capture_evidence_screenshot", {"evidence_id": rec["id"], "run_id": "RUN-other"})
    assert not ok and refusal["code"] == "evidence_wrong_run"
    render.assert_not_called()
    call("capture_evidence_screenshot", evidence_id=rec["id"], run_id=run_id)
    assert header in render.call_args.args[0]


@pytest.mark.parametrize("kind", ["script", "image", "xhr"])
def test_browser_scope_blocks_cross_origin_subresources(workspace, kind):
    ws = workspace()
    store = Store(ws.data)
    try:
        browser = BrowserSession(store, load_manifest(ws.manifest), None, "demo-local")
        route = Mock()
        request = Mock(url="https://outside.example.invalid/resource", resource_type=kind)
        request.is_navigation_request.return_value = False
        browser._route(route, request)
        route.abort.assert_called_once_with("blockedbyclient")
        route.fetch.assert_not_called()
        route.fulfill.assert_not_called()
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE type='scope.blocked'").fetchone()[0] == 1
    finally:
        store.close()
