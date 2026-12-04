"""P12d G8 coverage realism: static asset collapse and tech-aware automatic not_applicable. Offline."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import coverage, ops, redact
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIz"


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", ctype="text/html", headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/token":
            return self.reply(200, json.dumps({"access": JWT}).encode(), "application/json")
        if path == "/graphql":
            return self.reply(400, b'{"errors":[{"message":"Must provide query string."}]}', "application/json")
        if path == "/feed.xml":
            return self.reply(200, b"<?xml version='1.0'?><rss/>", "application/xml")
        if path == "/login":
            return self.reply(200, b"<form>login</form>")
        self.reply(200, b"x", "text/plain")


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


def start(workspace, site):
    import re as _re
    ws = workspace()
    text = _re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 200}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": kw.pop("method", "GET"), "url": url, **kw})


def cells(run_id, cls):
    store = Store()
    try:
        return [dict(r) for r in store.conn.execute("SELECT * FROM coverage WHERE run_id=? AND vuln_class=?",
                                                    (run_id, cls))]
    finally:
        store.close()


def surfaces(run_id):
    store = Store()
    try:
        return [dict(r) for r in store.conn.execute("SELECT * FROM surface WHERE run_id=?", (run_id,))]
    finally:
        store.close()


def test_static_assets_collapse_to_one_surface_per_directory(workspace, site):
    ws, run_id = start(workspace, site)
    for name in ("app.js", "site.css", "logo.png", "font.woff2"):
        send(run_id, f"{site}/static/{name}?v=123")
    send(run_id, f"{site}/other/hero.jpg")
    found = {s["path_template"]: s for s in surfaces(run_id)}
    assert set(found) == {"/static/{static}", "/other/{static}"}
    assert json.loads(found["/static/{static}"]["params"]) == []             # the cache-buster is not an input
    store = Store()
    try:
        classes = {r[0] for r in store.conn.execute(
            "SELECT DISTINCT c.vuln_class FROM coverage c JOIN surface s ON s.id=c.surface_id AND s.run_id=c.run_id "
            "WHERE c.run_id=? AND s.path_template LIKE '%{static}'", (run_id,))}
    finally:
        store.close()
    assert classes == {"info_disclosure"}                                    # no sqli, xss, idor cells on assets
    assert coverage.path_template("/img/7.png") == "/img/{static}" and coverage.path_template("/img/7") == "/img/{id}"


def test_tech_classes_start_not_applicable_and_reopen_when_seen(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/login")                                           # login path: auth cells incl. jwt
    send(run_id, site + "/graphql")                                         # graphql path cell
    jwt = cells(run_id, "jwt")
    assert jwt and all(c["status"] == "not_applicable" and c["note"].startswith("auto: not applicable - no JWT")
                       for c in jwt)
    gql = cells(run_id, "graphql")
    assert gql and all(c["status"] == "open" for c in gql)                   # the GraphQL endpoint answered
    assert any(c["status"] == "not_applicable" for c in cells(run_id, "xxe") + cells(run_id, "websocket")) \
        or not (cells(run_id, "xxe") + cells(run_id, "websocket"))
    # never auto-closed
    for cls in ("sqli", "xss_reflected", "idor", "auth_session", "csrf", "info_disclosure"):
        assert all(c["status"] != "not_applicable" for c in cells(run_id, cls)), cls
    # a JWT appears: the cells re-open on their own
    send(run_id, site + "/api/token")
    jwt = cells(run_id, "jwt")
    assert jwt and all(c["status"] == "open" and not c["note"] for c in jwt)
    store = Store()
    try:
        seen = coverage.tech_seen(store, run_id)
        assert {"jwt", "graphql"} <= seen
        blob = json.dumps([dict(r) for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=?",
                                                               (run_id,))])
        assert JWT not in blob
        st = coverage.status_data(store, run_id)
        assert "auto_not_applicable" in st["cells"]
    finally:
        store.close()


def test_xml_content_type_reopens_xxe_and_model_not_applicable_is_kept(workspace, site):
    ws, run_id = start(workspace, site)
    sid = ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": "/soap/service"})["surface_id"]
    xxe = cells(run_id, "xxe")
    assert xxe and all(c["status"] == "not_applicable" for c in xxe)
    # a model-written not_applicable (other note) must survive a re-open
    store = Store()
    try:
        store.conn.execute("UPDATE coverage SET status='open', note=NULL WHERE run_id=? AND vuln_class='xxe'", (run_id,))
        store.conn.execute("UPDATE coverage SET status='not_applicable', note='analyst checked: no XML parser here' "
                           "WHERE run_id=? AND vuln_class='xxe'", (run_id,))
    finally:
        store.close()
    send(run_id, site + "/feed.xml")
    mine = [c for c in cells(run_id, "xxe") if c["surface_id"] == sid]
    assert mine and {c["note"] for c in mine} == {"analyst checked: no XML parser here"}
    assert {c["status"] for c in mine} == {"not_applicable"}
    assert {c["status"] for c in cells(run_id, "xxe") if c["surface_id"] != sid} == {"open"}   # the feed is XML


# --------------------------------------------------------------------------- G6 canary and re-open
def test_target_health_probe_sends_two_canaries_and_reopens_blocked_cells(workspace, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from email.message import Message
    from unittest.mock import Mock
    from airt import auditlog, probe
    from .test_evidence_redaction import make_run
    ws, run_id = make_run(workspace)
    clock = datetime(2026, 12, 3, tzinfo=timezone.utc)
    monkeypatch.setattr(auditlog, "now_iso", lambda: clock.isoformat())
    monkeypatch.setattr(probe, "now_iso", lambda: clock.isoformat())
    fetch = Mock(side_effect=OSError("offline fixture"))
    monkeypatch.setattr(probe, "_fetch", fetch)
    assert ops.call("target_health", {"run_id": run_id})["state"] == "unknown" and fetch.call_count == 0
    for _ in range(probe.HEALTH_ERROR_THRESHOLD):
        with pytest.raises(Exception):
            send(run_id, ws.target + "/")
    sid = ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/items", "params": "q"})["surface_id"]
    ops.call("record_coverage", {"run_id": run_id, "cells": [{"surface_id": sid, "param": "q", "vuln_class": "sqli",
                                                             "status": "blocked",
                                                             "note": "target_unavailable: backing off after 5 errors"}]})
    assert [c["status"] for c in cells(run_id, "sqli") if c["surface_id"] == sid] == ["blocked"]
    calls = fetch.call_count
    held = ops.call("target_health", {"run_id": run_id, "probe": True})                 # hold running: nothing sent
    assert held["canary"]["static"]["skipped"] and held["canary"]["dynamic"]["skipped"] and fetch.call_count == calls
    plain = ops.call("target_health", {"run_id": run_id})
    assert "canary" not in plain and fetch.call_count == calls
    clock += timedelta(seconds=700)
    fetch.side_effect = None
    fetch.return_value = (200, Message(), b"alive", 1)
    store = Store()
    used = store.get_run(run_id)["requests_used"]
    store.close()
    out = ops.call("target_health", {"run_id": run_id, "probe": "true"})
    assert out["canary"]["static"]["status"] == 200 and out["canary"]["dynamic"]["status"] == 200
    assert out["canary"]["static"]["url"].endswith("/favicon.ico")
    assert fetch.call_count == calls + 2 and out["state"] == "response_received" and out["reopened_cells"] >= 1
    assert [c["status"] for c in cells(run_id, "sqli") if c["surface_id"] == sid] == ["open"]
    store = Store()
    assert store.get_run(run_id)["requests_used"] == used + 2                              # counted in the budget
    store.close()
