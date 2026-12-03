"""ZAP live code paths against a fake ZAP HTTP server (no ZAP installed): context regexes, scan
start, status polling, alert harvest with default ports stripped, error mapping, fixture opt-in."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from airt import ops
from airt.adapters import zap as zap_mod
from airt.common import OpError

from .conftest import start_args
from .test_authz import authorize

KEY = "zap-test-key-123"
HOST = "http://demo.test"        # manifest origin http://demo.test:80 (default port)


class FakeZap:
    """Implements the ZAP endpoints AIRT calls and records every call."""

    def __init__(self, target, statuses=(40, 100), pending=(2, 0), on_status=None):
        self.calls, self.contexts = [], []
        self.statuses, self.pending, self.on_status = list(statuses), list(pending), on_status
        self.target = target
        self.error = None            # (http status, body) returned for every call when set
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                u = urlsplit(self.path)
                name = u.path.removeprefix("/JSON/").strip("/")
                params = {k: v[0] for k, v in parse_qs(u.query).items()}
                outer.calls.append((name, params, self.headers.get("X-ZAP-API-Key")))
                if outer.error:
                    code, body = outer.error
                else:
                    code, body = 200, json.dumps(outer.answer(name, params))
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addr = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def names(self):
        return [c[0] for c in self.calls]

    def params(self, name):
        return [c[1] for c in self.calls if c[0] == name]

    def answer(self, name, p):
        if name == "core/view/version":
            return {"version": "2.17.1"}
        if name == "context/view/contextList":
            return {"contextList": list(self.contexts)}
        if name == "context/action/newContext":
            self.contexts.append(p["contextName"])
            return {"contextId": "7"}
        if name == "context/view/context":
            return {"context": {"id": "7", "name": p["contextName"]}}
        if name.startswith("context/action/"):
            return {"Result": "OK"}
        if name == "spider/action/scan":
            return {"scan": "0"}
        if name in ("spider/view/status", "ascan/view/status"):
            if self.on_status:
                self.on_status(name)
            return {"status": str(self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0])}
        if name in ("spider/action/stop", "ascan/action/stop"):
            return {"Result": "OK"}
        if name == "spider/view/results":
            return {"results": [f"{self.target}/", f"{self.target}/a?x=1", f"{self.target}/admin/x",
                                "http://evil.example/y"]}
        if name == "ascan/action/scan":
            return {"scan": "3"}
        if name == "pscan/view/recordsToScan":
            return {"recordsToScan": str(self.pending.pop(0) if len(self.pending) > 1 else self.pending[0])}
        if name == "alert/view/alerts":
            base = p.get("baseurl", "")
            if base.endswith(":80"):                       # ZAP's real behaviour: no match for ':80'
                return {"alerts": []}
            return {"alerts": [
                {"pluginId": "10035", "alert": "HSTS Not Set", "riskdesc": "Low (High)", "cweid": "319",
                 "url": f"{self.target}/"},
                {"pluginId": "10020", "alert": "Missing Anti-clickjacking Header", "riskdesc": "Medium (Medium)",
                 "cweid": "1021", "url": f"{self.target}/a"},
                {"pluginId": "40012", "alert": "XSS elsewhere", "riskdesc": "High (Medium)", "cweid": "79",
                 "url": "http://evil.example/x"}]}
        return {"code": "no_implementor", "message": f"unknown {name}"}


@pytest.fixture
def fake(monkeypatch):
    servers = []

    def make(**kw):
        z = FakeZap(HOST, **kw)
        servers.append(z)
        monkeypatch.setenv("AIRT_ZAP_ADDR", z.addr)
        monkeypatch.setenv("AIRT_ZAP_APIKEY", KEY)
        monkeypatch.setattr(zap_mod, "POLL_INTERVAL", 0.01)
        return z
    yield make
    for z in servers:
        z.close()


def default_port_run(ws, minutes=None):
    """A run on a manifest whose origin is http://demo.test:80 (a default port)."""
    text = ws.manifest.read_text(encoding="utf-8")
    text = re.sub(r'origins: \["https://localhost:\d+"\]', 'origins: ["http://demo.test:80"]', text)
    if minutes is not None:
        text = text.replace("max_minutes: 30", f"max_minutes: {minutes}")
    ws.manifest.write_text(text, encoding="utf-8")
    return ops.call("start_engagement", dict(start_args(ws), target_url=HOST))["run_id"]


def test_spider_creates_context_starts_scan_and_polls(workspace, fake):
    ws = workspace()
    z = fake()
    run_id = default_port_run(ws)
    out = ops.call("zap_spider", {"run_id": run_id})
    assert out["mode"] == "live" and out["scan_started"] is True and out["context"] == f"airt-{run_id}"
    assert out["in_scope_urls"] == 2 and out["out_of_scope_dropped"] == 2      # evil host + /admin denied
    names = z.names()
    assert names.index("context/action/newContext") < names.index("context/action/includeInContext") \
        < names.index("spider/action/scan") < names.index("spider/view/status") < names.index("spider/view/results")
    assert z.params("context/action/newContext") == [{"contextName": f"airt-{run_id}"}]
    assert [p["regex"] for p in z.params("context/action/includeInContext")] == [r"http://demo\.test(/.*)?"]
    assert [p["regex"] for p in z.params("context/action/excludeFromContext")] == [r"http://demo\.test/admin.*"]
    scan, = z.params("spider/action/scan")
    assert scan == {"url": HOST + "/", "contextName": f"airt-{run_id}", "subtreeOnly": "true", "recurse": "true"}
    assert len(z.params("spider/view/status")) == 2 and z.params("spider/view/results") == [{"scanId": "0"}]
    assert {c[2] for c in z.calls} == {KEY}                                    # key sent as a header


def test_context_is_reused(workspace, fake):
    ws = workspace()
    z = fake()
    run_id = default_port_run(ws)
    ops.call("zap_spider", {"run_id": run_id})
    ops.call("zap_spider", {"run_id": run_id})
    assert len(z.params("context/action/newContext")) == 1 and len(z.params("context/view/context")) == 1


def test_active_scan_starts_polls_and_harvests_without_port_80(workspace, fake):
    ws = workspace()
    z = fake(statuses=(10, 60, 100))
    run_id = default_port_run(ws)
    with pytest.raises(OpError) as err:
        ops.call("zap_active_scan", {"run_id": run_id})
    assert err.value.code == "active_not_authorized" and "ascan/action/scan" not in z.names()
    authorize(run_id)
    out = ops.call("zap_active_scan", {"run_id": run_id})
    assert out["scan_started"] is True and out["source_alerts"] == 3 and out["findings"] == 2
    assert out["out_of_scope_dropped"] == 1 and out["duplicates_merged"] == 0 and out["mapped_to_rows"] >= 1
    scan, = z.params("ascan/action/scan")
    assert scan == {"url": HOST + "/", "contextId": "7", "recurse": "true"}
    assert len(z.params("ascan/view/status")) == 3
    assert z.params("alert/view/alerts") == [{"baseurl": HOST}]                # never "http://demo.test:80"
    again = ops.call("zap_active_scan", {"run_id": run_id})
    assert again["findings"] == 0 and again["duplicates_merged"] == 2 and again["source_alerts"] == 3


def test_passive_read_waits_for_queue_and_strips_port(workspace, fake):
    ws = workspace()
    z = fake(pending=(5, 3, 0))
    run_id = default_port_run(ws)
    out = ops.call("zap_passive_read", {"run_id": run_id})
    assert out["source_alerts"] == 3 and out["findings"] == 2
    assert len(z.params("pscan/view/recordsToScan")) == 3
    assert z.names().index("pscan/view/recordsToScan") < z.names().index("alert/view/alerts")
    assert z.params("alert/view/alerts") == [{"baseurl": HOST}]


def test_scan_stops_when_run_is_paused(workspace, fake):
    ws = workspace()
    run_id = default_port_run(ws)
    z = fake(statuses=(30,), on_status=lambda name: ops.call("pause", {"run_id": run_id}))
    out = ops.call("zap_spider", {"run_id": run_id})
    assert out["stopped_reason"] == "run paused" and z.params("spider/action/stop") == [{"scanId": "0"}]
    with pytest.raises(OpError) as err:                    # a paused run starts nothing new
        ops.call("zap_spider", {"run_id": run_id})
    assert err.value.code == "run_not_active"


def test_scan_stops_at_max_minutes(workspace, fake):
    ws = workspace()
    z = fake(statuses=(30,))
    run_id = default_port_run(ws, minutes=0.0002)
    out = ops.call("zap_spider", {"run_id": run_id})
    assert out["stopped_reason"] == "max_minutes budget exhausted"
    assert z.params("spider/action/stop") == [{"scanId": "0"}]


@pytest.mark.parametrize("status,body,code", [
    (401, "", "zap_auth_failed"),
    (403, '{"code":"x","message":"forbidden"}', "zap_auth_failed"),
    (400, '{"code":"bad_api_key","message":"Bad API key"}', "zap_auth_failed"),
    (400, '{"code":"missing_parameter","message":"Missing parameter: url"}', "zap_http_error"),
    (500, "boom", "zap_http_error"),
])
def test_zap_http_errors_are_mapped(workspace, fake, status, body, code):
    ws = workspace()
    z = fake()
    run_id = default_port_run(ws)
    z.error = (status, body)
    with pytest.raises(OpError) as err:
        ops.call("zap_passive_read", {"run_id": run_id})
    assert err.value.code == code and f"HTTP {status}" in str(err.value)


def test_error_message_is_scrubbed_and_reported(workspace, fake):
    ws = workspace()
    z = fake()
    run_id = default_port_run(ws)
    adapter = zap_mod.ZapAdapter()
    ok, _ = adapter.available()
    assert ok
    z.error = (400, json.dumps({"code": "illegal_parameter", "message": f"bad value {KEY}"}))
    with pytest.raises(OpError) as err:
        adapter._get("spider", "action", "scan", {"url": HOST})
    assert err.value.code == "zap_http_error" and "bad value" in str(err.value) and KEY not in str(err.value)
    assert run_id


def test_fixtures_only_on_request(workspace, monkeypatch):
    ws = workspace()
    monkeypatch.delenv("AIRT_ADAPTER_FIXTURES", raising=False)
    monkeypatch.setenv("AIRT_ZAP_ADDR", "http://127.0.0.1:9")                   # nothing listens here
    run_id = default_port_run(ws)
    for name in ("zap_spider", "zap_passive_read"):
        with pytest.raises(OpError) as err:
            ops.call(name, {"run_id": run_id})
        assert err.value.code == "tool_unavailable" and "AIRT_ZAP_ADDR" in str(err.value)
    authorize(run_id)
    with pytest.raises(OpError) as err:
        ops.call("zap_active_scan", {"run_id": run_id})
    assert err.value.code == "tool_unavailable"
    out = ops.call("zap_passive_read", {"run_id": run_id, "allow_fixture": True})
    assert out["mode"] == "fixture"
    assert ops.call("zap_active_scan", {"run_id": run_id, "allow_fixture": True})["scan_started"] is False


def test_zap_settings_from_config_yaml(workspace, fake, tmp_path, monkeypatch):
    from airt import common
    ws = workspace()
    z = fake()
    monkeypatch.delenv("AIRT_ZAP_ADDR")
    monkeypatch.delenv("AIRT_ZAP_APIKEY")
    kit = tmp_path / "kit"
    (kit / "secrets").mkdir(parents=True)
    (kit / "secrets" / "zap.key").write_text(KEY + "\n", encoding="utf-8")
    (kit / "config.yaml").write_text(f'zap:\n  addr: "{z.addr}"\n  apikey: "file:secrets/zap.key"\n'
                                     'burp:\n  addr: "http://127.0.0.1:9/"\n  proxy: "http://127.0.0.1:8"\n',
                                     encoding="utf-8")
    monkeypatch.setenv("AIRT_KIT_ROOT", str(kit))
    assert common.tool_setting("zap", "addr") == z.addr
    run_id = default_port_run(ws)
    assert ops.call("zap_passive_read", {"run_id": run_id})["mode"] == "live"
    assert {c[2] for c in z.calls} == {KEY}
    monkeypatch.setenv("AIRT_ZAP_APIKEY", "env:ZAP_TEST_KEY")                   # env wins, and may be a ref
    monkeypatch.setenv("ZAP_TEST_KEY", "other-key")
    z.calls.clear()
    ops.call("zap_passive_read", {"run_id": run_id})
    assert {c[2] for c in z.calls} == {"other-key"}
    from airt.adapters.burp import BurpAdapter
    b = BurpAdapter()
    assert b.addr == "http://127.0.0.1:9" and b.proxy == "http://127.0.0.1:8"
    monkeypatch.setenv("AIRT_BURP_ADDR", "http://127.0.0.1:5/")
    assert BurpAdapter().addr == "http://127.0.0.1:5"
