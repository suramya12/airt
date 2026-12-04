import json
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import Message
from threading import Lock
from types import SimpleNamespace
from urllib.request import Request

import pytest
import yaml

from airt import login, ops, probe, recon, review_chat, scope, sessions, shell
from airt.common import OpError
from airt.netscope import NetScope
from airt.proxy import ScopeProxy
from airt.store import Store

from . import netlab
from .conftest import start_args
from .test_authz import authorize
from .test_finding_grouping import saved_observation
from .test_recon_ops import Web, content_site, page
from .test_scope import scope as demo_scope
from .test_state_change_approval import decide


def start(ws, **manifest):
    data = yaml.safe_load(ws.manifest.read_text(encoding="utf-8"))
    data.update({"model_requests": {"enabled": True}, **manifest})
    ws.manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    return run_id


def propose(run_id, url, evidence_id):
    return ops.call("propose_finding", {"run_id": run_id, "title": "Example finding", "severity": "medium",
                                        "url": url, "evidence_ids": [evidence_id]})["finding_id"]


# Item 7: A redirect cannot reuse a single approved state change.
@pytest.mark.parametrize("status", [307, 308])
def test_state_change_redirect_option_leaves_approval_unused(workspace, monkeypatch, status):
    ws = workspace()
    run_id = start(ws)
    before = saved_observation(ws, run_id, "/settings")
    url = ws.target + "/settings"
    finding_id = propose(run_id, url, before)
    req = {"method": "POST", "url": url, "body": "enabled=true"}
    decision = ops.call("request_state_change", {"run_id": run_id, "finding_id": finding_id, "request": req,
                                                  "undo": {**req, "body": "enabled=false"}})
    assert decide(decision["decision_id"])["status"] == "approved"
    sent = []

    def fetch(_opener, method, target, _headers, body):
        sent.append((method, target, body))
        headers = Message()
        if target == url:
            headers["Location"] = "/next"
        return (status if target == url else 200), headers, b"", 0

    monkeypatch.setattr(probe, "_fetch", fetch)
    args = {**req, "run_id": run_id, "state_changing": True, "finding_id": finding_id}
    with pytest.raises(OpError, match="follow_redirects") as exc:
        ops.call("send_request", {**args, "follow_redirects": True})
    assert exc.value.code == "bad_input" and sent == []
    out = ops.call("send_request", args)
    assert sent == [("POST", url, b"enabled=true")]
    assert out["state_change"]["decision_id"] == decision["decision_id"]
    assert out["redirect"] == {"location": ws.target + "/next", "in_scope": True, "followed": False}


# Item 9: Generated content baseline and control paths must stay in scope.
def test_content_baseline_stays_under_approved_prefix(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra='\npath_allow: ["/robots.txt"]\n')
    web = Web(monkeypatch, content_site())
    ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/robots.txt"})
    assert web.calls[0]["path"].startswith("/robots.txt/airt-")
    assert all(c["path"] == "/robots.txt" or c["path"].startswith("/robots.txt/") for c in web.calls)


def test_content_refuses_when_generated_baselines_are_denied(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra='\npath_allow: ["/robots.txt"]\n'
                                'path_deny: ["/robots.txt/airt-fixed.txt"]\n')
    token_hex = recon.secrets.token_hex
    monkeypatch.setattr(recon.secrets, "token_hex", lambda n: "fixed" if n == 6 else token_hex(n))
    web = Web(monkeypatch, lambda _a, _p, _h, scheme, _path, _hdr: page(scheme, 404, "not found"))
    with pytest.raises(OpError, match="in-scope.*baseline") as exc:
        ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/robots.txt"})
    assert exc.value.code == "out_of_scope" and web.calls == []


def test_content_validation_refuses_denied_sibling(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra='\npath_deny: ["/airt-control-fixed.txt"]\n')
    monkeypatch.setattr(recon, "_made_up", lambda: "airt-control-fixed")

    def answer(_address, _port, _host, scheme, path, _headers):
        if path == "/robots.txt":
            return page(scheme, 200, "User-agent: *\nDisallow: /private\n")
        return page(scheme, 404, "not found")

    web = Web(monkeypatch, answer)
    out = ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})
    fid = propose(run_id, ws.target + "/robots.txt", out["evidence_id"])
    result = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": out["evidence_id"],
                                           "expect_regex": r"content hit /robots\.txt "})
    assert result["review_status"] == "proposed" and not result["passed"]
    assert "no control could be run" in result["note"] and "out_of_scope" in result["note"]
    assert all(c["path"] != "/airt-control-fixed.txt" for c in web.calls)


# Item 10a: a trailing slash on a rule changes nothing; a deny matches by prefix, an allow by whole segments.
@pytest.mark.parametrize("prefix", ["/settings", "/settings/"])
def test_scope_path_rules_match_segment_boundaries(prefix):
    s = demo_scope()
    s.path_deny = [prefix]
    descendants = ["/settings", "/settings/", "/settings/x"]
    assert [s.check_url(s.primary_origin + p)[0] for p in [*descendants, "/settingsfoo", "/other"]] == [
        False, False, False, False, True]
    s.path_allow, s.path_deny = [prefix], []
    assert [s.check_url(s.primary_origin + p)[0] for p in [*descendants, "/settingsfoo"]] == [True, True, True, False]


# Item 10b: Mapped IPv6 rules and candidates refer to the same IPv4 addresses.
@pytest.mark.parametrize("rule", ["::ffff:203.0.113.5", "::ffff:203.0.113.4/126"])
def test_mapped_ipv6_address_rules_cover_ipv4(rule):
    mapped = "::ffff:203.0.113.5"
    plain = "203.0.113.5"
    excluded = NetScope({"addresses": ["203.0.113.0/24"], "exclude": {"addresses": [rule]}}, [])
    allowed = NetScope({"addresses": [rule]}, [])
    for address in (mapped, plain):
        assert excluded.address_state(address)[1] == "address 203.0.113.5 is excluded by the manifest"
        assert allowed.address_state(address)[0] == "in_scope"
    assert excluded.address_state("203.0.113.8")[0] == "in_scope"
    assert allowed.address_state("203.0.113.8")[0] != "in_scope"


# Item 11: Login-only origins share the ordinary run request budget.
@pytest.mark.parametrize("path", ["/admin", "/"])
def test_login_host_cannot_override_target_scope(path):
    s = demo_scope()
    s.login_hosts = list(s.origins)
    s.budgets["max_requests"] = 1
    s.requests_used = int(path == "/")
    url = s.primary_origin + path
    assert login.LoginScope(s).gate(url) == s.gate(url)


def test_login_only_origin_spends_target_request_budget():
    s = demo_scope()
    s.login_hosts = ["https://signin.example.test:443"]
    s.budgets["max_requests"] = 1
    gated = login.LoginScope(s)
    assert gated.gate("https://signin.example.test/") == (True, "login host")
    assert s.requests_used == 1
    assert gated.gate(s.primary_origin) == (False, "max_requests budget exhausted")
    assert gated.gate("https://signin.example.test/") == (False, "max_requests budget exhausted")


def test_login_saves_charges_to_run_request_budget(workspace, monkeypatch):
    from airt.browser import adapter

    ws = workspace()
    login_url = "https://signin.example.test/"
    run_id = start(ws, login_hosts=[login_url], budgets={"max_requests": 2})

    class Browser:
        def __init__(self, _store, gated, *_args, **_kwargs):
            self.gated = gated

        def profile_dir(self, _purpose):
            return ws.data / "profile"

        def start(self):
            pass

        def close(self):
            pass

        def context(self, _purpose):
            return SimpleNamespace(ctx=None, new_page=lambda: SimpleNamespace(goto=self.gated.gate),
                                   cookies=lambda: [{"name": "sid", "domain": "localhost", "value": "x"}])

    monkeypatch.setattr(adapter, "BrowserSession", Browser)

    def wait(page, _ctx):
        assert page.goto(login_url) == (True, "login host")

    login.login_session(run_id, "example", ws.target, wait=wait)
    with closing(Store(ws.data)) as store:
        assert store.get_run(run_id)["requests_used"] == 2


# Item 12: Host-only browser cookies stay on the exact host in send_request.
def test_probe_respects_host_only_browser_cookie(workspace, monkeypatch):
    ws = workspace()
    base, child = "https://app.example.test", "https://sub.app.example.test"
    run_id = start(ws, origins=[ws.target, base, child])
    with closing(Store(ws.data)) as store:
        jar = sessions.open_jar(store, run_id, "manual:Example")
        for name, domain in (("host_only", "app.example.test"), ("explicit", ".app.example.test")):
            jar.jar.set_cookie(sessions._make_cookie({"name": name, "domain": domain, "value": "x"}))
        jar.save()
    sent = []

    def fetch(opener, method, url, _headers, _data):
        req = Request(url, method=method)
        for handler in opener.handlers:
            if hasattr(handler, "cookiejar"):
                handler.https_request(req)
        sent.append(set(req.get_header("Cookie", "").split("; ")))
        return 200, Message(), b"", 0

    monkeypatch.setattr(probe, "_fetch", fetch)
    for url in (base, child):
        ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, "session": "manual:Example"})
    assert sent == [{"host_only=x", "explicit=x"}, {"explicit=x"}]


# Item 13: Resolve direct and nested run-bound IDs before dispatching a chat tool.
@pytest.mark.parametrize("kind", ["finding", "batch", "evidence", "instance", "handoff", "retest", "comparison"])
def test_bound_chat_refuses_foreign_ids(workspace, monkeypatch, kind):
    ws = workspace()
    own = ops.call("start_engagement", start_args(ws))["run_id"]
    foreign = ops.call("start_engagement", start_args(ws))["run_id"]
    ev = saved_observation(ws, foreign, "/example")
    fid = propose(foreign, ws.target + "/example", ev)
    own_fid = propose(own, ws.target + "/own", saved_observation(ws, own, "/own"))
    instance = ops.call("list_findings", {"run_id": foreign})["findings"][0]["instances"][0]["instance_id"]
    handoff = ops.call("request_handoff", {"run_id": foreign, "tool": "browser", "task": "Capture page",
                                          "expected": "file"})["handoff_id"]
    with closing(Store(ws.data)) as store:
        store.conn.execute("UPDATE findings SET review_status='validated' WHERE id=?", (own_fid,))
    retest = ops.call("plan_retest", {"finding_id": own_fid, "retest_run_id": foreign})["id"]
    name, args = {
        "finding": ("plan_escalation", {"finding_id": fid}),
        "batch": ("update_findings", {"items": json.dumps([{"finding_id": fid, "observation": "Example"}])}),
        "evidence": ("capture_evidence_screenshot", {"evidence_id": ev}),
        "instance": ("split_instance", {"finding_id": own_fid, "instance_id": instance}),
        "handoff": ("submit_handoff", {"handoff_id": handoff}),
        "retest": ("record_retest", {"retest_id": retest}),
        "comparison": ("compare_runs", {"run_a": foreign, "run_b": foreign}),
    }[kind]
    sent = []
    monkeypatch.setattr(review_chat.bridge, "invoke", lambda *a: (sent.append(a) is None, {}))
    assert review_chat.review_op(own, "plan_escalation", {"finding_id": own_fid}) == (True, {})
    with pytest.raises(OpError) as exc:
        review_chat.review_op(own, name, args)
    assert exc.value.code == "wrong_run" and sent == [("plan_escalation", {"finding_id": own_fid})]


# Item 13: the operations built to read a second run still work from a bound chat; each checks the link itself.
def test_bound_chat_keeps_retest_and_comparison(workspace, monkeypatch):
    ws = workspace()
    own = ops.call("start_engagement", start_args(ws))["run_id"]
    earlier = ops.call("start_engagement", start_args(ws))["run_id"]
    fid = propose(earlier, ws.target + "/example", saved_observation(ws, earlier, "/example"))
    sent = []
    monkeypatch.setattr(review_chat.bridge, "invoke", lambda *a: (sent.append(a) is None, {}))
    review_chat.review_op(own, "plan_retest", {"finding_id": fid, "retest_run_id": own})
    review_chat.review_op(own, "compare_runs", {"run_a": earlier, "run_b": own})
    review_chat.review_op(own, "build_report", {"retest_of": earlier})
    assert [c[0] for c in sent] == ["plan_retest", "compare_runs", "build_report"]
    assert sent[2][1] == {"retest_of": earlier, "run_id": own}
    for name, args in (("plan_retest", {"finding_id": fid, "retest_run_id": earlier}),
                       ("build_report", {"run_id": earlier})):
        with pytest.raises(OpError) as exc:
            review_chat.review_op(own, name, args)
        assert exc.value.code == "wrong_run"


# Item 14: Expiration stays in effect across distinct requests and at proxy dispatch.
@pytest.mark.parametrize("operation", ["send_request", "run_shell"])
def test_duration_budget_uses_persisted_run_creation(workspace, monkeypatch, operation):
    ws = workspace()
    run_id = start(ws, budgets={"max_minutes": 1}, autonomy="full")
    with closing(Store(ws.data)) as store:
        old = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        store.conn.execute("UPDATE runs SET created_at=? WHERE run_id=?", (old, run_id))
    monkeypatch.setattr(probe, "_fetch", lambda *a: (200, Message(), b"", 0))
    monkeypatch.setattr(shell, "ScopeProxy", lambda *a, **k: pytest.fail("expired run entered the proxy"))
    args = {"method": "GET", "url": ws.target} if operation == "send_request" else {"command": "echo ok"}
    with pytest.raises(OpError, match="max_minutes budget exhausted") as exc:
        ops.call(operation, {"run_id": run_id, **args})
    assert exc.value.code == "out_of_window"


def test_shell_proxy_checks_duration_again_when_dispatching(workspace, monkeypatch):
    ws = workspace()
    run_id = start(ws, budgets={"max_minutes": 1}, autonomy="full")
    with closing(Store(ws.data)) as store:
        before = datetime.fromisoformat(store.get_run(run_id)["created_at"])

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return before + timedelta(minutes=2)

    def check_proxy(s, **_kwargs):
        monkeypatch.setattr(scope, "datetime", Clock)
        px = SimpleNamespace(scope=s, _lock=Lock(), max_requests=None, count=0)
        for connect in (False, True):
            assert ScopeProxy.check(px, ws.target, connect) == (False, "max_minutes budget exhausted")
        assert px.count == 0
        raise OpError("end after proxy check", "test_done")

    monkeypatch.setattr(shell, "ScopeProxy", check_proxy)
    with pytest.raises(OpError, match="end after proxy check"):
        ops.call("run_shell", {"run_id": run_id, "command": "echo ok"})


# Item 16: A failed replay remains proposed even when cited in triage.
def test_failed_validation_evidence_cannot_promote_finding(workspace, monkeypatch):
    ws = workspace()
    run_id = start(ws)
    ev = saved_observation(ws, run_id, "/settings")
    fid = propose(run_id, ws.target + "/settings", ev)
    monkeypatch.setattr(probe, "_fetch", lambda *a: (200, Message(), b"", 0))
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": ev}
    failed = ops.call("validate_finding", {**args, "expect_status": 404})
    assert not failed["passed"]
    triage = {"finding_id": fid, "verdict": "confirmed", "evidence_ids": failed["replay_evidence_ids"]}
    assert ops.call("triage_finding", triage)["review_status"] == "proposed"
    assert ops.call("validate_finding", {**args, "expect_status": 200})["passed"]


# Item 17: Modified evidence must fail before coverage is recorded.
@pytest.mark.parametrize("valid_first", [False, True])
def test_coverage_refuses_tampered_request_evidence(workspace, valid_first):
    ws = workspace()
    run_id = start(ws, autonomy="full")
    evidence_id = saved_observation(ws, run_id, "/original")
    fid = propose(run_id, ws.target + "/settings", evidence_id)
    surface = ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/settings"})
    with closing(Store(ws.data)) as store:
        row = store.conn.execute("SELECT path FROM evidence WHERE id=?", (evidence_id,)).fetchone()
        path = ws.data / row["path"]
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["observation"]["request"]["url"] = ws.target + "/settings"
        path.write_text(json.dumps(doc), encoding="utf-8")
    ids = [saved_observation(ws, run_id, "/settings")] if valid_first else []
    cell = {"surface_id": surface["surface_id"], "vuln_class": "info_disclosure", "status": "vulnerable",
            "finding_id": fid, "evidence_ids": [*ids, evidence_id]}
    with pytest.raises(OpError, match=evidence_id) as exc:
        ops.call("record_coverage", {"run_id": run_id, "cells": [cell]})
    assert exc.value.code == "evidence_tampered"


# Item 19: Case variants cannot create a second session in the same run.
@pytest.mark.parametrize("existing,variant", [("account:Demo", "account:demo"), ("token:Demo", "token:demo"),
                                               ("token:Demo", "Token:demo"), ("Token:Demo", "token:demo")])
def test_session_names_refuse_case_only_collisions(tmp_path, existing, variant):
    with closing(Store(tmp_path)) as store:
        def open_session(run_id, name):
            factory = sessions.open_token if name.startswith("token:") else sessions.open_jar
            return factory(store, run_id, name)

        def save(session):
            if session.name.startswith("token:"):
                session.store_value("fixture", "Authorization", "")
            else:
                session.save()

        pending = open_session("RUN-one", variant)
        own = open_session("RUN-one", existing)
        save(own)
        assert open_session("RUN-one", existing).path == own.path
        save(open_session("RUN-two", variant))
        with pytest.raises(OpError, match=existing) as exc:
            save(pending)
        assert exc.value.code == "bad_input"


# Gap A: byte-identical screenshots stored by two runs keep one record per run.
def test_identical_png_in_two_runs_keeps_both_records(workspace):
    from .test_evidence_integrity import add_png
    ws = workspace()
    run_a = start(ws)
    run_b = start(ws)
    assert run_a != run_b
    id_a, id_b = add_png(ws, run_a), add_png(ws, run_b)
    assert id_a != id_b
    out_a, out_b = ops.call("get_evidence", {"evidence_id": id_a}), ops.call("get_evidence", {"evidence_id": id_b})
    assert (out_a["run_id"], out_b["run_id"]) == (run_a, run_b)
    assert out_a["sha256"] == out_b["sha256"] and out_a["path"] == out_b["path"]


# Gap B: a redirect hop that cannot be looked ahead is aborted and recorded, not passed to the browser.
@pytest.mark.parametrize("failure", ["raises", "no_answer"])
def test_browser_router_aborts_when_redirect_hop_cannot_be_checked(workspace, failure):
    from airt.browser.adapter import BrowserSession
    ws = workspace()
    run_id = start(ws)
    store = Store(ws.data)
    session = BrowserSession(store, scope.load_manifest(ws.manifest), run_id, "demo-local")
    first = SimpleNamespace(status=302, headers={"location": "/next"}, headers_array=[])
    calls = []

    class FakeRoute:
        def fetch(self, **kw):
            calls.append(kw)
            if "url" not in kw:
                return first
            if failure == "raises":
                raise RuntimeError("network down")
            return None

        def abort(self, code="failed"):
            calls.append(("abort", code))

        def fulfill(self, **kw):
            calls.append(("fulfill",))

    request = SimpleNamespace(url=ws.target + "/start", headers={}, resource_type="document",
                              is_navigation_request=lambda: True)
    try:
        session._route(FakeRoute(), request)
        events = [json.loads(r["payload_json"]) for r in
                  store.conn.execute("SELECT payload_json FROM events WHERE type='scope.blocked'")]
    finally:
        store.close()
    assert ("abort", "blockedbyclient") in calls and ("fulfill",) not in calls
    assert [e["reason"] for e in events] == ["redirect could not be checked"]
    assert events[0]["redirect_hop"] is True and events[0]["url"].endswith("/next")


# Gap C: a tunnel is closed once the engagement window no longer holds.
def test_proxy_tunnel_closes_when_window_ends():
    import socket
    from airt import proxy
    a_in, a_out = socket.socketpair()
    b_in, b_out = socket.socketpair()
    answers = iter([True, False])
    proxy._pipe(a_out, b_out, lambda: next(answers))     # no traffic: the loop ends on the window check alone
    assert a_in.recv(10) == b"" and b_in.recv(10) == b""


# Gap D: a live newman run is refused when the collection would send something the scope does not allow.
def newman_setup(tmp_path, monkeypatch, ws, collection):
    import shutil
    import subprocess
    from airt.adapters.postman import PostmanAdapter
    run_id = start(ws, active_testing="auto")
    coll = tmp_path / "collection.json"
    coll.write_text(collection if isinstance(collection, str) else json.dumps(collection), encoding="utf-8")
    calls = []

    def fake_run(argv, **_kw):
        calls.append(argv)
        out = argv[argv.index("--reporter-json-export") + 1]
        with open(out, "w", encoding="utf-8") as f:
            f.write('{"run": {"executions": []}}')
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.delenv("AIRT_ADAPTER_FIXTURES", raising=False)
    monkeypatch.setattr(PostmanAdapter, "available", lambda self: (True, "newman 6"))
    monkeypatch.setattr(shutil, "which", lambda _n: "newman")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return {"run_id": run_id, "collection_path": str(coll)}, calls


def entry(name, url, **extra):
    return {"name": name, "request": {"method": "GET", "url": url}, **extra}


def test_newman_refuses_collection_with_out_of_scope_request(workspace, tmp_path, monkeypatch):
    ws = workspace()
    args, calls = newman_setup(tmp_path, monkeypatch, ws, {"item": [
        entry("inside", {"raw": ws.target + "/a"}),
        {"name": "folder", "item": [entry("outside", "https://other.example/x")]}]})
    with pytest.raises(OpError, match="outside") as exc:
        ops.call("newman_run", args)
    assert exc.value.code == "out_of_scope" and "inside:" not in str(exc.value) and calls == []


def test_newman_runs_in_scope_collection_without_redirects(workspace, tmp_path, monkeypatch):
    ws = workspace()
    args, calls = newman_setup(tmp_path, monkeypatch, ws, {
        "variable": [{"key": "base", "value": ws.target}],
        "item": [entry("one", "{{base}}/a"), entry("two", {"raw": ws.target + "/b"})]})
    assert ops.call("newman_run", args)["mode"] == "live"
    assert len(calls) == 1 and "--ignore-redirects" in calls[0]


@pytest.mark.parametrize("collection, text", [
    ({"item": [entry("unresolved", "{{missing}}/a")]}, "unresolved"),
    ({"item": [entry("scripted", "{target}/a", event=[{"listen": "test", "script": {"exec": [
        "pm.sendRequest('x')"]}}])]}, "sendRequest"),
    ({"event": [{"listen": "prerequest", "script": {"exec": "pm.sendRequest('x')"}}], "item": []}, "sendRequest"),
    ("not json", "not valid JSON")])
def test_newman_refuses_unresolved_variable_script_request_and_bad_json(workspace, tmp_path, monkeypatch,
                                                                       collection, text):
    ws = workspace()
    if isinstance(collection, dict):
        collection = json.loads(json.dumps(collection).replace("{target}", ws.target))
    args, calls = newman_setup(tmp_path, monkeypatch, ws, collection)
    with pytest.raises(OpError, match=text) as exc:
        ops.call("newman_run", args)
    assert exc.value.code == ("bad_input" if collection == "not json" else "out_of_scope") and calls == []
