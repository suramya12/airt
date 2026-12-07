"""P8 (0.10.0): run-level chat budget, analyst browser sign-in, proxy traffic as observations, parallel chat workers.
The provider is a fake HTTP server (pattern of test_builtin_chat.py). The human step of browser_login is simulated by
filling the sign-in form with Playwright."""
import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import bridge, chat_workers, coverage, ops, providers, redact, review_chat
from airt.common import OpError, data_root_flag
from airt.login import login_session
from airt.proxy import ScopeProxy
from airt.scope import load_manifest
from airt.store import Store
from airt.traffic import TrafficRecorder

from .conftest import KIT, start_args
from .test_authz import authorize
from .test_builtin_chat import FakeHandler, MemoryKeychain, reply, running
from .test_sessions_burp_handoff import Site, all_text, code, cookie_values, enable, new_run, point_at_site


@pytest.fixture
def local(tmp_path, monkeypatch):
    keychain = MemoryKeychain()
    monkeypatch.setattr(providers, "_backend", lambda: keychain)
    monkeypatch.setenv("AIRT_KIT_ROOT", str(tmp_path))
    monkeypatch.setenv("AIRT_DATA_ROOT", str(tmp_path / "data"))
    for p in providers.PRESETS.values():
        if p.get("env"):
            monkeypatch.delenv(p["env"], raising=False)
    redact.clear()
    yield tmp_path, keychain
    redact.clear()


@pytest.fixture
def fake(local, monkeypatch):
    """The scripted fake provider of test_builtin_chat.py (a shared list of replies)."""
    with running(ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)) as server:
        server.script, server.calls = [], []
        monkeypatch.setitem(providers.PRESETS["openrouter"], "base_url", f"http://127.0.0.1:{server.server_port}/v1")
        yield server


def chat_setup(local, monkeypatch, **limits):
    monkeypatch.setenv("AIRT_KIT_ROOT", str(local[0]))
    providers.save_settings("openrouter", "", "m", "fixture-p8-key")
    providers.update_section("chat", limits)


# --------------------------------------------------------------------------- 1 per-run chat budget
def test_run_budget_is_summed_over_chats_and_survives_restart(fake, workspace, local, monkeypatch):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    chat_setup(local, monkeypatch, max_tokens_per_run=14)
    fake.script.extend([(200, reply("one")), (200, reply("two")), (200, reply("unused"))])
    first, second = review_chat.new_chat(run_id), review_chat.new_chat(run_id)
    review_chat.send(first, "hello", lambda e: None, False)
    review_chat.send(second, "hello again", lambda e: None, False)
    assert len(fake.calls) == 2
    # "restart": nothing is held in memory, the transcripts on disk carry the spend
    events = []
    review_chat.send(review_chat.new_chat(run_id), "and now?", events.append, False)
    assert len(fake.calls) == 2 and events[-1]["text"] == "Stopped at the run limit of 14 tokens."
    # the first chat is blocked too (its own session cap is not what stops it), a general chat is not
    review_chat.send(first, "again", events.append, False)
    assert len(fake.calls) == 2 and "run limit" in events[-1]["text"]
    fake.script.append((200, reply("general")))
    review_chat.send(review_chat.new_chat(""), "no run", events.append, False)
    assert len(fake.calls) == 3
    spend = review_chat.run_spend_view(run_id)
    assert spend["tokens"] == 14 and spend["max_tokens_per_run"] == 14 and spend["chats"] == 3
    assert ops.call("coverage_status", {"run_id": run_id})["chat_spend"]["tokens"] == 14


def test_run_budget_fails_closed_on_unknown_usage(fake, workspace, local, monkeypatch):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    chat_setup(local, monkeypatch, max_usd_per_run=5)
    fake.script.extend([(200, reply("one", cost=None)), (200, reply("unused"))])
    events = []
    review_chat.send(review_chat.new_chat(run_id), "hello", events.append, False)
    review_chat.send(review_chat.new_chat(run_id), "hello", events.append, False)
    assert len(fake.calls) == 1
    assert events[-1]["text"] == "Stopped. Provider did not report USD needed for chat.max_usd_per_run."
    assert review_chat.run_spend_view(run_id)["usd"] is None


def test_settings_keep_the_new_chat_keys(local):
    providers.update_section("chat", {"max_usd_per_run": 2, "max_tokens_per_run": 9, "workers": 3, "bogus": 1})
    from airt.common import load_config
    assert load_config()["chat"] == {"max_usd_per_run": 2, "max_tokens_per_run": 9, "workers": 3}


# --------------------------------------------------------------------------- 2 browser_login
def test_browser_login_is_human_only_and_the_model_gets_the_request_op(workspace):
    assert ops.OPS["browser_login"].human_only and not ops.OPS["request_browser_login"].human_only
    names = {s["name"] for s in bridge.tool_specs()}
    assert "browser_login" not in names and "request_browser_login" in names
    assert "browser_login" not in ops.model_callable_ops()
    ok, payload = bridge.invoke("browser_login", {"run_id": "RUN-x", "name": "a", "url": "https://x/"})
    assert not ok and payload["code"] == "not_model_callable"
    with pytest.raises(OpError) as e:
        review_chat.review_op("", "browser_login", {})
    assert e.value.code == "not_model_callable"


def test_browser_login_refuses_out_of_scope_urls_and_bad_names(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + '\nlogin_hosts: ["https://idp.example"]\n',
                           encoding="utf-8")
    for url in ("https://evil.example/login", "https://idp.example/login", "file:///etc/passwd", "javascript:1",
                ws.target.replace("https://", "https://user:pw@") + "/login", ws.target + "/admin/x", ""):
        with pytest.raises(OpError) as e:
            login_session(run_id, "admin", url, headless=True, wait=lambda page, ctx: pytest.fail("opened"))
        assert e.value.code in ("out_of_scope", "bad_input"), url
    for name in ("", "a b", "../x", "manual:x", "x" * 34):
        assert code(lambda: login_session(run_id, name, ws.target + "/login", headless=True)) == "bad_input"
    ops.call("pause", {"run_id": run_id})
    assert code(lambda: login_session(run_id, "admin", ws.target + "/login", headless=True)) == "run_not_active"
    assert code(lambda: ops.call("request_browser_login", {"run_id": run_id, "name": "admin",
                                                          "url": "https://evil.example/", "reason": "sso"})) == "out_of_scope"


def test_request_browser_login_only_records_a_waiting_item(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    out = ops.call("request_browser_login", {"run_id": run_id, "name": "admin", "url": ws.target + "/login?next=1",
                                             "reason": "The admin account uses SSO with MFA"})
    assert out["session"] == "manual:admin"
    assert out["command"] == (f".\\airt.ps1 browser_login --run-id {run_id} --name admin "
                              f"--url '{ws.target}/login?next=1'{data_root_flag()}")
    (item,) = ops.call("waiting", {"run_id": run_id})["login_requests"]
    assert item["session"] == "manual:admin" and item["reason"].startswith("The admin account")
    assert ops.call("session_list", {"run_id": run_id})["sessions"] == []        # nothing was opened or created
    assert code(lambda: ops.call("request_browser_login", {"run_id": run_id, "name": "a", "url": ws.target + "/",
                                                          "reason": " "})) == "bad_input"


class Idp(BaseHTTPRequestHandler):
    """An identity provider on another origin: sets its own cookie and counts requests."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.hits += 1
        body = b"identity provider"
        self.send_response(200)
        self.send_header("Set-Cookie", "idp=IDP-COOKIE-VALUE-123456; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def listener():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Idp)
    srv.hits = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.live
def test_browser_login_saves_a_jar_without_values_and_gates_every_request(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    idp, other = listener(), listener()
    try:
        ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                               + f'\nlogin_hosts: ["http://127.0.0.1:{idp.server_address[1]}"]\n', encoding="utf-8")
        enable(ws)
        run_id = new_run(ws)
        user = json.loads((KIT / "demo" / "seed.json").read_text(encoding="utf-8"))["users"]["user-a"]
        ops.call("request_browser_login", {"run_id": run_id, "name": "admin", "url": ws.target + "/login",
                                           "reason": "MFA"})
        assert ops.call("waiting", {"run_id": run_id})["login_requests"]
        refused = []

        def human(page, ctx):
            page.goto(f"http://127.0.0.1:{idp.server_address[1]}/idp")          # listed in login_hosts
            try:
                page.goto(f"http://127.0.0.1:{other.server_address[1]}/other")  # not listed, not in scope
            except Exception as exc:
                refused.append(str(exc))
            page = ctx.new_page()                                                # the error page ends that tab
            page.goto(ws.target + "/login")
            page.fill("#username", user["username"])
            page.fill("#password", user["password"])
            page.click("#submit")
            page.wait_for_url("**/account")

        out = login_session(run_id, "admin", ws.target + "/login", headless=True, wait=human)
        assert idp.hits >= 1 and other.hits == 0 and refused
        assert out["session"] == "manual:admin" and [c["name"] for c in out["cookies"]] == ["sid"]
        assert '"value"' not in json.dumps(out) and out["cookies"][0]["secure"] is True
        (value,) = cookie_values(ws, run_id)
        assert len(value) >= 16
        # in-scope cookies only: the identity provider's own cookie is not kept
        assert "IDP-COOKIE-VALUE" not in (ws.data / "sessions" / run_id / "s_manual%3Aadmin.json").read_text()
        store = Store(ws.data)
        try:
            blocked = [json.loads(r["payload_json"]) for r in store.conn.execute(
                "SELECT payload_json FROM events WHERE type='scope.blocked'")]
        finally:
            store.close()
        assert any(f":{other.server_address[1]}/other" in b["url"] for b in blocked)
        # the jar works like an account jar, and the cookie value is nowhere else
        me = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/account",
                                       "session": "manual:admin"})
        assert me["status"] == 200 and "Signed in as user-a" in me["body_excerpt"]
        listing = ops.call("session_list", {"run_id": run_id})
        assert [s["session"] for s in listing["sessions"]] == ["manual:admin"]
        shown = json.dumps([out, me, listing, ops.call("waiting", {"run_id": run_id})]) + all_text(ws)
        seen = capsys.readouterr()
        assert value not in shown + seen.out + seen.err
        for p in ws.data.rglob("*"):
            if p.is_file() and "sessions" not in p.relative_to(ws.data).parts:
                assert value.encode() not in p.read_bytes(), p
        assert not list((ws.data / "profiles").rglob("login_admin"))            # no browser profile left behind
        assert ops.call("waiting", {"run_id": run_id})["login_requests"] == []   # the request is answered
    finally:
        for s in (idp, other):
            s.shutdown()
            s.server_close()


# --------------------------------------------------------------------------- 3 proxy traffic
def read_db(ws, sql, *args):
    store = Store(ws.data)
    try:
        return [dict(r) for r in store.conn.execute(sql, args)]
    finally:
        store.close()


def tunnel(port, data):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(data)
    head = s.recv(4096)
    s.close()
    return head


def raw(port, data):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.settimeout(10)
    s.sendall(data)
    chunks = []
    while True:
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        if not b:
            break
        chunks.append(b)
    s.close()
    return b"".join(chunks)


def test_proxy_traffic_becomes_traffic_surfaces_without_query_values(workspace):
    ws = workspace()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    site = srv.server_address[1]
    try:
        point_at_site(ws, site)
        ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                               + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n",
                               encoding="utf-8")
        run_id = ops.call("start_engagement", dict(start_args(ws), target_url=f"http://127.0.0.1:{site}"))["run_id"]
        authorize(run_id)
        secret_a, secret_b = "AKIAIOSFODNN7EXAMPLE", "hunter2-not-a-pattern"
        fetch = ("import urllib.request as u;b='http://127.0.0.1:%d';" % site
                 + "[u.urlopen(b+p+q,timeout=15).read() for p,q in ("
                 + "('/s','?id=1&to'+'ken=%s'),('/s','?id=2&to'+'ken=%s'),('/s','?id=3&to'+'ken=x1y2z3w4'),"
                   "('/p/123','?x=1'),('/p/456','?x=2'))]" % (secret_a, secret_b))
        out = ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": [sys.executable, "-c", fetch]})
        assert out["exit_code"] == 0 and out["proxy"]["allowed"] == 5, out
        listing = ops.call("proxy_traffic", {"run_id": run_id})
        http = {(e["method"], e["path_template"]): e for e in listing["http"]}
        assert set(http) == {("GET", "/s"), ("GET", "/p/{id}")}                      # dedupe by method + template
        assert http[("GET", "/s")]["hits"] == 3 and http[("GET", "/s")]["params"] == ["id", "token"]
        assert http[("GET", "/s")]["example"].endswith("/s?id=&token=")
        surfaces = {s["path_template"]: s for s in read_db(ws, "SELECT * FROM surface WHERE run_id=?", run_id)}
        assert json.loads(surfaces["/s"]["provenance"]) == ["traffic"] and surfaces["/s"]["source"] == "proxy"
        cells = {(c["param"], c["vuln_class"]) for c in read_db(
            ws, "SELECT * FROM coverage WHERE run_id=? AND surface_id=?", run_id, surfaces["/s"]["id"])}
        assert {"id", "token"} <= {p for p, _ in cells} and cells
        assert coverage.provenance_summary(Store(ws.data).conn, run_id)["provenance_counts"]["traffic"] == 2
        stored = json.dumps(read_db(ws, "SELECT * FROM proxy_traffic") + list(surfaces.values())
                            + read_db(ws, "SELECT * FROM coverage") + [listing])
        for value in (secret_a, secret_b, "x1y2z3w4"):
            assert value not in stored
        # CONNECT only counts the origin
        scope = load_manifest(ws.manifest)
        recorder = TrafficRecorder(scope, run_id)
        with ScopeProxy(scope, on_event=recorder) as px:
            assert b" 200 " in tunnel(px.port, f"CONNECT 127.0.0.1:{site} HTTP/1.1\r\n\r\n".encode())
        recorder.flush()
        tunnels = ops.call("proxy_traffic", {"run_id": run_id})["https_origins"]
        assert tunnels and tunnels[0]["origin"] == f"https://127.0.0.1:{site}"
        assert len(read_db(ws, "SELECT * FROM surface WHERE run_id=?", run_id)) == len(surfaces)   # no new surface
        assert len(ops.call("proxy_traffic", {"run_id": run_id, "limit": 1})["http"]) == 1
        # a blocked request is not recorded as traffic
        with ScopeProxy(scope, on_event=recorder) as px:
            assert b" 403 " in raw(px.port, b"GET http://203.0.113.9/x?a=1 HTTP/1.1\r\nHost: 203.0.113.9\r\n\r\n")
        recorder.flush()
        assert all(e["host"].startswith("127.0.0.1") for e in ops.call("proxy_traffic", {"run_id": run_id})["http"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_traffic_recorder_rate_limits_new_entries(workspace, monkeypatch):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    point_at_site(ws, 18080)
    monkeypatch.setattr("airt.traffic.MAX_ENTRIES", 3)
    recorder = TrafficRecorder(load_manifest(ws.manifest), run_id)
    for i in range(6):
        recorder("allowed", {"method": "GET", "target": f"http://127.0.0.1:18080/page{i}?a=1"})
        recorder("allowed", {"method": "GET", "target": "http://127.0.0.1:18080/page0?a=2"})
    recorder.flush()
    assert len(ops.call("proxy_traffic", {"run_id": run_id})["http"]) == 3 and recorder.dropped == 3


# --------------------------------------------------------------------------- 4 parallel workers
def test_partition_gives_disjoint_classes():
    counts = {"sqli": 9, "xss_reflected": 7, "idor": 4, "ssrf": 3, "csrf": 1, "empty": 0}
    for n in (1, 2, 3, 4, 6):
        groups = chat_workers.partition(counts, n)
        flat = [c for g in groups for c in g]
        assert len(flat) == len(set(flat)) == 5 and set(flat) == set(counts) - {"empty"}
        assert 1 <= len(groups) <= min(n, 5)
    assert chat_workers.partition({}, 3) == []
    assert chat_workers.worker_count({"workers": 99}) == 4 and chat_workers.worker_count({"workers": "x"}) == 1
    assert chat_workers.worker_count({}) == 1 and chat_workers.worker_count({"workers": 0}) == 1


SURFACES = [("GET", "/search", ["q"]), ("GET", "/item", [{"name": "id", "type_hint": "numeric"}]),
            ("POST", "/comment", ["text", "author"]), ("GET", "/fetch", ["url"])]


def autonomous_run(ws):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60, "
                             "max_auto_continue: 1}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    for method, path, params in SURFACES:
        ops.call("add_surface", {"run_id": run_id, "method": method, "path": path, "params": params})
    return run_id


def open_cells(ws, run_id, classes=None):
    rows = read_db(ws, "SELECT surface_id, param, vuln_class FROM coverage WHERE run_id=? AND status='open'", run_id)
    return [r for r in rows if classes is None or r["vuln_class"] in classes]


class Pretend(BaseHTTPRequestHandler):
    """A provider whose answer depends on who is asking: the coordinator or a worker with its classes."""
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        srv = self.server
        with srv.lock:
            srv.calls.append(body)
            srv.inflight += 1
            srv.peak = max(srv.peak, srv.inflight)
        try:
            time.sleep(0.05)                                       # let the workers overlap
            data = srv.respond(body)
        finally:
            with srv.lock:
                srv.inflight -= 1
        raw_data = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw_data)))
        self.end_headers()
        self.wfile.write(raw_data)


@pytest.fixture
def pretend(local, monkeypatch):
    with running(ThreadingHTTPServer(("127.0.0.1", 0), Pretend)) as server:
        server.calls, server.lock, server.inflight, server.peak = [], threading.Lock(), 0, 0
        server.respond = lambda body: reply("Coordinator says done.")
        monkeypatch.setitem(providers.PRESETS["openrouter"], "base_url", f"http://127.0.0.1:{server.server_port}/v1")
        yield server


def owned_by(body):
    m = re.search(r"You own only these classes: ([^;]+);", body["messages"][0]["content"])
    return m.group(1).split(", ") if m else None


def cell(c, note="blocked: closed by a fake worker in the test"):
    # A fake worker sends nothing, so it cannot call a cell not applicable (not_shown): it records it not tested.
    return {"surface_id": c["surface_id"], "param": c["param"], "vuln_class": c["vuln_class"],
            "status": "blocked", "note": note}


def test_three_concurrent_workers_split_the_classes_and_finish(pretend, workspace, local, monkeypatch):
    ws = workspace()
    run_id = autonomous_run(ws)
    chat_setup(local, monkeypatch, workers=3)
    before = {c["vuln_class"] for c in open_cells(ws, run_id)}
    assert len(before) >= 3
    attempts, first_cells = set(), open_cells(ws, run_id)

    def respond(body):
        owned = owned_by(body)
        if owned is None:
            return reply("Coordinator says done.")
        done = sum(1 for m in body["messages"] if m["role"] == "tool")
        mine = open_cells(ws, run_id, owned)
        if done == 0:
            return reply(calls=[("coverage_status", json.dumps({"run_id": run_id}))] * 3)
        if done == 3 and tuple(owned) not in attempts:
            attempts.add(tuple(owned))
            foreign = [c for c in first_cells if c["vuln_class"] not in owned][:1]
            return reply(calls=[("record_coverage", json.dumps({"run_id": run_id,
                                                                "cells": [cell(c) for c in mine + foreign]}))])
        if mine:
            return reply(calls=[("record_coverage", json.dumps({"run_id": run_id, "cells": [cell(c) for c in mine]}))])
        return reply("worker done")

    pretend.respond = respond
    events = []
    chat_id = review_chat.new_chat(run_id)
    review_chat.send(chat_id, "test everything", events.append, False)
    kids = chat_workers.children(chat_id)
    assert len(kids) == 3 and pretend.peak >= 2                               # really concurrent
    owned = [recs[0]["worker"]["classes"] for _, recs in kids]
    flat = [c for g in owned for c in g]
    assert len(flat) == len(set(flat)) and set(flat) == before                # disjoint, nothing missed
    assert all(recs[0]["parent"] == chat_id and recs[0]["run_id"] == run_id for _, recs in kids)
    assert {chat_workers._done(recs) for _, recs in kids} == {"no open cells left"}
    assert open_cells(ws, run_id) == []
    # each worker's attempt to close another worker's cell was refused before the op ran
    refused = [e["result"]["code"] for _, recs in kids for r in recs for e in r.get("events", [])
               if e.get("type") == "tool" and e["name"] == "record_coverage" and "code" in e["result"]]
    assert refused and set(refused) == {"not_your_class"}
    assert len(refused) == 3
    # the coordinator saw the workers, they are not saved chats, and the run spend counts all of them
    assert any(e["type"] == "workers" and len(e["workers"]) == 3 for e in events)
    assert [c["id"] for c in review_chat.list_chats()] == [chat_id]
    spend = review_chat.run_spend_view(run_id)
    assert spend["chats"] == 4 and spend["workers"] == 3 and spend["tokens"] == 7 * len(pretend.calls)
    assert [w["state"] for w in chat_workers.workers_view(chat_id)] == ["no open cells left"] * 3
    store = Store(ws.data)
    try:
        assert store.conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        from airt import auditlog
        assert auditlog.verify(store.conn)["ok"] is True
    finally:
        store.close()
    # the run-level cap now covers the workers' transcripts: a new chat on this run stops at once
    providers.update_section("chat", {"workers": 3, "max_tokens_per_run": spend["tokens"]})
    calls = len(pretend.calls)
    review_chat.send(review_chat.new_chat(run_id), "more", events.append, False)
    assert len(pretend.calls) == calls and "run limit" in events[-1]["text"]


def test_a_worker_may_not_record_cells_of_another_class(workspace):
    ws = workspace()
    run_id = autonomous_run(ws)
    classes = sorted({c["vuln_class"] for c in open_cells(ws, run_id)})
    mine, theirs = classes[0], classes[1]
    one = next(c for c in open_cells(ws, run_id, [theirs]))

    def call(cells):
        message, card = review_chat._tool_result(
            {"id": "c1", "name": "record_coverage", "arguments": json.dumps({"run_id": run_id, "cells": cells})},
            run_id, [mine])
        return message, card["result"]

    message, result = call([cell(one)])
    assert message["error"] and result["code"] == "not_your_class" and theirs in result["error"]
    assert len(open_cells(ws, run_id, [theirs])) > 0 and one in open_cells(ws, run_id)       # nothing was recorded
    assert call(json.dumps([cell(one)]))[1]["code"] == "not_your_class"                       # string form too
    own = next(c for c in open_cells(ws, run_id, [mine]))
    _, ok = call([cell(own)])
    assert "code" not in ok and own not in open_cells(ws, run_id)                              # its own class works
    other_tool, _ = review_chat._tool_result({"id": "c2", "name": "coverage_status",
                                              "arguments": json.dumps({"run_id": run_id})}, run_id, [mine])
    assert not other_tool["error"]


def test_pause_stops_all_workers(pretend, workspace, local, monkeypatch):
    ws = workspace()
    run_id = autonomous_run(ws)
    chat_setup(local, monkeypatch, workers=3)
    paused = threading.Event()

    def respond(body):
        if owned_by(body) is None:
            return reply("Coordinator says done.")
        if not paused.is_set():
            paused.set()
            ops.call("pause", {"run_id": run_id})                 # the analyst pauses while the workers run
        return reply(calls=[("status", json.dumps({"run_id": run_id}))])

    pretend.respond = respond
    events = []
    chat_id = review_chat.new_chat(run_id)
    review_chat.send(chat_id, "test everything", events.append, False)
    kids = chat_workers.children(chat_id)
    assert len(kids) == 3
    states = {chat_workers._done(recs) for _, recs in kids}
    assert states == {"hard stop: run is paused"}, states
    assert len(pretend.calls) <= 1 + 3 * 2                                 # nobody kept calling the provider
    assert open_cells(ws, run_id)                                          # nothing was closed
    assert events[-1]["type"] == "system" and "Parallel workers finished" in events[-1]["text"]


def test_finished_workers_are_not_restarted_and_interrupted_ones_resume(pretend, workspace, local, monkeypatch):
    ws = workspace()
    run_id = autonomous_run(ws)
    chat_setup(local, monkeypatch, workers=2)
    classes = sorted({c["vuln_class"] for c in open_cells(ws, run_id)})
    chat_id = review_chat.new_chat(run_id)
    finished = review_chat.new_chat(run_id, parent=chat_id, classes=[classes[0]])
    review_chat._append(finished, {"worker_done": "steps"})
    interrupted = review_chat.new_chat(run_id, parent=chat_id, classes=[classes[1]])    # died with the process
    review_chat._append(interrupted, {"messages": [{"role": "user", "content": "earlier work"}], "events": []})
    size = review_chat.chat_path(finished).stat().st_size

    def respond(body):
        owned = owned_by(body)
        if owned is None:
            return reply("Coordinator says done.")
        if any(m["role"] == "tool" for m in body["messages"]):
            return reply("worker done")
        return reply(calls=[("record_coverage", json.dumps({"run_id": run_id, "cells": [
            cell(c) for c in open_cells(ws, run_id, owned)]}))])

    pretend.respond = respond
    by_id = {w["id"]: w for w in chat_workers.workers_view(chat_id)}
    assert by_id[interrupted]["state"] == "interrupted" and by_id[finished]["state"] == "steps"
    events = []
    review_chat.send(chat_id, "test everything", events.append, False)
    assert review_chat.chat_path(finished).stat().st_size == size            # a finished worker is left alone
    recs = review_chat.transcript(interrupted)
    assert chat_workers._done(recs) == "no open cells left"
    assert any(m.get("content") == "earlier work" for r in recs for m in r.get("messages", []))   # resumed, not new
    assert not open_cells(ws, run_id, [classes[1]])
    assert len(chat_workers.children(chat_id)) == 3                           # plus one new worker for the rest


def test_the_human_wait_ends_when_the_window_closes_or_time_runs_out():
    from airt import login

    class Page:
        def wait_for_timeout(self, ms):
            time.sleep(0.001)
            if closing and len(ticks) > 3:
                ctx.pages.clear()                      # the analyst closed the window
            ticks.append(ms)

    class Ctx:
        pages = [Page()]

    ctx, ticks, snaps, closing = Ctx(), [], [], True
    assert login._wait_for_human(ctx.pages[0], ctx, lambda: snaps.append(1), 30) is False
    assert snaps and len(ticks) >= 4
    ctx.pages.append(Page())
    ticks.clear()
    closing = False
    assert login._wait_for_human(ctx.pages[0], ctx, lambda: None, 0.05) is True      # timed out
