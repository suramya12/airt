"""P13 item 3: hint delivery, once per target, tracking, ack_hint, coverage_status list, critique gate G10. Offline."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import hints, ops, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_finding_grouping import saved_observation


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path, _, query = self.path.partition("?")
        body, ctype = b"plain", "text/plain"
        if path == "/echo":
            body, ctype = f"<p>you said {query.split('=', 1)[-1]}</p><!-- internal note: remove before launch -->".encode(), "text/html"
        elif path == "/boom":
            body, ctype = b"Traceback (most recent call last):\n  File app.py", "text/plain"
        elif path == "/docs":
            body, ctype = b'{"openapi": "3.0.1", "paths": {}}', "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status = 415 if self.path == "/strict" else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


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
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def ids(out):
    return {h["id"] for h in out.get("hints", [])}


def test_hints_ride_on_send_request_and_fire_once_per_target(workspace, site):
    ws, run_id = start(workspace, site)
    first = send(run_id, site + "/echo?redirect=needle99")
    assert {"H-sink-many", "H-reflect-context", "H-source"} <= ids(first)
    h = next(x for x in first["hints"] if x["id"] == "H-sink-many")
    assert set(h) == {"hint_id", "id", "say", "consider", "skill", "target"} and h["hint_id"].startswith("HN-")
    assert h["target"] == "GET /echo :: redirect" and "path_traversal" in h["consider"] and h["skill"] == "airt-method"
    again = send(run_id, site + "/echo?redirect=needle99")
    assert "hints" not in again                                                    # once per scope target
    other_param = send(run_id, site + "/echo?file=needle99")
    assert "H-sink-many" in ids(other_param) and "H-source" not in ids(other_param)   # new param target, same surface
    assert ids(send(run_id, site + "/boom")) == {"H-error"}
    docs = send(run_id, site + "/docs")
    assert "H-api-docs" in ids(docs)
    assert "hints" not in send(run_id, site + "/docs?x=1") or "H-api-docs" not in ids(send(run_id, site + "/docs?y=1"))
    store = Store()
    try:
        raised = [json.loads(r[0]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type='hint.raised'", (run_id,))]
    finally:
        store.close()
    assert len(raised) >= 5 and all(r["hint_id"].startswith("HN-") for r in raised)
    assert ops.call("verify_log", {})["ok"]


def test_coverage_status_lists_open_hints_newest_first_and_ack_hint_rules(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/echo?redirect=needle99")
    boom = send(run_id, site + "/boom")["hints"][0]
    st = ops.call("coverage_status", {"run_id": run_id})
    assert st["hints_open"][0]["hint_id"] == boom["hint_id"] and st["hints_open_total"] >= 4        # newest first
    assert len(st["hints_open"]) <= 10
    ev = saved_observation(ws, run_id, "/x")
    base = {"run_id": run_id, "hint_id": boom["hint_id"]}
    assert code(lambda: ops.call("ack_hint", {**base, "action": "tested"})) == "bad_input"                 # needs evidence
    assert code(lambda: ops.call("ack_hint", {**base, "action": "not_applicable", "note": "too short"})) == "bad_input"
    assert code(lambda: ops.call("ack_hint", {**base, "action": "tested", "evidence_ids": ["EV-000000000000"]})) == "bad_input"
    assert code(lambda: ops.call("ack_hint", {**base, "action": "maybe"})) == "bad_input"
    assert code(lambda: ops.call("ack_hint", {"run_id": run_id, "hint_id": "HN-nope", "action": "later"})) == "not_found"
    assert ops.call("ack_hint", {**base, "action": "later"})["status"] == "later"
    assert boom["hint_id"] in {h["hint_id"] for h in ops.call("coverage_status", {"run_id": run_id})["hints_open"]}
    done = ops.call("ack_hint", {**base, "action": "tested", "evidence_ids": [ev]})
    assert done["status"] == "tested"
    assert boom["hint_id"] not in {h["hint_id"] for h in ops.call("coverage_status", {"run_id": run_id})["hints_open"]}
    other = next(h for h in st["hints_open"] if h["hint_id"] != boom["hint_id"])
    assert ops.call("ack_hint", {"run_id": run_id, "hint_id": other["hint_id"], "action": "not_applicable",
                                 "note": "this parameter is not used by the server at all"})["status"] == "not_applicable"
    assert ops.call("verify_log", {})["ok"]


def test_g10_warns_and_never_blocks(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/boom")
    crit = ops.call("critique_findings", {"run_id": run_id})
    g10 = crit["run_gates"][0]
    assert g10["gate"] == "G10" and g10["result"] == "WARN" and g10["open_hints"] and crit["failing"] == 0
    store = Store()
    try:
        for r in store.conn.execute("SELECT id FROM hints WHERE run_id=?", (run_id,)).fetchall():
            store.conn.execute("UPDATE hints SET status='not_applicable' WHERE id=?", (r["id"],))
    finally:
        store.close()
    assert ops.call("critique_findings", {"run_id": run_id})["run_gates"][0]["result"] == "PASS"


def test_workers_see_their_classes_plus_run_wide_hints(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/echo?redirect=needle99")                 # H-sink-many (path_traversal, ssrf, ...), H-source
    send(run_id, site + "/docs")                                   # run-wide H-api-docs
    names = lambda classes: {h["id"] for h in ops.call("coverage_status", {"run_id": run_id, "classes": classes})["hints_open"]}
    assert "H-sink-many" in names(["ssrf"]) and "H-sink-many" not in names(["csrf"])
    assert "H-api-docs" in names(["csrf"])                         # run-wide
    assert "H-sink-many" in names(None) and "H-sink-many" in names("ssrf,csrf")


def test_other_observers_class_hit_cells_forms_surfaces(workspace, site):
    ws, run_id = start(workspace, site)
    ev = saved_observation(ws, run_id, "/echo?q=1")
    f = ops.call("propose_finding", {"run_id": run_id, "title": "SQL injection in search", "severity": "high",
                                     "cwe": "89", "evidence_ids": [ev], "url": site + "/echo?q=1", "param": "q"})
    assert "H-sweep" in ids(f) and len(f["self_check"]) == 3
    store = Store()
    try:
        page = {"url": site + "/account", "forms": [{"method": "POST", "action": site + "/transfer",
                                                      "fields": [{"name": "amount", "type": "text"},
                                                                 {"name": "pw", "type": "password"}]}],
                "hidden_fields": ["role"], "comments": ["debug: staging password in vault"], "storage_keys": ["jwt"],
                "cookies": [{"name": "JSESSIONID"}]}
        got = {h["id"] for h in hints.observe_page(store, run_id, page)}
        assert {"H-secret-form", "H-value-form", "H-no-csrf-token", "H-source"} <= got
        crawl = {h["id"] for h in hints.observe_crawl(store, run_id, {"forms": [], "pages_visited": 3, "queued_remaining": 0})}
        assert crawl == {"H-pages"}
        assert hints.observe_crawl(store, run_id, {"forms": [], "pages_visited": 3, "queued_remaining": 0}) == []
        sid, _ = hints.coverage.register_surface(store, hints.coverage._run_scope(store, run_id)[1], run_id, "GET",
                                                 site + "/items", [{"name": "q"}], "manual")
        store.conn.execute("UPDATE coverage SET status='tested_clean' WHERE run_id=? AND surface_id=? AND param='q' "
                           "AND vuln_class='sqli'", (run_id, sid))
        cells = hints.observe_cells(store, run_id, [(sid, "q")])
        assert {h["id"] for h in cells} == {"H-same-param"} and cells[0]["target"] == "GET /items :: q"
        imp = hints.observe_surfaces(store, run_id, [("GET", site + "/api/users", ["userId", "lang"])], docs=True)
        assert {"H-id-seq", "H-sink-many"} <= {h["id"] for h in imp}
    finally:
        store.close()


def test_delivery_is_capped_and_never_breaks_an_op(workspace, site, monkeypatch):
    ws, run_id = start(workspace, site)
    out = hints.attach({}, [{"hint_id": f"HN-{i}"} for i in range(12)])
    assert len(out["hints"]) == hints.MAX_DELIVERED and out["hints_more"] == 4
    monkeypatch.setattr(hints, "fire", lambda *a, **k: 1 / 0)
    assert send(run_id, site + "/boom")["status"] == 200                                          # hint failure is swallowed


def test_one_result_says_a_hint_once_and_reads_camel_case_names(workspace, site):
    ws, run_id = start(workspace, site)
    out = send(run_id, site + "/bank/doTransfer?fromAccount=1&toAccount=2&transferAmount=5")
    seq = [h for h in out["hints"] if h["id"] == "H-id-seq"]
    assert [h["target"].split(" :: ")[1] for h in seq] == ["fromAccount", "toAccount"]   # the amount is not an id
    assert "say" in seq[0] and "say" not in seq[1] and seq[1]["same_as"] == seq[0]["hint_id"]
    ev = saved_observation(ws, run_id, "/x")
    done = ops.call("ack_hint", {"run_id": run_id, "hint_id": [h["hint_id"] for h in seq], "action": "tested",
                                 "evidence_ids": [ev]})
    assert done["hint_ids"] == [h["hint_id"] for h in seq] and done["status"] == "tested"
    left = {h["hint_id"] for h in ops.call("coverage_status", {"run_id": run_id})["hints_open"]}
    assert not left & set(done["hint_ids"])
    two = send(run_id, site + "/items?limit=10&offset=20")
    assert "H-id-seq" not in ids(two)
    assert code(lambda: ops.call("ack_hint", {"run_id": run_id, "hint_id": "", "action": "later"})) == "bad_input"


def test_path_ids_other_methods_and_channels_raise_hints(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/bank/showAccount", "params": "listAccounts"})
    api = send(run_id, site + "/api/account/800002")
    by_id = {h["id"]: h for h in api["hints"]}
    assert by_id["H-id-seq"]["target"] == "GET /api/account/{id} :: {id}"                 # an id in the path
    assert by_id["H-channel"]["target"] == "/bank/showAccount | /api/account/{id}"       # a page and an API route
    send(run_id, site + "/bank/doTransfer?fromAccount=1&toAccount=2")                    # the action answers a GET
    store = Store()
    try:
        page = {"url": site + "/bank/transfer", "forms": [{"method": "POST", "action": site + "/bank/doTransfer",
                                                            "fields": [{"name": "fromAccount"}, {"name": "toAccount"}]}]}
        got = {h["id"]: h for h in hints.observe_page(store, run_id, page)}
        assert got["H-method"]["target"] == "/bank/doTransfer"
        login = {"url": site + "/login", "forms": [{"method": "POST", "action": site + "/doLogin",
                                                     "fields": [{"name": "uid"}, {"name": "passw", "type": "password"}]}]}
        assert "H-id-seq" not in {h["id"] for h in hints.observe_page(store, run_id, login)}   # a user field, not an id
    finally:
        store.close()


def test_a_json_body_raises_the_body_format_hint_and_refused_xml_keeps_xxe_closed(workspace, site):
    ws, run_id = start(workspace, site)
    post = lambda path, body, ctype: ops.call("send_request", {                          # noqa: E731
        "run_id": run_id, "method": "POST", "url": site + path, "body": body, "headers": {"Content-Type": ctype}})
    assert "H-body-format" not in ids(post("/strict", '{"qty": 1}', "application/json"))  # the server refused it
    out = post("/api/orders", '{"qty": 1}', "application/json")
    hint = next(h for h in out["hints"] if h["id"] == "H-body-format")
    assert hint["target"] == "POST /api/orders" and "xxe" in hint["consider"]
    store = Store()
    try:
        post("/strict", "<a>1</a>", "application/xml")                                    # 415: XML is not parsed here
        assert "xxe" not in hints.coverage.tech_seen(store, run_id)
        post("/api/orders", "<a>1</a>", "application/xml")                                # accepted: XXE applies now
        assert "xxe" in hints.coverage.tech_seen(store, run_id)
    finally:
        store.close()
