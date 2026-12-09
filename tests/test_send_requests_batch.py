"""P12d G5 send_requests: batches through send_request with per-item checks, ordered one-line results. Offline."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import bridge, ops, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

STATE = {"live": 0, "peak": 0}
LOCK = threading.Lock()


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with LOCK:
            STATE["live"] += 1
            STATE["peak"] = max(STATE["peak"], STATE["live"])
        # /p pages (the concurrency test) stay open longer: each send is preceded by a database write, and on a slow
        # machine those writes can stagger parallel sends by more than a short window
        time.sleep(0.6 if self.path.startswith("/p") else 0.15)
        data = f"page {self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        with LOCK:
            STATE["live"] -= 1


@pytest.fixture
def site():
    STATE.update(live=0, peak=0)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


def start(workspace, site, concurrency=None, max_requests=100):
    import re as _re
    ws = workspace()
    text = _re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    extra = f"\nmodel_requests: {{enabled: true, max_requests: {max_requests}}}\n"
    if concurrency:
        extra += f"budgets: {{max_concurrency: {concurrency}}}\n"
    ws.manifest.write_text(text + extra, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_batch_gives_one_ordered_line_per_item_with_per_item_checks(workspace, site):
    ws, run_id = start(workspace, site)
    items = [{"method": "GET", "url": site + "/a"},
             {"method": "GET", "url": "https://elsewhere.example/x"},
             {"method": "GET", "url": site + "/b", "headers": {"Cookie": "x=1"}},
             "not an object",
             {"method": "GET", "url": site + "/c", "bogus": 1},
             {"method": "GET", "url": site + "/d", "match": "page"}]
    out = ops.call("send_requests", {"run_id": run_id, "items": items})
    r = out["results"]
    assert [x["index"] for x in r] == [1, 2, 3, 4, 5, 6] and out["concurrency"] == 1
    assert r[0]["ok"] and r[0]["status"] == 200 and r[0]["evidence_id"] in r[0]["line"]
    assert [x.get("code") for x in r[1:5]] == ["out_of_scope", "header_blocked", "bad_input", "bad_input"]
    assert r[5]["ok"] and r[5]["matches"] == 1 and out["sent"] == 2 and out["refused"] == 4
    assert all("\n" not in x["line"] for x in r)
    store = Store()
    try:
        n = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'", (run_id,)).fetchone()[0]
        used = store.get_run(run_id)["requests_used"]
    finally:
        store.close()
    assert n == 2 and used == 2                                            # refused items sent nothing


def test_concurrency_starts_low_under_the_manifest_cap_and_counts_every_request(workspace, site):
    ws, run_id = start(workspace, site, concurrency=3)
    out = ops.call("send_requests", {"run_id": run_id, "items": json.dumps(
        [{"method": "GET", "url": f"{site}/p{i}"} for i in range(6)])})
    assert out["concurrency"] == 2 and out["sent"] == 6 and STATE["peak"] <= 2   # pace.START, under the cap of 3
    assert [x["line"].split(" ")[1].endswith(f"/p{i}") for i, x in enumerate(out["results"])] == [True] * 6
    store = Store()
    try:
        assert store.get_run(run_id)["requests_used"] == 6               # no lost updates under parallel sends
    finally:
        store.close()


def test_default_concurrency_is_one(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("send_requests", {"run_id": run_id, "items": [{"method": "GET", "url": f"{site}/q{i}"} for i in range(3)]})
    assert STATE["peak"] == 1


def test_budget_args_file_and_model_surface(workspace, site):
    ws, run_id = start(workspace, site, max_requests=2)
    out = ops.call("send_requests", {"run_id": run_id, "items": [{"method": "GET", "url": f"{site}/z{i}"} for i in range(4)]})
    assert [x["ok"] for x in out["results"]] == [True, True, False, False]
    assert out["results"][2]["code"] == "budget_exhausted"
    store = Store()
    try:
        folder = store.data_root / "workspace" / run_id
    finally:
        store.close()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "batch.json").write_text(json.dumps({"items": [{"method": "GET", "url": site + "/f"}]}), encoding="utf-8")
    assert ops.call("send_requests", {"run_id": run_id, "args_file": "batch.json"})["results"][0]["code"] == "budget_exhausted"
    assert code(lambda: ops.call("send_requests", {"run_id": run_id, "args_file": "../batch.json"})) == "bad_input"
    assert code(lambda: ops.call("send_requests", {"run_id": run_id})) == "bad_input"
    assert code(lambda: ops.call("send_requests", {"run_id": run_id, "items": []})) == "bad_input"
    assert code(lambda: ops.call("send_requests", {"run_id": run_id, "items": [{}] * 101})) == "bad_input"
    specs = {s["name"]: s for s in bridge.tool_specs()}
    assert "ACTIVE" in specs["send_requests"]["description"] and ops.OPS["send_requests"].exposure == "active"


def test_a_parallel_batch_never_overruns_the_request_budget(workspace, site):
    ws, run_id = start(workspace, site, max_requests=4, concurrency=4)
    out = ops.call("send_requests", {"run_id": run_id, "items": json.dumps(
        [{"method": "GET", "url": f"{site}/q{i}"} for i in range(10)])})
    assert out["sent"] == 4 and out["refused"] == 6
    assert {r["code"] for r in out["results"] if not r["ok"]} == {"budget_exhausted"}
    store = Store()
    try:
        sent = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'", (run_id,)).fetchone()[0]
    finally:
        store.close()
    assert sent == 4                                                     # exactly the budget, not one more


def test_an_item_takes_the_body_slice_inputs_send_request_takes(workspace, site):
    ws, run_id = start(workspace, site)
    out = ops.call("send_requests", {"run_id": run_id, "items": [
        {"method": "GET", "url": site + "/a", "body_offset": 0, "body_length": 200}]})
    assert out["sent"] == 1 and out["refused"] == 0 and out["results"][0]["ok"]
