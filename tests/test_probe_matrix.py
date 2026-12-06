"""What a probe may add to the coverage matrix: the parameter it names on the surface it tests, and nothing it made up.
Offline, against a small site that serves /search and /item/<n> and answers 404 for everything else."""
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, redact
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        known = path in ("/search", "/new") or re.fullmatch(r"/item/\d+", path)
        data = b"page" if known else b"no such page"
        self.send_response(200 if known else 404)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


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
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 100}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return run_id


def matrix(run_id):
    store = Store()
    try:
        surfaces = {r["path_template"] for r in store.conn.execute(
            "SELECT path_template FROM surface WHERE run_id=?", (run_id,))}
        params = {(r["path_template"], r["param"]) for r in store.conn.execute(
            "SELECT s.path_template, c.param FROM coverage c JOIN surface s ON s.run_id=c.run_id AND s.id=c.surface_id "
            "WHERE c.run_id=?", (run_id,))}
        return surfaces, params
    finally:
        store.close()


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


def test_a_plain_request_adds_its_parameters_and_a_probe_adds_only_the_one_it_names(workspace, site):
    run_id = start(workspace, site)
    send(run_id, site + "/search?q=tea&lang=en")
    surfaces, params = matrix(run_id)
    assert "/search" in surfaces and {("/search", "q"), ("/search", "lang")} <= params
    out = send(run_id, site + "/search?q=tea&zzmadeup=1&e%5B%5D=2", test_class="sqli", test_param="q")
    surfaces2, params2 = matrix(run_id)
    assert surfaces2 == surfaces and params2 == params                 # the made-up fields started no cells
    assert out["coverage"]["cell"]["param"] == "q" and out["coverage"]["new_cells"] == 0


def test_a_probe_whose_path_the_target_does_not_serve_starts_no_surface(workspace, site):
    run_id = start(workspace, site)
    send(run_id, site + "/item/7")
    before = matrix(run_id)
    out = send(run_id, site + "/item/7/made-up-segment", test_class="path_traversal", test_param="*")
    assert out["status"] == 404 and out["evidence_id"]                 # the request is still on record
    assert out["coverage"]["surface_id"] is None and "nothing was added" in out["coverage"]["note"]
    assert matrix(run_id) == before


def test_a_probe_that_finds_a_path_the_target_serves_adds_it_with_the_named_parameter(workspace, site):
    run_id = start(workspace, site)
    out = send(run_id, site + "/new?id=1&extra=2", test_class="idor", test_param="id")
    surfaces, params = matrix(run_id)
    assert out["status"] == 200 and "/new" in surfaces
    assert ("/new", "id") in params and ("/new", "extra") not in params


def test_a_preflight_or_head_request_counts_for_the_endpoint_and_starts_no_surface(workspace, site):
    run_id = start(workspace, site)
    send(run_id, site + "/search?q=tea")
    before = matrix(run_id)
    store = Store()
    try:
        sid = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template='/search'", (run_id,)).fetchone()[0]
    finally:
        store.close()
    for method in ("OPTIONS", "HEAD"):
        out = ops.call("send_request", {"run_id": run_id, "method": method, "url": site + "/search?q=tea",
                                        "test_class": "cors", "test_param": "*"})
        assert out["coverage"]["surface_id"] == sid and out["coverage"]["new_cells"] == 0
        assert out["coverage"]["cell"]["surface_id"] == sid and out["coverage"]["cell"]["vuln_class"] == "cors"
        plain = ops.call("send_request", {"run_id": run_id, "method": method, "url": site + "/search?q=tea"})
        assert plain["coverage"]["surface_id"] == sid
        nowhere = ops.call("send_request", {"run_id": run_id, "method": method, "url": site + "/new"})
        assert nowhere["coverage"]["surface_id"] is None and "starts no surface" in nowhere["coverage"]["note"]
    methods = {r for r in _methods(run_id)}
    assert methods == {"GET"}
    surfaces, params = matrix(run_id)
    assert surfaces == before[0] and params - before[1] <= {("/search", "*")}


def _methods(run_id):
    store = Store()
    try:
        return [r[0] for r in store.conn.execute("SELECT DISTINCT method FROM surface WHERE run_id=?", (run_id,))]
    finally:
        store.close()
