"""P12d G7 import_openapi: OpenAPI 2/3 JSON and YAML become in-scope surfaces with example bodies. Offline."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

SPEC3 = {
    "openapi": "3.0.1", "info": {"title": "t", "version": "1"},
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/users/{userId}": {
            "parameters": [{"name": "userId", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "get": {"operationId": "getUser", "parameters": [
                {"name": "expand", "in": "query", "schema": {"type": "string"}},
                {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}]},
            "delete": {"operationId": "dropUser"}},
        "/users": {"post": {"operationId": "makeUser", "requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/User"}}}}}},
        "/orders/{orderId}": {"get": {"parameters": [
            {"name": "orderId", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}]}},
    },
    "components": {"schemas": {
        "User": {"type": "object", "required": ["name", "age"],
                 "properties": {"name": {"type": "string"}, "age": {"type": "integer"},
                                "role": {"type": "string", "enum": ["member", "admin"]},
                                "address": {"$ref": "#/components/schemas/Address"}}},
        "Address": {"type": "object", "properties": {"zip": {"type": "string", "example": "12345"}}}}},
}
SPEC2_YAML = """
swagger: "2.0"
info: {title: legacy, version: "1"}
basePath: /v2
paths:
  /pets/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, type: integer}
        - {name: verbose, in: query, type: boolean}
  /pets:
    post:
      parameters:
        - name: body
          in: body
          schema:
            type: object
            required: [name]
            properties: {name: {type: string}, tag: {type: string}}
"""


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        data = {"/openapi.json": json.dumps(SPEC3).encode(), "/swagger.yaml": SPEC2_YAML.encode(),
                "/bad.json": b"{ not: [valid"}.get(path)
        if path == "/api-docs/":            # a Swagger UI page whose description is inline in its init script
            data = b'<html><title>Swagger UI</title><script src="./swagger-ui-init.js"></script></html>'
        elif path == "/api-docs/swagger-ui-init.js":
            data = ('window.onload = function() { var options = {"swaggerDoc": ' + json.dumps(SPEC3) +
                    ', "customOptions": {}}; };').encode()
        elif path == "/shop/swagger.json":  # a single-page app answers every path with its own page
            data = b"<!doctype html><html><body><app-root></app-root></body></html>"
        self.send_response(200 if data is not None else 404)
        data = data if data is not None else b"nope"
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
    import re as _re
    ws = workspace()
    text = _re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 200}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def surfaces(run_id):
    store = Store()
    try:
        rows = store.conn.execute("SELECT * FROM surface WHERE run_id=?", (run_id,)).fetchall()
        return {(r["method"], r["path_template"]): r for r in rows}
    finally:
        store.close()


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_openapi3_url_import_builds_surfaces_params_and_example_bodies(workspace, site):
    ws, run_id = start(workspace, site)
    out = ops.call("import_openapi", {"run_id": run_id, "url": site + "/openapi.json"})
    assert out["operations"] == 4 and out["skipped"] == {"out_of_scope": 0, "invalid": 0}
    assert ("GET", "/api/v1/users/{id}") in surfaces(run_id) and ("POST", "/api/v1/users") in surfaces(run_id)
    by = {(o["method"], o["path_template"]): o for o in out["surfaces"]}
    post = by[("POST", "/api/v1/users")]
    assert post["example_body"] == {"name": "airt", "age": 1} and post["body_kind"] == "json"
    assert {"name", "age"} <= set(post["params"])
    get = by[("GET", "/api/v1/users/{id}")]
    assert "expand" in get["params"] and "X-Trace" not in get["params"]       # header params are skipped
    assert ("GET", "/api/v1/orders/{id}") in surfaces(run_id)                  # uuid path value becomes {id}
    assert out["matrix_cells"] == 0                                           # one session at most: no matrix
    row = surfaces(run_id)[("POST", "/api/v1/users")]
    assert "source" in json.loads(row["provenance"])
    store = Store()
    try:
        assert store.conn.execute("SELECT 1 FROM evidence WHERE id=?", (out["evidence_id"],)).fetchone()
        assert store.conn.execute("SELECT 1 FROM events WHERE run_id=? AND type='coverage.openapi_imported'",
                                  (run_id,)).fetchone()
    finally:
        store.close()


def test_swagger2_yaml_from_workspace_file(workspace, site):
    ws, run_id = start(workspace, site)
    got = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/swagger.yaml",
                                    "save_body": True})
    out = ops.call("import_openapi", {"run_id": run_id, "path": got["saved_body"]["path"]})
    assert out["operations"] == 2
    by = {(o["method"], o["path_template"]): o for o in out["surfaces"]}
    assert by[("POST", "/v2/pets")]["example_body"] == {"name": "airt"}
    assert set(by[("GET", "/v2/pets/{id}")]["params"]) == {"id", "verbose"}


def test_access_matrix_cells_with_two_sessions(workspace, site):
    ws, run_id = start(workspace, site)
    for name in ("acct1", "acct2"):
        ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/openapi.json", "session": name})
    out = ops.call("import_openapi", {"run_id": run_id, "url": site + "/openapi.json"})
    assert out["matrix_cells"] == 4
    store = Store()
    try:
        n = store.conn.execute("SELECT COUNT(*) FROM coverage WHERE run_id=? AND vuln_class='access_control_matrix' "
                               "AND param='*'", (run_id,)).fetchone()[0]
        assert n >= 4
    finally:
        store.close()
    again = ops.call("import_openapi", {"run_id": run_id, "url": site + "/openapi.json"})
    assert again["matrix_cells"] == 0                                         # idempotent


def test_out_of_scope_server_and_bad_inputs(workspace, site):
    ws, run_id = start(workspace, site)
    spec = dict(SPEC3, servers=[{"url": "https://elsewhere.example/api"}])
    store = Store()
    try:
        folder = store.data_root / "workspace" / run_id
    finally:
        store.close()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "off.json").write_text(json.dumps(spec), encoding="utf-8")
    out = ops.call("import_openapi", {"run_id": run_id, "path": "off.json"})
    assert out["operations"] == 0 and out["skipped"]["out_of_scope"] == 4 and surfaces(run_id) == {}
    assert code(lambda: ops.call("import_openapi", {"run_id": run_id, "path": "../../airt.db"})) == "bad_input"
    assert code(lambda: ops.call("import_openapi", {"run_id": run_id, "path": "C:/Windows/win.ini"})) == "bad_input"
    assert code(lambda: ops.call("import_openapi", {"run_id": run_id, "url": site + "/bad.json"})) == "bad_input"
    assert code(lambda: ops.call("import_openapi", {"run_id": run_id})) == "bad_input"
    assert code(lambda: ops.call("import_openapi", {"run_id": run_id, "url": "https://elsewhere.example/o.json"})) \
        == "out_of_scope"


def test_swagger2_host_without_schemes_and_a_relative_server(workspace, site):
    """A Swagger 2 host with no `schemes` takes the scheme of the target (the specification's default), and a
    relative OpenAPI 3 server without a leading slash is still a path under the target."""
    ws, run_id = start(workspace, site)
    store = Store()
    try:
        folder = store.data_root / "workspace" / run_id
    finally:
        store.close()
    folder.mkdir(parents=True, exist_ok=True)
    host = site.split("://", 1)[1]
    (folder / "host.yaml").write_text(SPEC2_YAML + f"host: {host}\n", encoding="utf-8")
    out = ops.call("import_openapi", {"run_id": run_id, "path": "host.yaml"})
    assert out["operations"] == 2 and out["skipped"]["out_of_scope"] == 0 and not out["server_note"]
    (folder / "both.yaml").write_text(SPEC2_YAML + f"host: {host}\nschemes: [https, http]\n", encoding="utf-8")
    assert ops.call("import_openapi", {"run_id": run_id, "path": "both.yaml"})["operations"] == 2   # the in-scope one
    (folder / "rel.json").write_text(json.dumps(dict(SPEC3, servers=[{"url": "inner/v9"}])), encoding="utf-8")
    rel = ops.call("import_openapi", {"run_id": run_id, "path": "rel.json"})
    assert rel["operations"] == 4 and all(o["path_template"].startswith("/inner/v9/") for o in rel["surfaces"])


def test_hints_name_each_imported_path_once_with_its_server_prefix(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_openapi", {"run_id": run_id, "url": site + "/openapi.json"})
    store = Store()
    try:
        raised = [json.loads(r[0]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type='hint.raised'", (run_id,))]
    finally:
        store.close()
    targets = [str(h.get("target", "")) for h in raised]
    assert any("/api/v1/users" in t for t in targets), raised
    assert not any("/api/v1/api/v1" in t for t in targets), targets


def test_the_class_filter_narrows_next_and_the_packet_to_those_classes(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_openapi", {"run_id": run_id, "url": site + "/openapi.json"})
    first = ops.call("coverage_status", {"run_id": run_id, "limit": 1})
    shown = first["next"][0]["cells"][0]["vuln_class"]
    other = next(c for c, n in first["cells"]["by_class"].items() if c != shown and n.get("open"))
    out = ops.call("coverage_status", {"run_id": run_id, "limit": 1, "classes": [other]})
    assert [c["vuln_class"] for g in out["next"] for c in g["cells"]] == [other]
    assert out["packet"]["cell"]["vuln_class"] == other
    assert out["cells"]["by_status"] == first["cells"]["by_status"]            # the counts stay run-wide


def test_a_swagger_ui_page_is_followed_to_its_inline_description(workspace, site):
    ws, run_id = start(workspace, site)
    out = ops.call("import_openapi", {"run_id": run_id, "url": site + "/api-docs/"})
    assert out["operations"] == 4 and out["followed"] == [site + "/api-docs/swagger-ui-init.js"]
    assert ("POST", "/api/v1/users") in surfaces(run_id)
    assert code(lambda: ops.call("import_openapi", {"run_id": run_id, "url": site + "/shop/swagger.json"}))         is not None
