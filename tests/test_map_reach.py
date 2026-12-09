"""What joins the map without a click: the endpoints a page's scripts name, the API description behind a Swagger UI
page, and one page per route when a path carries a value. Offline; the unit tests here need no site. No application
names."""
import json
from types import SimpleNamespace

import pytest

from airt import coverage, openapi, ops
from airt.browser import adapter
from airt.browser import ops as browser_ops
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args

pytestmark = pytest.mark.unit


def test_endpoints_named_in_a_script_are_read_with_their_query_names():
    text = ('a.get(this.host+"/api/items/"+e.id);b.post("/api/members/",u);c.get("/catalog/search?q="+t);'
            'd.get("/static/logo.png");e.replace(/\\s+/g,"");f="//cdn.example/x.js";g.get(`/partner/v2/orders`);'
            'h.get("/go?next="+u+"&lang=en");i="/a";j="/9";k.get("/api/items/?page=2")')
    eps = {e["url"]: e["params"] for e in adapter._script_endpoints(text, "http://app.test:3000/main.js")}
    assert "http://app.test:3000/api/items/1" in eps              # '/path/' + value: the surface takes an id
    assert "http://app.test:3000/api/members/" in eps
    assert eps["http://app.test:3000/catalog/search"] == ["q"]
    assert eps["http://app.test:3000/go"] == ["next"]             # only what the literal itself carries
    assert eps["http://app.test:3000/api/items/"] == ["page"]
    assert "http://app.test:3000/partner/v2/orders" in eps
    # a static file, another host, a one-letter literal and a number are not endpoints
    assert not any(u.endswith((".png", "/a", "/9")) or "cdn.example" in u for u in eps)


def test_a_script_gives_at_most_the_capped_number_of_endpoints():
    text = ";".join(f'x.get("/api/thing{i}")' for i in range(adapter.MAX_SCRIPT_ENDPOINTS + 50))
    assert len(adapter._script_endpoints(text, "http://app.test/main.js")) == adapter.MAX_SCRIPT_ENDPOINTS


def test_script_routes_take_a_text():
    assert adapter._script_routes('{path:"home"},{path:"orders"}') == ["home", "orders"]


def test_a_swagger_ui_page_leads_to_its_description():
    page = '<html><title>Swagger UI</title><script src="./swagger-ui-init.js"> </script></html>'
    assert openapi.ui_next(page, "http://app.test/api-docs/") == (None, ["http://app.test/api-docs/swagger-ui-init.js"])
    assert openapi.ui_next(page, "http://app.test/api-docs")[1] == ["http://app.test/api-docs/swagger-ui-init.js"]
    init = ('window.onload = function() { var options = {"swaggerDoc": {"openapi": "3.0.0", "servers": [{"url": '
            '"/partner/v2"}], "paths": {"/orders": {"post": {}}}}, "customOptions": {}}; }')
    doc, nxt = openapi.ui_next(init, "http://app.test/api-docs/swagger-ui-init.js")
    assert nxt == [] and list(doc["paths"]) == ["/orders"] and openapi._load(doc)["openapi"] == "3.0.0"
    initializer = 'window.ui = SwaggerUIBundle({ url: "/v3/api-docs.json", dom_id: "#swagger-ui" })'
    assert openapi.ui_next(initializer, "http://app.test/docs/swagger-initializer.js") == (
        None, ["http://app.test/v3/api-docs.json"])
    # a page of the application itself leads nowhere
    assert openapi.ui_next("<html><body>shop</body></html>", "http://app.test/x.json") == (None, [])


def test_a_value_in_a_path_is_not_a_new_page():
    for p in ("/api/track/%31", "/api/track/1%20AND%20(SELECT%201)", "/api/track/undefined",
              "/api/track/1%27%7C%7Ctrue%7C%7C%27", "/api/track/5267-6cd1e4d7fabb7dc9"):
        assert coverage.path_template(p) == "/api/track/{id}", p
    # route names stay: a template's own segment, words with a hyphen, a version label
    for p in ("/api/items/{id}", "/account/change-password", "/order-history", "/api/v2-beta/x"):
        assert coverage.path_template(p) == p


def test_a_description_on_another_host_is_not_asked_for():
    initializer = 'window.ui = SwaggerUIBundle({ url: "https://elsewhere.example/v2/swagger.json" })'
    _, nxt = openapi.ui_next(initializer, "http://app.test/docs/swagger-initializer.js")
    assert nxt == ["https://elsewhere.example/v2/swagger.json"]   # read here; import_openapi keeps in-scope URLs only


def test_endpoints_a_script_names_join_the_map_and_only_in_scope(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    store = Store()
    try:
        scope = load_manifest(store.get_engagement(store.get_run(run_id)["engagement_id"])["manifest_path"])
        eps = adapter._script_endpoints('a.get("/api/items/"+i);b.get("/catalog/search?q="+t)',
                                        scope.primary_origin + "/main.js")
        eps.append({"url": "https://elsewhere.example/api/x", "params": []})
        page = SimpleNamespace(cookies=lambda: None, api_calls=[], script_endpoints={e["url"]: e for e in eps},
                               session=SimpleNamespace(run_id=run_id, store=store, scope=scope))
        browser_ops._after_page(page)                              # what every page operation runs after a load
        rows = {r["path_template"]: r for r in store.conn.execute(
            "SELECT * FROM surface WHERE run_id=? AND source='script'", (run_id,))}
        assert sorted(rows) == ["/api/items/{id}", "/catalog/search"]      # the other host is out of scope
        assert all(r["method"] == "GET" and json.loads(r["provenance"]) == ["source"] for r in rows.values())
        assert [p["name"] for p in json.loads(rows["/catalog/search"]["params"])] == ["q"]
        assert page.script_endpoints == {}
        sent = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'", (run_id,))
        assert sent.fetchone()[0] == 0                             # reading a script sends nothing
    finally:
        store.close()
