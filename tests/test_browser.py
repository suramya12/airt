"""Richer browser ops against the local demo app: navigate, crawl, extract, interact."""
import json

import pytest

from airt import ops
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.live


def new_run(ws):
    return ops.call("start_engagement", start_args(ws))["run_id"]


def test_navigate(workspace):
    ws = workspace("b1")
    run = new_run(ws)
    home = ops.call("browser_navigate", {"run_id": run, "path": "/"})
    assert home["status"] == 200 and home["title"] == "Demo" and home["final_url"] == ws.target + "/"
    login = ops.call("browser_navigate", {"run_id": run, "path": "/login"})
    assert login["status"] == 200 and login["title"] == "Sign in"
    # an unauthenticated /account redirects in scope to /login
    acct = ops.call("browser_navigate", {"run_id": run, "path": "/account?x=secret-token"})
    assert acct["final_url"].endswith("/login") and "secret-token" not in json.dumps(acct)
    for bad in ("https://evil.example/", "//evil.example/x", "/admin/panel"):
        with pytest.raises(OpError) as e:
            ops.call("browser_navigate", {"run_id": run, "path": bad})
        assert e.value.code == "out_of_scope", bad
    with pytest.raises(OpError) as e:     # in-scope path that redirects off-scope is blocked by the router
        ops.call("browser_navigate", {"run_id": run, "path": "/go-elsewhere"})
    assert e.value.code == "out_of_scope"
    store = Store(ws.data)
    blocked = [r for r in store.conn.execute("SELECT payload_json FROM events WHERE type='scope.blocked'")]
    assert blocked and any("out-of-scope.example.invalid" in r[0] for r in blocked)


def test_crawl(workspace):
    ws = workspace("b1")
    run = new_run(ws)
    res = ops.call("browser_crawl", {"run_id": run})
    urls = res["in_scope_urls"]
    assert ws.target + "/login" in urls and ws.target + "/account" in urls
    assert res["pages_visited"] >= 3 and res["pages_visited"] <= 20
    blob = json.dumps(res)
    assert "evil" not in blob and "invalid" not in blob and not any("/go-elsewhere" in u for u in urls)
    assert all(u.startswith(ws.target + "/") for u in urls)
    login_form = next(f for f in res["forms"] if f["page"].endswith("/login"))
    assert login_form["method"] == "post" and login_form["action"].endswith("/login")
    assert login_form["inputs"] == ["username", "password"]
    # the offsite redirect target is never fetched, even when the crawl starts at the redirecting page
    res2 = ops.call("browser_crawl", {"run_id": run, "start_path": "/go-elsewhere"})
    assert res2["pages_visited"] == 0 and res2["blocked_by_scope"] == 1
    assert not any("/go-elsewhere" in u or "invalid" in u for u in res2["in_scope_urls"])
    # max_pages is honoured and hard-capped
    assert ops.call("browser_crawl", {"run_id": run, "max_pages": 1})["pages_visited"] == 1
    assert ops.call("browser_crawl", {"run_id": run, "max_pages": 9999})["pages_visited"] <= 50
    with pytest.raises(OpError) as e:
        ops.call("browser_crawl", {"run_id": run, "start_path": "https://evil.example/"})
    assert e.value.code == "out_of_scope"


def test_crawl_of_a_page_built_in_script(workspace):
    """A page that routes in the fragment: every route is a page, the routes its script declares are visited, the
    calls each screen makes become surface, and a socket to another host is refused without holding the page up."""
    ws = workspace("b1")
    run = new_run(ws)
    res = ops.call("browser_crawl", {"run_id": run, "start_path": "/shell"})
    urls = res["in_scope_urls"]
    assert ws.target + "/shell#/home" in urls and ws.target + "/shell#/orders" in urls
    assert not any(u.endswith(("#top", "/:id", "**")) for u in urls)
    assert res["stopped_by"] == "frontier_empty" and res["pages_visited"] == 3      # /shell, #/home, #/orders
    store = Store(ws.data)
    surface = {(r["method"], r["path_template"]): r for r in store.conn.execute(
        "SELECT method, path_template, params, provenance FROM surface WHERE run_id=?", (run,))}
    orders = surface[("GET", "/shell/api/orders")]
    assert [p["name"] for p in json.loads(orders["params"])] == ["page"] and "traffic" in orders["provenance"]
    assert ("GET", "/shell/api/home") in surface and ("GET", "/shell.js") not in surface
    blocked = [json.loads(r[0]) for r in store.conn.execute("SELECT payload_json FROM events WHERE type='scope.blocked'")]
    assert any("out-of-scope.example.invalid" in json.dumps(b) and "websocket" in json.dumps(b) for b in blocked)
    assert not any("/shell/feed" in json.dumps(b) for b in blocked)
    # a second call has nothing left to visit and starts again from the same page
    assert ops.call("browser_crawl", {"run_id": run, "start_path": "/shell", "max_pages": 1})["pages_visited"] == 1


def test_extract(workspace):
    ws = workspace("b1")
    run = new_run(ws)
    t = ops.call("browser_extract", {"run_id": run, "path": "/login"})
    assert "Sign in" in t["text"] and len(t["text"]) <= 5000 and t["what"] == "text"
    assert "evidence_id" in t["screenshot"] or "skipped" in t["screenshot"]
    f = ops.call("browser_extract", {"run_id": run, "path": "/login", "what": "forms"})
    assert [x["inputs"] for x in f["forms"]] == [["username", "password"]]
    assert "value" not in json.dumps(f["forms"])
    lk = ops.call("browser_extract", {"run_id": run, "path": "/", "what": "links"})
    assert {l["url"].rsplit("/", 1)[-1] for l in lk["links"]} == {"login", "account", "notice"}
    assert all(l["in_scope"] for l in lk["links"])
    with pytest.raises(OpError) as e:
        ops.call("browser_extract", {"run_id": run, "what": "js"})
    assert e.value.code == "bad_input"


def test_interact_requires_authorization_then_logs_in(workspace):
    ws = workspace("b1")
    run = new_run(ws)
    steps = [{"action": "goto", "value": "/login"},
             {"action": "fill", "selector": "#username", "secret": "username"},
             {"action": "fill", "selector": "#password", "secret": "password"},
             {"action": "click", "selector": "#submit"},
             {"action": "wait_url", "value": "**/account"}]
    args = {"run_id": run, "steps_json": json.dumps(steps)}
    with pytest.raises(OpError) as e:
        ops.call("browser_interact", args)
    assert e.value.code == "active_not_authorized"
    assert "browser_interact" in ops.active_ops()
    authorize(run, "approved")
    out = ops.call("browser_interact", args)
    assert out["ok"] and [s["ok"] for s in out["steps"]] == [True] * 5
    assert out["final_url"] == ws.target + "/account"
    seed = json.loads((ops.kit_root() / "demo" / "seed.json").read_text(encoding="utf-8"))["users"]
    blob = json.dumps(out)
    assert all(u["password"] not in blob for u in seed.values())
    # off-scope goto and malformed steps are refused; a failing step stops the sequence
    bad = ops.call("browser_interact", {"run_id": run, "steps_json": json.dumps(
        [{"action": "goto", "value": "https://evil.example/"}, {"action": "goto", "value": "/"}])})
    assert not bad["ok"] and len(bad["steps"]) == 1 and "out of scope" in bad["steps"][0]["error"]
    with pytest.raises(OpError) as e:
        ops.call("browser_interact", {"run_id": run, "steps_json": '[{"action":"eval","value":"1"}]'})
    assert e.value.code == "bad_input"
