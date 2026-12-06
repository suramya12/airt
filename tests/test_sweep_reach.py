"""What a sweep can reach (airt/sweep.py, pilot.baseline_request and observed_request, coverage._body_params and
note_request, airt/graphql_args.py): the path id {id}, nested JSON fields, form and JSON bodies on one surface, and
GraphQL arguments. Values are harmless words. The unit tests build their runs and evidence by hand and use a stand-in
for send_request; the two `live` tests at the end use the bundled demo app."""
import json
from contextlib import closing
from urllib.parse import parse_qsl, urlsplit

import pytest

from airt import coverage, evidence, graphql_args, ops, pilot
from airt import sweep as engine
from airt.common import OpError
from airt.store import Store

from .test_coverage_report import go
from .test_pilot_engine import setup as start_demo
from .test_sweep import Fake, count, surface_id, sweep

JSON = {"Content-Type": "application/json"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def surface(method, template, params, example="https://x.test/"):
    return {"id": "S-test", "method": method, "path_template": template, "example_url": example,
            "params": json.dumps(params)}


def quiet_run(workspace):
    """A started and approved run with no demo app behind it: nothing here reaches a network."""
    ws = workspace()
    ws.target = f"https://127.0.0.1:{ws.port}"
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace("https://localhost:", "https://127.0.0.1:"),
                           encoding="utf-8")
    return ws, go(ws, extra="\nmodel_requests: {enabled: true, max_requests: 500}\n")


def seen(store, run_id, method, url, *, headers=None, body=None, status=200, purpose=""):
    """Store a send_request evidence and its probe.sent event, as send_request does. Returns the evidence id."""
    run, scope = coverage._run_scope(store, run_id)
    rec = evidence.store_json(store.data_root, {"request": {"method": method, "url": url, "headers": headers or {},
                                                            "body": body or ""}, "purpose": purpose,
                                                "response": {"status": status}},
                              adapter="send_request", run_id=run_id, row_id="", environment=scope.environment,
                              build=run["build"], account_alias="anonymous", extra={"author": "model"})
    with store.tx():
        store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id", "row_id",
                                                      "ts_utc")}, replace=True)
    store.emit(run_id, "probe.sent", {"method": method, "url": url, "status": status, "evidence": rec["id"],
                                      "purpose": purpose})
    return rec["id"]


def map_surface(store, run_id, method, url, body=None):
    run, scope = coverage._run_scope(store, run_id)
    return coverage.note_request(store, scope, run_id, method, url, body, "EV-map")["surface_id"]


# ----------------------------------------------------------------------------- _where and _put
def test_the_path_id_is_the_last_id_segment_and_keeps_the_shape_of_the_path():
    assert engine._path_index("/item/{id}/edit/{id}") == 4 and engine._path_index("/item") is None
    req = {"method": "GET", "url": "https://x.test/item/7/edit/9?k=v", "headers": {}, "body": None, "_path_at": 4}
    assert engine._where(req, "{id}") == ("path", "9")
    put = engine._put(req, "{id}", "probe/one two")
    assert put["url"] == "https://x.test/item/7/edit/probe%2Fone%20two?k=v"
    assert len(urlsplit(put["url"]).path.split("/")) == 5 and engine._where(put, "{id}") == ("path", "probe/one two")
    assert engine._where({**req, "_path_at": None}, "{id}") is None
    assert engine._where({k: v for k, v in req.items() if k != "_path_at"}, "{id}") is None
    with pytest.raises(OpError):
        engine._put({k: v for k, v in req.items() if k != "_path_at"}, "{id}", "probe")


def test_a_dotted_json_name_reaches_a_nested_field_and_an_exact_key_wins():
    body = json.dumps({"user": {"email": "a@x.test", "age": 5}, "a.b": "flat", "a": {"b": "nested"}})
    req = {"method": "POST", "url": "https://x.test/u", "headers": {"content-type": "application/json"}, "body": body}
    assert engine._where(req, "user.email") == ("json", "a@x.test")
    assert engine._where(req, "a.b") == ("json", "flat")                       # the exact key first
    assert engine._where(req, "user.nope") is None and engine._where(req, "nope") is None
    got = json.loads(engine._put(req, "user.email", "probe")["body"])
    assert got == {"user": {"email": "probe", "age": 5}, "a.b": "flat", "a": {"b": "nested"}}
    got = json.loads(engine._put(req, "a.b", "probe")["body"])
    assert got["a.b"] == "probe" and got["a"] == {"b": "nested"}


GQL_QUERY = 'query { user(email: "a@x.test", limit: 5) { id name: displayName } } # note(skip: "no")'
GQL = {"query": GQL_QUERY, "variables": {"term": "word", "n": 3}, "operationName": None}


def gql_request(doc=None):
    return {"method": "POST", "url": "https://x.test/graphql", "headers": JSON, "body": json.dumps(doc or GQL)}


def test_graphql_arguments_are_the_string_and_number_literals_and_the_variables():
    args = {a["name"]: a for a in graphql_args.arguments(GQL)}
    assert set(args) == {"email", "limit", "$term", "$n"}                  # not the alias, not text in a comment
    assert args["limit"]["numeric"] and args["$n"]["numeric"] and not args["email"]["numeric"]
    twice = graphql_args.arguments({"query": '{ a(id: 1) b(id: 2) c(name: "x \\" y") d(code: """block""") }'})
    assert [a["name"] for a in twice] == ["id", "id#2", "name", "code"]
    assert twice[2]["value"] == 'x " y' and twice[3]["value"] == "block"
    for body in ({"query": "fragment F on T { id }"}, {"query": 5}, {"variables": {}}, "[1]", "not json", None):
        assert graphql_args.parse(body) is None and graphql_args.arguments(body) == []


def test_a_graphql_argument_is_set_inside_the_query_or_in_variables_and_the_rest_stays():
    req = gql_request()
    assert engine._where(req, "email") == ("graphql", "a@x.test") and engine._where(req, "$term") == ("graphql", "word")
    assert engine._where(req, "limit") is None and engine._where(req, "$n") is None        # numbers are not swept
    assert engine._where(req, "query") is None and engine._where(req, "variables") is None  # not the envelope
    inline = json.loads(engine._put(req, "email", 'say "probe"')["body"])
    assert inline["query"] == GQL_QUERY.replace('"a@x.test"', json.dumps('say "probe"'))
    assert inline["variables"] == GQL["variables"] and inline["operationName"] is None
    var = json.loads(engine._put(req, "$term", "probe")["body"])
    assert var["variables"] == {"term": "probe", "n": 3} and var["query"] == GQL_QUERY


# ----------------------------------------------------------------------------- baseline_request
@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_the_baseline_body_has_the_format_of_the_parameter_asked_for(method):
    srf = surface(method, "/save", [{"name": "title", "location": "body", "type_hint": "text"},
                                    {"name": "user.email", "location": "json", "type_hint": "text"},
                                    {"name": "qty", "location": "json", "type_hint": "numeric"}])
    form, nested = pilot.baseline_request(srf, "title"), pilot.baseline_request(srf, "user.email")
    assert form["body"] == "title=airtbase" and form["headers"] == FORM
    assert json.loads(nested["body"]) == {"user": {"email": "airtbase"}, "qty": "1"} and nested["headers"] == JSON
    assert pilot.baseline_request(srf, "qty")["headers"] == JSON
    assert pilot.baseline_request(srf, "")["body"] == "title=airtbase"                    # none asked for: as before
    only_json = surface(method, "/save", srf["params"] and json.loads(srf["params"])[1:])
    assert pilot.baseline_request(only_json, "")["headers"] == JSON
    assert pilot.baseline_request({**srf, "method": "GET"}, "user.email")["body"] is None


# ----------------------------------------------------------------------------- what the matrix records
def test_a_nested_json_body_gives_dotted_parameters_to_three_levels_and_a_list_stays_one():
    body = json.dumps({"user": {"email": "a@x.test", "address": {"city": "c", "geo": {"lat": 1}}}, "tags": ["a"], "n": 5,
                       "empty": {}})
    got = {p["name"]: p for p in coverage._body_params(body)}
    assert list(got) == ["user.email", "user.address.city", "user.address.geo", "tags", "n", "empty"]
    assert got["n"]["type_hint"] == "numeric" and got["tags"]["type_hint"] == "text"
    assert all(p["location"] == "json" for p in got.values())
    wide = coverage._body_params(json.dumps({f"k{i}": {"x": i} for i in range(80)}))
    assert len(wide) == 60 and wide[0]["name"] == "k0.x"


def test_a_graphql_body_gives_its_arguments_not_its_envelope():
    got = coverage._body_params(json.dumps(GQL))
    assert {(p["name"], p["location"], p["type_hint"]) for p in got} == {
        ("email", "graphql", "text"), ("limit", "graphql", "numeric"), ("$term", "graphql", "text"),
        ("$n", "graphql", "numeric")}
    assert coverage._body_params(json.dumps({"query": "{ me { id } }"})) == []


def test_a_numeric_graphql_argument_gets_only_the_access_control_cells():
    params = [{"name": "limit", "location": "graphql", "type_hint": "numeric"},
              {"name": "email", "location": "graphql", "type_hint": "text"}]
    cells = coverage.cells_for("POST", "/graphql", params)
    assert {c for p, c in cells if p == "limit"} == set(coverage.rules()["idor_cells"])
    assert {"sqli", "xss_reflected"} <= {c for p, c in cells if p == "email"}


def test_a_probe_with_a_made_up_id_segment_joins_the_surface_it_tests(workspace):
    ws, run_id = quiet_run(workspace)
    with closing(Store(ws.data)) as store:
        run, scope = coverage._run_scope(store, run_id)
        sid = map_surface(store, run_id, "GET", ws.target + "/x/5")
        example = store.conn.execute("SELECT example_url FROM surface WHERE id=?", (sid,)).fetchone()[0]
        out = coverage.note_request(store, scope, run_id, "GET", ws.target + "/x/probe", None, "EV-1",
                                    test_class="sqli", test_param="{id}", status=500)
        assert out["surface_id"] == sid and out["new_cells"] == 0 and out["cell"]["param"] == "{id}"
        assert count(ws, run_id, "SELECT COUNT(*) FROM surface WHERE run_id=?") == 1
        row = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param='{id}' "
                                 "AND vuln_class='sqli'", (run_id, sid)).fetchone()
        assert json.loads(row["evidence_ids"]) == ["EV-1"]
        assert store.conn.execute("SELECT example_url FROM surface WHERE id=?", (sid,)).fetchone()[0] == example
        # another method, another number of segments, another fixed segment: no twin, as before
        for method, path in (("POST", "/x/probe"), ("GET", "/x/probe/more"), ("GET", "/y/probe")):
            miss = coverage.note_request(store, scope, run_id, method, ws.target + path, None, "EV-2",
                                         test_class="sqli", test_param="{id}", status=404)
            assert miss["surface_id"] is None
        # a probe that does not name {id} is not attached either
        assert coverage.note_request(store, scope, run_id, "GET", ws.target + "/x/probe", None, "EV-3",
                                     test_class="sqli", test_param="q", status=404)["surface_id"] is None
        assert count(ws, run_id, "SELECT COUNT(*) FROM surface WHERE run_id=?") == 1


def test_two_surfaces_that_fit_a_made_up_id_segment_attach_nothing(workspace):
    ws, run_id = quiet_run(workspace)
    with closing(Store(ws.data)) as store:
        run, scope = coverage._run_scope(store, run_id)
        map_surface(store, run_id, "GET", ws.target + "/x/5/6")
        map_surface(store, run_id, "GET", ws.target + "/x/5/c")
        assert coverage._id_twin(store, run_id, "GET", ws.target + "/x/probe/c") is None
        out = coverage.note_request(store, scope, run_id, "GET", ws.target + "/x/probe/c", None, "EV-1",
                                    test_class="sqli", test_param="{id}", status=500)
        assert out["surface_id"] is None
        assert coverage._id_twin(store, run_id, "GET", ws.target + "/x/probe/zzz") is not None


# ----------------------------------------------------------------------------- observed_request
def test_the_newest_good_request_of_the_surface_is_the_baseline_and_sweep_requests_are_skipped(workspace):
    ws, run_id = quiet_run(workspace)
    with closing(Store(ws.data)) as store:
        sid = map_surface(store, run_id, "GET", ws.target + "/item?id=1")
        srf = dict(store.conn.execute("SELECT * FROM surface WHERE id=?", (sid,)).fetchone())
        seen(store, run_id, "GET", ws.target + "/item?id=1")
        seen(store, run_id, "GET", ws.target + "/item?id=2&lang=en")                    # the newest good one
        seen(store, run_id, "GET", ws.target + "/item?id=3", status=404)                # answered 404
        seen(store, run_id, "GET", ws.target + "/item?id=4", status=500)
        seen(store, run_id, "GET", ws.target + "/item?id=probe", purpose="sweep sqli/error_based: tpl-1")
        seen(store, run_id, "GET", ws.target + "/item?q=5")                             # no id
        seen(store, run_id, "POST", ws.target + "/item?id=6")                           # another method
        seen(store, run_id, "GET", ws.target + "/other?id=7")                           # another surface
        got = pilot.observed_request(store, run_id, srf, "id")
        assert got and got["url"] == ws.target + "/item?id=2&lang=en" and got["method"] == "GET"
        assert got["body"] is None and pilot.observed_request(store, run_id, srf, "nope") is None
        assert pilot.observed_request(store, run_id, srf, "{id}")["url"] == ws.target + "/item?q=5"   # any request


def test_only_the_newest_forty_matching_requests_are_read(workspace):
    ws, run_id = quiet_run(workspace)
    with closing(Store(ws.data)) as store:
        sid = map_surface(store, run_id, "GET", ws.target + "/item?id=1")
        srf = dict(store.conn.execute("SELECT * FROM surface WHERE id=?", (sid,)).fetchone())
        seen(store, run_id, "GET", ws.target + "/item?id=1")
        for n in range(40):
            seen(store, run_id, "GET", ws.target + f"/item?q={n}")
        assert pilot.observed_request(store, run_id, srf, "id") is None
        seen(store, run_id, "GET", ws.target + "/item?id=2")
        assert pilot.observed_request(store, run_id, srf, "id")["url"] == ws.target + "/item?id=2"


def test_the_observed_request_keeps_its_headers_and_body_and_finds_nested_and_graphql_fields(workspace):
    ws, run_id = quiet_run(workspace)
    nested = json.dumps({"user": {"email": "a@x.test"}, "n": 1})
    with closing(Store(ws.data)) as store:
        sid = map_surface(store, run_id, "POST", ws.target + "/api/u", nested)
        gid = map_surface(store, run_id, "POST", ws.target + "/graphql", json.dumps(GQL))
        seen(store, run_id, "POST", ws.target + "/api/u", headers=JSON, body=nested)
        seen(store, run_id, "POST", ws.target + "/graphql", headers=JSON, body=json.dumps(GQL))
        row = lambda i: dict(store.conn.execute("SELECT * FROM surface WHERE id=?", (i,)).fetchone())   # noqa: E731
        got = pilot.observed_request(store, run_id, row(sid), "user.email")
        assert got and got["body"] == nested and got["headers"] == JSON
        assert pilot.observed_request(store, run_id, row(gid), "$term")["body"] == json.dumps(GQL)
        assert pilot.observed_request(store, run_id, row(gid), "email") is not None
        assert pilot.observed_request(store, run_id, row(gid), "limit") is None            # a number: no place
        assert pilot.observed_request(store, run_id, row(gid), "query") is None


# ----------------------------------------------------------------------------- the sweep itself (stand-in target)
def answer_ok(args):
    return 200, [("Content-Type", "application/json")], '{"ok": true}'


def test_a_graphql_argument_is_swept_from_the_request_that_carries_it(workspace, monkeypatch):
    ws, run_id = quiet_run(workspace)
    other = {"query": 'query($t: String) { find(term: $t, limit: 5) { id } }', "variables": {"t": "word"}}
    with closing(Store(ws.data)) as store:
        map_surface(store, run_id, "POST", ws.target + "/graphql", json.dumps(GQL))
        map_surface(store, run_id, "POST", ws.target + "/graphql", json.dumps(other))
        map_surface(store, run_id, "POST", ws.target + "/graphql-b", json.dumps({"query": '{ z(zip: "12345") }'}))
        seen(store, run_id, "POST", ws.target + "/graphql", headers=JSON, body=json.dumps(GQL))
        seen(store, run_id, "POST", ws.target + "/graphql", headers=JSON, body=json.dumps(other))
    fake = Fake(monkeypatch, answer_ok)
    out = sweep(ws, run_id, "/graphql", "email", "sqli", families=["error_based"], per_family=1)
    assert out["verdict"] == "swept" and fake.calls[0]["body"] == json.dumps(GQL)             # the observed request
    probes = [json.loads(c["body"]) for c in fake.calls[1:] if c.get("test_family")]
    assert probes and all(p["variables"] == GQL["variables"] for p in probes)
    assert all(p["query"].startswith('query { user(email: "') and p["query"].endswith(', limit: 5) { id name: '
                                                                                  'displayName } } # note(skip: "no")')
               for p in probes)
    assert all(not any(k.startswith("_") for k in c) for c in fake.calls)
    fake.calls.clear()
    out = sweep(ws, run_id, "/graphql", "$t", "sqli", families=["error_based"], per_family=1)
    probes = [json.loads(c["body"]) for c in fake.calls if c.get("test_family")]
    assert out["verdict"] == "swept" and probes and all(p["query"] == other["query"] for p in probes)
    assert all(p["variables"]["t"] != "word" for p in probes)
    # a numeric argument is not swept, and an argument nobody sent is not swept either
    err = pytest.raises(OpError, sweep, ws, run_id, "/graphql", "limit", "sqli").value
    assert err.code == "not_found" and "number" in str(err)
    err = pytest.raises(OpError, sweep, ws, run_id, "/graphql-b", "zip", "sqli").value
    assert err.code == "not_found" and "send a request that carries it" in str(err)


def test_a_surface_sweep_skips_every_cell_whose_parameter_has_no_place_in_a_baseline(workspace, monkeypatch):
    ws, run_id = quiet_run(workspace)
    with closing(Store(ws.data)) as store:
        map_surface(store, run_id, "POST", ws.target + "/graphql", json.dumps(GQL))
        gid = map_surface(store, run_id, "POST", ws.target + "/graphql-b", json.dumps({"query": '{ z(zip: "1") }'}))
        seen(store, run_id, "POST", ws.target + "/graphql", headers=JSON, body=json.dumps(GQL))
        rows = store.conn.execute("SELECT param, vuln_class FROM coverage WHERE run_id=? AND surface_id=?",
                                  (run_id, gid)).fetchall()
    fake = Fake(monkeypatch, answer_ok)
    out = ops.call("sweep_surface", {"run_id": run_id, "surface_id": gid, "classes": ["sqli", "xss_reflected"]})
    assert out["cells"] == [] and out["cells_skipped"] == len(rows) and fake.calls == []     # nothing was sent
    out = ops.call("sweep_surface", {"run_id": run_id, "surface_id": surface_id(ws, run_id, "/graphql"),
                                     "classes": ["sqli"]})
    assert {c["param"] for c in out["cells"]} == {"email", "$term"} and out["cells_skipped"] > 0
    assert out["requests_sent"] == len(fake.calls) > 0


# ----------------------------------------------------------------------------- against the demo app
@pytest.mark.live
def test_a_numeric_id_segment_is_swept_in_place_and_counts_for_its_cell(workspace):
    ws, run_id = start_demo(workspace)
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/shell/api/orders/5"})
    path = "/shell/api/orders/{id}"
    out = sweep(ws, run_id, path, "{id}", "sqli", families=["error_based"], per_family=2)
    assert out["verdict"] == "swept" and out["requests_sent"] > 2 and out["baseline"]["status"] == 200
    store = Store(ws.data)
    try:
        urls = [p["url"] for _, p in store.events(run_id, "probe.sent") if str(p.get("purpose", "")).startswith("sweep")]
        tried = {r[0] for r in store.conn.execute("SELECT family FROM coverage_attempts WHERE run_id=? AND param='{id}' "
                                                  "AND vuln_class='sqli'", (run_id,))}
    finally:
        store.close()
    assert urls[0].endswith("/shell/api/orders/5") and len(set(urls)) > 2
    assert all(u.startswith(ws.target + "/shell/api/orders/") and len(urlsplit(u).path.split("/")) == 5
               and not urlsplit(u).query for u in urls)
    assert tried == {"error_based"}
    assert count(ws, run_id, "SELECT COUNT(*) FROM surface WHERE run_id=? AND path_template LIKE '/shell/api/orders/%'") == 1


@pytest.mark.live
def test_a_sweep_starts_from_the_request_the_run_saw_answered(workspace):
    """The demo has no numeric path segment outside /shell/api, so the query form of the same idea: /item?id=."""
    ws, run_id = start_demo(workspace)
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/item?id=7&lang=en"})
    out = sweep(ws, run_id, "/item", "id", "sqli", families=["error_based"], per_family=5)
    assert out["verdict"] == "swept" and out["candidates"] == 1
    store = Store(ws.data)
    try:
        sent = [p["url"] for _, p in store.events(run_id, "probe.sent") if str(p.get("purpose", "")).startswith("sweep")]
    finally:
        store.close()
    assert dict(parse_qsl(urlsplit(sent[0]).query)) == {"id": "7", "lang": "en"}          # the baseline is the real one
    assert all(dict(parse_qsl(urlsplit(u).query)).get("lang") == "en" for u in sent)
