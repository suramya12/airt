"""import_graphql and graphql_limits (airt/graphql_import.py): one coverage surface for each operation of a GraphQL API,
and the endpoint's own limits probed with fixed harmless documents. Offline: a made-up schema and a local fake
server that parses the documents it receives. Assertions never print a payload."""
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

import pytest

from airt import bridge, graphql_args, graphql_import, ops, probe, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize


def ref(kind, name=None, inner=None):
    return {"kind": kind, "name": name, "ofType": inner}


def named(name, kind="SCALAR"):
    return ref(kind, name)


def non_null(inner):
    return ref("NON_NULL", None, inner)


def listed(inner):
    return ref("LIST", None, inner)


def field(name, type_, args=()):
    return {"name": name, "args": [{"name": n, "type": t, "defaultValue": None} for n, t in args], "type": type_}


def obj(name, *fields, kind="OBJECT"):
    return {"kind": kind, "name": name, "fields": list(fields), "inputFields": None, "enumValues": None}


def inp(name, *fields):
    return {"kind": "INPUT_OBJECT", "name": name, "fields": None, "enumValues": None,
            "inputFields": [{"name": n, "type": t, "defaultValue": None} for n, t in fields]}


ID, STR, INT = named("ID"), named("String"), named("Int")
SCHEMA = {"data": {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": {"name": "Subscription"},
    "types": [
        obj("Query",
            field("member", named("Member", "OBJECT"), [("id", non_null(ID))]),
            field("members", listed(named("Member", "OBJECT")), [("limit", INT), ("filter", named("MemberFilter", "INPUT_OBJECT"))]),
            field("lookup", listed(named("Member", "OBJECT")), [("term", non_null(STR))]),
            field("preview", STR, [("url", non_null(STR))])),
        obj("Mutation",
            field("renameMember", named("Member", "OBJECT"),
                  [("id", non_null(ID)), ("input", non_null(named("RenameInput", "INPUT_OBJECT")))]),
            field("deleteMember", named("Boolean"), [("id", non_null(ID))]),
            field("noop", named("Boolean"))),
        obj("Subscription", field("memberChanged", named("Member", "OBJECT"))),
        obj("Member", field("id", non_null(ID)), field("label", STR), field("apiToken", STR),
            field("details", named("Details", "OBJECT"))),
        obj("Details", field("note", STR), field("rank", INT)),
        inp("MemberFilter", ("label", STR), ("minRank", INT)),
        inp("RenameInput", ("label", STR), ("role", named("Role", "ENUM")), ("place", named("Place", "INPUT_OBJECT"))),
        inp("Place", ("city", STR), ("zip", STR)),
        {"kind": "ENUM", "name": "Role", "fields": None, "inputFields": None,
         "enumValues": [{"name": "plain"}, {"name": "boss"}]},
        {"kind": "SCALAR", "name": "String"}, {"kind": "SCALAR", "name": "ID"}, {"kind": "SCALAR", "name": "Int"},
        {"kind": "SCALAR", "name": "Boolean"},
    ]}}}


class Graph(BaseHTTPRequestHandler):
    """A fake GraphQL endpoint: it answers introspection, runs `__typename` documents, names a field for a misspelled
    one, serves an IDE page, keeps every request and counts how many it handles at once."""
    seen: list = []
    mode = "on"                 # on | off (introspection refused) | strict (more than five aliases refused)
    active = peak = 0

    def log_message(self, *a):
        pass

    def reply(self, doc, status=200, kind="application/json"):
        data = doc.encode() if isinstance(doc, str) else json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def answer(self, text):
        """The answer to one GraphQL document (as text)."""
        if "__schema" in text:
            return SCHEMA if self.mode == "on" else {"errors": [{"message": "introspection is off"}]}
        aliases = re.findall(r"\ba\d+: __typename", text)
        if aliases and self.mode == "strict" and len(aliases) > 5:
            return {"errors": [{"message": "too many aliases"}]}
        if aliases:
            return {"data": {f"a{i}": "Query" for i in range(1, len(aliases) + 1)}}
        word = re.fullmatch(r"\{ (?!__typename)(\w+) \}", text)
        if word:
            return {"errors": [{"message": f'Cannot query field "{word.group(1)}" on type "Query". Did you mean "user"?'}]}
        if "ofType" in text:
            return {"data": {"__type": {"ofType": None}}}
        return {"data": {"__typename": "Query"}}

    def serve(self, method, raw):
        type(self).active += 1
        type(self).peak = max(self.peak, self.active)
        try:
            time.sleep(0.01)
            self.seen.append((method, self.path, raw, self.headers.get("Content-Type"), self.headers.get("Accept")))
            if method == "GET" and "query=" not in self.path:
                if self.path.split("?")[0].endswith("/graphiql"):
                    return self.reply("<html><title>GraphiQL</title></html>", kind="text/html")
                return self.reply({"errors": [{"message": "not found"}]}, 404)
            if method == "GET":
                return self.reply(self.answer(unquote_plus(self.path.split("query=", 1)[1])))
            if "x-www-form-urlencoded" in str(self.headers.get("Content-Type")):
                return self.reply(self.answer(unquote_plus(raw.split("query=", 1)[1])))
            try:
                doc = json.loads(raw)
            except ValueError:
                return self.reply({"errors": [{"message": "bad json"}]}, 400)
            if isinstance(doc, list):
                return self.reply([self.answer(str(item.get("query"))) for item in doc])
            return self.reply(self.answer(str(doc.get("query"))))
        finally:
            type(self).active -= 1

    def do_POST(self):
        self.serve("POST", self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())

    def do_GET(self):
        self.serve("GET", "")


@pytest.fixture
def site():
    Graph.seen, Graph.mode, Graph.active, Graph.peak = [], "on", 0, 0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Graph)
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
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 400}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def save_schema(run_id, name="schema.json"):
    store = Store()
    try:
        folder = store.data_root / "workspace" / run_id
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(json.dumps(SCHEMA), encoding="utf-8")
    finally:
        store.close()
    return name


def surfaces(run_id):
    store = Store()
    try:
        return {r["path_template"]: r for r in store.conn.execute("SELECT * FROM surface WHERE run_id=?", (run_id,))}
    finally:
        store.close()


def cells(run_id, template):
    store = Store()
    try:
        sid = surfaces(run_id)[template]["id"]
        return {(r["param"], r["vuln_class"]): r for r in store.conn.execute(
            "SELECT * FROM coverage WHERE run_id=? AND surface_id=?", (run_id, sid))}
    finally:
        store.close()


def sent_count(run_id):
    store = Store()
    try:
        return len(store.events(run_id, "probe.sent"))
    finally:
        store.close()


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


# ----------------------------------------------------------------------------- the import
def test_a_schema_file_gives_one_surface_per_query_and_mutation_and_sends_nothing(workspace, site):
    ws, run_id = start(workspace, site)
    out = ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id), "url": None})
    assert out["introspection"] == "file" and sent_count(run_id) == 0
    assert out["operations"]["queries"] == {"count": 4, "names": ["member", "members", "lookup", "preview"]}
    assert out["operations"]["mutations"]["count"] == 3 and out["operations"]["subscriptions"]["names"] == ["memberChanged"]
    assert out["surfaces_added"] == 7 and out["cells_added"] > 7
    found = surfaces(run_id)
    assert {"/graphql#query:member", "/graphql#mutation:deleteMember", "/graphql#query:preview"} <= set(found)
    ops_only = [t for t in found if "#" in t]
    assert len(ops_only) == 7 and not any("memberChanged" in t for t in found)
    one = next(r for t, r in found.items() if t.endswith("#query:member"))
    assert one["source"] == "graphql" and one["method"] == "POST" and one["example_url"].startswith(site)


def test_arguments_become_typed_params_and_get_classes_by_name(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    found = surfaces(run_id)
    tpl = lambda suffix: next(t for t in found if t.endswith(suffix))        # noqa: E731
    members = {p["name"]: p for p in json.loads(found[tpl("#query:members")]["params"])}
    assert members["limit"]["type_hint"] == "numeric" and members["limit"]["location"] == "graphql"
    assert {"label", "minRank"} <= set(members)
    rename = {p["name"]: p["type_hint"] for p in json.loads(found[tpl("#mutation:renameMember")]["params"])}
    assert rename["id"] == "id" and rename["role"] == "enum" and {"label", "city", "zip"} <= set(rename)
    assert ("id", "idor") in cells(run_id, tpl("#query:member"))
    assert {"open_redirect", "ssrf"} <= {c for (p, c) in cells(run_id, tpl("#query:preview")) if p == "url"}
    assert ("limit", "sqli") not in cells(run_id, tpl("#query:members"))            # a number carries no text


def test_mutations_and_secret_fields_get_their_families_as_open_work(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    found = surfaces(run_id)
    tpl = lambda suffix: next(t for t in found if t.endswith(suffix))        # noqa: E731
    note = cells(run_id, tpl("#mutation:renameMember"))[("*", "graphql")]["note"]
    assert "authz_matrix" in note and "mutation_authz_audit" in note and "field_level_exposure" in note
    assert "field_level_exposure" in cells(run_id, tpl("#query:member"))[("*", "graphql")]["note"]
    assert "field_level_exposure" in cells(run_id, tpl("#query:lookup"))[("*", "graphql")]["note"]    # via Member
    assert not cells(run_id, tpl("#query:preview"))[("*", "graphql")]["note"]
    template = graphql_import.request_for(found[tpl("#query:member")])
    assert "apiToken" not in template["body"] and graphql_import.root_field(json.loads(template["body"])["query"]) == (
        "query", "member")


def test_a_second_call_adds_nothing(workspace, site):
    ws, run_id = start(workspace, site)
    name = save_schema(run_id)
    ops.call("import_graphql", {"run_id": run_id, "path": name})
    again = ops.call("import_graphql", {"run_id": run_id, "path": name})
    assert again["surfaces_added"] == 0 and again["cells_added"] == 0 and again["skipped"]["already_mapped"] == 7


def test_introspection_off_sends_one_request_and_adds_nothing(workspace, site):
    ws, run_id = start(workspace, site)
    Graph.mode = "off"
    out = ops.call("import_graphql", {"run_id": run_id, "url": site + "/graphql"})
    assert out["introspection"] == "off" and "path" in out["next"] and out["surfaces_added"] == 0
    assert sent_count(run_id) == 1 and len(Graph.seen) == 1
    assert not [t for t in surfaces(run_id) if "#" in t]


def test_the_endpoint_is_found_among_the_mapped_surfaces_and_introspected_once(workspace, site):
    ws, run_id = start(workspace, site)
    assert code(lambda: ops.call("import_graphql", {"run_id": run_id})) == "bad_input"          # nothing mapped
    ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": site + "/graphql",
                             "params": [{"name": "query", "location": "json"}]})
    out = ops.call("import_graphql", {"run_id": run_id})
    assert out["introspection"] == "on" and out["surfaces_added"] == 7 and len(Graph.seen) == 1
    ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": site + "/second",
                             "params": [{"name": "query", "location": "json"}]})
    assert code(lambda: ops.call("import_graphql", {"run_id": run_id})) == "bad_input"          # two candidates


def test_a_path_outside_the_run_folder_is_refused(workspace, site):
    ws, run_id = start(workspace, site)
    assert code(lambda: ops.call("import_graphql", {"run_id": run_id, "path": "../../escape.json"})) == "bad_input"


# ----------------------------------------------------------------------------- the surfaces work with the sweep
def test_sweep_param_on_an_imported_argument_sends_a_valid_document(workspace, site, monkeypatch):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    found = surfaces(run_id)
    surface = next(r for t, r in found.items() if t.endswith("#query:lookup"))
    calls, real = [], bridge.invoke

    def fake(name, args=None):
        if name != "send_request":
            return real(name, args)
        calls.append(dict(args))
        return True, {"status": 200, "headers": [["Content-Type", "application/json"]], "body_excerpt": "{\"data\":{}}",
                      "body_bytes": 11, "elapsed_ms": 4, "matches": [], "evidence_id": f"EV-fake{len(calls)}"}
    monkeypatch.setattr(bridge, "invoke", fake)
    out = ops.call("sweep_param", {"run_id": run_id, "surface_id": surface["id"], "param": "term",
                                   "test_class": "sqli", "families": "error_based", "per_family": 1})
    assert out["requests_sent"] >= 2 and calls
    for sent in calls:
        doc = json.loads(sent["body"])
        assert sent["method"] == "POST" and sent["url"] == site + "/graphql"
        assert graphql_import.root_field(doc["query"]) == ("query", "lookup")
        assert doc["query"].count("{") == doc["query"].count("}") and "term:" in doc["query"]
        assert graphql_args.current(doc, "term") is not None
    assert calls[0]["body"] != calls[1]["body"]                                    # the second one varies the argument
    store = Store()
    try:
        row = store.conn.execute("SELECT COUNT(*) FROM coverage WHERE run_id=? AND surface_id=? AND param='term' "
                                 "AND vuln_class='sqli'", (run_id, surface["id"])).fetchone()
        assert row[0] == 1
    finally:
        store.close()


def test_a_sweep_never_sends_a_mutation_that_removes_something(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    surface = next(r for t, r in surfaces(run_id).items() if t.endswith("#mutation:deleteMember"))
    assert code(lambda: ops.call("sweep_param", {"run_id": run_id, "surface_id": surface["id"], "param": "id",
                                                 "test_class": "sqli"})) == "unsafe_operation"
    assert sent_count(run_id) == 0


def test_a_request_that_carries_an_operation_is_filed_on_its_surface(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    surface = next(r for t, r in surfaces(run_id).items() if t.endswith("#query:member"))
    body = json.dumps({"query": 'query { member(id: "7") { id } }'})
    out = ops.call("send_request", {"run_id": run_id, "method": "POST", "url": site + "/graphql", "body": body,
                                    "headers": {"Content-Type": "application/json"}, "test_class": "idor",
                                    "test_param": "id", "purpose": "operation check"})
    assert out["coverage"]["surface_id"] == surface["id"]
    assert "/graphql" not in surfaces(run_id)                          # the endpoint's own surface was not started


# ----------------------------------------------------------------------------- the limits probes
def families_tried(run_id):
    store = Store()
    try:
        return {(r["surface_id"], r["param"], r["vuln_class"], r["family"]) for r in store.conn.execute(
            "SELECT * FROM coverage_attempts WHERE run_id=?", (run_id,))}
    finally:
        store.close()


def mapped(run_id, site):
    ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": site + "/graphql",
                             "params": [{"name": "query", "location": "json"}]})


def test_each_limits_probe_records_its_family_on_the_endpoint_cell_and_probes_go_one_at_a_time(workspace, site):
    ws, run_id = start(workspace, site)
    mapped(run_id, site)
    out = ops.call("graphql_limits", {"run_id": run_id})
    attempts = families_tried(run_id)
    endpoint = surfaces(run_id)["/graphql"]["id"]
    wanted = {"alias_batch_limits", "depth_limit", "field_suggestions", "ide_exposed", "transport"}
    assert wanted <= {a[3] for a in attempts} and out["families_tried"] == sorted(wanted)
    assert all(a[0] == endpoint and a[1] == "*" and a[2] == "graphql" for a in attempts)
    assert Graph.peak == 1 and out["sent"] == len(Graph.seen) and "stopped" not in out
    by = {(p["probe"], p.get("path")): p for p in out["probes"]}
    assert by[("alias", None)]["outcome"] == "accepted" and "no limit observed up to 10" in by[("alias", None)]["lead"]
    assert "up to 5 documents" in by[("batch", None)]["lead"] and "up to depth 12" in by[("depth", None)]["lead"]
    assert by[("suggestion", None)]["outcome"] == "accepted" and by[("transport_get", None)]["outcome"] == "accepted"
    assert by[("transport_form", None)]["outcome"] == "accepted"
    assert by[("ide", "/graphiql")]["outcome"] == "accepted" and by[("ide", "/graphql")]["outcome"] == "rejected"
    cell = cells(run_id, "/graphql")[("*", "graphql")]
    assert cell["status"] == "open" and len(json.loads(cell["evidence_ids"])) == out["sent"]       # no verdict is set
    assert "propose_finding" in out["next"] and out["leads"]


def test_a_refusal_counts_as_tested_and_is_not_a_lead(workspace, site):
    ws, run_id = start(workspace, site)
    Graph.mode = "strict"
    out = ops.call("graphql_limits", {"run_id": run_id, "url": site + "/graphql"})
    alias = next(p for p in out["probes"] if p["probe"] == "alias")
    assert alias["outcome"] == "rejected" and "lead" not in alias and alias["message"] == "too many aliases"
    assert "alias_batch_limits" in {a[3] for a in families_tried(run_id)}


def test_a_probe_that_gets_no_answer_ends_the_call(workspace, site, monkeypatch):
    ws, run_id = start(workspace, site)
    real, calls = probe.perform, []

    def flaky(*args, **kw):
        calls.append(args[2:4])
        if len(calls) == 3:
            raise OpError("request failed: no answer", "network_error")
        return real(*args, **kw)
    monkeypatch.setattr(probe, "perform", flaky)
    out = ops.call("graphql_limits", {"run_id": run_id, "url": site + "/graphql"})
    assert len(calls) == 3 and out["sent"] == 2 and out["stopped"]["code"] == "network_error"
    assert "target_health" in out["next"] and len(Graph.seen) == 2


def test_no_limits_probe_selects_an_application_field(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    Graph.seen.clear()
    ops.call("graphql_limits", {"run_id": run_id, "url": site + "/graphql"})
    cat = graphql_import.catalog()
    allowed = {"__typename", "__type", "ofType", "name", cat["probes"]["depth_type"], cat["probes"]["suggestion_field"],
               "query"} | {graphql_import.misspelled(n) for n in ("lookup", "member", "members", "preview")}
    used = set()
    for method, path, raw, ctype, accept in Graph.seen:
        text = unquote_plus(path.split("query=", 1)[1]) if method == "GET" and "query=" in path else \
            (unquote_plus(raw.split("query=", 1)[1]) if "x-www-form" in str(ctype) else raw)
        used |= set(re.findall(r"[_A-Za-z]\w*", re.sub(r"\ba\d+\b", "", text)))
    assert used <= allowed, used - allowed
    schema_names = {f["name"] for t in SCHEMA["data"]["__schema"]["types"] for f in t.get("fields") or []}
    assert not used & schema_names
    assert cat["probes"]["suggestion_field"] not in schema_names
    assert any(m == "GET" and "text/html" in str(a) for m, _, _, _, a in Graph.seen)               # the IDE probes ask for HTML


def suggestion_documents():
    """The `{ word }` documents the fake endpoint received, as the words."""
    found = []
    for method, path, raw, ctype, accept in Graph.seen:
        match = re.fullmatch(r"\{ (?!__typename)(\w+) \}", json.loads(raw).get("query", "")) \
            if method == "POST" and "json" in str(ctype) and raw.startswith("{") else None
        if match:
            found.append(match.group(1))
    return found


def test_the_suggestion_probe_misspells_a_mapped_query_field_of_the_endpoint(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("import_graphql", {"run_id": run_id, "path": save_schema(run_id)})
    Graph.seen.clear()
    out = ops.call("graphql_limits", {"run_id": run_id, "url": site + "/graphql"})
    assert suggestion_documents() == ["looup"]                         # the first query by name, middle letter dropped
    assert next(p for p in out["probes"] if p["probe"] == "suggestion")["outcome"] == "accepted"


def test_the_suggestion_probe_falls_back_to_the_catalog_word_when_no_field_is_mapped(workspace, site):
    ws, run_id = start(workspace, site)
    mapped(run_id, site)
    Graph.seen.clear()
    ops.call("graphql_limits", {"run_id": run_id, "url": site + "/graphql"})
    assert suggestion_documents() == [graphql_import.catalog()["probes"]["suggestion_field"]]
    assert graphql_import.misspelled("id") is None and graphql_import.misspelled("member") == "memer"
