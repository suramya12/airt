"""import_graphql: map a GraphQL API operation by operation, so the coverage matrix holds one surface for every query
and mutation instead of one for the endpoint. It adds surfaces and cells and tests nothing; the schema comes from a
file in the run's workspace folder (introspection JSON) or from one introspection query sent through `probe.perform`.

How an operation is stored. The surface table holds one row for each (method, path template), so an operation cannot
use the endpoint's own template. Its row is `POST <endpoint template>#<kind>:<field>` (the part after `#` never
occurs in a real request path), `source` is `graphql`, `example_url` is the endpoint, and `page_evidence_id` names
an evidence record that holds the operation's minimal valid request (see `request_for`). `pilot.baseline_request`
reads that record, so sweeps start from a valid document, and `coverage.note_request` files a request that carries
the operation on its surface by the operation's root field (see `surface_of`). Arguments are inline literals, so
`graphql_args` reaches each of them by name.
"""
from __future__ import annotations

import json
import re
from contextlib import closing
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import yaml

from . import coverage, evidence, graphql_args, observe, probe, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .scope import load_manifest
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "graphql.yaml"
MAX_BYTES = 20 * 1024 * 1024
SOURCE = "graphql"
KINDS = ("query", "mutation", "subscription")
RUN_LEVEL = {"budget_exhausted", "out_of_window", "run_not_active", "active_not_authorized",
             "model_requests_disabled", "target_unavailable"}
NAME = re.compile(r"[_A-Za-z]\w*\Z")
_NOISE = re.compile(r'#[^\n]*|"""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"')
MUTATION_FAMILIES = ("authz_matrix", "mutation_authz_audit")
EXPOSURE_FAMILY = "field_level_exposure"


@lru_cache(maxsize=1)
def catalog() -> dict:
    try:
        doc = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise OpError(f"graphql.yaml: cannot read the catalog: {e}", "bad_catalog")
    if not isinstance(doc, dict) or not isinstance(doc.get("introspection_query"), str):
        raise OpError("graphql.yaml: no introspection_query", "bad_catalog")
    return doc


# ------------------------------------------------------------------ naming an operation in a request
def root_field(query: str) -> tuple[str, str] | None:
    """(kind, root field) of the first field a GraphQL document selects, or None (a fragment first, a field of the
    introspection system, nothing selected). An alias is skipped: the field is the name after it."""
    text = _NOISE.sub(" ", str(query or ""))
    m = re.match(r"\s*(query|mutation|subscription)?", text)
    if m is None or re.match(r"\s*fragment\b", text):
        return None
    kind, pos = (m.group(1) or "query"), m.end()
    n =re.compile(r"\s*[_A-Za-z]\w*").match(text, pos) if m.group(1) else None
    pos = n.end() if n else pos
    p = re.compile(r"\s*\(").match(text, pos)
    if p:
        depth, pos = 0, p.end() - 1
        for i in range(pos, len(text)):
            depth += (text[i] == "(") - (text[i] == ")")
            if depth == 0:
                pos = i + 1
                break
    brace = text.find("{", pos)
    if brace < 0:
        return None
    names = re.compile(r"\s*([_A-Za-z]\w*)(\s*:\s*([_A-Za-z]\w*))?").match(text, brace + 1)
    if not names:
        return None
    field = names.group(3) or names.group(1)
    return None if field.startswith("__") else (kind, field)


def operation_template(base: str, kind: str, field: str) -> str:
    return f"{base}#{kind}:{field}"


def base_of(template: str) -> str:
    return str(template).split("#", 1)[0]


def is_operation(surface) -> bool:
    return str(surface["source"] or "") == SOURCE and "#" in str(surface["path_template"] or "")


def surface_of(store: Store, run_id: str, method: str, url: str, body) -> str | None:
    """The id of the operation surface a request belongs to: the request is a GraphQL document, a surface for its
    root field exists at that path, and the method matches. None otherwise (the request joins the endpoint's own
    surface as before)."""
    if str(method).upper() != "POST" or body in (None, ""):
        return None
    doc = graphql_args.parse(body)
    named = root_field(doc["query"]) if doc else None
    if not named:
        return None
    template = operation_template(coverage.path_template(urlsplit(str(url)).path or "/"), *named)
    row = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND method='POST' AND path_template=?",
                             (run_id, template)).fetchone()
    return row["id"] if row else None


def has_operations(store: Store, run_id: str, base: str) -> bool:
    return bool(store.conn.execute("SELECT 1 FROM surface WHERE run_id=? AND source=? AND path_template LIKE ? "
                                   "LIMIT 1", (run_id, SOURCE, base.replace("%", "") + "#%")).fetchone())


def probe_key(store: Store, run_id: str, event: dict) -> tuple[str, str] | None:
    """(method, template) of the operation surface a stored `probe.sent` event went to, else None. Reads the stored
    request only when the run holds operation surfaces at that path."""
    try:
        method, path = str(event.get("method") or "").upper(), urlsplit(str(event.get("url") or "")).path or "/"
    except ValueError:
        return None
    base = coverage.path_template(path)
    if method != "POST" or not event.get("evidence") or not has_operations(store, run_id, base):
        return None
    from . import pilot
    try:
        sent = pilot._stored_request(store, str(event["evidence"]))
    except (OpError, OSError):
        return None
    doc = graphql_args.parse((sent or {}).get("body"))
    named = root_field(doc["query"]) if doc else None
    if not named:
        return None
    template = operation_template(base, *named)
    row = store.conn.execute("SELECT 1 FROM surface WHERE run_id=? AND method='POST' AND path_template=?",
                             (run_id, template)).fetchone()
    return ("POST", template) if row else None


# ------------------------------------------------------------------ the stored request template
def request_for(surface) -> dict | None:
    """{method, url, headers, body} of an operation surface's minimal valid request, else None."""
    row = dict(surface) if not isinstance(surface, dict) else surface
    if str(row.get("source") or "") != SOURCE or not row.get("page_evidence_id"):
        return None
    try:
        with closing(Store(data_root())) as store:
            rec = store.conn.execute("SELECT path FROM evidence WHERE id=?", (row["page_evidence_id"],)).fetchone()
            doc = evidence.read_json(store.data_root, rec["path"]) if rec else {}
    except (OSError, ValueError, TypeError, OpError):
        return None
    one = ((doc.get("observation") or {}).get("operations") or {}).get(str(row.get("path_template")))
    if not isinstance(one, dict) or not one.get("body"):
        return None
    return {"method": "POST", "url": str((doc.get("observation") or {}).get("endpoint") or row.get("example_url")),
            "headers": {"Content-Type": "application/json"}, "body": json.dumps(one["body"])}


def destructive(surface) -> bool:
    """A mutation whose name says it removes or moves something: a sweep never sends it (the template itself would
    run the mutation). It goes through request_state_change like any other state change."""
    from . import pilot
    template = str(surface["path_template"] or "")
    return is_operation(surface) and "#mutation:" in template and bool(pilot.UNSAFE_PATH.search(
        template.split("#mutation:", 1)[1]))


# ------------------------------------------------------------------ the schema
class Schema:
    def __init__(self, doc):
        data = doc.get("data") if isinstance(doc, dict) and isinstance(doc.get("data"), dict) else doc
        root = data.get("__schema") if isinstance(data, dict) else None
        if not isinstance(root, dict) or not isinstance(root.get("types"), list):
            raise OpError("not an introspection result (no __schema with types)", "bad_input")
        self.types = {t["name"]: t for t in root["types"] if isinstance(t, dict) and t.get("name")}
        self.roots = {k: (root.get(f"{k}Type") or {}).get("name") for k in KINDS}


def unwrap(ref) -> tuple[str, str, bool]:
    """(kind, name, is_list) of a type reference, with NON_NULL and LIST wrappers removed."""
    is_list = False
    for _ in range(8):
        if not isinstance(ref, dict):
            break
        if ref.get("kind") == "LIST":
            is_list = True
        if ref.get("kind") in ("NON_NULL", "LIST") and ref.get("ofType"):
            ref = ref["ofType"]
            continue
        return str(ref.get("kind") or ""), str(ref.get("name") or ""), is_list
    return "", "", is_list


def _required(arg: dict) -> bool:
    return isinstance(arg.get("type"), dict) and arg["type"].get("kind") == "NON_NULL" and arg.get("defaultValue") is None


class Builder:
    """The minimal valid document of one root field and the parameters its arguments make."""

    def __init__(self, schema: Schema):
        self.s, self.c = schema, catalog()
        self.lim = self.c["limits"]
        self.leaves: list[dict] = []

    def _scalar(self, name: str) -> tuple[str, str, bool]:
        """(literal text, hint, reachable by name)."""
        b = self.c["benign"]
        value = b.get(name, b["other"])
        if name == "Boolean":
            return ("true" if value else "false"), "boolean", False
        if name in self.c.get("numeric", []):
            return str(value), "numeric", True
        return json.dumps(str(value)), "id" if name == "ID" else "text", True

    def literal(self, ref, name: str, depth: int, in_list: bool = False) -> str:
        kind, tname, is_list = unwrap(ref)
        if is_list and not in_list:
            self.leaves.append({"name": name, "hint": "list", "literal": False})
            return "[" + self.literal(_strip_list(ref), name, depth, True) + "]"
        t = self.s.types.get(tname) or {}
        if kind == "ENUM":
            values = [v.get("name") for v in t.get("enumValues") or [] if isinstance(v, dict) and v.get("name")]
            if not in_list:
                self.leaves.append({"name": name, "hint": "enum", "literal": False})
            return str(values[0]) if values else "null"
        if kind == "INPUT_OBJECT" and depth <= 4:
            parts = []
            for f in (t.get("inputFields") or [])[: self.lim["max_input_fields"]]:
                if isinstance(f, dict) and NAME.match(str(f.get("name") or "")) and (
                        depth <= 2 or _required(f)):
                    parts.append(f"{f['name']}: {self.literal(f.get('type'), f['name'], depth + 1, in_list)}")
            return "{" + ", ".join(parts) + "}"
        if kind == "INPUT_OBJECT":
            return "{}"
        text, hint, reachable = self._scalar(tname)
        if not in_list:
            self.leaves.append({"name": name, "hint": hint, "literal": reachable})
        return text

    def selection(self, tname: str, level: int) -> str:
        t = self.s.types.get(tname) or {}
        kind = t.get("kind")
        if kind in ("SCALAR", "ENUM", None, ""):
            return ""
        if kind == "UNION":
            return "{ __typename }"
        scalars, objects = [], []
        for f in t.get("fields") or []:
            if not isinstance(f, dict) or not NAME.match(str(f.get("name") or "")) or str(f["name"]).startswith("__"):
                continue
            if any(_required(a) for a in f.get("args") or [] if isinstance(a, dict)) or secret_name(f["name"]):
                continue
            k, n, _ = unwrap(f.get("type"))
            if k in ("SCALAR", "ENUM"):
                scalars.append(f["name"])
            elif k in ("OBJECT", "INTERFACE") and level < 2:
                objects.append((f["name"], n))
        parts = scalars[: self.lim["max_scalars"]]
        for fname, tn in objects[: self.lim["max_objects"]]:
            sub = self.selection(tn, level + 1)
            if sub:
                parts.append(f"{fname} {sub}")
        return "{ " + " ".join(parts or ["__typename"]) + " }"

    def operation(self, kind: str, field: dict) -> dict | None:
        fname = str(field.get("name") or "")
        if not NAME.match(fname) or fname.startswith("__"):
            return None
        self.leaves = []
        args = []
        for a in [a for a in field.get("args") or [] if isinstance(a, dict) and NAME.match(str(a.get("name") or ""))
                  ][: self.lim["max_arguments"]]:
            args.append(f"{a['name']}: {self.literal(a.get('type'), a['name'], 1)}")
        _, rtype, _ = unwrap(field.get("type"))
        text = f"{kind} {{ {fname}" + (f"({', '.join(args)})" if args else "") + \
               (" " + self.selection(rtype, 1) if self.selection(rtype, 1) else "") + " }"
        body = {"query": text}
        return {"kind": kind, "field": fname, "body": body, "params": self.params(body), "returns": rtype,
                "secret": exposes_secret(self.s, rtype)}

    def params(self, body: dict) -> list[dict]:
        """One parameter per argument leaf, named as graphql_args names the literal (`name#2` for a repeat)."""
        named = [a["name"] for a in graphql_args.arguments(body) if a["kind"] == "inline"]
        out: list[dict] = []
        seen: dict[str, int] = {}
        i = 0
        for leaf in self.leaves[: self.lim["max_params"]]:
            if leaf["literal"]:
                name = named[i] if i < len(named) and re.sub(r"#\d+$", "", named[i]) == leaf["name"] else leaf["name"]
                i += 1
            else:
                seen[leaf["name"]] = seen.get(leaf["name"], 0) + 1
                name = leaf["name"] if seen[leaf["name"]] == 1 else f"{leaf['name']}#{seen[leaf['name']]}"
            if not any(p["name"] == name for p in out):
                out.append({"name": name, "location": "graphql", "type_hint": leaf["hint"]})
        return out


def _strip_list(ref):
    """The reference with its outermost LIST (and the NON_NULL around it) removed."""
    while isinstance(ref, dict) and ref.get("kind") == "NON_NULL":
        ref = ref.get("ofType")
    return ref.get("ofType") if isinstance(ref, dict) and ref.get("kind") == "LIST" else ref


def secret_name(name) -> bool:
    return bool(observe._SECRET_NAME.search(str(name or "")))


def exposes_secret(schema: Schema, tname: str, level: int = 1) -> bool:
    """True when the type, or an object field of it down to the second level, has a field named like a secret."""
    for f in (schema.types.get(tname) or {}).get("fields") or []:
        if not isinstance(f, dict):
            continue
        if secret_name(f.get("name")):
            return True
        k, n, _ = unwrap(f.get("type"))
        if level < 2 and k in ("OBJECT", "INTERFACE") and exposes_secret(schema, n, level + 1):
            return True
    return False


def operations_of(schema: Schema) -> dict[str, list[dict]]:
    """The root fields of each root type: {kind: [introspection field objects]}."""
    return {k: [f for f in (schema.types.get(n) or {}).get("fields") or [] if isinstance(f, dict)]
            for k, n in schema.roots.items() if n}


# ------------------------------------------------------------------ the op
def _read_file(store: Store, run_id: str, path: str) -> dict:
    root = (store.data_root / "workspace" / run_id).resolve()
    target = (root / str(path)).resolve()
    if root not in target.parents or not target.is_file():
        raise OpError("path must name a file inside this run's workspace folder", "bad_input")
    if target.stat().st_size > MAX_BYTES:
        raise OpError("the schema file is larger than 20 MB", "bad_input")
    try:
        return json.loads(target.read_text(encoding="utf-8", errors="replace"))
    except ValueError:
        raise OpError("the schema file is not introspection JSON (a parsed schema language file is not supported: "
                      "save the introspection result of the endpoint instead)", "bad_input")


def endpoints(store: Store, run_id: str) -> list:
    """Mapped POST surfaces whose JSON body has a `query` field (the endpoint itself, not an operation of it)."""
    out = []
    for r in store.conn.execute("SELECT * FROM surface WHERE run_id=? AND method='POST' ORDER BY first_seen, id",
                                (run_id,)):
        if "#" in r["path_template"]:
            continue
        if any(p.get("name") == "query" and p.get("location") in ("json", "graphql")
               for p in json.loads(r["params"] or "[]")):
            out.append(r)
    return out


def endpoint_url(scope, row) -> str:
    example = str(row["example_url"] or "")
    if example.startswith(("http://", "https://")):
        return example.split("?", 1)[0]
    return scope.primary_origin.rstrip("/") + str(row["path_template"])


def send_json(store: Store, run_id: str, url: str, document, purpose: str, session=None):
    return probe.perform(store, run_id, "POST", url, {"Content-Type": "application/json"}, json.dumps(document), None,
                         purpose, session=session, prime_url=False)


def _names(items: list[dict]) -> dict:
    cap = catalog()["limits"]["names_listed"]
    return {"count": len(items), "names": [str(i.get("name")) for i in items[:cap]]}


@op(("run_id",), ("url", "path", "session"),
    "Map a GraphQL API operation by operation: one coverage surface for every root field of the query and mutation "
    "types (visible in coverage_status as `<endpoint>#query:<field>` or `#mutation:<field>`), each with a minimal "
    "valid request, its arguments as parameters (input-object fields down to the second level; a type hint from the "
    "schema) and the cells the usual rules give a parameter of that name. A mutation also gets its authz_matrix and "
    "mutation_authz_audit families as open work, and an operation whose return type holds a field named like a "
    "secret gets field_level_exposure. The schema comes from `path` (introspection JSON saved in this run's "
    "workspace folder) or from one introspection query sent to `url` (default: the one mapped surface whose JSON "
    "body has a `query` field; several: bad_input names them; `session` sends it signed in). If the server refuses "
    "introspection the result says introspection off and nothing else is sent: save a schema file and pass `path`. "
    "Subscriptions are listed, not added. A second call adds only what is new. Sweeps, sweep_param, "
    "access_replay and baseline requests work on an operation surface as on any other.", exposure="active")
def import_graphql(run_id, url=None, path=None, session=None):
    if url not in (None, "") and path not in (None, ""):
        raise OpError("give url or path, not both", "bad_input")
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        introspection, target = "file", ""
        if path not in (None, ""):
            doc = _read_file(store, run_id, str(path))
            target = str(url or "").strip()
        else:
            if url in (None, ""):
                found = endpoints(store, run_id)
                if not found:
                    raise OpError("no mapped surface has a JSON body with a `query` field: pass url (the GraphQL "
                                  "endpoint) or path (a saved introspection result)", "bad_input")
                if len(found) > 1:
                    raise OpError("several surfaces take a GraphQL body; pass url for one of: " + ", ".join(
                        f"{r['id']} {r['path_template']}" for r in found[:10]), "bad_input")
                target = endpoint_url(scope, found[0])
            else:
                target = str(url).strip()
            ok, why = scope.check_url(target)
            if not ok:
                raise OpError(f"out of scope: {why}", "out_of_scope")
            out, detail = send_json(store, run_id, target, {"query": catalog()["introspection_query"]},
                                    "import_graphql: introspection", session)
            doc = _schema_doc(detail.get("text") or "")
            if doc is None:
                return redact.scrub({
                    "run_id": run_id, "endpoint": redact.scrub(target), "introspection": "off", "operations": {},
                    "surfaces_added": 0, "cells_added": 0, "skipped": {}, "evidence_id": out.get("evidence_id"),
                    "next": "The server did not return a schema (HTTP " + str(out.get("status")) + "). Nothing else "
                            "was sent. Get the schema another way (a schema file the client gives you, or an "
                            "introspection result saved with send_request save_body in this run's workspace folder) "
                            "and call import_graphql again with path set."})
            introspection = "on"
        if not target:
            found = endpoints(store, run_id)
            target = endpoint_url(scope, found[0]) if len(found) == 1 else scope.primary_origin.rstrip("/") + "/graphql"
        ok, why = scope.check_url(target)
        if not ok:
            raise OpError(f"out of scope: {why}", "out_of_scope")
        return redact.scrub(_register(store, run, scope, run_id, target, Schema(doc), introspection))
    finally:
        store.close()


def _schema_doc(text: str) -> dict | None:
    try:
        doc = json.loads(text)
        Schema(doc)
    except (ValueError, OpError, TypeError):
        return None
    return doc


def _register(store: Store, run, scope, run_id: str, target: str, schema: Schema, introspection: str) -> dict:
    lim = catalog()["limits"]
    base = coverage.path_template(urlsplit(target).path or "/")
    roots = operations_of(schema)
    builder = Builder(schema)
    built: list[dict] = []
    skipped = {"invalid": 0, "over_limit": 0, "already_mapped": 0}
    for kind in ("query", "mutation"):
        for field in roots.get(kind, []):
            if len(built) >= lim["max_operations"]:
                skipped["over_limit"] += 1
                continue
            one = builder.operation(kind, field)
            if one is None:
                skipped["invalid"] += 1
                continue
            one["template"] = operation_template(base, kind, one["field"])
            built.append(one)
    new = [o for o in built if not store.conn.execute(
        "SELECT 1 FROM surface WHERE run_id=? AND method='POST' AND path_template=?", (run_id, o["template"])).fetchone()]
    skipped["already_mapped"] = len(built) - len(new)
    rec_id, cells, surface_ids = None, 0, {}
    if new:
        rec = evidence.store_json(store.data_root, {"endpoint": target, "operations": {
            o["template"]: {"kind": o["kind"], "field": o["field"], "body": o["body"]} for o in new}},
            adapter="import_graphql", run_id=run_id, row_id="", environment=scope.environment, build=run["build"],
            account_alias="anonymous")
        rec_id = rec["id"]
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                          "row_id", "ts_utc")}, replace=True)
            ts = now_iso()
            for o in new:
                sid = "S-" + __import__("secrets").token_hex(4)
                surface_ids[o["template"]] = sid
                store.conn.execute(
                    "INSERT INTO surface(run_id,id,method,path_template,params,source,page_evidence_id,first_seen,"
                    "example_url,provenance) VALUES (?,?,'POST',?,?,?,?,?,?,'[\"source\"]')",
                    (run_id, sid, o["template"], json.dumps(o["params"]), SOURCE, rec_id, ts,
                     coverage.normalize_url(target)))
                cells += coverage.ensure_cells(store, run_id, sid, "POST", o["template"], o["params"])
                cells += store.conn.execute(
                    "INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                    "updated_at) VALUES (?,?,'*','graphql','open','[]',?)", (run_id, sid, ts)).rowcount
                if _work_note(o):
                    store.conn.execute("UPDATE coverage SET note=? WHERE run_id=? AND surface_id=? AND param='*' AND "
                                       "vuln_class='graphql' AND status='open' AND note IS NULL",
                                       (_work_note(o), run_id, sid))
            mark_graphql_seen(store, run_id, target, "schema imported")
            coverage.apply_applicability(store, run_id)
            store.emit(run_id, "coverage.graphql_imported", {
                "endpoint": redact.scrub(target), "introspection": introspection, "surfaces": len(new),
                "cells": cells, "evidence": rec_id})
    subs = [f for f in (schema.types.get(schema.roots.get("subscription") or "") or {}).get("fields") or []
            if isinstance(f, dict)]
    from . import hints
    found = hints.observe_surfaces(store, run_id, [("POST", o["template"], [p["name"] for p in o["params"]])
                                                   for o in new], docs=True) if new else []
    ops = {"queries": _names([{"name": o["field"]} for o in built if o["kind"] == "query"]),
           "mutations": _names([{"name": o["field"]} for o in built if o["kind"] == "mutation"]),
           "subscriptions": _names(subs)}
    return hints.attach({
        "run_id": run_id, "endpoint": target, "introspection": introspection, "operations": ops,
        "surfaces_added": len(new), "cells_added": cells, "skipped": skipped, "evidence_id": rec_id,
        "next": ("Each operation is a surface in coverage_status. Work them with sweep_surface (the injection "
                 "classes on each argument), access_replay (after one signed-in request per operation), "
                 "and the graphql families on each operation's `graphql` cell. Subscriptions were listed, not added. "
                 "Run graphql_limits for the endpoint's own limits."
                 if new else "Nothing new: every operation of this schema is already a surface.")}, found)


def mark_graphql_seen(store: Store, run_id: str, url: str, how: str) -> None:
    """Record that the run has shown a GraphQL endpoint, so its graphql cells are not closed as not applicable."""
    if "graphql" not in coverage.tech_seen(store, run_id):
        store.emit(run_id, "coverage.tech_seen", {"tech": "graphql", "how": how, "url": coverage.blank_query(url),
                                                  "method": "POST"})


def _work_note(o: dict) -> str | None:
    families = (list(MUTATION_FAMILIES) if o["kind"] == "mutation" else []) + (
        [EXPOSURE_FAMILY] if o["secret"] else [])
    return ("open families: " + ", ".join(families)) if families else None


# ------------------------------------------------------------------ graphql_limits
FAMILY_FOR = {"alias": "alias_batch_limits", "batch": "alias_batch_limits", "duplicate": "alias_batch_limits",
              "depth": "depth_limit", "suggestion": "field_suggestions", "ide": "ide_exposed",
              "transport_get": "transport", "transport_form": "transport"}
STOP_CODES = RUN_LEVEL | {"network_error", "preceded_outage"}


def misspelled(name: str) -> str | None:
    """`name` with one inner letter dropped (the middle one), or None when the name is too short to keep its ends."""
    if not re.fullmatch(r"[_A-Za-z]\w{2,}", name or ""):
        return None
    cut = len(name) // 2
    return name[:cut] + name[cut + 1:]


def suggestion_word(store: Store, run_id: str, url: str, cat: dict) -> str:
    """The word the field_suggestions probe sends: a real root query field of this endpoint, misspelled by dropping one
    inner letter (the first by name that gives a word no operation uses), else the catalog's fallback word."""
    base = coverage.path_template(urlsplit(url).path or "/")
    queries: set[str] = set()
    taken: set[str] = set()
    for r in store.conn.execute("SELECT path_template FROM surface WHERE run_id=? AND source=? AND path_template LIKE ?",
                                (run_id, SOURCE, "%#%")):
        head, _, rest = str(r["path_template"]).partition("#")
        m = re.fullmatch(r"(query|mutation):([_A-Za-z]\w*)", rest)
        if head == base and m:
            taken.add(m.group(2))
            if m.group(1) == "query":
                queries.add(m.group(2))
    for name in sorted(queries):
        word = misspelled(name)
        if word and word not in taken:
            return word
    return str(cat["probes"]["suggestion_field"])


def _plan(url: str, cat: dict, word: str | None = None) -> list[dict]:
    """The fixed probes, in order. Each selects `__typename` or walks the `ofType` chain of one introspection type;
    the suggestion probe sends `word` (the catalog's fallback word when none is given)."""
    p = cat["probes"]
    n_alias, n_batch, n_dup, depth = (int(p[k]) for k in ("alias_count", "batch_count", "duplicate_count", "depth"))
    plain = str(p["query_text"])
    json_head = {"Content-Type": "application/json"}

    def post(kind: str, document, count: int) -> dict:
        return {"kind": kind, "method": "POST", "url": url, "headers": json_head, "body": json.dumps(document),
                "count": count}
    chain = ("{ __type(name: " + json.dumps(str(p["depth_type"])) + ") { " + "ofType { " * depth + "name" + " }" * depth
             + " } }")
    plan = [
        post("alias", {"query": "{ " + " ".join(f"a{i}: __typename" for i in range(1, n_alias + 1)) + " }"}, n_alias),
        post("batch", [{"query": plain}] * n_batch, n_batch),
        post("duplicate", {"query": "{ " + " ".join(["__typename"] * n_dup) + " }"}, n_dup),
        post("depth", {"query": chain}, depth),
        post("suggestion", {"query": "{ " + str(word or p["suggestion_field"]) + " }"}, 1),
        {"kind": "transport_get", "method": "GET", "url": f"{url}?{urlencode({'query': plain})}", "headers": {},
         "body": None, "count": 1},
        {"kind": "transport_form", "method": "POST", "url": url,
         "headers": {"Content-Type": "application/x-www-form-urlencoded"}, "body": urlencode({"query": plain}),
         "count": 1},
    ]
    parts = urlsplit(url)
    folder = parts.path.rsplit("/", 1)[0]
    plan.append({"kind": "ide", "method": "GET", "url": url, "headers": {"Accept": "text/html"}, "body": None,
                 "count": 1, "path": parts.path})
    for name in cat["ide"]["paths"]:
        path = f"{folder}/{str(name).strip('/')}"
        plan.append({"kind": "ide", "method": "GET", "url": parts._replace(path=path, query="").geturl(),
                     "headers": {"Accept": "text/html"}, "body": None, "count": 1, "path": path})
    return plan


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _answered(kind: str, doc, count: int) -> bool:
    """True when the server ran the document: a data answer with no errors, as many answers as were asked for."""
    def data_of(item):
        return item.get("data") if isinstance(item, dict) and not item.get("errors") else None
    if kind == "batch":
        return isinstance(doc, list) and len(doc) == count and all(data_of(i) for i in doc)
    data = data_of(doc)
    if not data:
        return False
    if kind == "alias":
        return len(data) >= count
    if kind == "depth":
        return isinstance(data.get("__type"), dict)
    return True


def _message(doc) -> str:
    items = doc if isinstance(doc, list) else [doc]
    for item in items:
        for e in (item.get("errors") or []) if isinstance(item, dict) else []:
            if isinstance(e, dict) and e.get("message"):
                return redact.scrub(" ".join(str(e["message"]).split()))[:140]
    return ""


def _looks_graphql(text: str) -> bool:
    doc = _json(text)
    return any(isinstance(i, dict) and ("data" in i or "errors" in i) for i in (doc if isinstance(doc, list) else [doc]))


def _is_html(headers) -> bool:
    return any(str(k).lower() == "content-type" and "html" in str(v).lower() for k, v in headers or [])


def _classify(plan: dict, out: dict, text: str, cat: dict) -> dict:
    """{outcome, message, lead}: accepted (the server ran it, or the marker shows), rejected (it refused) or error."""
    status, kind, n = out.get("status"), plan["kind"], plan["count"]
    doc = _json(text)
    message = _message(doc)
    if not isinstance(status, int) or status >= 500:
        return {"outcome": "error", "message": message or f"HTTP {status}", "lead": ""}
    if kind == "ide":
        hit = status == 200 and (_is_html(out.get("headers")) or text.lstrip()[:1] == "<") and any(
            re.search(m, text) for m in cat["ide"]["markers"])
        return {"outcome": "accepted" if hit else "rejected", "message": "",
                "lead": f"an IDE page answers at {plan['path']}" if hit else ""}
    if kind == "suggestion":
        hit = any(re.search(m, text) for m in cat["suggestion_markers"])
        return {"outcome": "accepted" if hit else "rejected", "message": message,
                "lead": "the server names a real field in its error for a misspelled one" if hit else ""}
    if _answered(kind, doc, n):
        lead = {"alias": f"no limit observed up to {n} aliases in one document",
                "batch": f"no limit observed up to {n} documents in one request",
                "duplicate": f"no limit observed up to {n} repeats of one field",
                "depth": f"no limit observed up to depth {n}",
                "transport_get": "the same document is answered over GET with a query string (a cross-site "
                                 "request needs no preflight)",
                "transport_form": "the same document is answered as a form post (a cross-site request needs no "
                                  "preflight)"}[kind]
        return {"outcome": "accepted", "message": "", "lead": lead}
    return {"outcome": "rejected", "message": message or f"HTTP {status}", "lead": ""}


def _record_attempt(store: Store, run_id: str, sid: str, family: str, evidence_id: str, session) -> None:
    with store.tx():
        store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                           "updated_at) VALUES (?,?,'*','graphql','open','[]',?)", (run_id, sid, now_iso()))
        row = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param='*' "
                                 "AND vuln_class='graphql'", (run_id, sid)).fetchone()
        ids = json.loads(row["evidence_ids"] or "[]")
        if evidence_id not in ids:
            store.conn.execute("UPDATE coverage SET evidence_ids=?, updated_at=? WHERE run_id=? AND surface_id=? AND "
                               "param='*' AND vuln_class='graphql'", (json.dumps(ids + [evidence_id]), now_iso(),
                                                                      run_id, sid))
        store.conn.execute("INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,"
                           "evidence_id,session,source,ts) VALUES (?,?,'*','graphql',?,?,?,'graphql_limits',?)",
                           (run_id, sid, family, evidence_id, session or None, now_iso()))


@op(("run_id",), ("url", "session"),
    "Check a GraphQL endpoint's limits with AIRT's own fixed, harmless probes, one request at a time: a document of "
    "N aliases of __typename, a JSON array of N such documents, __typename repeated N times (family "
    "alias_batch_limits), one introspection type walked N levels down its ofType chain (depth_limit), one "
    "misspelled root field (a mapped query field with one inner letter dropped, else the catalog word) to see "
    "whether the error names a real one (field_suggestions), GET on the endpoint and on "
    "the usual IDE paths in its folder (ide_exposed), and the same document as a GET query string and as a form post "
    "(transport). The numbers and markers are in catalog/graphql.yaml. Each probe records an attempt with its family "
    "on the endpoint's graphql cell and returns an outcome: accepted (the server ran it, or the marker showed: a "
    "lead worded `no limit observed up to N`), rejected (the server refused it: that counts as tested) or error. It "
    "sets no verdict and selects no application data. A probe that gets no answer ends the call. `url` defaults to "
    "the one mapped surface with a JSON `query` body; `session` sends the probes signed in. Judge each lead, then "
    "propose_finding and record_coverage.", exposure="active")
def graphql_limits(run_id, url=None, session=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        if url in (None, ""):
            found = endpoints(store, run_id)
            if len(found) != 1:
                raise OpError("pass url, the GraphQL endpoint" if not found else
                              "several surfaces take a GraphQL body; pass url for one of: " + ", ".join(
                                  f"{r['id']} {r['path_template']}" for r in found[:10]), "bad_input")
            target = endpoint_url(scope, found[0])
        else:
            target = str(url).strip()
        ok, why = scope.check_url(target)
        if not ok:
            raise OpError(f"out of scope: {why}", "out_of_scope")
        target = target.split("?", 1)[0]
        cat = catalog()
        sid = None
        probes: list[dict] = []
        stopped = None
        marked = False
        for plan in _plan(target, cat, suggestion_word(store, run_id, target, cat)):
            try:
                out, detail = probe.perform(store, run_id, plan["method"], plan["url"], plan["headers"] or None,
                                            plan["body"], None, f"graphql_limits: {plan['kind']}",
                                            session=session, prime_url=False)
            except OpError as e:
                if e.code in STOP_CODES:
                    stopped = {"code": e.code, "message": str(e)[:200]}
                    break
                probes.append({"family": FAMILY_FOR[plan["kind"]], "probe": plan["kind"], "outcome": "error",
                               "status": None, "evidence_id": None, "message": e.code})
                continue
            verdict = _classify(plan, out, str(detail.get("text") or ""), cat)
            if not marked and _looks_graphql(str(detail.get("text") or "")):
                mark_graphql_seen(store, run_id, target, "endpoint answered")
                marked = True
            if sid is None:
                sid, _ = coverage.register_surface(
                    store, scope, run_id, "POST", target, [{"name": "query", "location": "json"}], "graphql_limits",
                    example=coverage.normalize_url(target))
            family = FAMILY_FOR[plan["kind"]]
            _record_attempt(store, run_id, str(sid), family, str(out["evidence_id"]), session)
            probes.append({"family": family, "probe": plan["kind"], "outcome": verdict["outcome"],
                           "status": out.get("status"), "evidence_id": out["evidence_id"],
                           **({"path": plan["path"]} if plan["kind"] == "ide" else {}),
                           **({"message": verdict["message"]} if verdict["message"] else {}),
                           **({"lead": verdict["lead"]} if verdict["lead"] else {})})
        if sid:
            coverage.apply_applicability(store, run_id)
        store.emit(run_id, "graphql.limits", {"endpoint": redact.scrub(target), "sent": len(probes),
                                              "accepted": sum(1 for p in probes if p["outcome"] == "accepted"),
                                              "stopped": (stopped or {}).get("code")})
        leads = [p for p in probes if p["outcome"] == "accepted"]
        result = {"run_id": run_id, "endpoint": redact.scrub(target), "sent": len(probes), "probes": probes,
                  "leads": [{"family": p["family"], "evidence_id": p["evidence_id"], "lead": p["lead"]}
                            for p in leads],
                  "families_tried": sorted({p["family"] for p in probes}),
                  "next": "No verdict was set. Judge each lead from its evidence (get_evidence): a limit that was "
                          "never reached is a lead, not yet a finding. For one you can prove, propose_finding with "
                          "the evidence ids, then record_coverage for the endpoint's graphql cell; a rejected probe "
                          "counts as that family tried."}
        if stopped:
            result["stopped"] = stopped
            result["next"] = ("A probe got no answer, so the rest were not sent. Call target_health before anything "
                              "else; do not send the probe again. " + result["next"])
        return result
    finally:
        store.close()
