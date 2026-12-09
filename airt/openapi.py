"""import_openapi: turn an OpenAPI 2 or 3 description (JSON or YAML) into coverage surfaces.

Every operation becomes a surface (method, path template, parameters) with a minimal valid example body. Only
in-scope operations are kept. The description comes from an in-scope URL (fetched through the same checks as
send_request) or from a file inside the run's own workspace folder (for example one saved with
send_request save_body). With two or more sessions each imported surface also gets its access-matrix cell.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

import yaml

from . import coverage, evidence, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .probe import perform
from .scope import load_manifest, origin_of
from .store import Store

MAX_BYTES = 5 * 1024 * 1024
MAX_OPERATIONS = 300
HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch")
UUID = "00000000-0000-0000-0000-000000000001"


def _load(text) -> dict:
    if isinstance(text, dict):
        doc = text
    else:
        try:
            doc = yaml.safe_load(text)                   # JSON is YAML
        except yaml.YAMLError as e:
            raise OpError(f"the description is neither JSON nor YAML: {str(e)[:120]}", "bad_input")
    if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
        raise OpError("not an OpenAPI description (no openapi or swagger key)", "bad_input")
    version = str(doc.get("openapi") or doc.get("swagger"))
    if not (version.startswith("3.") or version.startswith("2.")):
        raise OpError(f"unsupported OpenAPI version {version}; 2.x and 3.x work", "bad_input")
    if not isinstance(doc.get("paths"), dict):
        raise OpError("the description has no paths object", "bad_input")
    return doc


# A Swagger UI page does not hold the description: it loads a script that either carries it inline
# (swagger-ui-express: "swaggerDoc": {...} in swagger-ui-init.js) or names its URL (swagger-initializer.js: url: ...).
UI_SCRIPTS = ("swagger-ui-init.js", "swagger-initializer.js")
UI_SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']*(?:swagger-ui-init|swagger-initializer)[^"']*\.js)["']""", re.I)
UI_SPEC_URL = re.compile(r"""(?:^|[,{\s])["']?(?:url|configUrl)["']?\s*:\s*["']([^"']+\.(?:json|ya?ml)(?:\?[^"']*)?)["']""", re.I)
UI_HOPS = 4


def _inline_doc(text: str) -> dict | None:
    """The description a swagger-ui-express init script carries inline, else None."""
    m = re.search(r"""["']?swaggerDoc["']?\s*:\s*\{""", text)
    if not m:
        return None
    try:
        doc, _ = json.JSONDecoder().raw_decode(text, m.end() - 1)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def ui_next(text: str, page_url: str) -> tuple[dict | None, list[str]]:
    """(an inline description, the URLs to try next) for a Swagger UI page or init script; ((None, []) for
    anything else). Relative links resolve against the page, the way a browser loads them."""
    inline = _inline_doc(text)
    if inline is not None:
        return inline, []
    base = page_url if page_url.endswith("/") or "." in urlsplit(page_url).path.rsplit("/", 1)[-1] else page_url + "/"
    nxt = [urljoin(base, m.group(1)) for m in UI_SCRIPT_SRC.finditer(text)]
    nxt += [urljoin(base, m.group(1)) for m in UI_SPEC_URL.finditer(text)]
    if not nxt and "swagger" in text.lower():                 # a UI page whose script tag we could not read
        nxt = [urljoin(base, s) for s in UI_SCRIPTS]
    return None, list(dict.fromkeys(nxt))[:4]


def _ref(doc: dict, node, depth: int = 0):
    """Follow local $ref pointers (#/a/b/c). Remote references are ignored (never fetched)."""
    while isinstance(node, dict) and "$ref" in node and depth < 10:
        ref = str(node["$ref"])
        if not ref.startswith("#/"):
            return {}
        cur = doc
        for part in ref[2:].split("/"):
            cur = cur.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(cur, dict) else None
        node, depth = cur, depth + 1
    return node if isinstance(node, dict) else {}


def example(doc: dict, schema, depth: int = 0, seen=()):
    """A minimal valid value for a schema: its example, default or first enum member, else a typed placeholder."""
    schema = _ref(doc, schema)
    if depth > 4 or not schema:
        return None
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    if "allOf" in schema:
        merged: dict = {}
        for part in schema["allOf"]:
            value = example(doc, part, depth + 1, seen)
            if isinstance(value, dict):
                merged.update(value)
        return merged
    for key in ("oneOf", "anyOf"):
        if schema.get(key):
            return example(doc, schema[key][0], depth + 1, seen)
    kind = schema.get("type") or ("object" if "properties" in schema else None)
    if kind == "object":
        required = set(schema.get("required") or [])
        props = schema.get("properties") or {}
        chosen = [k for k in props if k in required] or list(props)[:3]
        return {k: example(doc, props[k], depth + 1, seen) for k in chosen}
    if kind == "array":
        return [example(doc, schema.get("items") or {}, depth + 1, seen)]
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return True
    if schema.get("format") == "uuid":
        return UUID
    return "airt"


def _hint(schema: dict) -> str:
    return "numeric" if schema.get("type") in ("integer", "number") else "text"


def _path_value(schema: dict) -> str:
    return UUID if schema.get("format") == "uuid" else "1"


def _operation(doc: dict, path: str, item: dict, method: str, op_obj: dict) -> dict:
    params, body, body_kind = [], None, None
    shared = [_ref(doc, p) for p in (item.get("parameters") or [])]
    own = [_ref(doc, p) for p in (op_obj.get("parameters") or [])]
    seen_names = {(p.get("in"), p.get("name")) for p in own}
    path_values = {}
    for p in [x for x in shared if (x.get("in"), x.get("name")) not in seen_names] + own:
        where, name = p.get("in"), str(p.get("name") or "")
        schema = _ref(doc, p.get("schema")) or p
        if not name:
            continue
        if where == "query":
            params.append({"name": name, "location": "query", "type_hint": _hint(schema)})
        elif where == "path":
            params.append({"name": name, "location": "path", "type_hint": "numeric"})
            path_values[name] = _path_value(schema)
        elif where == "formData":
            body_kind = body_kind or "form"
            params.append({"name": name, "location": "body", "type_hint": "file" if schema.get("type") == "file"
                           else _hint(schema)})
        elif where == "body":
            body_kind, body = "json", example(doc, p.get("schema") or {})
    request_body = _ref(doc, op_obj.get("requestBody"))
    for ctype, media in (request_body.get("content") or {}).items():
        schema = _ref(doc, (media or {}).get("schema"))
        if "json" in ctype:
            body_kind, body = "json", example(doc, schema)
            break
        if "x-www-form-urlencoded" in ctype or "multipart" in ctype:
            body_kind, body = "form", example(doc, schema)
            break
    if isinstance(body, dict):
        loc = "json" if body_kind == "json" else "body"
        props = (_ref(doc, (request_body.get("content") or {}).get(next(iter(request_body.get("content") or {}), ""), {})
                      .get("schema")).get("properties") or {}) if request_body else {}
        for k in body:
            if not any(x["name"] == k and x["location"] == loc for x in params):
                params.append({"name": k, "location": loc, "type_hint": _hint(_ref(doc, props.get(k)))})
    concrete = path
    for name, value in path_values.items():
        concrete = concrete.replace("{" + name + "}", value)
    return {"method": method.upper(), "path": concrete, "params": params[:100], "example_body": body,
            "body_kind": body_kind, "operation_id": str(op_obj.get("operationId") or "")[:80]}


def _base(doc: dict, scope, fetched_from: str = "") -> tuple[str, str | None]:
    """(origin to use, reason to skip). Relative servers and basePath use the scope's primary origin; an absolute
    server must be one of the scope's origins. A Swagger 2 host without `schemes` takes the scheme the description
    was read over (the specification's default), and a host listed with several schemes takes the in-scope one."""
    if "openapi" in doc:
        servers = doc.get("servers") or [{"url": "/"}]
        server = str((servers[0] or {}).get("url") or "/")
        prefix = server
    else:
        server, prefix = "/", str(doc.get("basePath") or "") or "/"
        if doc.get("host"):
            default = urlsplit(fetched_from or scope.primary_origin).scheme or "https"
            schemes = [str(x) for x in (doc.get("schemes") or [default])]
            options = [f"{x}://{doc['host']}" for x in schemes]
            server = next((o for o in options if origin_of(o) in scope.origins), options[0])
            prefix = server + str(doc.get("basePath") or "")
    if "://" not in prefix and not prefix.startswith("/"):
        prefix = "/" + prefix                                 # a relative server such as "api/v1"
    if "://" in prefix:
        parts = urlsplit(prefix)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin_of(origin) not in scope.origins:
            return "", f"server {origin} is not an in-scope origin"
        return origin.rstrip("/") + (parts.path.rstrip("/")), None
    return scope.primary_origin.rstrip("/") + prefix.rstrip("/"), None


@op(("run_id",), ("url", "path"),
    "Import an OpenAPI 2 or 3 description (JSON or YAML) as coverage surfaces: one per operation, with method, "
    "parameters (query, path, body, form) and a minimal valid example body; out-of-scope servers and operations are "
    "skipped. `url` is fetched like send_request (in scope, model requests approved, counted in the budget); `path` "
    "is a file inside this run's workspace folder (for example saved with send_request save_body). With two or more "
    "sessions each imported surface gets its access_control_matrix cell. Passive: it registers surfaces only.",
    exposure="passive")
def import_openapi(run_id, url=None, path=None):
    if (url in (None, "")) == (path in (None, "")):
        raise OpError("give exactly one of url or path", "bad_input")
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        followed: list[str] = []
        if url not in (None, ""):
            text, source, todo, tried = None, f"url {redact.scrub(str(url))[:200]}", [str(url).strip()], 0
            while todo and tried < UI_HOPS:
                cur = todo.pop(0)
                tried += 1
                out, detail = perform(store, run_id, "GET", cur, None, None, None, "import_openapi")
                if out["status"] >= 400:
                    if tried == 1:
                        raise OpError(f"the description answered HTTP {out['status']}", "bad_input")
                    continue
                try:
                    _load(detail["text"])
                    text = detail["text"]
                except OpError:
                    inline, nxt = ui_next(detail["text"], cur)
                    if inline is not None:
                        text = inline
                    else:
                        # a description on another host is not followed: only in-scope URLs are asked
                        todo += [u for u in nxt if u not in followed and u != cur and scope.check_url(u)[0]]
                if cur != str(url).strip():
                    followed.append(redact.scrub(cur)[:200])
                if text is not None:
                    break
            if text is None:
                raise OpError("no OpenAPI description at that URL. If it is a Swagger UI page, pass the page itself "
                              "(the one titled Swagger UI); AIRT follows the script it loads. A path the application "
                              "answers with its own page (status 200, HTML) is not a description.", "bad_input")
        else:
            root = (store.data_root / "workspace" / run_id).resolve()
            target = (root / str(path)).resolve()
            if root not in target.parents or not target.is_file():
                raise OpError("path must name a file inside this run's workspace folder", "bad_input")
            if target.stat().st_size > MAX_BYTES:
                raise OpError("the description is larger than 5 MB", "bad_input")
            text, source = target.read_text(encoding="utf-8", errors="replace"), f"file {target.name}"
        if not isinstance(text, dict) and len(text) > MAX_BYTES:
            raise OpError("the description is larger than 5 MB", "bad_input")
        doc = _load(text)
        base, skip_all = _base(doc, scope, str(url or "").strip())
        operations, skipped, new_cells = [], {"out_of_scope": 0, "invalid": 0}, 0
        for raw_path, item in doc["paths"].items():
            item = _ref(doc, item)
            for method in HTTP_METHODS:
                if not isinstance(item.get(method), dict):
                    continue
                if len(operations) >= MAX_OPERATIONS:
                    skipped["invalid"] += 1
                    continue
                if skip_all:
                    skipped["out_of_scope"] += 1
                    continue
                try:
                    info = _operation(doc, str(raw_path), item, method, item[method])
                except (TypeError, AttributeError, KeyError, ValueError):
                    skipped["invalid"] += 1
                    continue
                full = base + (info["path"] if info["path"].startswith("/") else "/" + info["path"])
                ok, _ = scope.check_url(full)
                if not ok:
                    skipped["out_of_scope"] += 1
                    continue
                sid, new = coverage.register_surface(store, scope, run_id, info["method"], full, info["params"],
                                                      "openapi", example=coverage.normalize_url(full),
                                                      provenance="source")
                new_cells += new
                operations.append({"surface_id": sid, "method": info["method"],
                                   "path_template": coverage.path_template(urlsplit(full).path),
                                   "params": [p["name"] for p in info["params"]], "example_body": info["example_body"],
                                   "body_kind": info["body_kind"], "operation_id": info["operation_id"]})
        matrix = _matrix_cells(store, run_id, [o["surface_id"] for o in operations])
        rec = evidence.store_json(store.data_root, {"source": source, "operations": operations, "skipped": skipped},
                                  adapter="import_openapi", run_id=run_id, row_id="", environment=scope.environment,
                                  build=run["build"], account_alias="anonymous")
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                          "row_id", "ts_utc")}, replace=True)
            store.emit(run_id, "coverage.openapi_imported", {"operations": len(operations), "skipped": skipped,
                                                             "matrix_cells": matrix, "evidence": rec["id"]})
        from . import hints
        found = hints.observe_surfaces(store, run_id, [(o["method"], o["path_template"], o["params"])
                                                       for o in operations], docs=True)
        return redact.scrub(hints.attach({"run_id": run_id, "evidence_id": rec["id"], "operations": len(operations),
                             "new_cells": new_cells, "matrix_cells": matrix, "skipped": skipped,
                             "server_note": skip_all, "surfaces": operations[:100], "followed": followed,
                             "note": "surfaces registered; nothing was tested. Work the cells with send_request."}, found))
    finally:
        store.close()


def _matrix_cells(store: Store, run_id: str, surface_ids: list[str]) -> int:
    """With two or more sessions every imported surface gets its access_control_matrix cell (param '*')."""
    if len(coverage.session_names(store, run_id)) < 2 or not surface_ids:
        return 0
    created = 0
    with store.tx():
        for sid in surface_ids:
            created += store.conn.execute(
                "INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,updated_at) "
                "VALUES (?,?,'*','access_control_matrix','open','[]',?)", (run_id, sid, now_iso())).rowcount
    return created
