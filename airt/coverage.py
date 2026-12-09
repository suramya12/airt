"""Coverage engine: what the application accepts (surface), what is still to crawl (frontier), and the
test matrix (coverage cells = surface x parameter x vulnerability class), plus the stop gate that keeps
the model working until the matrix is closed.

Surface and frontier fill themselves from the browser crawl, the attack-surface reader, tool imports and
every send_request; cells are created from the rules in catalog/coverage-rules.yaml. The model closes
cells with `record_coverage` (which demands real evidence), and `coverage_status` says what is left.
Nothing here sends traffic: URLs are scope-checked before they are stored.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from itertools import islice
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

import yaml

from . import findings, graphql_args, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .scope import load_manifest
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog"
STATUSES = ("open", "tested_clean", "vulnerable", "not_applicable", "blocked")
VARIANT_CAP = 25
MAX_CELLS = 200
ATTEMPT_EVIDENCE_MAX = 20           # evidence ids taken from a cell's own attempts when record_coverage names none
REFUSALS = ("out_of_scope", "budget", "method_blocked", "header_blocked", "run_not_active", "out_of_window",
            "active_not_authorized", "secret_in_request", "blocked", "refused", "model_requests_disabled",
            "target_unavailable", "recon_not_requested", "waf_blocked", "credential_change", "needs_session",
            "power_not_granted", "autonomy_off", "isolation_unavailable", "tool_flag_forbidden",
            "tool_file_outside_work", "hop_limit", "gained_session_disabled", "token_origin_mismatch",
            "markers_not_enabled", "secret_checks_disabled", "trace_sharing_disabled", "preceded_outage")
GATE_MAX_BLOCKS = 3
ACTIVE_WITHIN = timedelta(hours=12)
SKIP_HINTS = ("submit", "button", "image", "reset")


# ------------------------------------------------------------------ rules and URL helpers
@lru_cache(maxsize=1)
def rules() -> dict:
    return yaml.safe_load((CATALOG / "coverage-rules.yaml").read_text(encoding="utf-8")) or {}


# Classes AIRT itself creates cells for (workflows, access matrix). They are added when the rules file lacks them,
# so these ops work with any rules file.
BUILTIN_CLASSES = {
    "business_logic": {
        "families": [{"id": "step_skip", "name": "Step skipping"}, {"id": "step_reorder", "name": "Step reordering"},
                     {"id": "replay", "name": "Replay"}, {"id": "parallel", "name": "Parallel requests (race)"},
                     {"id": "parameter_tamper", "name": "Parameter tampering (price, quantity, currency, negative)"},
                     {"id": "identity_swap", "name": "Identity swap"}, {"id": "state_rollback", "name": "State rollback"},
                     {"id": "time_shift", "name": "Time shift"}],
        "min_families": 4},
    "access_control_matrix": {"families": [], "min_families": 0},
}


def _fam_list(raw) -> list[dict]:
    out = []
    for f in raw or []:
        if isinstance(f, str):
            f = {"id": f}
        if isinstance(f, dict) and str(f.get("id") or "").strip():
            fid = str(f["id"]).strip()
            out.append({"id": fid, "name": str(f.get("name") or fid.replace("_", " "))})
    return out


def class_entries() -> dict[str, dict]:
    """vuln class -> {families: [{id, name}], min_families}. The rules file lists classes as plain names or as
    entries with `families` and `min_families` (a list of objects, or a mapping name -> object); a top-level
    `families:` / `min_families:` mapping keyed by class is read too. A class without families has no depth floor."""
    R, raw, out = rules(), rules().get("classes") or [], {}
    pairs = []
    if isinstance(raw, dict):
        pairs = [(str(k), v if isinstance(v, dict) else {}) for k, v in raw.items()]
    else:
        for item in raw:
            if isinstance(item, dict):
                name = item.get("id") or item.get("class") or item.get("name")
                if name is None and len(item) == 1:
                    name, item = next(iter(item.items()))
                    item = item if isinstance(item, dict) else {}
                if name:
                    pairs.append((str(name), item))
            elif item:
                pairs.append((str(item), {}))
    top_f, top_m = R.get("families") or {}, R.get("min_families") or {}
    for name, e in pairs:
        fams = _fam_list(e.get("families") if e.get("families") is not None else
                         (top_f.get(name) if isinstance(top_f, dict) else None))
        mf = e.get("min_families", top_m.get(name) if isinstance(top_m, dict) else None)
        try:
            mf = int(mf) if mf is not None else (3 if fams else 1)
        except (TypeError, ValueError):
            mf = 3 if fams else 1
        out[name] = {"families": fams, "min_families": max(0, min(mf, len(fams))) if fams else 0}
    for name, e in BUILTIN_CLASSES.items():
        out.setdefault(name, {"families": list(e["families"]), "min_families": e["min_families"]})
    return out


def class_order() -> list[str]:
    return list(class_entries())


def class_families(vuln_class: str) -> list[dict]:
    return list((class_entries().get(vuln_class) or {}).get("families") or [])


def min_families(vuln_class: str) -> int:
    return int((class_entries().get(vuln_class) or {}).get("min_families") or 0)


def check_family(vuln_class, family) -> str | None:
    """The validated family id, or None when no family was given. OpError(bad_input) for an unknown one."""
    if family in (None, ""):
        return None
    fam, cls = str(family).strip(), str(vuln_class or "").strip()
    if not cls:
        raise OpError("test_family needs test_class (the class whose families it names)", "bad_input")
    ids = [f["id"] for f in class_families(cls)]
    if fam not in ids:
        raise OpError(f"test_family '{fam}' is not a family of {cls}; use one of {ids}" if ids else
                      f"class {cls} has no families; leave test_family out", "bad_input")
    return fam


def playbook_name(vuln_class: str) -> str | None:
    return (rules().get("playbooks") or {}).get(vuln_class)


def playbook_skill(vuln_class: str) -> str:
    """The per-class playbook skill (.agents/skills/airt-pb-<class>): the rules' `playbooks:` entry when it names a
    skill, else airt-pb-<class with hyphens>."""
    named = (rules().get("playbooks") or {}).get(vuln_class)
    if named and str(named).startswith("airt-"):
        return str(named)
    return "airt-pb-" + str(vuln_class).replace("_", "-")


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{16,}")


STATIC_EXT = frozenset(("css", "js", "mjs", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "woff",
                        "woff2", "ttf", "otf", "eot", "map", "mp3", "mp4", "webm"))
STATIC_SEGMENT = "{static}"
STATIC_CLASSES = ("info_disclosure",)       # the only classes that still apply to a static asset directory


def path_template(path: str) -> str:
    """Numeric, UUID and long hex path segments become {id}; ;jsessionid style suffixes are dropped. A static asset
    (image, stylesheet, font, script file) becomes {static}: one surface per directory."""
    segs = []
    for s in (path or "/").split("/"):
        s = s.split(";", 1)[0]
        if s and "." in s and s.rsplit(".", 1)[1].lower() in STATIC_EXT:
            s = STATIC_SEGMENT
        segs.append("{id}" if s and (s.isdigit() or _UUID.fullmatch(s) or _HEX.fullmatch(s) or _value_seg(s)) else s)
    return "/".join(segs) or "/"


_PAYLOAD_CHARS = re.compile(r"""[\s'"<>()|;`$\\{}\[\]*!,=]""")
_MIXED_ID = re.compile(r"[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+")
_JS_PLACEHOLDERS = frozenset({"undefined", "null", "nan"})


def _value_seg(s: str) -> bool:
    """A path segment that is a value, not a route name: a payload (quotes, spaces, brackets or operators once
    decoded), a JavaScript placeholder, an encoded number, or a mixed id such as 5267-6cd1e4d7fabb7dc9. A
    template's own {name} segment is kept."""
    if s.startswith("{") and s.endswith("}") and _PAYLOAD_CHARS.search(s[1:-1]) is None:
        return False
    d = unquote(s)
    if d.isdigit() or d.lower() in _JS_PLACEHOLDERS or _PAYLOAD_CHARS.search(d):
        return True
    return bool(_MIXED_ID.fullmatch(d)) and sum(c.isdigit() for c in d) >= 4


def _hint(value: str) -> str:
    return "numeric" if re.fullmatch(r"\d{1,18}", value or "") else "text"


def normalize_url(url: str) -> str:
    """scheme://host/path?query with parameters sorted, fragment dropped, registered secrets scrubbed."""
    p = urlsplit(str(url).strip())
    q = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
    return redact.scrub(f"{p.scheme.lower()}://{p.netloc.lower()}{p.path or '/'}" + (f"?{q}" if q else ""))


def hash_route(url: str) -> str:
    """'#/path' when the fragment is a route (a page that routes in its fragment shows a different screen for
    each), else ''. An ordinary anchor such as #top is not a page of its own, and whatever follows a '?' in the
    fragment is dropped: it can carry a token."""
    frag = urlsplit(str(url).strip()).fragment.split("?")[0]
    return "#" + frag if frag.startswith(("/", "!/")) else ""


def frontier_key(url: str) -> str:
    """What the crawl frontier knows a page by: the normalized URL, plus the route when the fragment is one."""
    return normalize_url(url) + hash_route(url)


def blank_query(url: str) -> str:
    """The URL with every query value emptied (names kept): safe to show as an example."""
    p = urlsplit(str(url).strip())
    q = urlencode([(k, "") for k, _ in parse_qsl(p.query, keep_blank_values=True)])
    return redact.scrub(f"{p.scheme.lower()}://{p.netloc.lower()}{p.path or '/'}" + (f"?{q}" if q else ""))


def _variant_key(url: str) -> tuple[str, tuple]:
    p = urlsplit(url)
    return p.netloc + p.path, tuple(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))


def query_params(url: str) -> list[dict]:
    return [{"name": redact.scrub(k)[:80], "location": "query", "type_hint": _hint(v)}
            for k, v in parse_qsl(urlsplit(str(url)).query, keep_blank_values=True)[:60]]


def _clean_params(params) -> list[dict]:
    """Accept [{name, location, type_hint}] or a list of names; drop junk."""
    out = []
    for p in params or []:
        if isinstance(p, str):
            p = {"name": p}
        if not isinstance(p, dict) or not str(p.get("name") or "").strip():
            continue
        loc = str(p.get("location") or "query").lower()
        out.append({"name": redact.scrub(str(p["name"]).strip())[:80],
                    "location": loc if loc in ("query", "body", "path", "json", "header", "graphql") else "query",
                    "type_hint": str(p.get("type_hint") or "text").lower()[:20]})
    return out[:100]


def _merge_params(old: list, new: list) -> list:
    idx = {(p["name"], p["location"]): dict(p) for p in old}
    for p in new:
        k = (p["name"], p["location"])
        if k not in idx:
            idx[k] = dict(p)
        elif idx[k].get("type_hint") in (None, "", "text") and p.get("type_hint") not in (None, "", "text"):
            idx[k]["type_hint"] = p["type_hint"]
    return list(idx.values())[:100]


# ------------------------------------------------------------------ cells from rules
def cells_for(method: str, template: str, params: list[dict]) -> list[tuple[str, str]]:
    R, m, cells = rules(), method.upper(), []
    if template.rsplit("/", 1)[-1] == STATIC_SEGMENT:
        return [("*", c) for c in STATIC_CLASSES if c in class_entries()]
    for p in params:
        n, low, loc, hint = p["name"], p["name"].lower(), p["location"], p.get("type_hint") or "text"
        if loc == "header" or hint in SKIP_HINTS or hint == "file":
            continue
        if loc == "graphql" and hint == "numeric":      # a typed Int argument cannot carry text: access control only
            cells += [(n, c) for c in R.get("idor_cells", [])]
            continue
        cells += [(n, c) for c in R.get("every_param", [])]
        if loc == "body" and m in ("POST", "PUT", "PATCH"):
            cells += [(n, c) for c in R.get("form_body_param", [])]
        if low in R.get("idor_names", []) or hint == "numeric":
            cells += [(n, c) for c in R.get("idor_cells", [])]
        if low in R.get("url_names", []):
            cells += [(n, c) for c in R.get("url_cells", [])]
        if low in R.get("file_names", []):
            cells += [(n, c) for c in R.get("file_cells", [])]
        for rule in R.get("param_name_cells") or []:            # 1.1: classes by parameter name
            if low in [str(x).lower() for x in rule.get("names") or []]:
                cells += [(n, c) for c in rule.get("classes") or []]
    if m in R.get("state_changing_methods", []):
        cells += [("*", c) for c in R.get("state_changing_cells", [])]
    if any(p.get("type_hint") == "password" for p in params) or re.search(R.get("login_path_pattern", "$^"), template):
        cells += [("*", c) for c in R.get("auth_cells", [])]
    if any(p.get("type_hint") == "file" for p in params):
        cells += [("*", c) for c in R.get("file_input_cells", [])]
    cells += [("*", c) for c in R.get("every_surface_cells", [])]
    for rule in R.get("path_cells") or []:                       # 1.1: classes by path pattern
        try:
            hit = re.search(str(rule.get("pattern") or "$^"), template)
        except re.error:
            hit = None
        if hit:
            cells += [("*", c) for c in rule.get("classes") or []]
    known = set(class_order())
    return [c for c in dict.fromkeys(cells) if c[1] in known]


def ensure_cells(store: Store, run_id: str, sid: str, method: str, template: str, params: list[dict]) -> int:
    before = store.conn.total_changes
    ts = now_iso()
    for param, cls in cells_for(method, template, params):
        store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                           "updated_at) VALUES (?,?,?,?,'open','[]',?)", (run_id, sid, param, cls, ts))
    return store.conn.total_changes - before


# ------------------------------------------------------------------ surface
def register_surface(store: Store, scope, run_id: str, method: str, url: str, params=(), source: str = "crawl",
                     page_evidence_id: str | None = None, example: str | None = None,
                     provenance: str | None = None, only_named: bool = False) -> tuple[str | None, int]:
    """Add (or merge into) the surface entry for METHOD + path template. Out-of-scope URLs are dropped.
    Returns (surface_id or None, new cells). only_named leaves the URL's own query out: `params` is the whole list."""
    ok, _ = scope.check_url(url)
    if not ok:
        return None, 0
    method = str(method or "GET").upper().strip()[:10]
    sp = urlsplit(url)
    template = path_template(sp.path or "/")
    plist = _merge_params([], _clean_params(list(params)) + ([] if only_named else query_params(url)))
    if template.rsplit("/", 1)[-1] == STATIC_SEGMENT:
        plist = []                                      # cache-busting query strings are not test inputs
    if "{id}" in template and not any(p["location"] == "path" for p in plist):
        plist.append({"name": "{id}", "location": "path", "type_hint": "numeric"})
    ex = example if example is not None else normalize_url(url)
    if source in ("send_request", "burp_items", "har"):
        provenance = "traffic"
    if provenance not in (None, "traffic", "source"):
        raise ValueError("unknown surface provenance")
    with store.tx():
        r = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND method=? AND path_template=?",
                               (run_id, method, template)).fetchone()
        origins = set(json.loads(r["provenance"] or "[]")) if r else set()
        if provenance:
            origins.add(provenance)
        origins_json = json.dumps(sorted(origins))
        if r:
            sid = r["id"]
            merged = _merge_params(json.loads(r["params"] or "[]"), plist)
            store.conn.execute("UPDATE surface SET params=?, provenance=?, example_url=COALESCE(example_url, ?), "
                               "page_evidence_id=COALESCE(page_evidence_id, ?) WHERE run_id=? AND id=?",
                               (json.dumps(merged), origins_json, ex, page_evidence_id, run_id, sid))
        else:
            sid, merged = "S-" + secrets.token_hex(4), plist
            store.conn.execute(
                "INSERT INTO surface(run_id,id,method,path_template,params,source,page_evidence_id,first_seen,"
                "example_url,provenance) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (run_id, sid, method, template, json.dumps(merged), source, page_evidence_id, now_iso(), ex, origins_json))
        new = ensure_cells(store, run_id, sid, method, template, merged)
        apply_applicability(store, run_id)
    if not r and method == "GET":
        resource = api_resource(template)
        if resource:
            try:                                  # a hint is a nudge: the surface stands without it
                from . import hints
                hints.fire(store, run_id, "api_resource", None, f"API {resource}")
            except Exception:  # noqa: BLE001, S110
                pass
    return sid, new


API_RESOURCE = re.compile(r"^(/(?:api|rest)(?:/v\d+)?|/v\d+)/[A-Za-z][\w-]*(?:/\{id\})?/?$")


def api_resource(template: str) -> str | None:
    """The collection path of a REST-style API resource (/api/things, /api/things/{id}, /rest/v2/things), else
    None. Pages only read most of them; the write methods are where function-level authorization fails."""
    if not API_RESOURCE.match(template or ""):
        return None
    return re.sub(r"/\{id\}/?$", "", template).rstrip("/") or None


def surface_view(r) -> dict:
    return {"surface_id": r["id"], "method": r["method"], "path_template": r["path_template"],
            "params": json.loads(r["params"] or "[]"),
            "source": r["source"], "example_url": r["example_url"], "provenance": json.loads(r["provenance"] or "[]")}


def provenance_summary(conn, run_id: str) -> dict:
    """Source and traffic counts overlap. Unknown means the origin cannot be inferred."""
    counts = {"source": 0, "traffic": 0, "both": 0, "unknown": 0}
    source_only = []
    for r in conn.execute("SELECT provenance, method, path_template FROM surface WHERE run_id=? "
                          "ORDER BY path_template, method", (run_id,)):
        origins = json.loads(r["provenance"] or "[]")
        for origin in origins:
            counts[origin] += 1
        if not origins:
            counts["unknown"] += 1
        elif len(origins) == 2:
            counts["both"] += 1
        elif origins == ["source"]:
            source_only.append(f"{r['method']} {r['path_template']}")
    return {"provenance_counts": counts, "source_only": redact.scrub(source_only)}


MAX_JSON_DEPTH = 3          # levels of nested objects whose fields become parameters (user.address.city)


def json_path(doc, name: str) -> list[str] | None:
    """The key path of a parameter name in a parsed JSON object. A name may be dotted (user.email) for a field of a
    nested object; a key that itself holds a dot is tried first. None when the object has no such field."""
    if not isinstance(doc, dict):
        return None
    if name in doc:
        return [name]
    for i, ch in enumerate(name):
        if ch == "." and isinstance(doc.get(name[:i]), dict):
            rest = json_path(doc[name[:i]], name[i + 1:])
            if rest:
                return [name[:i], *rest]
    return None


def json_set(doc: dict, name: str, value) -> None:
    """Set the field a parameter name stands for. A dotted name no key spells out creates the nested objects."""
    path = json_path(doc, name)
    if path is not None:
        node = doc
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return
    parts, node = name.split("."), doc
    for i, key in enumerate(parts[:-1]):
        child = node.setdefault(key, {})
        if not isinstance(child, dict):
            node[".".join(parts[i:])] = value
            return
        node = child
    node[parts[-1]] = value


def _json_fields(doc: dict, prefix: str = "", depth: int = 1):
    """The fields of a JSON object as parameters: nested objects give dotted names (a list stays one parameter)."""
    for k, v in doc.items():
        if isinstance(v, dict) and v and depth < MAX_JSON_DEPTH:
            yield from _json_fields(v, f"{prefix}{k}.", depth + 1)
        else:
            yield {"name": redact.scrub(f"{prefix}{k}")[:80], "location": "json",
                   "type_hint": "numeric" if isinstance(v, (int, float)) and not isinstance(v, bool) else "text"}


def _body_params(body) -> list[dict]:
    if body in (None, ""):
        return []
    text = str(body)
    try:
        doc = json.loads(text)
        if isinstance(doc, dict):
            if graphql_args.parse(doc) is not None:       # the arguments of the operation, not its envelope
                return [{"name": redact.scrub(a["name"])[:80], "location": "graphql",
                         "type_hint": "numeric" if a["numeric"] else "text"} for a in graphql_args.arguments(doc)]
            return list(islice(_json_fields(doc), 60))
    except ValueError:
        pass
    return [{"name": redact.scrub(k)[:80], "location": "body", "type_hint": _hint(v)}
            for k, v in parse_qsl(text, keep_blank_values=True)[:60]]


_WF_PARAM = re.compile(r"(WF\d+)\.A\d+\Z")


PROBE_MISS = (400, 404, 405, 410, 500, 501, 502, 503)     # answers that do not show a new path exists
ASKING_METHODS = ("OPTIONS", "HEAD")                       # they ask about an endpoint that another method serves


def _template_of(url: str) -> str:
    try:
        return path_template(urlsplit(url).path or "/")
    except ValueError:
        return ""


def _id_twin(store: Store, run_id: str, method: str, url: str) -> str | None:
    """The id of the one surface of this run and method that a probe with a made-up id segment stands for: same number
    of path segments, at least one {id}, and every other segment equal to the URL's. None when none or several fit."""
    segs = urlsplit(url).path.split("/")
    fits = []
    for r in store.conn.execute("SELECT id, path_template FROM surface WHERE run_id=? AND method=?",
                                (run_id, method.upper())):
        tpl = r["path_template"].split("/")
        if len(tpl) == len(segs) and "{id}" in tpl and all(t == "{id}" or t == s for t, s in zip(tpl, segs)):
            fits.append(r["id"])
    return fits[0] if len(fits) == 1 else None


def note_request(store: Store, scope, run_id: str, method: str, url: str, body, evidence_id: str,
                 test_class: str | None = None, test_param: str | None = None, test_family: str | None = None,
                 session: str | None = None, waf_blocked: bool = False, status: int | None = None) -> dict:
    """Called after every send_request: the URL joins the surface; test_class/test_param attach the
    request's evidence to that cell (the status stays open until record_coverage). test_family also records
    which payload family the request tried (the depth floor of record_coverage counts them). A business_logic
    request whose test_param is a workflow assumption (WF1.A2) attaches to that workflow's cell, and one whose
    test_param is an agent's input channel (AG1:chat) to that channel's cell on the agent's surface (airt/agents.py).
    A request the firewall blocked (waf_blocked) attaches its evidence but is never recorded as a tried family."""
    params = query_params(url) + _body_params(body)
    cls = str(test_class).strip() if test_class not in (None, "") else None
    if cls and cls not in class_order():
        raise OpError(f"test_class must be one of {class_order()}", "bad_input")
    fam = check_family(cls, test_family)
    tp = str(test_param).strip() if test_param not in (None, "") else None
    wf = None
    if cls == "business_logic" and tp and _WF_PARAM.fullmatch(tp):
        wf = store.conn.execute("SELECT surface_id FROM workflows WHERE run_id=? AND id=?",
                                (run_id, _WF_PARAM.fullmatch(tp).group(1))).fetchone()
    from . import agents
    if not wf:
        wf = agents.owner(store, run_id, cls, tp)       # the request itself is an ordinary one of its own surface
    if tp and tp != "*" and not wf and not any(p["name"] == tp for p in params):
        params.append({"name": redact.scrub(tp)[:80], "location": "query" if method.upper() in ("GET", "HEAD", "DELETE")
                       else "body", "type_hint": "text"})
    if tp == "{id}":
        params = [{**p, "location": "path"} if p["name"] == tp else p for p in params]
    from . import graphql_import
    operation = graphql_import.surface_of(store, run_id, method, url, body) if not wf else None
    asked = None
    if method.upper() in ASKING_METHODS and not wf and not store.conn.execute(
            "SELECT 1 FROM surface WHERE run_id=? AND method=? AND path_template=?",
            (run_id, method.upper(), _template_of(url))).fetchone():
        # A preflight or a HEAD request is a question about the endpoint, not an endpoint of its own: it counts for
        # the surface another method has at that path and starts none.
        asked = store.conn.execute(
            "SELECT id FROM surface WHERE run_id=? AND path_template=? AND method NOT IN ('OPTIONS','HEAD') "
            "ORDER BY CASE method WHEN 'GET' THEN 0 ELSE 1 END, rowid LIMIT 1", (run_id, _template_of(url))).fetchone()
        if not asked:
            return {"surface_id": None, "new_cells": 0,
                    "note": f"a {method.upper()} request starts no surface, and no other method has one at this "
                            "path: nothing was added to the matrix. Map the path with a plain GET or POST or with "
                            "add_surface first."}
    if operation:
        sid, new = operation, 0                     # a GraphQL document names one operation of an imported API
    elif asked:
        sid, new = asked["id"], 0
    elif cls and not wf:
        # A probe varies a request on purpose: the fields and path segments it made up are not inputs of the
        # application. It joins the surface it tests with the parameter it names and nothing else, and a path the
        # target did not serve starts no surface.
        known = store.conn.execute("SELECT 1 FROM surface WHERE run_id=? AND method=? AND path_template=?",
                                   (run_id, method.upper(), _template_of(url))).fetchone()
        twin = None if known or tp != "{id}" else _id_twin(store, run_id, method, url)
        if not known and not twin and status in PROBE_MISS:
            return {"surface_id": None, "new_cells": 0,
                    "note": "the path of this probe is not a known surface and the target did not serve it: nothing "
                            "was added to the matrix. To count the request for a cell, send it to that surface's path; add a "
                            "real path with add_surface or a plain request first."}
        if twin:
            sid, new = twin, 0                  # the probe's id segment is the payload: it tests this surface's {id}
        else:
            params = [p for p in params if p["name"] == tp]
            sid, new = register_surface(store, scope, run_id, method, url, params, "send_request",
                                        example=blank_query(url), only_named=True)
    else:
        sid, new = register_surface(store, scope, run_id, method, url, params, "send_request",
                                    example=blank_query(url))
    out = {"surface_id": sid, "new_cells": new}
    if sid and cls:
        cell_sid = wf["surface_id"] if wf else sid
        cell_param = tp or "*"
        with store.tx():
            store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,"
                               "evidence_ids,updated_at) VALUES (?,?,?,?,'open','[]',?)",
                               (run_id, cell_sid, cell_param, cls, now_iso()))
            r = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param=? "
                                   "AND vuln_class=?", (run_id, cell_sid, cell_param, cls)).fetchone()
            ev = json.loads(r["evidence_ids"] or "[]")
            if evidence_id not in ev:
                store.conn.execute("UPDATE coverage SET evidence_ids=?, updated_at=? WHERE run_id=? AND surface_id=? "
                                   "AND param=? AND vuln_class=?",
                                   (json.dumps(ev + [evidence_id]), now_iso(), run_id, cell_sid, cell_param, cls))
            if fam and not waf_blocked:
                store.conn.execute(
                    "INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,evidence_id,"
                    "session,source,ts) VALUES (?,?,?,?,?,?,?,'send_request',?)",
                    (run_id, cell_sid, cell_param, cls, fam, evidence_id, session or None, now_iso()))
        out["cell"] = {"param": cell_param, "vuln_class": cls, "status": "open", "surface_id": cell_sid,
                       "note": "evidence attached; call record_coverage to close the cell"}
        if cls == "llm_app" and not ev and agents.classes() and not store.conn.execute(
                "SELECT 1 FROM agents WHERE run_id=?", (run_id,)).fetchone():
            # Nothing finds an agent's channels for the model: say once per cell where their cells come from.
            out["cell"]["agent_hint"] = ("if this feature decides or acts (approves, pays, sends, calls tools), "
                                         "record it with add_agent: each input channel it reads gets cells of the "
                                         "agent classes, with depth floors of their own")
        if fam:
            if waf_blocked:
                out["cell"]["waf_blocked"] = True
            else:
                out["cell"]["family"] = fam
            d = depth_state(store, run_id, cell_sid, cell_param, cls)
            out["cell"]["depth"] = {"min_families": d["min"], "tried": d["tried"], "missing": d["missing"]}
    return out


# ------------------------------------------------------------------ tech-aware applicability
AUTO_NA = "auto: not applicable - "
TECH_REASONS = {
    "jwt": "no JWT-shaped token has been seen in this run",
    "graphql": "no GraphQL endpoint has been seen in this run",
    "websocket": "no websocket has been seen in this run",
    "xxe": "no XML content type has been seen in this run",
    "saml": "no SAML endpoint has been seen in this run",
    "oauth_oidc": "no OAuth or OpenID endpoint has been seen in this run",
}
# Classes a file upload carries by itself (an XML, SVG or office file is XML input): never closed automatically on a
# surface that takes files (one with a file_upload cell, sent with a method that has a body).
FILE_CLASSES = frozenset({"xxe"})
TAKES_FILES = (" AND NOT surface_id IN (SELECT c.surface_id FROM coverage c JOIN surface s ON s.run_id=c.run_id AND "
               "s.id=c.surface_id WHERE c.run_id=? AND c.vuln_class='file_upload' AND s.method NOT IN ('GET','HEAD'))")
# Injection, XSS, access control and authentication cells are never closed automatically.
NEVER_AUTO = frozenset(("sqli", "xss_reflected", "xss_stored", "nosqli", "ldap_injection", "xpath_injection",
                        "command_injection", "ssti", "crlf_injection", "idor", "access_control_matrix",
                        "mass_assignment", "auth_session", "mfa_bypass", "password_reset", "account_takeover", "csrf",
                        "business_logic"))
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_GQL_PATH = re.compile(r"(?i)(graphql|/gql\b)")
_GQL_BODY = re.compile(r"(?i)(__schema|__typename|must provide (a )?query|graphql)")
_SAML_BODY = re.compile(r"(?i)(SAMLRequest|SAMLResponse|EntityDescriptor|urn:oasis:names:tc:SAML)")
_OAUTH_HINT = re.compile(r"(?i)(client_id=|response_type=|authorization_endpoint|\"token_type\"|openid-configuration|"
                         r"code_challenge)")
_WS_HINT = re.compile(r"(?i)(\bwss?://|new\s+WebSocket\(|socket\.io|signalr)")


def tech_seen(store: Store, run_id: str) -> set[str]:
    seen = set()
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='coverage.tech_seen'",
                                (run_id,)):
        try:
            seen.add(str(json.loads(r["payload_json"]).get("tech")))
        except ValueError:
            continue
    return seen


def _tech_hits(store: Store, run_id: str, url: str, request_headers, body, detail: dict, have: set[str]) -> dict:
    """tech -> how it was seen, for the technologies in TECH_REASONS this response shows and `have` lacks."""
    status = int(detail.get("status") or 0)
    text = str(detail.get("text") or "")
    resp = detail.get("headers") or []
    pairs = [(str(k).lower(), str(v)) for k, v in resp] if isinstance(resp, list) else []
    ctype = " ".join(v for k, v in pairs if k == "content-type").lower()
    location = " ".join(v for k, v in pairs if k == "location")
    hay = text + "\n" + "\n".join(v for k, v in pairs if k != "set-cookie") + "\n" + str(body or "")[:20000]
    path = urlsplit(url).path
    hits: dict = {}
    if "jwt" not in have:
        if _JWT.search(hay) or any(_JWT.search(v) for v in sessions_values(store, run_id)):
            hits["jwt"] = "token shape in a response or session"
    if "graphql" not in have and _GQL_PATH.search(path) and status not in (404, 410) and \
            ("json" in ctype or "graphql" in ctype or _GQL_BODY.search(text)):
        hits["graphql"] = "endpoint answered"
    if "graphql" not in have and "graphql" not in hits and "__schema" in text:
        hits["graphql"] = "schema in a response"
    if "websocket" not in have and (status == 101 or any(k == "upgrade" and "websocket" in v.lower() for k, v in pairs)
                                    or _WS_HINT.search(text)):
        hits["websocket"] = "upgrade or websocket URL in a response"
    if "xxe" not in have:
        # XML the client sent counts only when the server did not turn the format away (415, 406)
        req_ct = str(request_headers or "").lower() if status not in (406, 415) else ""
        xml_ct = [c for c in (ctype, req_ct) if "xml" in c and "xhtml" not in c and "svg" not in c]
        if xml_ct or str(body or "").lstrip()[:6] == "<?xml ":
            hits["xxe"] = "XML content type"
    if "saml" not in have and (_SAML_BODY.search(hay) or "saml" in location.lower()):
        hits["saml"] = "SAML markers"
    if "oauth_oidc" not in have and (_OAUTH_HINT.search(hay) or _OAUTH_HINT.search(location)):
        hits["oauth_oidc"] = "OAuth markers"
    return hits


def sessions_values(store: Store, run_id: str) -> set[str]:
    from . import sessions
    try:
        return sessions.redaction_values(store, run_id)
    except Exception:
        return set()


def observe_response(store: Store, run_id: str, method: str, url: str, request_headers, body, detail: dict) -> list[str]:
    """Called after every send_request: note which technologies the run has now shown (the event carries no values),
    then re-open the cells those technologies had closed automatically. The component inventory reads the same
    response first; it never raises."""
    try:
        from . import components
        components.observe_response(store, run_id, url, detail)
    except Exception:
        pass
    try:                                  # secrets in the body: masked leads, never the value
        from . import leaks
        found = leaks.observe_response(store, run_id, url, detail)
        if found:
            detail["secrets_seen"] = [{"kind": h["kind"], "masked": h["masked"]} for h in found]
    except Exception:
        pass
    have = tech_seen(store, run_id)
    if set(TECH_REASONS) <= have:
        return []
    hits = _tech_hits(store, run_id, url, request_headers, body, detail, have)
    for tech, how in hits.items():
        store.emit(run_id, "coverage.tech_seen", {"tech": tech, "how": how, "url": blank_query(url),
                                                  "method": method.upper()[:10]})
    if hits:
        apply_applicability(store, run_id)
    return sorted(hits)


def reopen_unavailable(store: Store, run_id: str) -> int:
    """Cells recorded blocked with target_unavailable re-open once the target has answered again."""
    n = store.conn.execute("UPDATE coverage SET status='open', note=NULL, updated_at=? WHERE run_id=? AND "
                           "status='blocked' AND note LIKE '%target_unavailable%'", (now_iso(), run_id)).rowcount
    if n:
        store.emit(run_id, "coverage.reopened", {"cells": n, "reason": "target answered again"})
    return n


def reopen_outage(store: Store, run_id: str, lifted: list[dict], kept: list[dict]) -> int:
    """Cells recorded blocked with preceded_outage re-open when the request that closed them may go out again
    (silence.lift). `lifted` and `kept` are suspects: a cell stays blocked while a suspect of its class is still
    closed on its surface."""
    def where(r: dict) -> tuple:
        return str(r["method"]).upper(), _template_of(str(r["url"])), r["test_class"]
    n = 0
    for method, template, cls in sorted({where(r) for r in lifted} - {where(r) for r in kept}):
        n += store.conn.execute(
            "UPDATE coverage SET status='open', note=NULL, updated_at=? WHERE run_id=? AND vuln_class=? AND "
            "status='blocked' AND note LIKE '%preceded_outage%' AND surface_id IN (SELECT id FROM surface WHERE "
            "run_id=? AND method=? AND path_template=?)", (now_iso(), run_id, cls, run_id, method, template)).rowcount
    if n:
        store.emit(run_id, "coverage.reopened", {"cells": n, "reason": "the target answered again and the request "
                                                                       "that went unanswered may go out once more"})
    return n


def apply_applicability(store: Store, run_id: str) -> dict:
    """Open cells of classes whose precondition was never observed become not_applicable with an automatic reason;
    cells that already hold evidence are left alone. When the evidence appears the automatic ones re-open. A
    not_applicable the model recorded (any other note) is never touched."""
    seen = tech_seen(store, run_id)
    closed = reopened = 0
    ts = now_iso()
    with store.tx():
        for cls, reason in TECH_REASONS.items():
            if cls in NEVER_AUTO:
                continue
            if cls in seen:
                reopened += store.conn.execute(
                    "UPDATE coverage SET status='open', note=NULL, updated_at=? WHERE run_id=? AND vuln_class=? "
                    "AND status='not_applicable' AND note LIKE 'auto: not applicable - %'", (ts, run_id, cls)).rowcount
            else:
                keep = TAKES_FILES if cls in FILE_CLASSES else ""
                closed += store.conn.execute(         # keep is one of two constants of this module
                    "UPDATE coverage SET status='not_applicable', note=?, updated_at=? WHERE run_id=? AND vuln_class=? "  # noqa: S608
                    "AND status='open' AND evidence_ids='[]'" + keep,
                    (AUTO_NA + reason, ts, run_id, cls) + ((run_id,) if keep else ())).rowcount
                if keep:                         # a file the client uploads is XML input whatever the answers show
                    reopened += store.conn.execute(
                        "UPDATE coverage SET status='open', note=NULL, updated_at=? WHERE run_id=? AND vuln_class=? "  # noqa: S608
                        "AND status='not_applicable' AND note LIKE 'auto: not applicable - %'"
                        + keep.replace("AND NOT surface_id", "AND surface_id"), (ts, run_id, cls, run_id)).rowcount
        if reopened:
            store.emit(run_id, "coverage.reopened", {"cells": reopened, "technologies": sorted(seen & set(TECH_REASONS))})
    return {"closed": closed, "reopened": reopened}


# ------------------------------------------------------------------ depth floors
def tool_families(tool: str, vuln_class: str) -> list[str]:
    """Family ids a toolbelt tool covers for a class, as its catalog entry declares them (`families:` is a list
    applied to each of the tool's `classes`, or a mapping class -> list)."""
    try:
        from . import toolbelt
        entry = toolbelt.catalog().get(str(tool).strip().lower()) or {}
    except Exception:
        return []
    fams = entry.get("families")
    if isinstance(fams, dict):
        fams = fams.get(vuln_class)
    elif entry.get("classes") and vuln_class not in entry["classes"]:
        fams = None
    own = {f["id"] for f in class_families(vuln_class)}
    return [str(f) for f in (fams or []) if str(f) in own]


def _shell_tool(store: Store, evidence_id: str) -> str | None:
    from . import evidence as evidence_store
    r = store.conn.execute("SELECT path,kind,adapter FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not r or r["kind"] != "json" or r["adapter"] != "run_shell":
        return None
    try:
        doc = evidence_store.read_json(store.data_root, r["path"])
    except (OSError, ValueError):
        return None
    return ((doc.get("observation") or {}).get("toolbelt") or {}).get("tool")


def record_tool_attempts(store: Store, run_id: str, tool: str, urls, evidence_id: str) -> int:
    """An imported tool run (import_tool_output): every surface its URLs match gets the families the tool's
    catalog entry declares, for each class of the tool. Counts for all parameters of that surface."""
    n = 0
    try:
        from . import toolbelt
        entry = toolbelt.catalog().get(tool) or {}
    except Exception:
        return 0
    for cls in entry.get("classes") or []:
        fams = tool_families(tool, cls)
        for u in urls if fams else ():
            try:
                tmpl = path_template(urlsplit(u).path)
            except ValueError:
                continue
            for srf in store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template=?", (run_id, tmpl)).fetchall():
                for f in fams:
                    n += store.conn.execute(
                        "INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,evidence_id,"
                        "session,source,ts) VALUES (?,?,?,?,?,?,NULL,'tool',?)",
                        (run_id, srf["id"], "*", cls, f, evidence_id, now_iso())).rowcount
    return n


def depth_state(store: Store, run_id: str, surface_id: str, param: str, vuln_class: str, evidence_ids=()) -> dict:
    """{min, tried, missing, met, families}: the payload families requested at this surface, parameter and class.
    Imported tool runs count for every parameter; run_shell evidence of a toolbelt tool counts as the families
    its catalog entry declares."""
    fams = [f["id"] for f in class_families(vuln_class)]
    if not fams:
        return {"families": [], "min": 0, "tried": [], "missing": [], "met": True}
    tried = {r[0] for r in store.conn.execute(
        "SELECT DISTINCT family FROM coverage_attempts WHERE run_id=? AND surface_id=? AND vuln_class=? "
        "AND (param=? OR source='tool')", (run_id, surface_id, vuln_class, param))}
    for ev in evidence_ids:
        tool = _shell_tool(store, ev)
        if tool:
            tried |= set(tool_families(tool, vuln_class))
    need = min_families(vuln_class)
    return {"families": fams, "min": need, "tried": [f for f in fams if f in tried],
            "missing": [f for f in fams if f not in tried], "met": len(tried & set(fams)) >= need}


INFRA_METHODS = ("HOST", "SERVICE")
# Classes that test what the server does with a parameter's value. A cell of one of these names a parameter the
# surface takes, so the class always has something to work on there: such a cell is tested, never not applicable.
INPUT_CLASSES = frozenset(("sqli", "nosqli", "xss_reflected", "xss_stored", "ssti", "command_injection",
                           "path_traversal", "ldap_injection", "xpath_injection", "crlf_injection", "open_redirect",
                           "ssrf", "deserialization"))
# Classes of object-level access: a surface that takes an object id is what they test.
OBJECT_CLASSES = frozenset(("idor", "access_control_matrix"))
# Header-level classes: one response header decides them for every page of a site, so the answer of one page may
# close the cell of another. Every other class is decided by each surface's own answer.
SITE_WIDE_CLASSES = frozenset(("clickjacking", "cors", "hardening", "tls_weakness", "host_header", "cache_poisoning",
                               "request_smuggling"))


def applies_here(surface, param: str, cls: str, sessions_held=(), answers=()) -> str | None:
    """Why `cls` has something to work on at this cell, or None. A reason here refuses not_applicable: the class
    is tested to its floor, or the cell is blocked with a refusal code. `answers` are the (session, status) pairs
    this surface gave (surface_answers)."""
    named = param not in ("*", "")
    if cls in INPUT_CLASSES and named:
        return f"{param!r} is a parameter {surface['method']} {surface['path_template']} takes, and {cls} tests " \
               "what the server does with a parameter's value."
    if cls in OBJECT_CLASSES and ("{id}" in surface["path_template"] or param == "{id}"):
        return f"{surface['path_template']} takes an object id, which is what {cls} tests: ask for another " \
               "identity's object (access_matrix, access_replay, or send_request under each session)."
    if cls == "jwt" and any(str(n).startswith("token:") for n in sessions_held) \
            and not any(not s and 0 < st < 300 for s, st in answers):
        return "this run holds a bearer token (a token: session) and nothing shows this page answers without one, " \
               "so the token is a target here: run the jwt families (token_facts, then send_request with " \
               "session=token:<name> and token_variant). A page that answers a request without a session with a " \
               "2xx status does not read the token; send that request first if this is one."
    return None


def surface_answers(store: Store, run_id: str) -> dict[tuple, list[tuple[str, int]]]:
    """(method, path template) -> [(session or '', status)] for every request this run sent (probe.sent) and every
    page its browser opened (browser_navigate, browser_attack_surface)."""
    out: dict[tuple, list[tuple[str, int]]] = {}
    evs = [ev for _, ev in store.events(run_id, "probe.sent")]
    for kind in ("browser.navigate", "browser.attack_surface"):
        evs += [{**ev, "method": "GET"} for _, ev in store.events(run_id, kind)]
    for ev in evs:
        try:
            status = int(ev.get("status") or 0)
            key = (str(ev.get("method") or "GET").upper(), path_template(urlsplit(str(ev.get("url") or "")).path or "/"))
        except (TypeError, ValueError):
            continue
        out.setdefault(key, []).append((str(ev.get("session") or ""), status))
    return out


def _cookie_jar(name: str) -> bool:
    return bool(name) and not name.startswith("token:")


TURNED_AWAY = (401, 403)
SENT_ON = (301, 302, 303, 307, 308)


def session_untried(method: str, answers: list[tuple[str, int]], held) -> str | None:
    """Why a page's cells cannot close yet: every request it got went out without a cookie session and was turned
    away (401, 403, or a GET sent on to another page, the way a page behind the sign-in answers a stranger), while
    the run holds a cookie session that was never sent to it. None when that is not the case: a page that answered
    anybody with a 2xx status, a path that is not there (404), an error, and a form that answers its POST with a
    redirect say nothing of a sign-in."""
    jars = [h for h in held if _cookie_jar(h)]
    if not answers or not jars or any(_cookie_jar(s) for s, _ in answers):
        return None
    away = TURNED_AWAY + (SENT_ON if str(method).upper() in ("GET", "HEAD") else ())
    if not all(st in away for _, st in answers):
        return None
    return (f"answered every request without a cookie session with "
            f"{', '.join(sorted({str(st) for _, st in answers})[:4])}, and the run holds {', '.join(jars[:3])}. A "
            "page behind the sign-in is tested signed in: send it with session=<that jar>, and open it with "
            "browser_attack_surface (session set) so its forms join the map; then record the cells from what the "
            "signed-in answer shows.")


def for_strangers(surface) -> bool:
    """A surface that takes a password or a one-time code (a sign-in, a sign-up, a reset): it is made for callers
    without a session, and turning a made-up one away is how it answers everybody."""
    from .sweep import _sign_in
    return _sign_in(dict(surface))


def class_tried(store: Store, run_id: str, surface_id: str, param: str, vuln_class: str, evidence_ids=(),
                matrix_json=None) -> bool:
    """Whether the run looked for this class at this cell at least once. A cell may be called not applicable only
    after that: the answer to one request of the class is what shows the class has nothing to work on there. A
    class with families needs a counted family (a request with test_family, a sweep entry, an imported tool run); a
    class without families needs evidence a request with test_class attached to the cell, or a recorded access
    pair. A request the firewall blocked is never counted, so it never shows anything."""
    if store.conn.execute(
            "SELECT 1 FROM coverage_attempts WHERE run_id=? AND surface_id=? AND vuln_class=? AND (param=? OR "
            "source='tool') LIMIT 1", (run_id, surface_id, vuln_class, param)).fetchone():
        return True
    if any(tool_families(tool, vuln_class) for tool in (_shell_tool(store, ev) for ev in evidence_ids) if tool):
        return True
    if matrix_json:
        return True
    if class_families(vuln_class):
        return False
    cell = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param=? AND "
                              "vuln_class=?", (run_id, surface_id, param, vuln_class)).fetchone()
    return bool(cell and json.loads(cell["evidence_ids"] or "[]"))


def not_applicable_by(store: Store, run_id: str) -> dict:
    """How each not applicable cell got there: `automatic` (AIRT closed it: the run never saw the technology),
    `shown` (the model recorded it after a request of the class at that cell, or it is a host or service cell,
    which closes on recon evidence) and `stated` (a note and no request; only runs of an earlier build hold these)."""
    out = {"automatic": 0, "shown": 0, "stated": 0}
    for r in store.conn.execute(
            "SELECT c.surface_id, c.param, c.vuln_class, c.note, c.matrix_json, s.method FROM coverage c JOIN surface s "
            "ON s.run_id=c.run_id AND s.id=c.surface_id WHERE c.run_id=? AND c.status='not_applicable'", (run_id,)):
        if str(r["note"] or "").startswith(AUTO_NA):
            out["automatic"] += 1
        elif r["method"] in INFRA_METHODS or class_tried(store, run_id, r["surface_id"], r["param"],
                                                         r["vuln_class"], (), r["matrix_json"]):
            out["shown"] += 1
        else:
            out["stated"] += 1
    return out


# ------------------------------------------------------------------ sessions
def session_names(store: Store, run_id: str) -> list[str]:
    """Names of every session the run holds, the ones `session_list` shows: cookie jars (account:, manual:, captured:,
    gained:) and token sessions (token:). Never their values."""
    from . import sessions
    try:
        return sessions.names(store, run_id)
    except Exception:
        return []


# ------------------------------------------------------------------ frontier
def frontier_add(store: Store, scope, run_id: str, url: str, depth: int = 0, unsafe: bool = False) -> str:
    """added | duplicate | variant_cap | state_changing | offsite. Only in-scope URLs are ever stored."""
    if not scope.check_url(url)[0]:
        return "offsite"
    key = frontier_key(url)
    with store.tx():
        if store.conn.execute("SELECT 1 FROM frontier WHERE run_id=? AND url=?", (run_id, key)).fetchone():
            return "duplicate"
        if unsafe:
            store.conn.execute("INSERT INTO frontier(run_id,url,depth,status,reason) VALUES (?,?,?,'skipped',"
                               "'state_changing')", (run_id, key, depth))
            return "state_changing"
        vk, p = _variant_key(key), urlsplit(key)
        if p.query:
            like = (p.scheme + "://" + p.netloc + p.path).replace("\\", "\\\\").replace("%", "\\%") \
                .replace("_", "\\_") + "?%"
            same = sum(1 for r in store.conn.execute("SELECT url FROM frontier WHERE run_id=? AND url LIKE ? "
                                                     "ESCAPE '\\'", (run_id, like)) if _variant_key(r["url"]) == vk)
            if same >= VARIANT_CAP:
                store.conn.execute("INSERT INTO frontier(run_id,url,depth,status,reason) VALUES (?,?,?,'skipped',"
                                   "'variant_cap')", (run_id, key, depth))
                return "variant_cap"
        store.conn.execute("INSERT INTO frontier(run_id,url,depth,status) VALUES (?,?,?,'queued')",
                           (run_id, key, depth))
    return "added"


def frontier_next(store: Store, run_id: str) -> dict | None:
    r = store.conn.execute("SELECT url,depth FROM frontier WHERE run_id=? AND status='queued' "
                           "ORDER BY depth, rowid LIMIT 1", (run_id,)).fetchone()
    return dict(r) if r else None


def frontier_mark(store: Store, run_id: str, url: str, status: str, reason: str | None = None) -> None:
    with store.tx():
        store.conn.execute("UPDATE frontier SET status=?, reason=? WHERE run_id=? AND url=?",
                           (status, reason, run_id, frontier_key(url)))


def frontier_counts(store: Store, run_id: str) -> dict:
    by = {r["status"]: r["n"] for r in store.conn.execute(
        "SELECT status, COUNT(*) n FROM frontier WHERE run_id=? GROUP BY status", (run_id,))}
    why = {r["reason"]: r["n"] for r in store.conn.execute(
        "SELECT reason, COUNT(*) n FROM frontier WHERE run_id=? AND status='skipped' GROUP BY reason", (run_id,))}
    return {"queued": by.get("queued", 0), "visited": by.get("visited", 0), "skipped": by.get("skipped", 0),
            "skipped_by_reason": why}


def add_urls(store: Store, scope, run_id: str, items, source: str) -> dict:
    """Tool results (ZAP spider, Burp items): [(method, url)] join surface and frontier. Out of scope is dropped."""
    n_surface = n_frontier = 0
    for method, url in items:
        try:
            sid, _ = register_surface(store, scope, run_id, method, url, (), source, provenance="traffic")
            n_surface += bool(sid)
            if sid and str(method).upper() == "GET":
                n_frontier += frontier_add(store, scope, run_id, url, 1) == "added"
        except Exception:               # bookkeeping must never break the tool op
            continue
    return {"surfaces": n_surface, "frontier_added": n_frontier}


# ------------------------------------------------------------------ status
def _run_scope(store: Store, run_id: str):
    run = store.get_run(run_id)
    return run, load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])


# Classes a reviewer expects to see tested at least once wherever the map gives them cells: a class whose every
# cell was closed not applicable was not tested.
DEEP_CLASSES = frozenset(INPUT_CLASSES | OBJECT_CLASSES | {"jwt", "xxe", "file_upload", "mass_assignment",
                                                            "auth_session", "csrf", "business_logic"})


def work_reasons(store: Store, run, scope) -> dict:
    """What keeps an autonomous run open besides its cells: the work a reviewer checks before signing a run off.
    - every hint AIRT raised is answered (ack_hint: tested with evidence, or not_applicable with a reason);
    - the run recorded at least `autonomy.min_hypotheses` hypotheses and none is still active;
    - every deep class the map gave cells to was tested to its floor (tested_clean, vulnerable) or recorded blocked
      on at least one cell, instead of being closed not applicable everywhere;
    - a held cookie session was used to map, and two sessions or more were replayed against each other.
    Off when the manifest is not autonomous or sets `autonomy.work_gate: false`. A hard stop ends a run whatever
    is open here."""
    au = getattr(scope, "autonomy", None) or {}
    if au.get("mode") != "full" or not au.get("work_gate", True):
        return {"reasons": [], "open": {}}
    run_id = run["run_id"]
    from . import hints, hypothesis
    reasons: list[str] = []
    open_: dict = {}
    h = hints.open_hints(store, run_id, limit=0)["total"]
    if h:
        open_["hints"] = h
        reasons.append(f"{h} hints neither tested nor dismissed: answer each with ack_hint (tested with evidence ids, "
                       "or not_applicable with the reason); see hints_open")
    hc = hypothesis.counts(store, run_id)
    total, want = sum(hc.values()), int(au.get("min_hypotheses", 3))
    if total < want:
        open_["hypotheses_missing"] = want - total
        reasons.append(f"{total} hypotheses recorded, {want} needed: record what you suspect and why (hypothesis), "
                       "then test each")
    if hc.get("active"):
        open_["hypotheses_active"] = hc["active"]
        reasons.append(f"{hc['active']} hypotheses still active: close each with hypothesis_verdict (confirmed, "
                       "killed with evidence, or deferred)")
    by_class: dict[str, set] = {}
    for r in store.conn.execute("SELECT vuln_class, status, note FROM coverage WHERE run_id=?", (run_id,)):
        if r["vuln_class"] in DEEP_CLASSES and not str(r["note"] or "").startswith("auto:"):
            by_class.setdefault(r["vuln_class"], set()).add(r["status"])
    shallow = sorted(c for c, st in by_class.items()
                     if "open" not in st and not st & {"tested_clean", "vulnerable", "blocked"})
    if shallow:
        open_["classes_never_tested"] = shallow
        reasons.append(f"{len(shallow)} classes have cells but none was tested ({', '.join(shallow)}): test at "
                       "least one cell of each to its depth floor; not_applicable everywhere is not a test")
    reasons_s, open_s = session_work(store, run_id)
    return {"reasons": reasons + reasons_s, "open": {**open_, **open_s}}


SESSION_ARRIVED = ("session.created", "session.token_captured", "session.gained")


def session_work(store: Store, run_id: str) -> tuple[list[str], dict]:
    """Work a held session asks for: the pages behind a cookie sign-in mapped with it (browser_attack_surface or
    browser_crawl with the session), and with two identities or more, access_replay run after the last new one
    arrived. An identity that signs in again, or a session opened again, asks for nothing new."""
    from . import sessions
    held = sessions.names(store, run_id)
    reasons: list[str] = []
    open_: dict = {}
    mapped, replayed, first_seen = False, "", {}
    marks = ",".join("?" * (len(SESSION_ARRIVED) + 3))
    for r in store.conn.execute(
            f"SELECT type, ts_utc, payload_json FROM events WHERE run_id=? AND type IN ({marks}) ORDER BY id",  # noqa: S608
            (run_id, *SESSION_ARRIVED, "browser.attack_surface", "browser.crawl", "access.replay")):
        try:
            name = json.loads(r["payload_json"]).get("session")
        except ValueError:
            name = None
        if r["type"] == "access.replay":
            replayed = r["ts_utc"]
        elif r["type"] in SESSION_ARRIVED:
            first_seen.setdefault(str(name or ""), r["ts_utc"])
        elif name:
            mapped = True
    jars = [n for n in held if _cookie_jar(n)]
    if jars and not mapped:
        open_["signed_in_map"] = jars[:3]
        reasons.append(f"the run holds {jars[0]} but never mapped the pages with it: call browser_attack_surface "
                       "and browser_crawl with session set, so the forms behind the sign-in join the map")
    if len(held) >= 2:
        newest = max((ts for n, ts in first_seen.items() if n in held), default="")
        if not replayed or replayed < newest:
            open_["access_replay_due"] = True
            reasons.append(f"the run holds {len(held)} sessions and access_replay has not run since the last one "
                           "arrived: call access_replay, judge each lead and record the matrix")
    return reasons, open_


def session_warning(store: Store, run_id: str) -> str | None:
    """The run had a session and holds none now: every cell behind the sign-in waits on getting it back."""
    from . import reopen, sessions
    gone = reopen.lost(store, run_id)
    if not gone or sessions.names(store, run_id):
        return None
    return (f"this run had a session ({', '.join(gone[:3])}) and holds none now: call session_reopen with its name "
            "before working the cells behind the sign-in")


def shell_warning(store: Store, run, scope) -> str | None:
    """Shell budget used up: a warning only (send_request still works), never a hard stop."""
    if not scope.autonomous:
        return None
    used = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='shell.run'",
                              (run["run_id"],)).fetchone()[0]
    if used >= scope.autonomy["max_shell_commands"]:
        return (f"shell command budget exhausted ({used}/{scope.autonomy['max_shell_commands']}): run_shell and "
                "the toolbelt are unavailable; keep testing with send_request, or ask the analyst to raise "
                "autonomy.max_shell_commands")
    return None


def hard_stop(store: Store, run, scope) -> str | None:
    from . import assets, authz
    if run["status"] in ("paused", "stopping", "stopped"):
        return f"run is {run['status']}"
    ok, why = scope.check_window()
    if not ok:
        return why
    mr = scope.model_requests
    sent = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'",
                              (run["run_id"],)).fetchone()[0]
    if mr.get("enabled") and sent >= mr["max_requests"]:
        return f"model request budget exhausted ({sent}/{mr['max_requests']})"
    mx = scope.budgets.get("max_requests")
    if mx is not None and run["requests_used"] >= int(mx):
        return f"run request budget exhausted ({run['requests_used']}/{mx})"
    ok, why, _ = authz.is_authorized(store, run, "active")
    if not ok and authz.needs_popup(scope):
        return f"authorization {why}"
    from . import probe
    return probe.target_down(store, run["run_id"]) or assets.recon_blocker(store, run["run_id"], scope)


def wstg_id(row: dict) -> str | None:
    for v in list((row.get("fields") or {}).values()) + [row.get("title") or ""]:
        m = re.search(r"WSTG-[A-Z]{3,4}-\d{2}", str(v))
        if m:
            return m.group(0)
    return None


def class_for_wstg(wid: str | None) -> str | None:
    if not wid:
        return None
    table = rules().get("wstg") or {}
    if wid in table:
        return table[wid]
    for k, v in table.items():
        if k.endswith("*") and wid.startswith(k[:-1]):
            return v
    return None


def class_for_cwe(cwe) -> str | None:
    return (rules().get("cwe_class") or {}).get(findings._norm_cwe(cwe))


def infra_classes() -> set[str]:
    """The classes that live on host and service surfaces."""
    from . import assets
    R = assets.infra_rules()
    cells = {c for key in ("host_cells", "service_cells", "tls_cells", "web_cells", "login_cells")
             for c in R.get(key) or []}
    return cells | set(assets.recon_catalog().get("service_classes") or {})


def _class_cwes(vuln_class: str) -> set[str]:
    return {str(x) for x in ((rules().get("classes") or {}).get(vuln_class) or {}).get("cwe") or []}


def _evidence_classes(store: Store, run_id: str, evidence_ids) -> list[str]:
    """The classes of the cells this evidence is attached to (what it was sent for): most evidence first, then the
    order of the rules file."""
    counts: dict[str, int] = {}
    for ev in list(evidence_ids)[:40]:
        for r in store.conn.execute("SELECT DISTINCT vuln_class FROM coverage WHERE run_id=? AND evidence_ids LIKE ?",
                                    (run_id, f'%"{ev}"%')):
            counts[r[0]] = counts.get(r[0], 0) + 1
    order = {c: i for i, c in enumerate(class_order())}
    return sorted(counts, key=lambda c: (-counts[c], order.get(c, len(order))))


def _agent_class(store: Store, f: dict, cwe: str) -> str | None:
    """For a finding whose URL is an agent's (add_agent): the one agent class that lists its CWE, else None."""
    if not cwe or not f.get("url"):
        return None
    try:
        template = _template_of(str(f["url"]))
    except ValueError:
        return None
    if not store.conn.execute("SELECT 1 FROM agents a JOIN surface s ON s.run_id=a.run_id AND s.id=a.surface_id "
                              "WHERE a.run_id=? AND s.path_template=?", (f["run_id"], template)).fetchone():
        return None
    from . import agents
    fits = [c for c in agents.classes() if cwe in _class_cwes(c)]
    return fits[0] if len(fits) == 1 else None


def finding_class(store: Store, f: dict) -> str | None:
    """The class a finding belongs to: what the finding is, before what its CWE is, because one CWE belongs to
    several classes (a missing authorization check is an object reference flaw on a record and excessive agency
    when an agent acts). In order:

    1. the cell it was recorded on as vulnerable;
    2. for a finding that rests on recon evidence, the one infrastructure class that lists its CWE (none when
       several do: the application table would name the wrong class);
    3. the class its evidence was sent for (the cells that evidence is attached to), when that class lists the CWE;
       with no CWE, that class when there is only one;
    4. for a finding on an agent's URL, the one agent class that lists the CWE;
    5. the CWE table of the rules file."""
    row = store.conn.execute("SELECT vuln_class FROM coverage WHERE run_id=? AND finding_id=? ORDER BY updated_at "
                             "LIMIT 1", (f["run_id"], f["id"])).fetchone()
    if row:
        return row["vuln_class"]
    from . import infra_validate
    cited = findings.finding_view(f)["evidence_ids"]
    if any(infra_validate.is_recon_evidence(store, i) for i in cited):
        cwe = findings._norm_cwe(f.get("cwe"))
        fits = [c for c in sorted(infra_classes())
                if cwe and cwe in {str(x) for x in (rules()["classes"].get(c) or {}).get("cwe") or []}]
        return fits[0] if len(fits) == 1 else None
    cwe = findings._norm_cwe(f.get("cwe"))
    sent_for = _evidence_classes(store, f["run_id"], cited)
    fits = [c for c in sent_for if cwe and cwe in _class_cwes(c)]
    if fits:
        return fits[0]
    if not cwe and len(sent_for) == 1:
        return sent_for[0]
    return _agent_class(store, f, cwe) or class_for_cwe(f.get("cwe"))


def tech_summary(store: Store, run_id: str) -> dict:
    """Technologies the attack-surface reader fingerprinted (headers, cookies, script paths, meta generator) and the
    framework skills to read for them."""
    found: list[str] = []
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='browser.attack_surface' "
                                "ORDER BY id", (run_id,)):
        try:
            for t in json.loads(r["payload_json"]).get("tech") or []:
                if t not in found:
                    found.append(str(t))
        except ValueError:
            continue
    try:
        from . import review_skills
        have = set(review_skills.names())
    except Exception:
        have = set()
    return {"detected": found, "suggested_skills": [f"airt-fw-{t}" for t in found if f"airt-fw-{t}" in have]}


def _class_stats(store: Store, run_id: str) -> dict:
    by_class: dict = {}
    for r in store.conn.execute("SELECT vuln_class, status, COUNT(*) n FROM coverage WHERE run_id=? "
                                "GROUP BY vuln_class, status", (run_id,)):
        by_class.setdefault(r["vuln_class"], {})[r["status"]] = r["n"]
    return by_class


def _hint_summary(store: Store, run_id: str, classes=None) -> dict:
    from . import hints
    h = hints.open_hints(store, run_id, classes)
    return {"hints_open": h["hints"], "hints_open_total": h["total"]}


TESTED = ("tested_clean", "vulnerable")
_GENERAL_REFUSALS = ("blocked", "refused", "budget")


def refusal_of(note) -> str:
    """The refusal a not-tested cell's note names, a specific code before a general word; `other` when it names
    none (the refusal was in the cell's evidence)."""
    low = str(note or "").lower()
    named = [t for t in REFUSALS if t in low]
    return next((t for t in named if t not in _GENERAL_REFUSALS), named[0] if named else "other")


def honest_counts(by_status: dict) -> dict:
    """The four states a reader needs. Tested: a request went out and its result is recorded. Not applicable: the
    class does not apply there. Not tested: recorded `blocked`, the run could not test it. Open: nobody got to it.
    A cell nobody tested never counts as tested. `applies` is every cell except the not applicable ones."""
    tested = sum(by_status.get(s, 0) for s in TESTED)
    applies = sum(by_status.values()) - by_status.get("not_applicable", 0)
    return {"tested": tested, "not_applicable": by_status.get("not_applicable", 0),
            "not_tested": by_status.get("blocked", 0), "open": by_status.get("open", 0),
            "applies": applies, "tested_percent": round(100 * tested / applies) if applies else None}


def not_tested(store: Store, run_id: str) -> dict:
    """The cells recorded `blocked`: how many per refusal, and per refusal and surface for the report."""
    by_reason: dict[str, int] = {}
    groups: dict[tuple, dict] = {}
    for r in store.conn.execute(
            "SELECT c.vuln_class, c.note, s.method, s.path_template FROM coverage c JOIN surface s ON s.run_id=c.run_id "
            "AND s.id=c.surface_id WHERE c.run_id=? AND c.status='blocked' ORDER BY s.path_template, s.method",
            (run_id,)):
        reason = refusal_of(r["note"])
        by_reason[reason] = by_reason.get(reason, 0) + 1
        g = groups.setdefault((reason, r["method"], r["path_template"]),
                              {"reason": reason, "method": r["method"], "path_template": r["path_template"],
                               "cells": 0, "classes": []})
        g["cells"] += 1
        if r["vuln_class"] not in g["classes"]:
            g["classes"].append(r["vuln_class"])
    ordered = sorted(groups.values(), key=lambda g: (-by_reason[g["reason"]], g["reason"], -g["cells"]))
    return {"by_reason": dict(sorted(by_reason.items(), key=lambda kv: -kv[1])), "groups": ordered}


def status_data(store: Store, run_id: str, limit: int = 30, classes=None) -> dict:
    run, scope = _run_scope(store, run_id)
    totals = {s: 0 for s in STATUSES}
    for r in store.conn.execute("SELECT status, COUNT(*) n FROM coverage WHERE run_id=? GROUP BY status", (run_id,)):
        totals[r["status"]] = r["n"]
    by_class = _class_stats(store, run_id)
    surfaces = store.conn.execute("SELECT COUNT(*) FROM surface WHERE run_id=?", (run_id,)).fetchone()[0]
    fr = frontier_counts(store, run_id)
    rows = store.list_rows(run_id)
    mt = [r for r in rows if r["state"] == "model_testing"]
    no_class = [r["row_id"] for r in mt if not class_for_wstg(wstg_id(r))]
    incomplete, unvalidated, open_class = [], [], []
    for f in findings.list_findings(store, run_id):
        st = f.get("review_status") or "proposed"
        if st in ("duplicate", "false_positive", "model_false_positive"):
            continue
        if st in ("validated", "confirmed"):
            miss = findings.missing_report_fields(f)
            if miss:
                incomplete.append({"finding_id": f["id"], "title": f["title"], "missing": miss})
        elif f.get("source_kind") == "model":
            unvalidated.append(f["id"])
        cls = finding_class(store, f)
        if cls and by_class.get(cls, {}).get("open"):
            open_class.append({"finding_id": f["id"], "vuln_class": cls, "open_cells": by_class[cls]["open"]})
    order = {c: i for i, c in enumerate(class_order())}
    nxt, left, surf_by_id = [], max(1, min(int(limit), 200)), {}
    q = ("SELECT c.*, s.method, s.path_template, s.example_url, s.first_seen FROM coverage c JOIN surface s "
         "ON s.run_id=c.run_id AND s.id=c.surface_id WHERE c.run_id=? AND c.status='open'")
    tried: dict = {}
    for a in store.conn.execute("SELECT surface_id, param, vuln_class, family, source FROM coverage_attempts "
                                "WHERE run_id=?", (run_id,)):
        tried.setdefault((a["surface_id"], a["vuln_class"], "@tool" if a["source"] == "tool" else a["param"]),
                         set()).add(a["family"])

    def depth_of(r) -> dict:
        fams = [f["id"] for f in class_families(r["vuln_class"])]
        if not fams:
            return {}
        got = tried.get((r["surface_id"], r["vuln_class"], r["param"]), set()) |             tried.get((r["surface_id"], r["vuln_class"], "@tool"), set())
        return {"min_families": min_families(r["vuln_class"]), "families_tried": [f for f in fams if f in got],
                "families_missing": [f for f in fams if f not in got],
                "depth_met": len(got & set(fams)) >= min_families(r["vuln_class"])}
    open_rows = [(r, depth_of(r)) for r in store.conn.execute(q, (run_id,))]
    # Cells that still lack families come first: they need testing, the others only need record_coverage.
    from . import impact
    by_impact = impact.mode(scope) == "impact"          # manifest autonomy.order: impact (airt/impact.py)
    sort_key = impact.sorter(store, run_id, order) if by_impact else (
        lambda x: (x[1].get("depth_met", True), x[0]["first_seen"] or "", x[0]["surface_id"],
                   order.get(x[0]["vuln_class"], 99), x[0]["param"]))
    pace = impact.pace(store, run, scope, open_rows) if by_impact else None
    wanted = set(classes) if classes else None       # `classes` narrows `next` as well as the hints
    for r, depth in sorted(open_rows, key=sort_key):
        if wanted is not None and r["vuln_class"] not in wanted:
            continue
        if left <= 0:
            break
        left -= 1
        g = surf_by_id.get(r["surface_id"])
        if by_impact and g is not None and nxt[-1] is not g:
            g = None                                 # impact order: a surface comes back in a later group, in order
        if g is None:
            g = surf_by_id[r["surface_id"]] = {"surface_id": r["surface_id"], "method": r["method"],
                                               "path_template": r["path_template"], "example_url": r["example_url"],
                                               "cells": []}
            nxt.append(g)
        g["cells"].append({"param": r["param"], "vuln_class": r["vuln_class"],
                           "playbook": playbook_name(r["vuln_class"]), "skill": playbook_skill(r["vuln_class"]),
                           "evidence_attached": len(json.loads(r["evidence_ids"] or "[]")), **depth})
    stop = hard_stop(store, run, scope)
    reasons = []
    if totals["open"]:
        reasons.append(f"{totals['open']} open test cells")
    untested = not_tested(store, run_id)["by_reason"]
    from . import sessions
    had = sessions.ever(store, run_id)
    if untested.get("needs_session") and had:
        reasons.append(f"{untested['needs_session']} cells are recorded needs_session and this run has had a session "
                       f"({', '.join(had[:3])}): test them with it and record what the response shows")
    if fr["queued"]:
        reasons.append(f"{fr['queued']} pages not crawled")
    if mt:
        reasons.append(f"{len(mt)} checklist rows untested")
    if incomplete:
        reasons.append(f"{len(incomplete)} findings missing report fields or screenshots")
    from . import critique
    failing = critique.failing(store, run_id)
    if failing:
        reasons.append(f"{len(failing)} findings fail reviewer checks (critique_findings)")
    from . import assets
    recon = assets.recon_summary(store, run_id, scope)
    if recon["open_total"]:
        reasons.append(f"recon incomplete for {recon['open_total']} in-scope hosts or address ranges (see recon.open "
                       "and inventory)")
    attempts = store.conn.execute("SELECT COUNT(*) FROM coverage_attempts WHERE run_id=?", (run_id,)).fetchone()[0]
    from . import impact_step, lenses
    impact = impact_step.summary(store, run_id)
    if impact["impact_open_total"]:
        reasons.append(f"{impact['impact_open_total']} proved findings have no impact step (see impact_open)")
    work = work_reasons(store, run, scope)
    reasons += work["reasons"]
    reflect = {"lenses_open": [], "lenses_open_total": 0, "lens_groups": []}
    if not reasons and not impact["impact_open_total"]:   # reflection comes last: only a run that is otherwise complete
        reflect = lenses.summary(store, run_id)
        if reflect["lenses_open_total"]:
            reasons.append(f"{reflect['lenses_open_total']} reflection lens answers missing (record_lens; see "
                           "lenses_open)")
    return {"run_id": run_id, **reflect, **impact, "work_open": work["open"],
            "run_status": run["status"], "complete": not reasons, "incomplete_because": reasons,
            "hard_stop": stop, "warnings": [w for w in [shell_warning(store, run, scope),
                                                         session_warning(store, run_id)] if w],
            "surfaces": surfaces, **provenance_summary(store.conn, run_id),
            "cells": {"total": sum(totals.values()), "by_status": totals, "summary": honest_counts(totals),
                      "not_tested_by_reason": untested, "by_class": by_class,
                      "family_attempts": attempts,
                      "not_applicable_by": not_applicable_by(store, run_id),
                      "auto_not_applicable": store.conn.execute(
                          "SELECT COUNT(*) FROM coverage WHERE run_id=? AND status='not_applicable' AND note LIKE "
                          "'auto: not applicable - %'", (run_id,)).fetchone()[0]},
            "frontier": fr, "recon": recon,
            "rows": {"model_testing": len(mt), "model_testing_without_class": len(no_class),
                     "model_testing_without_class_ids": no_class[:30]},
            "findings_missing_report_fields": incomplete, "findings_unvalidated": unvalidated,
            "findings_with_open_class_cells": open_class, "findings_failing_checks": failing,
            "tech": tech_summary(store, run_id), "next": nxt, **({"pace": pace} if pace else {}),
            **_hint_summary(store, run_id, classes)}


def _class_list(value) -> list | None:
    if value in (None, ""):
        return None
    if isinstance(value, str):
        value = [x for x in re.split(r"[,\s]+", value.strip('[]"')) if x]
    return [str(x).strip().strip('"') for x in value] if isinstance(value, (list, tuple)) else None


@op(("run_id",), ("limit", "classes"),
    "What is left to test: cells (surface x parameter x vulnerability class) by status and class, pages still "
    "to crawl (frontier), checklist rows still model_testing, findings missing report fields or screenshots, "
    "findings whose class still has open cells, `next` (the next `limit` open cells grouped by surface, "
    "default 30, with the playbook to follow), `hard_stop` (why testing cannot continue, or null), "
    "`hints_open` (up to 10 open hints from AIRT, newest first; answer each with ack_hint), `classes` (a list of "
    "class ids: `next`, the packet and the hints are narrowed to those classes; the counts stay run-wide), "
    "`impact_open` (up to 10 proved findings with no impact step, each with the question and the harmless step; "
    "close each with record_impact, a stop line or a chained finding; `impact_open_total` counts them), "
    "`lenses_open` (reflection questions per surface group, listed once everything else is done; answer them "
    "with record_lens), `chat_spend` (the built-in chat's tokens and USD spent on this run against its per-run caps, when it has "
    "any), `related_leads` (beside the work list, never part of `next`: chain ideas from this run's findings, "
    "sibling runs of the engagement and other runs on the data folder, each with the run it came from and "
    "`scope`; an `out of scope` lead needs the analyst's approval through request_scope_amendment before anything "
    "is sent there; `related_leads_total` counts them) and `complete` (true only when nothing is left). Never end "
    "your turn while complete is false unless hard_stop is set.")
def coverage_status(run_id, limit=30, classes=None):
    store = Store(data_root())
    try:
        try:
            n = int(limit)
        except (TypeError, ValueError):
            raise OpError("limit must be an integer", "bad_input")
        out = status_data(store, run_id, n, _class_list(classes))
        try:                         # the first work packet, so a model can act without a second call
            from . import packets
            out["packet"] = packets.build(store, run_id, _class_list(classes))
        except Exception:
            out["packet"] = None
        try:                         # firewall blocks: a control that worked, and requests that were never tests
            from . import waf
            blocks = waf.summary(store, run_id)
            if blocks["blocks"]:
                out["waf"] = blocks
        except Exception:
            pass
        out["note"] = ("complete: call build_report" if out["complete"] else
                       "hard stop: say which and what the analyst can change" if out["hard_stop"] else
                       "keep testing: take `next`, send_request with test_class/test_param, then record_coverage")
        try:                         # the built-in chat's model spend for this run (all chats and workers)
            from . import review_chat
            spend = review_chat.run_spend_view(run_id)
            if spend:
                out["chat_spend"] = spend
        except Exception:
            pass
        try:                         # what lies beside the work list: labelled, tagged, never an order
            from . import leads
            out.update(leads.related(store, run_id))
        except Exception:
            out.update({"related_leads": [], "related_leads_total": 0})
        try:                         # offer the default sign-in check on a form when the power is granted
            from . import hints
            out = hints.attach(out, hints.default_sign_in_offer(store, run_id))
        except Exception:
            pass
        return out
    finally:
        store.close()


# ------------------------------------------------------------------ add_surface
@op(("run_id", "method", "path"), ("params",),
    "Register an endpoint you know about (from JS, an API doc, a tool) so it gets test cells. path is a path "
    "or a full in-scope URL; params is a JSON list of names or {name, location (query|body|path|json), "
    "type_hint (text|numeric|password|file)}. Passive, scope-checked, sends nothing.")
def add_surface(run_id, method, path, params=None):
    store = Store(data_root())
    try:
        _, scope = _run_scope(store, run_id)
        plist = params
        if isinstance(plist, str) and plist.strip():
            try:
                plist = json.loads(plist)
            except ValueError:
                plist = [x for x in re.split(r"[,\s]+", plist) if x]
        if plist in (None, ""):
            plist = []
        if not isinstance(plist, list):
            raise OpError("params must be a list", "bad_input")
        from urllib.parse import urljoin
        url = urljoin(scope.primary_origin + "/", str(path).strip())
        ok, why = scope.check_url(url)
        if not ok:
            raise OpError(f"{blank_query(url)} is out of scope: {why}", "out_of_scope")
        sid, new = register_surface(store, scope, run_id, method, url, plist, "manual")
        store.emit(run_id, "coverage.surface_added", {"surface_id": sid, "method": str(method).upper(),
                                                      "path": path_template(urlsplit(url).path)})
        r = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=?", (run_id, sid)).fetchone()
        return {"run_id": run_id, **surface_view(r), "new_cells": new}
    finally:
        store.close()


# ------------------------------------------------------------------ record_coverage
def _ev_ids(c: dict, i: int) -> list[str]:
    from .review import id_list
    try:
        return id_list(c.get("evidence_ids"))
    except OpError as e:
        raise OpError(f"cells[{i}]: {e}", "bad_coverage")


def _workflow_templates(store: Store, run_id: str, s) -> list[str]:
    """Path templates of a workflow surface's steps (a workflow cell accepts evidence from any step)."""
    if s["method"] != "WORKFLOW":
        return []
    w = store.conn.execute("SELECT steps FROM workflows WHERE run_id=? AND surface_id=?", (run_id, s["id"])).fetchone()
    out = []
    for st in json.loads((w["steps"] if w else None) or "[]"):
        try:
            out.append(path_template(urlsplit(str(st.get("url") or "")).path))
        except ValueError:
            continue
    return out


def _ev_matches(store: Store, run_id: str, ev_id: str, template: str, note: str, templates=()) -> dict | None:
    if template.startswith(("host:", "svc:")):        # infrastructure surface: evidence of a recon operation
        from . import assets
        return assets.evidence_covers(store, ev_id, template)
    info = findings.evidence_request(store, ev_id)
    if not info:
        return None
    ok = {template, *templates}
    if info["adapter"] == "send_request":
        return info if path_template(urlsplit(info["url"]).path) in ok else None
    for u in re.findall(r"https?://[^\s'\"<>]+", note or ""):      # run_shell: the note names the tool and URL
        if path_template(urlsplit(u).path) in ok:
            return {"adapter": "run_shell", "method": "GET", "url": u}
    return None


MATRIX_MAX_TEXT = 200


def _check_matrix(store: Store, run_id: str, s, raw, status: str, bad) -> tuple[list[dict], list[str]]:
    """access_control_matrix cells: one request per session of the run, and anonymous, each with the outcome the
    analyst's access model expects and the one observed. tested_clean needs every pair to agree; vulnerable needs
    at least one that does not."""
    names = session_names(store, run_id)
    if len(names) < 2:
        raise bad("access_control_matrix needs at least two sessions in the run (session_list); sign in as two "
                  "accounts first (session_from_account, request_browser_login)")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            raise bad("matrix must be a JSON list")
    if not isinstance(raw, list) or not raw:
        raise bad("access_control_matrix needs matrix: [{session, expected, observed, evidence_id}] with one entry "
                  f"for each of {['anonymous', *names]}")
    entries, ids, seen = [], [], set()
    for k, m in enumerate(raw):
        if not isinstance(m, dict):
            raise bad(f"matrix[{k}] must be an object")
        sess = str(m.get("session") or "").strip() or "anonymous"
        exp, obs = str(m.get("expected") or "").strip(), str(m.get("observed") or "").strip()
        ev = str(m.get("evidence_id") or "").strip()
        if sess != "anonymous" and sess not in names:
            raise bad(f"matrix[{k}]: unknown session '{sess}'; the run has {names}")
        if not exp or not obs or len(exp) > MATRIX_MAX_TEXT or len(obs) > MATRIX_MAX_TEXT:
            raise bad(f"matrix[{k}] needs a short expected and observed outcome (for example allow/deny, 200/403)")
        if not ev:
            raise bad(f"matrix[{k}] needs the evidence_id of the request made as {sess}")
        info = _ev_matches(store, run_id, ev, s["path_template"], "")
        if not info or info.get("adapter") != "send_request":
            raise bad(f"matrix[{k}]: evidence {ev} is not a send_request to {s['path_template']} from this run")
        if (info.get("session") or "anonymous") != sess:
            raise bad(f"matrix[{k}]: evidence {ev} was sent as '{info.get('session') or 'anonymous'}', not as {sess}")
        seen.add(sess)
        ids.append(ev)
        entries.append({"session": sess, "expected": redact.scrub(exp), "observed": redact.scrub(obs),
                        "evidence_id": ev, "agrees": exp.casefold() == obs.casefold()})
    missing = [n for n in ["anonymous", *names] if n not in seen]
    if missing:
        raise bad(f"matrix lacks a request as {missing}; every session of the run and anonymous must be tested")
    differs = [e for e in entries if not e["agrees"]]
    if status == "tested_clean" and differs:
        raise bad(f"tested_clean needs observed == expected for every session; {len(differs)} differ "
                  f"({[e['session'] for e in differs]}): record vulnerable with a finding, or correct the matrix")
    if status == "vulnerable" and not differs:
        raise bad("vulnerable needs at least one session whose observed outcome differs from the expected one")
    return entries, ids


@op(("run_id", "cells"), (),
    "Close test cells. cells is a JSON list (max 200) of {surface_id, param ('*' for the endpoint), vuln_class, "
    "status (tested_clean|vulnerable|not_applicable|blocked|open), evidence_ids, finding_id, note, matrix}. "
    "tested_clean and vulnerable need at least one evidence id from this run whose request URL path matches "
    "the surface (run_shell evidence is accepted when the note names the tool and the URL; tested_clean without "
    "evidence_ids takes the requests AIRT counted for that cell, such as a sweep's); vulnerable also "
    "needs finding_id (the affected URL is added to that finding); not_applicable needs a note of at least "
    "15 characters saying what the answer showed, and is refused with not_shown until one request of that class "
    "has reached the cell (send_request with test_class, test_param and test_family, or a sweep), with "
    "applies_here where the class has something to work on (an input class on a parameter the surface takes, "
    "object access on a route with an id, jwt on a page not shown to answer without a session once a token is "
    "held), and with evidence_elsewhere when the evidence named is not a request to that surface (header-level "
    "classes exempt); tested_clean and not_applicable are refused with session_untried on a page that only "
    "turned requests without a cookie session away while the run holds one; "
    "blocked needs a note naming the refusal (out_of_scope, budget_exhausted, ...; "
    "needs_session when the surface only answers a signed-in session the run does not have: such a cell was not "
    "tested, so never record it tested_clean). "
    "tested_clean is refused with depth_not_met until requests to that surface, parameter and class (send_request "
    "with test_family; imported toolbelt runs count as the families their catalog entry declares) cover at least "
    "the class's min_families distinct families; the error lists the missing ones. vulnerable needs only one "
    "proving request. For class access_control_matrix, matrix is [{session ('anonymous' or a jar name), expected, "
    "observed, evidence_id}] with one entry for anonymous and each session of the run. "
    "With more than one cell, the valid cells are saved and each refused one comes back in rejected: "
    "[{index, surface, param, vuln_class, code, error}]; when every cell is refused (or the call has one cell) "
    "the first cell's error is raised and nothing is saved (bad_coverage names its index).")
def record_coverage(run_id, cells):
    if isinstance(cells, str):
        try:
            cells = json.loads(cells)
        except ValueError:
            pass                                    # the check below reports it
    if not isinstance(cells, list) or len(cells) < 2 or len(cells) > MAX_CELLS:
        return _record_cells(run_id, cells)
    rejected, valid, errors = [], [], []
    for i, c in enumerate(cells):
        try:
            _record_cells(run_id, [c], dry_run=True)
        except OpError as e:
            errors.append(e)
            rejected.append({"index": i, "surface": str(c.get("surface_id") or "") if isinstance(c, dict) else "",
                             "param": (str(c.get("param") or "*").strip() or "*") if isinstance(c, dict) else "",
                             "vuln_class": str(c.get("vuln_class") or "") if isinstance(c, dict) else "",
                             "code": e.code, "error": str(e).replace("cells[0]", f"cells[{i}]", 1)})
        else:
            valid.append(c)
    if not valid:
        raise errors[0]
    return _record_cells(run_id, valid, rejected=rejected)


def _record_cells(run_id, cells, dry_run=False, rejected=None):
    if isinstance(cells, str):
        try:
            cells = json.loads(cells)
        except ValueError as e:
            raise OpError(f"cells must be a JSON list: {e}", "bad_input")
    if not isinstance(cells, list) or not cells:
        raise OpError("cells must be a non-empty list", "bad_input")
    if len(cells) > MAX_CELLS:
        raise OpError(f"at most {MAX_CELLS} cells per call", "bad_input")
    store = Store(data_root())
    try:
        store.get_run(run_id)
        from . import sessions
        plan = []
        held = sessions.ever(store, run_id)
        answers = None                              # (method, template) -> [(session, status)], read once if needed
        for i, c in enumerate(cells):
            def bad(msg, i=i):
                return OpError(f"cells[{i}]: {msg}", "bad_coverage")
            if not isinstance(c, dict):
                raise bad("must be an object")
            sid, cls = str(c.get("surface_id") or "").strip(), str(c.get("vuln_class") or "").strip()
            param, status = str(c.get("param") or "*").strip() or "*", str(c.get("status") or "").strip()
            note = str(c.get("note") or "").strip()
            if status not in STATUSES:
                raise bad(f"status must be one of {list(STATUSES)}")
            if cls not in class_order():
                raise bad(f"vuln_class must be one of {class_order()}")
            s = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=?", (run_id, sid)).fetchone()
            if not s:
                raise bad(f"unknown surface_id '{sid}' (see coverage_status.next)")
            cell = store.conn.execute("SELECT * FROM coverage WHERE run_id=? AND surface_id=? AND param=? "
                                      "AND vuln_class=?", (run_id, sid, param, cls)).fetchone()
            if not cell:
                raise bad(f"no cell for surface {sid}, param '{param}', class {cls}; add_surface it first")
            ids = _ev_ids(c, i)
            if not ids and status == "tested_clean":
                # The requests AIRT counted for this cell, when none is named. A cell of a host or a service is
                # closed with the recon result that covered it, and that one is always named.
                ids = [r[0] for r in store.conn.execute(
                    "SELECT DISTINCT evidence_id FROM coverage_attempts WHERE run_id=? AND surface_id=? AND param=? "
                    "AND vuln_class=? AND source='send_request' ORDER BY id LIMIT ?",
                    (run_id, sid, param, cls, ATTEMPT_EVIDENCE_MAX))]
            matrix = None
            if cls == "access_control_matrix" and status in ("tested_clean", "vulnerable"):
                matrix, mids = _check_matrix(store, run_id, s, c.get("matrix"), status, bad)
                ids = list(dict.fromkeys(ids + mids))
            from .review import _own_evidence
            try:
                _own_evidence(store, run_id, ids)
            except OpError as e:
                raise bad(str(e))
            matched, depth = None, None
            if status in ("tested_clean", "vulnerable"):
                wf_templates = _workflow_templates(store, run_id, s)
                for ev in ids:
                    match = _ev_matches(store, run_id, ev, s["path_template"], note, wf_templates)
                    matched = matched or match
                if not matched and s["method"] in ("HOST", "SERVICE"):
                    raise bad(f"{status} needs the evidence id of a recon operation that covered "
                              f"{s['path_template']} (scan_ports, identify_service, audit_tls, probe_web, ...)")
                if not matched:
                    raise bad(f"{status} needs an evidence id whose request URL path matches {s['path_template']} "
                              "(send_request evidence, or run_shell evidence with a note naming the tool and URL)")
            if s["method"] in ("HOST", "SERVICE") and status in ("tested_clean", "not_applicable"):
                from . import assets
                where = assets.surface_target(s["path_template"]) or {}
                try:
                    assets.require_recon_requested(_run_scope(store, run_id)[1],
                                                   f"closing {cls} on {s['path_template']} as {status}")
                    assets.require_recon_complete(store, run_id, _run_scope(store, run_id)[1],
                                                  where.get("host") or where.get("address") or "",
                                                  f"closing {cls} on {s['path_template']}")
                except OpError as e:
                    raise OpError(f"cells[{i}]: {e}", e.code)
            web = s["method"] not in INFRA_METHODS
            if web and held and status in ("tested_clean", "not_applicable"):
                if answers is None:
                    answers = surface_answers(store, run_id)
                why = None if for_strangers(s) else session_untried(
                    s["method"], answers.get((s["method"], s["path_template"])) or [], held)
                if why:
                    raise OpError(f"cells[{i}]: session_untried: {s['method']} {s['path_template']} {why}",
                                  "session_untried")
            if status == "tested_clean" and class_families(cls):
                cell_ev = list(dict.fromkeys(ids + json.loads(cell["evidence_ids"] or "[]")))
                d = depth_state(store, run_id, sid, param, cls, cell_ev)
                if not d["met"]:
                    from . import waf
                    n_blocked = waf.blocked_count(store, run_id, cell_ev)
                    fw = (f" The firewall blocked {n_blocked} request(s) on this cell; a blocked request does not "
                          "count as a family." if n_blocked else "")
                    raise OpError(
                        f"cells[{i}]: depth_not_met: {cls} needs requests covering {d['min']} distinct payload "
                        f"families before tested_clean ({len(d['tried'])} tried: {d['tried'] or 'none'}). Missing "
                        f"families: {d['missing']}. Send requests with test_class={cls}, test_param and "
                        "test_family for them (the skill " + playbook_skill(cls) + " describes each), then record "
                        "again. not_applicable is for a class that has nothing to work on here, shown by a request "
                        "of the class; it is not a way past the floor." + fw,
                        "depth_not_met")
                depth = "met"
            fid = str(c.get("finding_id") or "").strip() or None
            if status == "vulnerable":
                f = store.conn.execute("SELECT run_id, review_status FROM findings WHERE id=?", (fid,)).fetchone() \
                    if fid else None
                if not f or f["run_id"] != run_id:
                    raise bad("vulnerable needs finding_id of a finding in this run (propose_finding first)")
                if f["review_status"] in ("duplicate", "false_positive", "model_false_positive"):
                    raise bad(f"finding {fid} is {f['review_status']}; use a live finding")
            if status == "not_applicable" and len(note) < 15:
                raise bad("not_applicable needs a note of at least 15 characters saying why")
            if status == "not_applicable" and s["method"] not in INFRA_METHODS and not class_tried(
                    store, run_id, sid, param, cls, ids, cell["matrix_json"]):
                fams = [f["id"] for f in class_families(cls)]
                how = (f"test_class={cls}, test_param={param} and a test_family ({', '.join(fams)})" if fams else
                       f"test_class={cls} and test_param={param}")
                raise OpError(
                    f"cells[{i}]: not_shown: no request of class {cls} has reached this cell, so nothing shows the "
                    f"class does not apply here. Send one first (send_request with {how}; sweep_surface or "
                    "sweep_param where the class has a sweep), read the answer, then record not_applicable with "
                    "what it showed, or go on to the depth floor. AIRT closes by itself the classes whose "
                    "technology the run never saw. A request that is refused makes the cell blocked with that "
                    "refusal code, never not_applicable.", "not_shown")
            if status == "not_applicable" and web:
                if answers is None:
                    answers = surface_answers(store, run_id)
                why = applies_here(s, param, cls, held, answers.get((s["method"], s["path_template"])) or [])
                if why:
                    raise OpError(
                        f"cells[{i}]: applies_here: {why} Test it to its depth floor (record tested_clean, or "
                        "vulnerable with a finding), or record blocked with the refusal code if AIRT refused the "
                        "requests. Encoded or filtered output is a clean result at the floor, not an absent class. "
                        "not_applicable is for a class that has nothing to work on here.", "applies_here")
                if ids and cls not in SITE_WIDE_CLASSES:
                    wf_templates = _workflow_templates(store, run_id, s)
                    if not any(_ev_matches(store, run_id, ev, s["path_template"], note, wf_templates) for ev in ids):
                        raise OpError(
                            f"cells[{i}]: evidence_elsewhere: none of {', '.join(ids[:3])} is a request to "
                            f"{s['path_template']}. What one page's answer shows says nothing about another's: name "
                            "the evidence of the request of this class that reached this cell (or none: AIRT knows "
                            "which request that was), and say in the note what that answer showed. Header-level "
                            "classes (" + ", ".join(sorted(SITE_WIDE_CLASSES)) + ") may name another page's answer.",
                            "evidence_elsewhere")
            if status == "blocked":
                hay = (note + " " + " ".join(json.dumps(findings.evidence_request(store, e) or {}) for e in ids)).lower()
                if not note or not any(t in hay for t in REFUSALS):
                    raise bad("blocked needs a note naming the refusal, one of: " + ", ".join(REFUSALS))
                if "needs_session" in note.lower() and held:
                    raise bad(f"needs_session is for a run that never had a session; this run has had "
                              f"{', '.join(held[:5])}: test the cell with session=<name> and record what the response "
                              "shows. If that session is gone, open it again first (session_reopen); if the sign-in no "
                              "longer answers, the code is target_unavailable")
            plan.append((s, param, cls, status, ids, fid, redact.scrub(note)[:1000], matched, depth, matrix))
        if dry_run:
            return None
        with store.tx():
            for s, param, cls, status, ids, fid, note, matched, depth, matrix in plan:
                old = json.loads(store.conn.execute(
                    "SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param=? AND vuln_class=?",
                    (run_id, s["id"], param, cls)).fetchone()[0] or "[]")
                merged = list(dict.fromkeys(old + ids))
                store.conn.execute(
                    "UPDATE coverage SET status=?, evidence_ids=?, finding_id=?, note=?, updated_at=?, depth=?, "
                    "matrix_json=COALESCE(?, matrix_json) WHERE run_id=? AND surface_id=? AND param=? AND vuln_class=?",
                    (status, json.dumps(merged), fid, note, now_iso(), depth,
                     json.dumps(matrix) if matrix is not None else None, run_id, s["id"], param, cls))
                if status == "vulnerable":
                    findings.add_instance(store, fid, method=(matched or {}).get("method") or s["method"],
                                          url=(matched or {}).get("url") or s["example_url"] or "",
                                          param="" if param == "*" else param, evidence_ids=ids)
            store.emit(run_id, "coverage.recorded", {"cells": len(plan),
                                                     "by_status": _count([p[3] for p in plan])})
            closed = auto_annotate_rows(store, run_id)
        st = status_data(store, run_id, 5)
        from . import hints
        res = {"run_id": run_id, "recorded": len(plan), "open_remaining": st["cells"]["by_status"]["open"],
               "frontier_queued": st["frontier"]["queued"], "rows_closed_from_coverage": closed,
               "complete": st["complete"], "next": st["next"]}
        if rejected:
            res["rejected"] = rejected
        answered = hints.resolve_by_cells(store, run_id, [(p[0]["id"], p[1]) for p in plan])
        if answered:
            res["hints_answered"] = answered
        return hints.attach(res, hints.observe_cells(store, run_id, [(p[0]["id"], p[1]) for p in plan]))
    finally:
        store.close()


def _count(items) -> dict:
    out: dict = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return out


def auto_annotate_rows(store: Store, run_id: str) -> list[str]:
    """P4b: a model_testing row mapped (by its WSTG id) to a vulnerability class gets a model-proposed verdict
    once every cell of that class is closed. AIRT's own verdict stays untouched."""
    closed = []
    for r in store.list_rows(run_id):
        if r["state"] != "model_testing":
            continue
        cls = class_for_wstg(wstg_id(r))
        if not cls:
            continue
        cells = store.conn.execute("SELECT status, evidence_ids, finding_id FROM coverage WHERE run_id=? "
                                   "AND vuln_class=?", (run_id, cls)).fetchall()
        if not cells or any(c["status"] == "open" for c in cells):
            continue
        by = _count([c["status"] for c in cells])
        ev = list(dict.fromkeys(e for c in cells for e in json.loads(c["evidence_ids"] or "[]")))
        fids = sorted({c["finding_id"] for c in cells if c["status"] == "vulnerable" and c["finding_id"]})
        if fids:
            verdict, note = "fail", f"vulnerable ({', '.join(fids)})"
        elif by.get("blocked"):
            verdict, note = "inconclusive", f"{by['blocked']} cell(s) were blocked"
        elif by.get("tested_clean"):
            verdict, note = "pass", f"{by['tested_clean']} cell(s) tested clean"
        else:
            verdict, note = "not_applicable", "every cell was recorded as not applicable"
        note = (f"auto-proposed from coverage of class {cls} ({len(cells)} cells: {note}); "
                "class-wide evidence, not specific to this row")
        store.insert("row_annotations", dict(run_id=run_id, row_id=r["row_id"], proposed_verdict=verdict,
                                             evidence_ids=json.dumps(ev[:50]), note=note, author="coverage",
                                             created_at=now_iso()))
        store.update_row(run_id, r["row_id"], "row.annotated",
                         {"proposed_verdict": verdict, "evidence": ev[:50], "auto": True, "vuln_class": cls},
                         state="annotated", needs=None,
                         reason=f"model-annotated from coverage (proposed {verdict}); AIRT verdict not assessed")
        closed.append(r["row_id"])
    return closed


# ------------------------------------------------------------------ complete_run (P4b)
@op(("run_id",), ("note",),
    "End an autonomous run when the work is done: refused with coverage_incomplete unless coverage_status "
    "says complete or reports a hard stop, and with markers_open while a placed proof marker has no removed or "
    "left_by_agreement record. The run otherwise stays active after the worker ends. "
    "Then call build_report.")
def complete_run(run_id, note=""):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        if run["status"] in ("finished", "stopped"):
            return {"run_id": run_id, "status": run["status"], "note": "the run has already ended"}
        from . import markers
        left = markers.open_ids(store, run_id)
        if left:
            raise OpError("proof markers are still in the target: " + ", ".join(left) + "; remove each (send its undo "
                          "request) and record it with record_marker_cleanup", "markers_open")
        st = status_data(store, run_id, 10)
        if not st["complete"] and not st["hard_stop"] and st["impact_open_total"]:
            raise OpError(f"{st['impact_open_total']} proved findings have no impact step: for each finding in "
                          "coverage_status impact_open take the harmless step it names, then record_impact (outcome "
                          "shown with evidence ids, or not_reachable / not_permitted with a reason of 20+ characters), "
                          "or record_stop_line, or chain a finding from it with propose_finding(chained_from)",
                          "impact_open")
        if not st["complete"] and not st["hard_stop"] and st["lenses_open_total"]:
            raise OpError(f"{st['lenses_open_total']} reflection lens answers are missing: answer each lens in "
                          "coverage_status lenses_open with record_lens (evidence ids, or a reason of 20+ characters), "
                          "testing anything the reflection turns up first", "lenses_open")
        if not st["complete"] and not st["hard_stop"]:
            raise OpError("coverage is incomplete (" + "; ".join(st["incomplete_because"]) + "); keep testing "
                          "with coverage_status, or ask the analyst to stop the run", "coverage_incomplete")
        reason = "coverage complete" if st["complete"] else f"hard stop: {st['hard_stop']}"
        store.set_run_status(run_id, "finished", reason, {"completed_by": "complete_run",
                                                          "note": redact.scrub(str(note or ""))[:300]})
        from . import runner
        runner.cleanup_if_configured(store, run_id)             # sealed runner: remove containers and network
        return {"run_id": run_id, "status": "finished", "reason": reason, "next_action": f"build_report --run-id {run_id}"}
    finally:
        store.close()


# ------------------------------------------------------------------ the stop gate
def _gate_text(st: dict) -> str:
    nxt = []
    for g in st["next"]:
        for c in g["cells"]:
            nxt.append(f"{g['method']} {g['example_url'] or g['path_template']} {c['param']}/{c['vuln_class']}")
    lens = (f"{st['impact_open_total']} proved findings have no impact step (impact_open; record_impact). "
            if st.get("impact_open_total") else "")
    lens += (f"{st['lenses_open_total']} reflection lens answers missing (record_lens; read the airt-method skill). "
             if st.get("lenses_open_total") else "")
    return (lens + f"AIRT coverage gate: {st['cells']['by_status']['open']} open test cells, {st['frontier']['queued']} "
            f"pages not crawled, {st['rows']['model_testing']} checklist rows untested, "
            f"{len(st['findings_missing_report_fields'])} findings missing report fields, "
            f"{len(st['findings_failing_checks'])} findings failing reviewer checks. "
            f"Next: {'; '.join(nxt[:5]) or 'see coverage_status'}. Keep testing; call coverage_status for the "
            "full list. Stop only when coverage_status says complete or a hard stop applies.")


def _fingerprint(st: dict) -> str:
    raw = f"{st['cells']['by_status']['open']}|{st['frontier']['queued']}|{st['rows']['model_testing']}|" \
          f"{len(st['findings_missing_report_fields'])}|{st['cells']['by_status']['vulnerable']}|"           f"{st['cells']['family_attempts']}|{len(st['findings_failing_checks'])}|{st.get('lenses_open_total', 0)}|{st.get('impact_open_total', 0)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _release(store: Store, run_id: str, reason: str) -> None:
    r = store.conn.execute("SELECT released FROM gate_state WHERE run_id=?", (run_id,)).fetchone()
    if r and r["released"] == reason:
        return
    with store.tx():
        store.conn.execute("INSERT INTO gate_state(run_id,blocks,fingerprint,released,updated_at) VALUES (?,0,NULL,?,?) "
                           "ON CONFLICT(run_id) DO UPDATE SET released=excluded.released, updated_at=excluded.updated_at",
                           (run_id, reason, now_iso()))
        store.emit(run_id, "coverage.gate_released", {"reason": reason})


def session_runs(session_id) -> list[str] | None:
    """The runs a client session named in an AIRT call: the guard hook keeps the list per session. None when
    nothing can be said (no session id, or no guard hook has run on this data folder); an empty list for a
    session that never called AIRT."""
    if not session_id:
        return None
    from . import guard
    folder = data_root() / "guard"
    if not folder.is_dir():
        return None
    record = guard._read(guard._session_file(str(session_id)))
    if record:
        return [str(r) for r in record.get("runs") or []]
    return [] if (folder / "heartbeat.json").is_file() else None


def find_active_run(store: Store, only: list[str] | None = None) -> str | None:
    """Latest running or active autonomous run with a live approval and activity in the last 12 hours. `only`
    narrows the search to these runs."""
    from . import authz
    now = datetime.now(timezone.utc)
    cands = store.conn.execute(
        "SELECT r.run_id, COALESCE((SELECT MAX(ts_utc) FROM events e WHERE e.run_id=r.run_id), r.created_at) last "
        "FROM runs r WHERE r.status NOT IN ('finished','stopped','stopping','paused') ORDER BY last DESC").fetchall()
    for c in cands:
        if only is not None and c["run_id"] not in only:
            continue
        try:
            last = datetime.fromisoformat(str(c["last"]).replace("Z", "+00:00"))
            if last.tzinfo is None:
                last = last.replace(tzinfo=timezone.utc)
            if now - last > ACTIVE_WITHIN:
                continue
            run, scope = _run_scope(store, c["run_id"])
            if not scope.autonomous:
                continue
            ok, _, _ = authz.is_authorized(store, run, "active")
            if ok:
                return c["run_id"]
        except Exception:
            continue
    return None


def gate_decision(store: Store, run_id: str | None = None, session_id: str | None = None) -> dict:
    """{'block': bool, 'reason': text, 'run_id': id|None, 'why_allowed': str|None}. Never raises for a
    missing run: no active run means the stop is allowed. With a session id the decision is about the runs that
    session named, never about another session's run on the same data folder."""
    if os.environ.get("AIRT_NO_STOP_GATE") == "1":
        return {"block": False, "reason": "", "run_id": run_id, "why_allowed": "AIRT_NO_STOP_GATE=1"}
    own = None if run_id else session_runs(session_id)
    run_id = run_id or find_active_run(store, own)
    if not run_id:
        return {"block": False, "reason": "", "run_id": None, "why_allowed": "no active autonomous run"
                + ("" if own is None else " of this session")}
    run, scope = _run_scope(store, run_id)
    if not scope.autonomy.get("stop_gate", True):
        _release(store, run_id, "manifest autonomy.stop_gate is false")
        return {"block": False, "reason": "", "run_id": run_id, "why_allowed": "stop_gate disabled in the manifest"}
    st = status_data(store, run_id, 5)
    if st["hard_stop"]:
        _release(store, run_id, f"hard stop: {st['hard_stop']}")
        return {"block": False, "reason": "", "run_id": run_id, "why_allowed": f"hard stop: {st['hard_stop']}"}
    if st["complete"]:
        return {"block": False, "reason": "", "run_id": run_id, "why_allowed": "coverage complete"}
    fp = _fingerprint(st)
    g = store.conn.execute("SELECT * FROM gate_state WHERE run_id=?", (run_id,)).fetchone()
    same = bool(g and g["fingerprint"] == fp)
    if same and g["released"] == "no progress":
        return {"block": False, "reason": "", "run_id": run_id, "why_allowed": "no progress (gate released)"}
    if same and g["blocks"] >= GATE_MAX_BLOCKS:
        _release(store, run_id, "no progress")
        return {"block": False, "reason": "", "run_id": run_id,
                "why_allowed": f"no progress across {GATE_MAX_BLOCKS} blocks"}
    blocks = g["blocks"] + 1 if same else 1
    with store.tx():
        store.conn.execute("INSERT INTO gate_state(run_id,blocks,fingerprint,released,updated_at) VALUES (?,?,?,NULL,?) "
                           "ON CONFLICT(run_id) DO UPDATE SET blocks=excluded.blocks, fingerprint=excluded.fingerprint, "
                           "released=NULL, updated_at=excluded.updated_at", (run_id, blocks, fp, now_iso()))
    return {"block": True, "reason": _gate_text(st) + _leads_text(store, run_id), "run_id": run_id,
            "why_allowed": None, "blocks": blocks}


def _leads_text(store: Store, run_id: str) -> str:
    """The labelled "Related leads" section after the gate's own text. It is never part of `Next:`."""
    try:
        from . import leads
        text = leads.section(leads.related(store, run_id, 3))
        return "\n" + text if text else ""
    except Exception:
        return ""


def _notice_run(store: Store, decision: dict, session_id) -> str | None:
    """The run whose related leads a turn that ends may hear about: the one the gate decided on, else the last
    run this session named (a paused or finished run is no longer active, and is still the session's own)."""
    if decision.get("run_id"):
        return decision["run_id"]
    for run_id in reversed(session_runs(session_id) or []):
        if store.conn.execute("SELECT 1 FROM runs WHERE run_id=?", (run_id,)).fetchone():
            return run_id
    return None


def hook_stop_main(stdin_text: str | None = None) -> int:
    """`airt hook-stop`: Claude Code Stop hook. Prints a block decision; or, when the turn may end and the
    session's run has related leads this session has not heard yet, a message that lists them; or nothing.
    ANY error means nothing printed and exit 0: the gate must never trap the user."""
    store = None
    try:
        try:
            event = json.loads(stdin_text if stdin_text is not None else sys.stdin.read() or "{}")
        except ValueError:
            return 0                                    # malformed input: let the stop through
        session_id = event.get("session_id") if isinstance(event, dict) else None
        store = Store(data_root())
        d = gate_decision(store, session_id=str(session_id) if session_id else None)
        if d["block"]:
            sys.stdout.write(json.dumps({"decision": "block", "reason": d["reason"]}) + "\n")
            sys.stdout.flush()
        elif os.environ.get("AIRT_NO_STOP_GATE") != "1":   # the turn ends: say the related leads once, as a note
            from . import leads
            run_id = _notice_run(store, d, session_id)
            text = leads.notice(store, run_id, str(session_id) if session_id else None) if run_id else ""
            if text:
                sys.stdout.write(json.dumps({"systemMessage": text}) + "\n")
                sys.stdout.flush()
    except Exception:
        return 0
    finally:
        if store:
            try:
                store.close()
            except Exception:
                pass
    return 0
