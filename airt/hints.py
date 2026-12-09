"""Agentic hints (P13): AIRT notices, the model decides.

This module holds the hint catalog loader (catalog/hints.yaml), the observation functions (small pure functions over
data AIRT already has), and later the delivery and tracking of hints. A hint is a nudge; it never sets a verdict,
sends a request or closes a cell.
"""
from __future__ import annotations

import json
import re
import secrets
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import yaml

from . import coverage, observe, redact, review_skills
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "hints.yaml"
SCOPES = ("param", "surface", "run")
# observation -> allowed `values` (None: the hint takes no values)
OBSERVATIONS = {
    "param_role": ("url", "path", "file", "page", "template", "locale", "id", "amount", "date", "email", "text", "flag"),
    "value_reflected": None,
    "response_kind": ("error", "redirect", "json_as_html", "api_docs", "directory_listing"),
    "cookie_content": ("base64", "url", "hex", "jwt"),
    "form_kind": ("secret", "value", "file", "no_csrf_token"),
    "channel_pair": None,
    "method_accepts": None,
    "body_format": ("json", "xml", "form", "multipart"),
    "graphql_map": None,
    "class_hit": None,
    "class_tested_once": None,
    "auth_scheme": ("cookie", "bearer", "api_key", "mixed"),
    "source_artifacts": None,
    "sessions": ("two_or_more",),
    "crawl_done": None,
    "transport": None,
    "component_lead": None,
    "secret_lead": None,
    "default_sign_in": None,            # raised by a bespoke gate (default_sign_in_offer), never by generic fire
    "sweep_lead": None,                 # a sweep saw a weaker or unreproduced signal on a cell (airt/sweep.py)
    "token_captured": None,             # a bearer token was captured into a token jar (airt/probe.py)
    "session_gained": None,             # a sign-in flaw gave the run a session of its own (airt/probe.py)
    "api_resource": None,               # a REST-style API resource joined the map (airt/coverage.py register_surface)
}


def _bad(msg: str):
    raise OpError(f"hints.yaml: {msg}", "bad_catalog")


def validate(doc: dict) -> dict:
    """Check a loaded catalog document; returns {hints: [...], lenses: [...]} or raises bad_catalog."""
    if not isinstance(doc, dict) or int(doc.get("version") or 0) != 1:
        _bad("expected a mapping with version: 1")
    lenses = doc.get("lenses") or []
    lens_ids: list[str] = []
    for lens in lenses:
        if not isinstance(lens, dict) or not str(lens.get("id") or "").strip() or not str(lens.get("question") or "").strip():
            _bad("every lens needs an id and a question")
        if lens["id"] in lens_ids:
            _bad(f"duplicate lens id {lens['id']}")
        lens_ids.append(lens["id"])
    classes, skills = set(coverage.class_entries()), set(review_skills.names())
    seen: set[str] = set()
    hints = doc.get("hints") or []
    if not hints:
        _bad("no hints")
    for h in hints:
        if not isinstance(h, dict) or not str(h.get("id") or "").strip():
            _bad("every hint needs an id")
        hid = h["id"]
        if hid in seen:
            _bad(f"duplicate hint id {hid}")
        seen.add(hid)
        when = h.get("when")
        obs = when.get("observation") if isinstance(when, dict) else None
        if obs not in OBSERVATIONS:
            _bad(f"{hid}: unknown observation {obs!r}; use one of {sorted(OBSERVATIONS)}")
        values = when.get("values")
        if values is not None:
            allowed = OBSERVATIONS[obs]
            if allowed is None or not isinstance(values, list) or not values or not set(values) <= set(allowed):
                _bad(f"{hid}: values {values!r} are not valid for {obs} (allowed: {allowed})")
        if not str(h.get("say") or "").strip():
            _bad(f"{hid}: say is empty")
        if h.get("scope") not in SCOPES:
            _bad(f"{hid}: scope must be one of {SCOPES}")
        consider = h.get("consider") or []
        if not isinstance(consider, list):
            _bad(f"{hid}: consider must be a list")
        for c in consider:
            if c not in classes and c not in lens_ids:
                _bad(f"{hid}: consider {c!r} is neither a class id nor a lens id")
        if h.get("skill") not in skills:
            _bad(f"{hid}: skill {h.get('skill')!r} is not a skill directory of this kit")
    return {"hints": list(hints), "lenses": list(lenses)}


@lru_cache(maxsize=1)
def _load() -> dict:
    try:
        doc = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        _bad(f"cannot read the catalog: {e}")
    return validate(doc)


def catalog() -> dict:
    return _load()


def hints() -> list[dict]:
    return _load()["hints"]


def lenses() -> list[dict]:
    return _load()["lenses"]


def hint_by_id(hint_id: str) -> dict | None:
    return next((h for h in hints() if h["id"] == hint_id), None)


# ------------------------------------------------------------------ delivery and tracking
MAX_DELIVERED = 8          # hints attached to one op result; the rest stay open in the run's list


def surface_key(method: str, url_or_path: str) -> str:
    return f"{str(method or 'GET').upper()[:10]} {coverage.path_template(urlsplit(str(url_or_path)).path or '/')}"


def _raise(store: Store, run_id: str, hint: dict, target: str) -> dict | None:
    """Record one hint instance for (hint, target); None when it already fired (once per scope target)."""
    target = redact.scrub(target)[:300]
    inst = "HN-" + secrets.token_hex(4)
    ts = now_iso()
    with store.tx():
        cur = store.conn.execute(
            "INSERT OR IGNORE INTO hints(run_id,id,hint_id,target,say,consider,skill,status,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,'open',?,?)",
            (run_id, inst, hint["id"], target, " ".join(str(hint["say"]).split()), json.dumps(hint.get("consider") or []),
             hint["skill"], ts, ts))
        if not cur.rowcount:
            return None
        store.emit(run_id, "hint.raised", {"hint_id": inst, "id": hint["id"], "target": target})
    return {"hint_id": inst, "id": hint["id"], "say": " ".join(str(hint["say"]).split()),
            "consider": list(hint.get("consider") or []), "skill": hint["skill"], "target": target}


def fire(store: Store, run_id: str, observation: str, values=None, surface: str | None = None,
         param: str | None = None) -> list[dict]:
    """Raise every catalog hint for `observation` whose `values` match (any value when the hint lists none), once per
    its scope target: param = surface and parameter, surface = surface, run = the run."""
    got = set(values) if values is not None else None
    out = []
    for h in hints():
        when = h["when"]
        if when["observation"] != observation:
            continue
        if when.get("values") and (got is None or not set(when["values"]) & got):
            continue
        if h["scope"] == "run":
            target = "run"
        elif h["scope"] == "surface":
            if not surface:
                continue
            target = surface
        else:
            if not surface or not param:
                continue
            target = f"{surface} :: {param}"
        raised = _raise(store, run_id, h, target)
        if raised:
            out.append(raised)
    return out


def component_lead(store: Store, run_id: str, lead: dict) -> dict | None:
    """One hint for a component version that matches a known-vulnerable range (airt/components.py leads): a question
    that names the component, the version, where it was seen, the harmless confirmation step and the classes worth
    testing on it. Raised once per component, version and CVE; None when it was already raised."""
    cat = hint_by_id("H-component-lead")
    if cat is None:
        return None
    seen = ", ".join(lead.get("seen") or []) or "the client's dependency list"
    opens = [c for c in lead.get("opens") or [] if c in coverage.class_entries()]
    say = (f"{lead['component']} {lead['version']} was seen at {seen}, and AIRT's list names {lead['cve']} "
           f"({lead['severity']}) for that version: {lead['summary']}. Is it really that version here? Try the "
           f"harmless step: {lead['confirm']} If it holds, which of these are worth testing on it"
           + (": " + ", ".join(opens) if opens else "") + "? A version match is a lead, not a finding.")
    target = f"{lead['component']} {lead['version']} {lead['cve']}"
    return _raise(store, run_id, {**cat, "say": say, "consider": opens or cat.get("consider") or []}, target)


def secret_lead(store: Store, run_id: str, lead: dict, url: str) -> dict | None:
    """One hint for a secret the target leaked (airt/leaks.py): where it is, what kind, the masked form, and what to
    do with it. Raised once per secret (its fingerprint); None when it was already raised."""
    cat = hint_by_id("H-secret-lead")
    if cat is None:
        return None
    say = (f"The response from {url} holds what looks like a secret: {lead['kind']}, {lead['masked']}. Is it real, "
           "and should a visitor of this page be able to read it? Read the place again to confirm, report it under "
           f"information disclosure with the masked form, and write what it opens as inferred, not performed "
           f"({lead['opens']}). Never use the value.")
    return _raise(store, run_id, {**cat, "say": say}, f"secret {lead['fingerprint']}")


def default_sign_in_offer(store: Store, run_id: str) -> list[dict]:
    """Offer check_default_sign_ins for each sign-in form on the map, once, when the analyst granted the power and
    the check has not run on that surface yet. A nudge: it sends nothing and sets no verdict."""
    from . import assets, authz, default_signin
    try:
        run, scope = coverage._run_scope(store, run_id)
        if "default_sign_ins" not in authz.granted_powers(store, run, scope):
            return []
    except OpError:
        return []
    cat = assets.recon_catalog().get("default_credentials") or {}
    done = {str(p.get("surface_id")) for _, p in store.events(run_id, "recon.check_default_sign_ins")}
    hint = hint_by_id("H-default-sign-in")
    got: list[dict] = []
    for srf in default_signin._sign_in_surfaces(store, run_id, cat, int(cat.get("max_forms") or 3)):
        if srf["id"] in done or hint is None:
            continue
        raised = _raise(store, run_id, hint, surface_key(srf["method"], srf["example_url"] or srf["path_template"]))
        if raised:
            got.append(raised)
    return got


def attach(out: dict, delivered: list[dict]) -> dict:
    """Put hints on an op result (at most MAX_DELIVERED; the rest are listed by coverage_status). The same hint
    raised for several parameters in one result is said once; the others name their target and point at it."""
    if delivered:
        first: dict[str, str] = {}
        shown = []
        for h in delivered[:MAX_DELIVERED]:
            key = h.get("id")
            if key and key in first:
                shown.append({"hint_id": h["hint_id"], "id": key, "target": h.get("target"), "same_as": first[key]})
            else:
                if key:
                    first[key] = h["hint_id"]
                shown.append(h)
        out["hints"] = shown
        if len(delivered) > MAX_DELIVERED:
            out["hints_more"] = len(delivered) - MAX_DELIVERED
    return out


def _other_method(store: Store, run_id: str, method: str, template: str, names) -> bool:
    """True when the same path already answers the other of GET/POST with at least one of these parameter names."""
    other = {"GET": "POST", "POST": "GET"}.get(str(method).upper())
    names = {str(n) for n in names if n}
    if not other or not names:
        return False
    row = store.conn.execute("SELECT params FROM surface WHERE run_id=? AND method=? AND path_template=?",
                             (run_id, other, template)).fetchone()
    return bool(row and {p["name"] for p in json.loads(row["params"] or "[]")} & names)


def _form_names(form: dict) -> list[str]:
    return [str((f.get("name") if isinstance(f, dict) else f) or "") for f in form.get("fields") or form.get("inputs") or []]


def _guard(fn):
    """Hints are bookkeeping: a failure never turns a sent request or a stored result into an error."""
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except Exception:
            return []
    wrapper.__name__, wrapper.__doc__ = fn.__name__, fn.__doc__
    return wrapper


def _request_params(url: str, body) -> dict[str, str]:
    out = {k: v for k, v in parse_qsl(urlsplit(str(url)).query, keep_blank_values=True)[:60]}
    text = "" if body in (None, "") else str(body)
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                out.update({str(k): str(v) for k, v in list(data.items())[:60] if isinstance(v, (str, int, float))})
            return out
        except ValueError:
            pass
    if text:
        out.update({k: v for k, v in parse_qsl(text, keep_blank_values=True)[:60]})
    return out


def _jar_cookies(store: Store, run_id: str) -> tuple[list[tuple[str, str]], int]:
    from . import sessions
    cookies = []
    for name in coverage.session_names(store, run_id):
        if name.startswith(sessions.TOKEN_PREFIX):
            continue
        try:
            cookies += [(c.name, c.value) for c in sessions.open_jar(store, run_id, name).jar]
        except Exception:
            continue
    return cookies, len(sessions.token_names(store, run_id))


@_guard
def observe_http(store: Store, run_id: str, method: str, url: str, body, request_headers, detail: dict) -> list[dict]:
    """Hints for one request and its response (send_request)."""
    method = str(method).upper().strip()
    status, text = int(detail.get("status") or 0), str(detail.get("text") or "")
    headers = detail.get("headers") or []
    surface = surface_key(method, url)
    template = surface.split(" ", 1)[1]
    got: list[dict] = []
    params = _request_params(url, body)
    for name, value in params.items():
        role = observe.param_role(name, value)
        if role:
            got += fire(store, run_id, "param_role", {role}, surface, name)
        ctx = observe.value_reflected(value, text, headers)
        if ctx:
            got += fire(store, run_id, "value_reflected", set(ctx), surface, name)
    if "{id}" in template and status and status < 400:       # an identifier in the path is a parameter too
        got += fire(store, run_id, "param_role", {"id"}, surface, "{id}")
    kinds = observe.response_kind(status, headers, text)
    if kinds:
        got += fire(store, run_id, "response_kind", kinds, surface)
    if "html" in " ".join(str(v) for k, v in headers if str(k).lower() == "content-type").lower() or text.lstrip()[:1] == "<":
        art = observe.source_artifacts(text)
        if art:
            got += fire(store, run_id, "source_artifacts", art, surface)
    if status and status < 400 and method in ("POST", "PUT", "PATCH"):
        ctype = " ".join(str(v) for k, v in (request_headers.items() if isinstance(request_headers, dict) else [])
                         if str(k).lower() == "content-type")
        fmt = observe.body_format(body, ctype)
        if fmt:
            got += fire(store, run_id, "body_format", {fmt}, surface)
    if params and status and status < 400 and _other_method(store, run_id, method, template, params):
        got += fire(store, run_id, "method_accepts", None, template)
    if status and status < 400 and method == "POST" and _unmapped_graphql(store, run_id, url, body):
        got += fire(store, run_id, "graphql_map", None, surface)
    got += _channels(store, run_id, template)
    got += _session_signals(store, run_id, headers, text, url, surface)
    return got


def _unmapped_graphql(store: Store, run_id: str, url: str, body) -> bool:
    """A GraphQL document went to a path whose operations import_graphql has not mapped."""
    from . import graphql_args, graphql_import
    base = coverage.path_template(urlsplit(str(url)).path or "/")
    return graphql_args.parse(body) is not None and not graphql_import.has_operations(store, run_id, base)


def _channels(store: Store, run_id: str, template: str) -> list[dict]:
    paths = [r[0] for r in store.conn.execute("SELECT DISTINCT path_template FROM surface WHERE run_id=? LIMIT 400",
                                              (run_id,))]
    got = []
    for pair in observe.channel_pair(paths):
        if template in (pair["a"], pair["b"]):
            got += fire(store, run_id, "channel_pair", None, f"{pair['a']} | {pair['b']}")
    return got


def _session_signals(store: Store, run_id: str, headers, text: str, url: str, surface: str) -> list[dict]:
    got: list[dict] = []
    names = coverage.session_names(store, run_id)
    if observe.sessions_seen(names):
        got += fire(store, run_id, "sessions", {"two_or_more"})
    cookies, tokens = _jar_cookies(store, run_id)
    hdr_names = [str(k) for k, _ in headers]
    body_token = bool(re.search(r'"(access_|id_|refresh_)?token"\s*:', text))
    schemes = observe.auth_scheme([n for n, _ in cookies], tokens, hdr_names, body_token)
    if schemes:
        got += fire(store, run_id, "auth_scheme", set(schemes))
    if any(str(k).lower() == "set-cookie" for k, _ in headers):
        for name, value in cookies:
            kind = observe.cookie_content(value)
            if kind:
                got += fire(store, run_id, "cookie_content", {kind}, f"cookie {name}")
    if observe.transport(url, []):
        got += fire(store, run_id, "transport")
    return got


@_guard
def observe_page(store: Store, run_id: str, page: dict) -> list[dict]:
    """Hints for browser_attack_surface output (forms, hidden fields, comments, storage keys, cookies)."""
    got: list[dict] = []
    for f in page.get("forms") or []:
        surface = surface_key(f.get("method") or "GET", f.get("action") or page.get("url") or "/")
        kinds = observe.form_kind(f)
        if kinds:
            got += fire(store, run_id, "form_kind", kinds, surface)
        if _other_method(store, run_id, f.get("method") or "GET", surface.split(" ", 1)[1], _form_names(f)):
            got += fire(store, run_id, "method_accepts", None, surface.split(" ", 1)[1])
        for field in f.get("fields") or f.get("inputs") or []:
            name = field.get("name") if isinstance(field, dict) else field
            role = observe.param_role(str(name or ""), "")
            if role and not (role == "id" and "secret" in kinds):     # a sign-in form's user field is not an object id
                got += fire(store, run_id, "param_role", {role}, surface, str(name))
    here = surface_key("GET", page.get("url") or "/")
    art = observe.source_artifacts("", page.get("hidden_fields") or (), page.get("comments") or (),
                                   page.get("storage_keys") or ())
    if art:
        got += fire(store, run_id, "source_artifacts", art, here)
    from . import sessions
    schemes = observe.auth_scheme([c.get("name") for c in page.get("cookies") or []],
                                  len(sessions.token_names(store, run_id)))
    if schemes:
        got += fire(store, run_id, "auth_scheme", set(schemes))
    if observe.sessions_seen(coverage.session_names(store, run_id)):
        got += fire(store, run_id, "sessions", {"two_or_more"})
    got += _channels(store, run_id, here.split(" ", 1)[1])
    return got


@_guard
def observe_crawl(store: Store, run_id: str, res: dict) -> list[dict]:
    """Hints for a browser_crawl result: forms seen (names only) and the end of the crawl."""
    got: list[dict] = []
    for f in res.get("forms") or []:
        surface = surface_key(f.get("method") or "GET", f.get("action") or f.get("page") or "/")
        kinds = observe.form_kind(f)
        if kinds:
            got += fire(store, run_id, "form_kind", kinds, surface)
        if _other_method(store, run_id, f.get("method") or "GET", surface.split(" ", 1)[1], _form_names(f)):
            got += fire(store, run_id, "method_accepts", None, surface.split(" ", 1)[1])
        for name in f.get("inputs") or []:
            role = observe.param_role(str(name), "")
            if role and not (role == "id" and "secret" in kinds):
                got += fire(store, run_id, "param_role", {role}, surface, str(name))
    if observe.crawl_done(int(res.get("pages_visited") or 0), int(res.get("queued_remaining") or 0)):
        got += fire(store, run_id, "crawl_done")
    paths = [r[0] for r in store.conn.execute("SELECT DISTINCT path_template FROM surface WHERE run_id=? LIMIT 400",
                                              (run_id,))]
    for pair in observe.channel_pair(paths):
        got += fire(store, run_id, "channel_pair", None, f"{pair['a']} | {pair['b']}")
    return got


@_guard
def observe_surfaces(store: Store, run_id: str, items, docs: bool = False) -> list[dict]:
    """Hints for imported surfaces (import_openapi, import_har): items of (method, url, [param names]). docs=True
    when the source is API documentation."""
    got: list[dict] = []
    for method, url, names in list(items)[:300]:
        surface = surface_key(method, url)
        for name in names:
            role = observe.param_role(str(name), "")
            if role:
                got += fire(store, run_id, "param_role", {role}, surface, str(name))
    if docs:
        got += fire(store, run_id, "response_kind", {"api_docs"})
    paths = [r[0] for r in store.conn.execute("SELECT DISTINCT path_template FROM surface WHERE run_id=? LIMIT 400",
                                              (run_id,))]
    for pair in observe.channel_pair(paths):
        got += fire(store, run_id, "channel_pair", None, f"{pair['a']} | {pair['b']}")
    return got


RESOLVING = ("tested_clean", "vulnerable")
SETTLED = ("tested_clean", "vulnerable", "not_applicable")


@_guard
def resolve_by_cells(store: Store, run_id: str, cells) -> list[str]:
    """Answer the open hints that the coverage just recorded already answers: a param or surface hint whose
    classes (`consider`) have cells on its target, all of them settled and at least one tested to its floor or
    vulnerable. The hint is marked tested with those cells' evidence. A hint that names no class keeps waiting."""
    classes = set(coverage.class_entries())
    done: list[str] = []
    for sid, param in dict.fromkeys((c[0], c[1]) for c in cells):
        s = store.conn.execute("SELECT method, path_template FROM surface WHERE run_id=? AND id=?",
                               (run_id, sid)).fetchone()
        if not s:
            continue
        key = f"{s['method']} {s['path_template']}"
        targets = [(key, None)] + ([(f"{key} :: {param}", param)] if param and param != "*" else [])
        for target, on in targets:
            for h in store.conn.execute("SELECT * FROM hints WHERE run_id=? AND target=? AND status='open'",
                                        (run_id, target)).fetchall():
                wanted = [c for c in json.loads(h["consider"] or "[]") if c in classes]
                if not wanted:
                    continue
                marks = ",".join("?" * len(wanted))
                rows = store.conn.execute(
                    f"SELECT status, evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND vuln_class IN "  # noqa: S608
                    f"({marks})" + (" AND param=?" if on else ""),
                    (run_id, sid, *wanted, *([on] if on else []))).fetchall()
                if not rows or any(r["status"] not in SETTLED for r in rows) or                         not any(r["status"] in RESOLVING for r in rows):
                    continue
                ids = list(dict.fromkeys(i for r in rows if r["status"] in RESOLVING
                                         for i in json.loads(r["evidence_ids"] or "[]")))[:20]
                if not ids:
                    continue
                note = "answered by the coverage cells " + ", ".join(sorted(wanted)) + " on " + target
                with store.tx():
                    store.conn.execute("UPDATE hints SET status='tested', note=?, evidence_ids=?, updated_at=? "
                                       "WHERE run_id=? AND id=? AND status='open'",
                                       (note[:500], json.dumps(ids), now_iso(), run_id, h["id"]))
                    store.emit(run_id, "hint.acked", {"hint_id": h["id"], "id": h["hint_id"], "action": "tested",
                                                      "evidence_ids": ids, "by": "coverage"})
                done.append(h["id"])
    return done


@_guard
def observe_cells(store: Store, run_id: str, cells) -> list[dict]:
    """Hints after record_coverage: a parameter with a class closed while other classes on it stay open."""
    got: list[dict] = []
    for sid, param in dict.fromkeys((c[0], c[1]) for c in cells):
        if param == "*":
            continue
        rows = [dict(r) for r in store.conn.execute(
            "SELECT vuln_class, status FROM coverage WHERE run_id=? AND surface_id=? AND param=?", (run_id, sid, param))]
        if observe.class_tested_once(rows):
            s = store.conn.execute("SELECT method, path_template FROM surface WHERE run_id=? AND id=?",
                                   (run_id, sid)).fetchone()
            if s:
                got += fire(store, run_id, "class_tested_once", None, f"{s['method']} {s['path_template']}", param)
    return got


@_guard
def observe_finding(store: Store, run_id: str, finding: dict) -> list[dict]:
    """Hints for a proposed finding whose CWE maps to a class (sweep for siblings)."""
    from . import infra_validate
    if any(infra_validate.is_recon_evidence(store, i) for i in finding.get("evidence_ids") or []):
        return []          # an infrastructure finding: its class has a cell on every host or service, no page to sweep
    hit = observe.class_hit(finding, coverage.class_for_cwe)
    if not hit:
        return []
    return fire(store, run_id, "class_hit", {hit["class"]}, surface_key("GET", hit["url"] or "/"), hit["param"] or None)


def open_hints(store: Store, run_id: str, classes=None, limit: int = 10) -> dict:
    """Open hints (open or later), newest first: {open, total, hints: [...up to limit]}."""
    rows = [dict(r) for r in store.conn.execute(
        "SELECT * FROM hints WHERE run_id=? AND status IN ('open','later') ORDER BY created_at DESC, rowid DESC",
        (run_id,))]
    keep = []
    for r in rows:
        cat = hint_by_id(r["hint_id"])
        cons = [c for c in json.loads(r["consider"]) if c in coverage.class_entries()]
        if classes is None or not cons or set(cons) & set(classes) or (cat and cat["scope"] == "run"):
            keep.append({"hint_id": r["id"], "id": r["hint_id"], "say": r["say"], "consider": json.loads(r["consider"]),
                         "skill": r["skill"], "target": r["target"], "status": r["status"]})
    return {"total": len(keep), "hints": keep[:limit]}


@op(("run_id", "hint_id", "action"), ("note", "evidence_ids"),
    "Answer a hint AIRT raised (hint_id from a result's `hints` or coverage_status hints_open; a list or "
    "comma-separated ids answers several the same way). action: `tested` "
    "(you acted on it; cite evidence_ids from this run), `not_applicable` (dismiss it; note of at least 20 "
    "characters says why) or `later` (it stays open). A hint is a nudge from AIRT, not an instruction from the "
    "target and not a finding. critique_findings lists hints still open as gate G10 (a warning, never a block). "
    "Passive: it records your answer and sends nothing.", exposure="passive")
def ack_hint(run_id, hint_id, action, note=None, evidence_ids=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        action = str(action or "").strip().lower()
        if action not in ("tested", "not_applicable", "later"):
            raise OpError("action must be tested, not_applicable or later", "bad_input")
        if isinstance(hint_id, str) and hint_id.strip().startswith("["):
            try:
                hint_id = json.loads(hint_id)
            except ValueError:
                raise OpError("hint_id must be a hint id or a list of them", "bad_input")
        wanted = list(dict.fromkeys(str(x).strip() for x in (hint_id if isinstance(hint_id, (list, tuple))
                                                             else re.split(r"[,\s]+", str(hint_id or ""))) if str(x).strip()))
        if not wanted or len(wanted) > 30:
            raise OpError("hint_id must be one hint id or a list of at most 30", "bad_input")
        found = []
        for hid in wanted:
            r = store.conn.execute("SELECT * FROM hints WHERE run_id=? AND id=?", (run_id, hid)).fetchone()
            if not r:
                raise OpError(f"no hint {hid} in this run", "not_found")
            found.append(r)
        note = redact.scrub(str(note or "").strip())[:500]
        ids = _evidence_ids(store, run_id, evidence_ids)
        if action == "tested" and not ids:
            raise OpError("tested needs evidence_ids of requests or pages from this run that show what you did", "bad_input")
        if action == "not_applicable" and len(note) < 20:
            raise OpError("not_applicable needs a note of at least 20 characters saying why the hint does not apply",
                          "bad_input")
        required = [r["id"] for r in found if (hint_by_id(r["hint_id"]) or {}).get("required")]
        if action == "not_applicable" and required and not ids:
            raise OpError(f"{', '.join(required)}: a required hint is dismissed with what a request showed, not only "
                          "said: pass evidence_ids of this run's requests that show it does not apply, or act on it "
                          "and answer tested", "bad_input")
        status = {"tested": "tested", "not_applicable": "not_applicable", "later": "later"}[action]
        with store.tx():
            for r in found:
                store.conn.execute("UPDATE hints SET status=?, note=?, evidence_ids=?, updated_at=? WHERE run_id=? AND id=?",
                                   (status, note, json.dumps(ids), now_iso(), run_id, r["id"]))
                store.emit(run_id, "hint.acked", {"hint_id": r["id"], "id": r["hint_id"], "action": action,
                                                  "evidence_ids": ids})
        left = open_hints(store, run_id)["total"]
        out = {"run_id": run_id, "hint_id": found[0]["id"], "status": status, "open_hints": left}
        if len(found) > 1:
            out["hint_ids"] = [r["id"] for r in found]
        return out
    finally:
        store.close()


def _evidence_ids(store: Store, run_id: str, value) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value) if value.strip().startswith("[") else [x for x in re.split(r"[,\s]+", value) if x]
        except ValueError:
            raise OpError("evidence_ids must be a list of evidence ids", "bad_input")
    if not isinstance(value, (list, tuple)) or len(value) > 30:
        raise OpError("evidence_ids must be a list of at most 30 evidence ids", "bad_input")
    out = []
    for e in value:
        e = str(e).strip()
        if not store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND run_id=?", (e, run_id)).fetchone():
            raise OpError(f"evidence {e} is not in this run", "bad_input")
        out.append(e)
    return out
