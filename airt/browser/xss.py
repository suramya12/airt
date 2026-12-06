"""Script execution proved in AIRT's own browser (registered on import via @op).

The sweeps see only that a value comes back in the HTTP answer. These ops open the page itself with an entry of the
payload library (airt/catalog/payloads/xss_browser.yaml) and report whether script ran: a JavaScript dialog that a
baseline load of the same page did not open, or a call to a function AIRT exposed to the page for this run. AIRT
builds every URL itself from the surface's example URL and one library entry; the model never supplies the value. Every
page load passes the same scope router and request budget as browser_navigate. Results, events and logs name entries
by id only. Nothing here changes a request after a block: a refused load ends the check.
"""
from __future__ import annotations

import json
import re
import secrets
from collections import Counter
from contextlib import contextmanager
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from .. import coverage, evidence, payloads, redact
from ..common import OpError
from ..ops import op
from . import explore
from .adapter import safe_screenshot, safe_url
from .ops import _after_page, _save_evidence, _with_session

CLASS = "xss_reflected"
ADAPTER = "browser_xss_check"
NONCE_EVENT, CHECKED_EVENT = "xss.nonce", "xss.browser_checked"
BASELINE_VALUE = "airtbaseline"             # a harmless value for the baseline load of the same URL
DEFAULT_ENTRIES, MAX_ENTRIES = 6, 20
DEFAULT_CHECKS, MAX_CHECKS = 40, 200
PER_FAMILY = 2                              # the sweep tries at most this many entries of one family
MAX_ROUTES, MAX_FRAGMENT_PARAMS = 20, 10
NEXT = ("executed is the proof that script runs: propose_finding with evidence_id, then validate_finding with it "
        "(AIRT loads the page again and compares it with a baseline). Not executed proves nothing either way.")
_LINK_JS = "els => els.map(e => e.getAttribute('href') || '')"


# ------------------------------------------------------------------ the run's marker function
def _marker(store, run_id: str) -> str:
    """The name of the function this run exposes to every page it opens. Made once and kept in the run's events,
    so a value stored by one request can call it when another page loads it."""
    rows = store.events(run_id, NONCE_EVENT)
    if rows and rows[0][1].get("name"):
        return str(rows[0][1]["name"])
    name = "airt_" + secrets.token_hex(8)
    store.emit(run_id, NONCE_EVENT, {"name": name})
    return name


# ------------------------------------------------------------------ the library entries and the URL
def _family_ids(families) -> list[str]:
    known = [f["id"] for f in coverage.class_families(CLASS)]
    if families in (None, "", []):
        return known
    wanted = [str(f).strip() for f in (families.split(",") if isinstance(families, str) else families) if str(f).strip()]
    bad = [f for f in wanted if f not in known]
    if bad:
        raise OpError(f"unknown family {bad[0]!r} for {CLASS}; use one of {known}", "bad_input")
    return wanted


def _entries(families, limit: int, per_family: int | None = None, only: str | None = None) -> list[dict]:
    """Library entries for the browser check, one family after the other in rounds (the first entry of each family,
    then the second), up to `limit`. `only` picks one entry by id."""
    pool = payloads.catalog()["browser"].get(CLASS, [])
    if only is not None:
        return [e for e in pool if e["id"] == only]
    by_family = {f: [e for e in pool if e["family"] == f] for f in _family_ids(families)}
    out: list[dict] = []
    for rank in range(per_family or len(pool)):
        for entries in by_family.values():
            if rank < len(entries) and len(out) < limit:
                out.append(entries[rank])
    return out


def _route_of(route) -> str:
    """'#/name' for a fragment route given as 'name', '/name' or '#/name' (any query in it is dropped)."""
    text = str(route or "").strip().split("?")[0].lstrip("#!").strip("/")
    if not text or not re.fullmatch(r"[\w./~%-]{1,200}", text):
        raise OpError("route must be a fragment route such as #/name", "bad_input")
    return "#/" + text


def _url(base: str, param: str, value: str, route: str | None) -> str:
    """The page URL with `param` set to `value`: in the query, or in the query of the fragment route."""
    parts = urlsplit(base)
    if route:
        frag = route[1:] + "?" + urlencode([(param, value)], quote_via=quote)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, frag))
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    if any(k == param for k, _ in pairs):
        pairs = [(k, value if k == param else v) for k, v in pairs]
    else:
        pairs.append((param, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs, quote_via=quote), ""))


def _surface(store, run_id: str, surface_id) -> dict:
    row = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=?", (run_id, str(surface_id))).fetchone()
    if row is None:
        raise OpError(f"no surface {surface_id} in run {run_id}", "not_found")
    return dict(row)


def _where(surface: dict, param: str, route: str | None) -> str:
    """'query' or 'fragment': where the parameter lives on a page AIRT can open (a GET surface)."""
    if str(surface["method"]).upper() != "GET":
        raise OpError(f"surface {surface['id']} is not a GET page, so the browser cannot open it with a value; "
                      "sweep_param tests it with requests", "bad_input")
    if route:
        return "fragment"
    names = {p.get("name") for p in json.loads(surface.get("params") or "[]") if p.get("location") == "query"}
    names |= {k for k, _ in parse_qsl(urlsplit(surface.get("example_url") or "").query, keep_blank_values=True)}
    if param not in names:
        raise OpError(f"surface {surface['id']} has no query parameter {param}; for a parameter in the fragment of a "
                      "single-page route pass route (for example #/name)", "not_found")
    return "query"


# ------------------------------------------------------------------ one page load
class _Load:
    """One page load in a fresh page: what the page did while it loaded."""

    def __init__(self, page, dialogs: list[dict], called: list[int], signed: dict):
        self.page, self.dialogs, self.called, self.signed = page, dialogs, called, signed


def _load(store, scope, bsession, run_id: str, url: str, jar, marker: str) -> _Load:
    mc, page = explore.fresh_page(bsession)
    signed = _with_session(store, scope, run_id, mc, jar)
    dialogs: list[dict] = []
    called: list[int] = []

    def on_dialog(d):
        if len(dialogs) < 10:
            dialogs.append({"type": d.type, "message": redact.scrub(d.message)[:200]})
        try:
            d.dismiss()
        except Exception:  # noqa: BLE001 - the page is gone
            pass

    page.expose_function(marker, lambda *args: called.append(1))
    page.on("dialog", on_dialog)
    explore.go(page, url)
    _after_page(mc)
    return _Load(page, dialogs, called, signed)


def _verdict(base: _Load | None, probe: _Load) -> tuple[bool, str | None]:
    """(executed, signal): a dialog the baseline load did not open, else a call of the exposed function."""
    seen = Counter((d["type"], d["message"]) for d in (base.dialogs if base else []))
    new = Counter((d["type"], d["message"]) for d in probe.dialogs) - seen
    if new:
        return True, "dialog"
    if probe.called:
        return True, "call"
    return False, None


def _record(store, scope, run_id: str, load: _Load, kind: str, fields: dict) -> dict:
    """Keep one load as evidence, with a screenshot when there is no secret on the page."""
    shot, why = safe_screenshot(load.page, store.data_root, run_id, ADAPTER)
    obs = {"kind": kind, **fields, "dialog_types": [d["type"] for d in load.dialogs], "marker_calls": len(load.called),
           "session": load.signed.get("session")}
    if shot:
        _save_evidence(store, shot)
        obs.update(screenshot=shot["id"], screenshot_path=shot["path"])
    else:
        obs["screenshot_skipped"] = why
    rec = evidence.store_json(store.data_root, obs, adapter=ADAPTER, run_id=run_id, row_id="",
                              environment=scope.environment, build=store.get_run(run_id)["build"],
                              account_alias=str(load.signed.get("session") or "anonymous"),
                              extra={"author": "model"})
    _save_evidence(store, rec)
    return rec


# ------------------------------------------------------------------ the check
def _check(ctx, run_id: str, surface_id, param: str, jar, families, max_entries, route=None,
           per_family: int | None = None, only: str | None = None) -> dict:
    store, scope, bsession = ctx
    param = str(param or "").strip()
    if not param:
        raise OpError("param is required", "bad_input")
    surface = _surface(store, run_id, surface_id)
    route = _route_of(route) if route not in (None, "") else None
    where = _where(surface, param, route)
    base_url = surface.get("example_url") or ""
    if not base_url:
        raise OpError(f"surface {surface['id']} has no example URL to open", "bad_input")
    limit = _int(max_entries, DEFAULT_ENTRIES, 1, MAX_ENTRIES)
    entries = _entries(families, limit, per_family, only)
    if not entries:
        raise OpError("the library has no browser entry for that family", "not_found")
    marker = _marker(store, run_id)
    out = {"run_id": run_id, "surface_id": surface["id"], "param": param, "where": where,
           **({"route": route} if route else {}), "tried": 0, "executed": False, "entry_id": None, "family": None,
           "signal": None, "evidence_id": None, "baseline_evidence_id": None,
           **({"session": str(jar)} if jar else {}), "next": NEXT}
    baseline_url = _url(base_url, param, BASELINE_VALUE, route)
    base = _load(store, scope, bsession, run_id, baseline_url, jar, marker)
    base_rec = _record(store, scope, run_id, base, "browser_xss_baseline",
                       {"url": redact.scrub(baseline_url), "surface_id": surface["id"], "param": param, "where": where,
                        "route": route, "executed": False})
    out["baseline_evidence_id"] = base_rec["id"]
    for entry in entries:
        value = entry["value"].replace(payloads.CALL_PLACEHOLDER, marker + "()")
        url = _url(base_url, param, value, route)
        probe = _load(store, scope, bsession, run_id, url, jar, marker)
        out["tried"] += 1
        executed, signal = _verdict(base, probe)
        if executed:
            rec = _record(store, scope, run_id, probe, ADAPTER,
                          {"url": redact.scrub(url), "surface_id": surface["id"], "param": param, "where": where,
                           "route": route, "entry_id": entry["id"], "family": entry["family"], "executed": True,
                           "signal": signal, "baseline_evidence_id": base_rec["id"], "baseline_url": baseline_url})
            out.update(executed=True, entry_id=entry["id"], family=entry["family"], signal=signal,
                       evidence_id=rec["id"])
            break
    store.emit(run_id, CHECKED_EVENT, {"surface_id": surface["id"], "param": param, "where": where,
                                       "route": route, "tried": out["tried"], "executed": out["executed"],
                                       "entry_id": out["entry_id"], "signal": out["signal"],
                                       "evidence": out["evidence_id"], "baseline": out["baseline_evidence_id"],
                                       "session": str(jar) if jar else None})
    return out


def _int(value, default: int, low: int, high: int) -> int:
    try:
        n = default if value in (None, "") else int(value)
    except (TypeError, ValueError):
        raise OpError(f"value must be an integer from {low} to {high}", "bad_input") from None
    if isinstance(value, bool) or not low <= n <= high:
        raise OpError(f"value must be an integer from {low} to {high}", "bad_input")
    return n


@contextmanager
def _browser(run_id: str):
    with explore.open_session(run_id, "try") as (store, scope, bsession, _):
        yield store, scope, bsession


@op(("run_id", "surface_id", "param"), ("session", "families", "max_entries", "route"),
    "Prove script execution in AIRT's own browser. AIRT opens the surface's page itself with one library entry at a "
    "time in the query parameter param (or in the query of the fragment of a single-page route: pass route, for "
    "example #/search), after a baseline load of the same page with a harmless value. executed is true when a "
    "JavaScript dialog opens that the baseline did not open, or the page calls a function AIRT exposed to it for "
    "this run; the check stops at the first entry that executed. You never supply the value. families narrows the "
    "entries; max_entries (default 6, at most 20) bounds the loads. session names a cookie jar (session_list). Every "
    "load passes the scope router and counts against the request budget. The result has `evidence_id` (the check "
    "that executed) and `baseline_evidence_id`; cite them in propose_finding, and validate_finding replays the "
    "check. Reflection in the HTTP answer is a lead; execution here is the proof.", exposure="active")
def browser_xss_check(run_id, surface_id, param, session=None, families=None, max_entries=DEFAULT_ENTRIES,
                      route=None):
    with _browser(run_id) as ctx:
        return _check(ctx, run_id, surface_id, param, str(session).strip() if session not in (None, "") else None,
                      families, max_entries, route)


# ------------------------------------------------------------------ the sweep
def _done(store, run_id: str) -> set[tuple]:
    return {(str(p.get("surface_id")), p.get("param"), p.get("where"), p.get("route") or "")
            for _, p in store.events(run_id, CHECKED_EVENT)}


def _query_cells(store, run_id: str) -> list[tuple]:
    """(surface_id, param) of each open xss_reflected cell on a GET page whose query holds the parameter, in surface
    order."""
    order = {r["id"]: i for i, r in enumerate(store.conn.execute(
        "SELECT id FROM surface WHERE run_id=? ORDER BY rowid", (run_id,)))}
    cells = []
    for r in store.conn.execute("SELECT surface_id, param FROM coverage WHERE run_id=? AND vuln_class=? "
                                "AND status='open' ORDER BY rowid", (run_id, CLASS)):
        if r["surface_id"] not in order:
            continue
        try:
            _where(_surface(store, run_id, r["surface_id"]), r["param"], None)
        except OpError:
            continue
        cells.append((order[r["surface_id"]], r["surface_id"], r["param"]))
    return [(s, p) for _, s, p in sorted(cells)]


def _routes(store, run_id: str) -> list[str]:
    """The single-page routes the crawl recorded (the frontier knows a page by its URL and its #/route)."""
    seen: dict[str, None] = {}
    for r in store.conn.execute("SELECT url FROM frontier WHERE run_id=? AND url LIKE '%#/%' ORDER BY rowid", (run_id,)):
        seen[r["url"]] = None
    return list(seen)[:MAX_ROUTES]


def _fragment_cells(ctx, run_id: str, jar, marker: str) -> list[tuple]:
    """(surface_id, param, route) for each parameter a recorded route's own links or address carry in the fragment:
    AIRT opens the route and reads the fragment queries of its links."""
    store, scope, bsession = ctx
    cells = []
    for key in _routes(store, run_id):
        base, _, route = key.partition("#")
        sid = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND method='GET' AND path_template=?",
                                 (run_id, coverage._template_of(base))).fetchone()
        if not sid:
            continue
        try:
            load = _load(store, scope, bsession, run_id, base + "#" + route, jar, marker)
            hrefs = load.page.eval_on_selector_all("a[href]", _LINK_JS) + [load.page.url]
        except OpError:
            continue
        except Exception:  # noqa: BLE001 - the page closed under us
            continue
        for href in hrefs:
            frag = urlsplit(href).fragment
            path, _, query = frag.partition("?")
            for name in dict.fromkeys(k for k, _ in parse_qsl(query, keep_blank_values=True)):
                if path.startswith("/") and len(name) <= 80:
                    cells.append((sid["id"], name, "#" + path))
    return list(dict.fromkeys(cells))[:MAX_FRAGMENT_PARAMS * MAX_ROUTES]


@op(("run_id",), ("session", "max_checks"),
    "Run browser_xss_check over the run's open reflected-XSS cells: every query parameter of a GET page whose "
    "xss_reflected cell is still open, then every parameter that a recorded single-page route carries in its "
    "fragment (AIRT opens each route and reads the fragment queries of its links). At most two entries of each "
    "family per parameter, in surface order, until max_checks (default 40, at most 200). Resumable: a parameter "
    "already checked in this run (an xss.browser_checked event) is not checked again. Returns `checks` (a grid), "
    "`leads` (the ones that executed, with evidence ids), and `left`. It records no coverage and proposes no "
    "finding. Every load passes the scope router and counts against the request budget.", exposure="active")
def browser_xss_sweep(run_id, session=None, max_checks=DEFAULT_CHECKS):
    cap = _int(max_checks, DEFAULT_CHECKS, 1, MAX_CHECKS)
    jar = str(session).strip() if session not in (None, "") else None
    grid: list[dict] = []
    with _browser(run_id) as ctx:
        store = ctx[0]
        done = _done(store, run_id)
        queue = [t for t in ((s, p, "query", "") for s, p in _query_cells(store, run_id)) if t not in done]
        stopped = _run_queue(ctx, run_id, queue, grid, cap, jar)
        if not queue and stopped is None and len(grid) < cap:           # the recorded routes, once the pages are done
            found = [(s, p, "fragment", r) for s, p, r in _fragment_cells(ctx, run_id, jar, _marker(store, run_id))]
            queue = [t for t in found if t not in done]
            stopped = _run_queue(ctx, run_id, queue, grid, cap, jar)
    leads = [g for g in grid if g["executed"]]
    return {"run_id": run_id, "session": jar, "checked": len(grid), "executed": len(leads), "left": len(queue),
            "stopped": stopped, "checks": grid, "leads": leads,
            "next": NEXT if leads else "No script ran for the parameters checked; reflection leads stay leads."}


def _run_queue(ctx, run_id: str, queue: list, grid: list, cap: int, jar) -> str | None:
    """Check the queue's parameters in order (each one leaves the queue), until the cap. The code of a refusal that
    ends the sweep (out of scope, budget, window), else None."""
    store = ctx[0]
    while queue and len(grid) < cap:
        sid, param, where, route = queue[0]
        try:
            one = _check(ctx, run_id, sid, param, jar, None, PER_FAMILY * len(_family_ids(None)), route or None,
                         per_family=PER_FAMILY)
        except OpError as err:
            if err.code not in ("not_found", "bad_input", "navigation_failed"):
                return err.code                                         # final: the parameter stays queued
            store.emit(run_id, CHECKED_EVENT, {"surface_id": sid, "param": param, "where": where,
                                               "route": route or None, "tried": 0, "executed": False,
                                               "error": err.code})
            grid.append({"surface_id": sid, "param": param, "where": where, "route": route or None, "tried": 0,
                         "executed": False, "error": err.code})
            queue.pop(0)
            continue
        queue.pop(0)
        grid.append({k: one.get(k) for k in ("surface_id", "param", "where", "route", "tried", "executed", "entry_id",
                                              "family", "signal", "evidence_id", "baseline_evidence_id")})
    return None


# ------------------------------------------------------------------ a stored value
@op(("run_id",), ("path", "url", "session"),
    "Open one in-scope page (path, or a full in-scope url) and report whether script ran while it loaded: a "
    "JavaScript dialog opened, or the page called the function AIRT exposes for this run. No value is sent. Use it "
    "on the page that shows a record after sweep_param wrote an xss_stored entry. executed false proves nothing "
    "about other pages. session names a cookie jar (session_list). The page load counts against the request "
    "budget.")
def browser_xss_watch(run_id, path=None, url=None, session=None):
    with _browser(run_id) as (store, scope, bsession):
        target = explore.resolve_target(scope, path or "/", url)
        marker = _marker(store, run_id)
        jar = str(session).strip() if session not in (None, "") else None
        load = _load(store, scope, bsession, run_id, target, jar, marker)
        executed = bool(load.dialogs or load.called)
        signal = "dialog" if load.dialogs else "call" if load.called else None
        out = {"run_id": run_id, "url": explore.clean(safe_url(target), 500), "executed": executed, "signal": signal,
               "dialogs": len(load.dialogs), "marker_calls": len(load.called), "marker": marker,
               **({"session": jar} if jar else {}), "evidence_id": None}
        if executed:
            out["evidence_id"] = _record(store, scope, run_id, load, "browser_xss_watch",
                                         {"url": redact.scrub(target), "executed": True, "signal": signal})["id"]
        store.emit(run_id, "xss.browser_watched", {"url": safe_url(target), "executed": executed, "signal": signal,
                                                   "evidence": out["evidence_id"], "session": jar})
        return redact.scrub(out)


# ------------------------------------------------------------------ the finding validator
def stored_check(store, run_id: str, evidence_id: str) -> dict | None:
    """The observation of a browser_xss_check evidence that executed, else None (any other evidence)."""
    row = store.conn.execute("SELECT path, kind, adapter, run_id FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row or row["adapter"] != ADAPTER or row["kind"] != "json" or row["run_id"] != run_id:
        return None
    try:
        obs = (evidence.read_json(store.data_root, row["path"]).get("observation") or {})
    except (OSError, ValueError):
        return None
    if obs.get("kind") != ADAPTER or not obs.get("executed") or not obs.get("entry_id"):
        return None
    return obs


def replay(run_id: str, obs: dict, session=None) -> dict:
    """Run the check again with the same entry on the same page and parameter, with a baseline of its own."""
    jar = session if session not in (None, "") else obs.get("session")
    with _browser(run_id) as ctx:
        return _check(ctx, run_id, obs["surface_id"], obs["param"], jar, None, 1, obs.get("route"),
                      only=obs["entry_id"])
