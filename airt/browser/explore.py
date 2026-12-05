"""Helpers for the richer browser ops: scope-gated navigation, link/form discovery, structured steps.

Every request still passes BrowserSession's network router; nothing here widens or bypasses it.
No page JavaScript is exposed to callers: the small evaluate snippets below are fixed read-only
DOM readers.
"""
from __future__ import annotations

import json
import re
from contextlib import contextmanager
from urllib.parse import urldefrag, urljoin, urlsplit

from .. import credentials, redact
from ..common import OpError, data_root, projects_dir
from ..scope import load_manifest, origin_of
from ..store import Store
from .adapter import BrowserSession, owner, safe_url

PURPOSE = "explore"
MAX_PAGES_CAP = 50
SETTLE_MS = 3000
QUIET_MS = 250
DEFAULT_PAGES = 20
TEXT_LIMIT = 5000
MAX_STEPS = 30
STEP_ACTIONS = ("goto", "fill", "click", "wait_url", "expect_text")
SECRET_KEYS = ("username", "password")
# GET links that look state-changing are never followed by the passive crawler.
UNSAFE_PATH = re.compile(r"log-?out|sign-?out|delete|remove|destroy|unsubscribe", re.I)

_LINKS_JS = "els => els.map(e => [e.href || '', (e.innerText || '').trim().slice(0, 80)])"
_FORMS_JS = """forms => forms.map(f => ({
  method: (f.getAttribute('method') || 'get').toLowerCase(),
  action: f.action || '',
  inputs: Array.from(f.querySelectorAll('input,select,textarea'))
    .map(e => e.getAttribute('name')).filter(n => n)
}))"""


@contextmanager
def open_session(run_id: str, want_secrets=False):
    """Yield (store, scope, session, secrets) for a run's engagement; closes everything after.

    want_secrets: False = skip credentials; "try" = resolve if possible (registers them for
    redaction), ignore failure; True = resolve and fail if the engagement has no usable account.
    """
    store = Store(data_root())
    session = None
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        scope.requests_used = run["requests_used"]
        secrets: dict = {}
        if want_secrets and run["account_alias"]:
            try:
                project_dir = projects_dir() / eng["project"]
                profile = credentials.load_profile(run["credential_profile"], project_dir)
                secrets = credentials.resolve(profile, run["account_alias"])
            except OpError:
                if want_secrets is True:
                    raise
        elif want_secrets is True:
            raise OpError("this engagement has no account, so no credential is available", "no_credentials")
        session = BrowserSession(store, scope, run_id, eng["id"], anonymous=not run["account_alias"]).start()
        yield store, scope, session, secrets
    finally:
        if session:
            session.close()
        store.close()


def fresh_page(session: BrowserSession):
    mc = session.context(PURPOSE)
    mc.reset()
    return mc, mc.new_page()


def resolve_url(scope, path: str | None) -> str:
    """Absolute URL for a path (default '/'); OpError out_of_scope if it is not allowed."""
    path = (path or "/").strip()
    if re.match(r"^[A-Za-z]:[\\/]", path) and re.search(r"git|msys|mingw", path, re.I):
        raise OpError("looks like Git Bash path conversion turned '/x' into a Windows path; "
                      "run from PowerShell or set MSYS_NO_PATHCONV=1", "msys_path_conversion")
    url = urljoin(scope.primary_origin + "/", path)
    ok, reason = scope.check_url(url)
    if not ok:
        raise OpError(f"{safe_url(url)} is out of scope: {reason}", "out_of_scope")
    return url


def resolve_target(scope, path: str | None = None, url: str | None = None) -> str:
    """A full in-scope URL (`url`, query kept) or a path under the primary origin. url wins when both are given."""
    if url not in (None, ""):
        u = str(url).strip()
        if not re.match(r"^https?://", u, re.I):
            raise OpError("url must be a full http(s) URL; use path for a path on the primary origin", "bad_input")
        ok, reason = scope.check_url(u)
        if not ok:
            raise OpError(f"{safe_url(u)} is out of scope: {reason}", "out_of_scope")
        return u
    return resolve_url(scope, path)


def is_blocked_error(e: Exception) -> bool:
    return "ERR_BLOCKED_BY_CLIENT" in str(e)


def go(page, url: str):
    """goto that reports router blocks as out_of_scope."""
    try:
        resp = page.goto(url, wait_until="load")
    except Exception as e:
        if is_blocked_error(e):
            raise OpError(f"navigation to {safe_url(url)} was blocked by the scope router "
                          "(the page or a redirect left scope)", "out_of_scope")
        raise OpError(f"navigation to {safe_url(url)} failed: {type(e).__name__}", "navigation_failed")
    settle(page)
    return resp


def settle(page) -> None:
    """Give a page that builds itself in script a moment to render and load its data: first the browser's own
    idle signal, then (a move between two screens of one document raises no such signal) until the page's API calls
    have stopped for QUIET_MS. A page that never goes quiet is read as it stands after SETTLE_MS."""
    try:
        page.wait_for_load_state("networkidle", timeout=SETTLE_MS)
    except Exception:  # noqa: BLE001 - still busy: read it as it is
        pass
    mc = owner(page)
    waited, seen = 0, -1
    while mc is not None and waited < SETTLE_MS and (mc.busy or mc.calls != seen):
        seen = mc.calls
        try:
            page.wait_for_timeout(QUIET_MS)
        except Exception:  # noqa: BLE001 - the page closed
            return
        waited += QUIET_MS


def clean(text, limit: int = 200) -> str:
    return redact.scrub(str(text or ""))[:limit]


def read_forms(page) -> list[dict]:
    out = []
    for f in page.eval_on_selector_all("form", _FORMS_JS)[:50]:
        out.append({"page": clean(safe_url(page.url), 500), "method": f["method"],
                    "action": clean(safe_url(f["action"]) if f["action"] else safe_url(page.url), 500),
                    "inputs": [clean(n, 80) for n in f["inputs"][:50]]})
    return out


def read_links(page, scope) -> list[dict]:
    links = []
    for href, text in page.eval_on_selector_all("a[href]", _LINKS_JS)[:500]:
        href = urldefrag(href)[0]
        ok = scope.check_url(href)[0] if href else False
        links.append({"url": clean(safe_url(href), 500), "text": clean(text, 80), "in_scope": bool(ok)})
    return links


_FORMS_TYPED_JS = """forms => forms.map(f => ({
  method: (f.getAttribute('method') || 'get').toLowerCase(),
  action: f.action || '',
  fields: Array.from(f.querySelectorAll('input,select,textarea')).filter(e => e.getAttribute('name'))
    .map(e => ({name: e.getAttribute('name'), type: (e.type || e.tagName || 'text').toLowerCase()}))
}))"""
_HINTS = {"password": "password", "file": "file", "number": "numeric", "range": "numeric", "submit": "submit",
          "button": "submit", "image": "submit", "reset": "submit"}


def read_forms_typed(page) -> list[dict]:
    """Forms as surface entries: {method, action (absolute), params [{name, location, type_hint}]}. Names only."""
    out = []
    for f in page.eval_on_selector_all("form", _FORMS_TYPED_JS)[:50]:
        method = f["method"].upper() if f["method"] in ("get", "post") else "GET"
        loc = "query" if method == "GET" else "body"
        out.append({"method": method, "action": f["action"] or page.url,
                    "params": [{"name": clean(x["name"], 80), "location": loc,
                                "type_hint": _HINTS.get(x["type"], "text")} for x in f["fields"][:60]]})
    return out


def crawl(page, scope, store, run_id: str, start_url: str, max_pages: int, routes=None) -> dict:
    """Resumable breadth-first crawl over the run's frontier (path + query, parameters sorted; at most
    coverage.VARIANT_CAP variants per path and set of parameter names). Every visited page feeds the surface.
    On an app that routes in the fragment (#/page), each route is a page, and the routes its own scripts
    declare (routes(), a callable) are queued too: such an app links to few of its screens."""
    from .. import coverage
    origin = origin_of(start_url)
    coverage.frontier_add(store, scope, run_id, start_url, 0)
    if not coverage.frontier_next(store, run_id):        # nothing left from earlier calls: crawl again from the start
        with store.tx():
            store.conn.execute("UPDATE frontier SET status='queued', reason=NULL WHERE run_id=? AND url=?",
                               (run_id, coverage.frontier_key(start_url)))
    found, forms, touched = set(), [], set()
    visited = failed = blocked = 0
    skip = {"offsite": 0, "state_changing": 0, "duplicate": 0, "variant_cap": 0}
    stopped = None
    while visited < max_pages:
        ok, why = scope.check_window()
        mr = scope.budgets.get("max_requests")
        if not ok or (mr is not None and scope.requests_used >= int(mr)):
            stopped, stopped_reason = ("window", why) if not ok else ("budget", "max_requests budget exhausted")
            break
        nxt = coverage.frontier_next(store, run_id)
        if not nxt:
            break
        url, depth = nxt["url"], nxt["depth"]
        try:
            page.goto(url, wait_until="load")
            settle(page)
        except Exception as e:
            failed += 1
            was_blocked = is_blocked_error(e)
            blocked += was_blocked
            coverage.frontier_mark(store, run_id, url, "skipped", "blocked_by_scope" if was_blocked else "failed")
            continue
        visited += 1
        coverage.frontier_mark(store, run_id, url, "visited")
        here = urldefrag(page.url)[0]
        if origin_of(here) != origin or not scope.check_url(here)[0]:
            continue                       # the router would have blocked this; never read it
        found.add(coverage.frontier_key(page.url))
        sid, _ = coverage.register_surface(store, scope, run_id, "GET", here, (), "crawl",
                                            provenance="traffic")
        touched.add(sid)
        try:
            forms.extend(read_forms(page))
            typed = read_forms_typed(page)
            anchors = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href || '')")[:500]
        except Exception:
            failed += 1
            continue
        for f in typed:
            sid, _ = coverage.register_surface(store, scope, run_id, f["method"], f["action"], f["params"], "crawl",
                                            provenance="source")
            touched.add(sid)
        if routes is not None and (coverage.hash_route(page.url) or any(coverage.hash_route(a) for a in anchors)):
            anchors = anchors + [f"{urldefrag(page.url)[0]}#/{r}" for r in routes()]
        for href in anchors:
            href = urldefrag(href)[0] + coverage.hash_route(href)      # a route in the fragment is a page of its own
            if not href or origin_of(href) != origin or not scope.check_url(href)[0]:
                skip["offsite"] += 1
                continue
            res = coverage.frontier_add(store, scope, run_id, href, depth + 1,
                                        unsafe=bool(UNSAFE_PATH.search(urlsplit(href).path)))
            if res == "offsite":
                skip["offsite"] += 1
                continue
            skip[res] = skip.get(res, 0) + (res != "added")
            if res in ("added", "duplicate"):
                found.add(coverage.frontier_key(href))
                sid, _ = coverage.register_surface(store, scope, run_id, "GET", href, (), "crawl",
                                                provenance="source")
                touched.add(sid)
    counts = coverage.frontier_counts(store, run_id)
    if stopped is None:
        if counts["queued"]:
            stopped = "max_pages"
        else:
            stopped = "variant_cap" if skip["variant_cap"] else "frontier_empty"
    res = {"pages_visited": visited, "visited": visited, "in_scope_urls": sorted(clean(u, 500) for u in found),
           "forms": forms[:200], "skipped_out_of_scope_links": skip["offsite"],
           "skipped_unsafe_links": skip["state_changing"], "failed_pages": failed, "blocked_by_scope": blocked,
           "queued_remaining": counts["queued"], "frontier_remaining": counts["queued"], "stopped_by": stopped,
           "skipped": skip, "surfaces_touched": len(touched)}
    if stopped in ("window", "budget"):
        res["stopped_reason"] = stopped_reason
    res["_touched"] = sorted(t for t in touched if t)
    return res


def parse_steps(steps_json) -> list[dict]:
    try:
        steps = json.loads(steps_json) if isinstance(steps_json, str) else steps_json
    except ValueError:
        raise OpError("steps_json is not valid JSON", "bad_input")
    if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
        raise OpError(f"steps_json must be a JSON array of 1..{MAX_STEPS} steps", "bad_input")
    for i, s in enumerate(steps):
        if not isinstance(s, dict) or s.get("action") not in STEP_ACTIONS:
            raise OpError(f"step {i}: 'action' must be one of {list(STEP_ACTIONS)}", "bad_input")
        unknown = set(s) - {"action", "selector", "value", "secret"}
        if unknown:
            raise OpError(f"step {i}: unknown field(s) {sorted(unknown)}", "bad_input")
        a = s["action"]
        if a in ("fill", "click") and not s.get("selector"):
            raise OpError(f"step {i}: '{a}' needs 'selector'", "bad_input")
        if a == "fill" and (("value" in s) == ("secret" in s)):
            raise OpError(f"step {i}: 'fill' needs exactly one of 'value' or 'secret'", "bad_input")
        if a in ("goto", "wait_url", "expect_text") and not isinstance(s.get("value"), str):
            raise OpError(f"step {i}: '{a}' needs a string 'value'", "bad_input")
        if "secret" in s and s["secret"] not in SECRET_KEYS:
            raise OpError(f"step {i}: 'secret' must be one of {list(SECRET_KEYS)}", "bad_input")
        if "value" in s and not isinstance(s["value"], str):
            raise OpError(f"step {i}: 'value' must be a string", "bad_input")
    return steps


def run_steps(page, scope, steps: list[dict], secrets: dict) -> list[dict]:
    """Run steps in order, stopping at the first failure. Secret and literal fill values are never echoed."""
    out = []
    for i, s in enumerate(steps):
        a = s["action"]
        detail = ""
        try:
            if a == "goto":
                detail = s["value"]
                page.goto(resolve_url(scope, s["value"]), wait_until="load")
                settle(page)
            elif a == "fill":
                if "secret" in s:
                    if s["secret"] not in secrets:
                        raise ValueError(f"no credential value for '{s['secret']}'")
                    page.fill(s["selector"], secrets[s["secret"]])
                    detail = f"{s['selector']} <- secret:{s['secret']}"
                else:
                    page.fill(s["selector"], s["value"])
                    detail = f"{s['selector']} <- literal ({len(s['value'])} chars)"
            elif a == "click":
                detail = s["selector"]
                page.click(s["selector"])
            elif a == "wait_url":
                detail = s["value"]
                page.wait_for_url(s["value"])
            else:
                detail = s["value"]
                page.wait_for_function("t => document.body.innerText.includes(t)", arg=s["value"])
            out.append({"step": i, "action": a, "detail": clean(detail), "ok": True})
        except Exception as e:
            if isinstance(e, OpError) and e.code == "msys_path_conversion":
                raise
            msg = e.args[0] if isinstance(e, OpError) and e.args else \
                f"{type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}"
            out.append({"step": i, "action": a, "detail": clean(detail), "ok": False, "error": clean(msg, 300)})
            break
    return out
