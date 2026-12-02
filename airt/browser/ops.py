"""Richer browser operations (navigate, crawl, extract, interact), registered on import via @op.

Every request goes through BrowserSession's scope router. The three read ops are passive;
browser_interact submits data and is tagged active, so the op boundary requires the run's
active-testing authorization before it executes. No arbitrary page JavaScript is exposed.
"""
from __future__ import annotations

from .. import redact
from ..common import OpError
from ..ops import op
from . import explore
from .adapter import safe_screenshot, safe_url


def _title(page) -> str:
    try:
        return explore.clean(page.title(), 200)
    except Exception:
        return ""


def _register_cookies(mc) -> None:
    try:
        mc.cookies()          # registers session cookie values so scrub() covers them
    except Exception:
        pass


@op(("run_id",), ("path",), "Open an in-scope path in the browser; returns final URL, status, title.")
def browser_navigate(run_id, path="/"):
    with explore.open_session(run_id, "try") as (store, scope, session, _):
        url = explore.resolve_url(scope, path)
        mc, page = explore.fresh_page(session)
        resp = explore.go(page, url)
        _register_cookies(mc)
        out = {"final_url": explore.clean(safe_url(page.url), 500),
               "status": resp.status if resp else None, "title": _title(page)}
        store.emit(run_id, "browser.navigate", {"url": safe_url(url), **out})
        return redact.scrub(out)


@op(("run_id",), ("start_path", "max_pages"),
    "Breadth-first crawl of in-scope same-origin links (default 20 pages, cap 50); lists URLs and forms.")
def browser_crawl(run_id, start_path="/", max_pages=explore.DEFAULT_PAGES):
    try:
        n = int(max_pages)
    except (TypeError, ValueError):
        raise OpError("max_pages must be an integer", "bad_input")
    n = max(1, min(n, explore.MAX_PAGES_CAP))
    with explore.open_session(run_id, "try") as (store, scope, session, _):
        url = explore.resolve_url(scope, start_path)
        mc, page = explore.fresh_page(session)
        res = explore.crawl(page, scope, url, n)
        _register_cookies(mc)
        res = redact.scrub(res)
        store.emit(run_id, "browser.crawl", {"start": safe_url(url), "max_pages": n,
                                             "pages_visited": res["pages_visited"],
                                             "urls": len(res["in_scope_urls"]), "forms": len(res["forms"])})
        return res


@op(("run_id",), ("path", "what"),
    "Read a page: what=text (default, sanitized, ~5000 chars), links, or forms (input names only).")
def browser_extract(run_id, path="/", what="text"):
    what = (what or "text").strip().lower()
    if what not in ("text", "links", "forms"):
        raise OpError("what must be one of text, links, forms", "bad_input")
    with explore.open_session(run_id, "try") as (store, scope, session, _):
        url = explore.resolve_url(scope, path)
        mc, page = explore.fresh_page(session)
        explore.go(page, url)
        _register_cookies(mc)
        out = {"url": explore.clean(safe_url(page.url), 500), "what": what, "title": _title(page)}
        if what == "text":
            text = redact.scrub(page.inner_text("body"))
            out["truncated"] = len(text) > explore.TEXT_LIMIT
            out["text"] = text[:explore.TEXT_LIMIT]
            rec, why = safe_screenshot(page, store.data_root, run_id, "browser_extract")
            out["screenshot"] = {"evidence_id": rec["id"]} if rec else {"skipped": why}
        elif what == "links":
            out["links"] = explore.read_links(page, scope)
        else:
            out["forms"] = explore.read_forms(page)
        store.emit(run_id, "browser.extract", {"url": safe_url(url), "what": what})
        return redact.scrub(out)


@op(("run_id", "steps_json"), (),
    "ACTIVE. Run structured steps [{action: goto|fill|click|wait_url|expect_text, selector, value, secret}] in scope.",
    exposure="active")
def browser_interact(run_id, steps_json):
    steps = explore.parse_steps(steps_json)
    needs_secret = any("secret" in s for s in steps)
    with explore.open_session(run_id, True if needs_secret else "try") as (store, scope, session, secrets):
        mc, page = explore.fresh_page(session)
        results = explore.run_steps(page, scope, steps, secrets)
        _register_cookies(mc)
        try:
            final = explore.clean(safe_url(page.url), 500)
        except Exception:
            final = None
        out = {"ok": all(r["ok"] for r in results) and len(results) == len(steps),
               "steps": results, "final_url": final}
        store.emit(run_id, "browser.interact", {"steps": len(steps), "ok": out["ok"], "final_url": final})
        return redact.scrub(out)
