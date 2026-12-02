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


def _via(session) -> dict:
    """Whether this browser's traffic went through Burp (and why certificate errors are ignored, if so)."""
    return {"via_burp": session.via_burp, **({"burp_tls_note": session.tls_note} if session.tls_note else {})}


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
               "status": resp.status if resp else None, "title": _title(page), **_via(session)}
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
        res = redact.scrub({**res, **_via(session)})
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
        out = {"url": explore.clean(safe_url(page.url), 500), "what": what, "title": _title(page), **_via(session)}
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


def _save_evidence(store, rec) -> None:
    with store.tx():
        store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter",
                                                      "run_id", "row_id", "ts_utc")}, replace=True)


@op(("run_id",), ("path", "full_page"),
    "Take a screenshot of an in-scope page to look at the UI. Returns the PNG path (open it to see the "
    "page) and an evidence ID. Skipped if a secret is visible on the page.")
def browser_screenshot(run_id, path="/", full_page=False):
    with explore.open_session(run_id, "try") as (store, scope, session, _):
        url = explore.resolve_url(scope, path)
        mc, page = explore.fresh_page(session)
        resp = explore.go(page, url)
        _register_cookies(mc)
        if str(full_page).lower() in ("1", "true", "yes", "on"):
            page.set_viewport_size({"width": 1280, "height": min(page.evaluate("document.body.scrollHeight") or 800, 6000)})
        rec, why = safe_screenshot(page, store.data_root, run_id, "browser_screenshot")
        out = {"url": explore.clean(safe_url(page.url), 500), "status": resp.status if resp else None,
               "title": _title(page), **_via(session)}
        if rec:
            _save_evidence(store, rec)
            out.update(evidence_id=rec["id"], png_path=str(store.data_root / rec["path"]))
        else:
            out["skipped"] = why
        store.emit(run_id, "browser.screenshot", {"url": safe_url(url), "evidence": out.get("evidence_id")})
        return redact.scrub(out)


_SURFACE_JS = r"""() => {
  const q = (s) => Array.from(document.querySelectorAll(s));
  const forms = q('form').slice(0, 50).map(f => ({
    method: (f.getAttribute('method') || 'GET').toUpperCase(), action: f.action || location.href,
    enctype: f.enctype || '', fields: Array.from(f.elements).slice(0, 60).filter(e => e.name || e.id).map(e => ({
      name: e.name || e.id, type: (e.type || e.tagName).toLowerCase(), required: !!e.required,
      maxlength: e.maxLength > 0 ? e.maxLength : null, pattern: e.pattern || null}))}));
  const params = {};
  q('a[href],form[action],iframe[src]').forEach(el => {
    try { const u = new URL(el.href || el.action || el.src, location.href);
      u.searchParams.forEach((v, k) => { (params[u.origin + u.pathname] = params[u.origin + u.pathname] || new Set()).add(k); });
    } catch (e) {} });
  const scripts = q('script[src]').map(s => s.src).slice(0, 100);
  const inline = q('script:not([src])').map(s => s.textContent).join('\n').slice(0, 200000);
  const endpoints = new Set();
  const re = /["'`]((?:https?:\/\/[^"'`\s]+)|(?:\/(?:api|v\d|graphql|rest|ajax|auth|admin|upload|search)[^"'`\s]*))["'`]/gi;
  let m; while ((m = re.exec(inline)) && endpoints.size < 200) endpoints.add(m[1]);
  const handlers = q('*').filter(e => Array.from(e.attributes).some(a => a.name.startsWith('on'))).length;
  const hidden = q('input[type=hidden]').map(e => e.name).filter(Boolean).slice(0, 50);
  const uploads = q('input[type=file]').map(e => e.name || e.id).slice(0, 20);
  return {forms, params: Object.fromEntries(Object.entries(params).slice(0, 100).map(([k, v]) => [k, Array.from(v)])),
          scripts, endpoints: Array.from(endpoints), inline_event_handlers: handlers, hidden_fields: hidden,
          file_uploads: uploads, iframes: q('iframe[src]').map(f => f.src).slice(0, 20),
          meta_csp: (document.querySelector('meta[http-equiv="Content-Security-Policy" i]') || {}).content || null};
}"""


@op(("run_id",), ("path",),
    "Map a page's attack surface: forms and field types, query parameter names, script sources, "
    "endpoints referenced in inline JS, hidden fields, uploads, event handlers, cookies (names and "
    "flags only), and security headers. Read-only.")
def browser_attack_surface(run_id, path="/"):
    with explore.open_session(run_id, "try") as (store, scope, session, _):
        url = explore.resolve_url(scope, path)
        mc, page = explore.fresh_page(session)
        resp = explore.go(page, url)
        _register_cookies(mc)
        surface = page.evaluate(_SURFACE_JS)
        for key in ("scripts", "iframes", "endpoints"):
            surface[key] = [{"url": explore.clean(safe_url(u), 500),
                             "in_scope": bool(scope.check_url(u)[0]) if u.startswith("http") else None}
                            for u in surface[key]]
        for f in surface["forms"]:
            f["action"] = explore.clean(safe_url(f["action"]), 500)
            f["action_in_scope"] = bool(scope.check_url(f["action"])[0])
        hdrs = {k.lower(): v for k, v in (resp.headers.items() if resp else [])}
        sec = ("content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options",
               "referrer-policy", "permissions-policy", "access-control-allow-origin", "server", "x-powered-by")
        try:
            cookies = [{"name": c["name"], "http_only": c.get("httpOnly"), "secure": c.get("secure"),
                        "same_site": c.get("sameSite"), "path": c.get("path")} for c in mc.cookies()]
        except Exception:
            cookies = []
        out = {"url": explore.clean(safe_url(page.url), 500), "status": resp.status if resp else None,
               "title": _title(page), **_via(session), "security_headers": {k: hdrs.get(k) for k in sec}, "cookies": cookies,
               **surface}
        store.emit(run_id, "browser.attack_surface", {"url": safe_url(url), "forms": len(surface["forms"]),
                                                      "endpoints": len(surface["endpoints"])})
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
               "steps": results, "final_url": final, **_via(session)}
        store.emit(run_id, "browser.interact", {"steps": len(steps), "ok": out["ok"], "final_url": final})
        return redact.scrub(out)
