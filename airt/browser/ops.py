"""Richer browser operations (navigate, crawl, extract, interact), registered on import via @op.

Every request goes through BrowserSession's scope router. The three read ops are passive;
browser_interact submits data and is tagged active, so the op boundary requires the run's
active-testing authorization before it executes. No arbitrary page JavaScript is exposed.
"""
from __future__ import annotations

import json
from urllib.parse import urljoin, urlsplit

from .. import coverage, evidence, redact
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


def _after_page(mc) -> None:
    """What every page operation does once its page has loaded: session cookie values are registered so scrub()
    covers them, and the API calls the page made join the coverage surface (best effort)."""
    try:
        mc.cookies()
    except Exception:
        pass
    session, calls = mc.session, list(mc.api_calls)
    named = list(getattr(mc, "script_endpoints", {}).values())
    mc.api_calls.clear()
    if hasattr(mc, "script_endpoints"):
        mc.script_endpoints.clear()
    if not session.run_id:
        return
    try:
        for call in calls:
            coverage.register_surface(session.store, session.scope, session.run_id, call["method"], call["url"],
                                      call["params"], "attack_surface", provenance="traffic")
    except Exception:
        pass
    # Endpoints the page's scripts name: the API a single-page app calls only after a click. They join the map as
    # source surfaces (GET, with the query names the literal carries); the model chooses the method when it tests.
    for ep in named:
        try:
            coverage.register_surface(session.store, session.scope, session.run_id, "GET", ep["url"],
                                      [{"name": n, "location": "query"} for n in ep["params"]], "script",
                                      provenance="source", only_named=True)
        except Exception:
            continue


def _store_recon(store, scope, run_id: str, adapter: str, observation: dict, touched=()) -> str:
    """Keep a recon result as evidence (citable in annotate_row, record_coverage, findings) and link it to
    the surface entries it produced."""
    build = store.get_run(run_id)["build"]
    rec = evidence.store_json(store.data_root, observation, adapter=adapter, run_id=run_id, row_id="",
                              environment=scope.environment, build=build, account_alias="anonymous",
                              extra={"author": "model"})
    _save_evidence(store, rec)
    ids = [t for t in touched if t]
    if ids:
        with store.tx():
            store.conn.execute("UPDATE surface SET page_evidence_id=COALESCE(page_evidence_id, ?) WHERE run_id=? "  # noqa: S608
                               f"AND id IN ({','.join('?' for _ in ids)})", [rec["id"], run_id, *ids])
    return rec["id"]


@op(("run_id",), ("path", "url", "session"),
    "Open an in-scope page in the browser (path on the primary origin, or a full in-scope url with its "
    "query); returns final URL, status, title. session names a cookie jar (session_list): the page is opened "
    "signed in.")
def browser_navigate(run_id, path="/", url=None, session=None):
    with explore.open_session(run_id, "try") as (store, scope, bsession, _):
        url = explore.resolve_target(scope, path, url)
        mc, page = explore.fresh_page(bsession)
        signed = _with_session(store, scope, run_id, mc, session)
        resp = explore.go(page, url)
        _after_page(mc)
        out = {"final_url": explore.clean(safe_url(page.url), 500),
               "status": resp.status if resp else None, "title": _title(page), **_via(bsession), **signed}
        store.emit(run_id, "browser.navigate", {"url": safe_url(url), **out})
        return redact.scrub(out)


@op(("run_id",), ("start_path", "url", "max_pages", "session"),
    "Breadth-first crawl of in-scope same-origin links (default 20 pages per call, cap 50). Resumable: every "
    "call continues from the run's frontier (path plus query; at most 25 variants per path and parameter "
    "set), so call it until frontier_remaining is 0. Every page, form and query parameter feeds the "
    "coverage surface, and so does every API call a page makes while it loads. On an app that routes in the "
    "fragment (#/page) each route is a page, and the routes its scripts declare are visited too. session names a "
    "cookie jar (session_list): the crawl runs signed in, and the first crawl with a session visits again the "
    "pages an earlier crawl saw without it (revisiting counts them). Links that sign out or delete are never "
    "followed. Returns visited, queued_remaining, stopped_by (max_pages, frontier_empty, "
    "variant_cap, budget, window), skip counts, URLs, forms and an evidence_id.")
def browser_crawl(run_id, start_path="/", max_pages=explore.DEFAULT_PAGES, url=None, session=None):
    try:
        n = int(max_pages)
    except (TypeError, ValueError):
        raise OpError("max_pages must be an integer", "bad_input")
    n = max(1, min(n, explore.MAX_PAGES_CAP))
    with explore.open_session(run_id, "try") as (store, scope, bsession, _):
        start = explore.resolve_target(scope, start_path, url)
        mc, page = explore.fresh_page(bsession)
        signed = _with_session(store, scope, run_id, mc, session)
        if signed and not any(json.loads(r[0]).get("session") == signed["session"] for r in store.conn.execute(
                "SELECT payload_json FROM events WHERE run_id=? AND type='browser.crawl'", (run_id,))):
            # What an earlier crawl saw signed out (or as somebody else) is not what this session sees.
            with store.tx():
                signed["revisiting"] = store.conn.execute(
                    "UPDATE frontier SET status='queued', reason=NULL WHERE run_id=? AND status='visited'",
                    (run_id,)).rowcount
        res = explore.crawl(page, scope, store, run_id, start, n, routes=lambda: sorted(mc.script_routes))
        _after_page(mc)
        touched = res.pop("_touched", [])
        res = redact.scrub({**res, **_via(bsession), **signed})
        res["evidence_id"] = _store_recon(store, scope, run_id, "browser_crawl", dict(res), touched)
        from .. import hints
        hints.attach(res, hints.observe_crawl(store, run_id, res))
        store.emit(run_id, "browser.crawl", {"start": safe_url(start), "max_pages": n,
                                             "pages_visited": res["pages_visited"],
                                             "urls": len(res["in_scope_urls"]), "forms": len(res["forms"]),
                                             "stopped_by": res["stopped_by"], "queued": res["queued_remaining"],
                                             "evidence": res["evidence_id"], "session": signed.get("session")})
        return res


@op(("run_id",), ("path", "url", "what", "session"),
    "Read a page: what=text (default, sanitized, ~5000 chars), links, or forms (input names only). path or url. "
    "session names a cookie jar (session_list): the page is read signed in.")
def browser_extract(run_id, path="/", what="text", url=None, session=None):
    what = (what or "text").strip().lower()
    if what not in ("text", "links", "forms"):
        raise OpError("what must be one of text, links, forms", "bad_input")
    with explore.open_session(run_id, "try") as (store, scope, bsession, _):
        url = explore.resolve_target(scope, path, url)
        mc, page = explore.fresh_page(bsession)
        signed = _with_session(store, scope, run_id, mc, session)
        explore.go(page, url)
        _after_page(mc)
        out = {"url": explore.clean(safe_url(page.url), 500), "what": what, "title": _title(page), **_via(bsession),
               **signed}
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


def _load_session_cookies(store, scope, run_id: str, mc, name: str) -> int:
    """Put the in-scope cookies of a session jar into the browser context. Values are never printed."""
    from .. import sessions
    jar = sessions.open_jar(store, run_id, name)
    cookies = []
    for c in jar.jar:
        domain = c.domain.removesuffix(".local")          # http.cookiejar's name for a dotless host
        if not sessions._in_scope_host(scope, domain):
            continue
        cookies.append({"name": c.name, "value": c.value or "", "domain": domain,
                        "path": c.path or "/", "secure": bool(c.secure), "expires": float(c.expires or -1)})
    if cookies:
        mc.ctx.add_cookies(cookies)
    return len(cookies)


def _with_session(store, scope, run_id: str, mc, session) -> dict:
    """Load a session jar's cookies into the page's context. What the result says about it ({} without one)."""
    if session in (None, ""):
        return {}
    return {"session": str(session), "session_cookies_loaded": _load_session_cookies(store, scope, run_id, mc, session)}


_BANNER_JS = """text => { const d = document.createElement('div'); d.textContent = text;
  d.style.cssText = 'position:fixed;left:0;right:0;top:0;z-index:2147483647;background:#C62828;color:#fff;' +
  'font:bold 14px monospace;padding:6px 12px;white-space:pre-wrap;word-break:break-all';
  document.body.appendChild(d); }"""


@op(("run_id",), ("path", "url", "full_page", "session", "finding_id", "caption"),
    "Take a screenshot of an in-scope page to look at the UI, or as a report figure. path, or a full in-scope "
    "url with its query (for example a reflected payload). session names a cookie jar (session_list): its "
    "in-scope cookies are loaded so the page is shown signed in (values never printed). A JavaScript "
    "alert/confirm/prompt the page raises is dismissed, recorded and drawn as a banner on the PNG. With "
    "finding_id (and caption) the PNG is added to that finding's screenshots. Returns the PNG path (open it "
    "to see the page) and an evidence ID. Skipped if a secret is visible on the page.")
def browser_screenshot(run_id, path="/", full_page=False, url=None, session=None, finding_id=None, caption=None):
    from .. import review
    with explore.open_session(run_id, "try") as (store, scope, bsession, _):
        target = explore.resolve_target(scope, path, url)
        f = None
        if finding_id not in (None, ""):
            f = review._finding(store, finding_id)
            if f["run_id"] != run_id:
                raise OpError(f"finding {finding_id} belongs to another run", "finding_wrong_run")
        text = review._text(caption, "caption", 300)
        mc, page = explore.fresh_page(bsession)
        used_cookies = _load_session_cookies(store, scope, run_id, mc, session) if session not in (None, "") else 0
        dialogs: list[dict] = []

        def on_dialog(d):
            if len(dialogs) < 10:
                dialogs.append({"type": d.type, "message": redact.scrub(d.message)[:300]})
            try:
                d.dismiss()
            except Exception:
                pass

        page.on("dialog", on_dialog)
        resp = explore.go(page, target)
        _after_page(mc)
        if str(full_page).lower() in ("1", "true", "yes", "on"):
            page.set_viewport_size({"width": 1280, "height": min(page.evaluate("document.body.scrollHeight") or 800, 6000)})
        if dialogs:
            try:
                page.evaluate(_BANNER_JS, "dialog: " + " | ".join(f"{d['type']}({d['message']})" for d in dialogs))
            except Exception:
                pass
        rec, why = safe_screenshot(page, store.data_root, run_id, "browser_screenshot")
        out = {"url": explore.clean(safe_url(page.url), 500), "status": resp.status if resp else None,
               "title": _title(page), **_via(bsession)}
        if session not in (None, ""):
            out["session"] = str(session)
            out["session_cookies_loaded"] = used_cookies
        if dialogs:
            out["dialogs"] = dialogs
        if rec:
            _save_evidence(store, rec)
            out.update(evidence_id=rec["id"], png_path=str(store.data_root / rec["path"]))
            if dialogs:
                obs = evidence.store_json(store.data_root, {"url": out["url"], "dialogs": dialogs,
                                                            "screenshot": rec["id"]}, adapter="browser_dialog",
                                          run_id=run_id, row_id="", environment=scope.environment,
                                          build=store.get_run(run_id)["build"], account_alias="anonymous")
                _save_evidence(store, obs)
                out["dialog_evidence_id"] = obs["id"]
            if f is not None:
                with store.tx():
                    review.attach_screenshot(store, f["id"], rec["id"], text)
                out["attached_to"] = f["id"]
        else:
            out["skipped"] = why
        store.emit(run_id, "browser.screenshot", {"url": safe_url(target), "evidence": out.get("evidence_id"),
                                                  "session": str(session) if session else None,
                                                  "dialogs": len(dialogs)})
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
  const comments = []; const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  while (walker.nextNode() && comments.length < 20) { const t = walker.currentNode.nodeValue.trim(); if (t.length >= 8) comments.push(t.slice(0, 200)); }
  const storage = []; const sre = /(?:local|session)Storage\.(?:setItem|getItem)\(\s*['"]([\w.-]+)['"]/g;
  let sm; while ((sm = sre.exec(inline)) && storage.length < 30) storage.push(sm[1]);
  return {forms, params: Object.fromEntries(Object.entries(params).slice(0, 100).map(([k, v]) => [k, Array.from(v)])),
          scripts, endpoints: Array.from(endpoints), inline_event_handlers: handlers, hidden_fields: hidden,
          file_uploads: uploads, comments, storage_keys: storage, iframes: q('iframe[src]').map(f => f.src).slice(0, 20),
          meta_csp: (document.querySelector('meta[http-equiv="Content-Security-Policy" i]') || {}).content || null,
          generator: (document.querySelector('meta[name="generator" i]') || {}).content || null};
}"""


_FIELD_HINTS = {"password": "password", "file": "file", "number": "numeric", "range": "numeric",
                "submit": "submit", "button": "submit", "image": "submit", "reset": "submit"}


def _register_surface_from(store, scope, run_id: str, page_url: str, surface: dict) -> list[str]:
    """Forms, query parameters and JS endpoints of a page join the coverage surface (best effort)."""
    touched = []
    try:
        sid, _ = coverage.register_surface(store, scope, run_id, "GET", page_url, (), "attack_surface",
                                             provenance="traffic")
        touched.append(sid)
        for f in surface.get("forms", []):
            loc = "query" if f["method"] == "GET" else "body"
            params = [{"name": x["name"], "location": loc, "type_hint": _FIELD_HINTS.get(x["type"], "text")}
                      for x in f.get("fields", [])]
            touched.append(coverage.register_surface(store, scope, run_id, f["method"], f["action"], params,
                                                     "attack_surface", provenance="source")[0])
        for u, names in (surface.get("params") or {}).items():
            touched.append(coverage.register_surface(store, scope, run_id, "GET", u,
                                                     [{"name": n, "location": "query"} for n in names],
                                                     "attack_surface", provenance="source")[0])
        for e in surface.get("endpoints", []):
            ep = e["url"] if e["url"].startswith("http") else urljoin(page_url, e["url"])
            if urlsplit(ep).scheme in ("http", "https"):
                touched.append(coverage.register_surface(store, scope, run_id, "GET", ep, (), "attack_surface",
                                                         provenance="source")[0])
        for name in surface.get("file_uploads", []):
            touched.append(coverage.register_surface(store, scope, run_id, "POST", page_url,
                                                     [{"name": name, "location": "body", "type_hint": "file"}],
                                                     "attack_surface", provenance="source")[0])
    except Exception:
        pass
    return touched


@op(("run_id",), ("path", "url", "session"),
    "Map a page's attack surface: forms and field types, query parameter names, script sources, "
    "endpoints referenced in inline JS, hidden fields, uploads, event handlers, cookies (names and "
    "flags only), and security headers. Read-only. path or a full in-scope url. The result is kept as "
    "evidence (evidence_id) and its forms, parameters and endpoints join the coverage surface. session names a "
    "cookie jar (session_list): the page is mapped signed in.")
def browser_attack_surface(run_id, path="/", url=None, session=None):
    with explore.open_session(run_id, "try") as (store, scope, bsession, _):
        url = explore.resolve_target(scope, path, url)
        mc, page = explore.fresh_page(bsession)
        signed = _with_session(store, scope, run_id, mc, session)
        resp = explore.go(page, url)
        _after_page(mc)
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
        from .. import tech as tech_mod
        out = {"url": explore.clean(safe_url(page.url), 500), "status": resp.status if resp else None,
               "title": _title(page), **_via(bsession), **signed, "security_headers": {k: hdrs.get(k) for k in sec},
               "cookies": cookies,
               **surface}
        out["tech"] = tech_mod.detect(hdrs, cookies, surface["scripts"], surface.get("generator"))
        out = redact.scrub(out)
        touched = _register_surface_from(store, scope, run_id, page.url, surface)
        out["evidence_id"] = _store_recon(store, scope, run_id, "browser_attack_surface", dict(out), touched)
        from .. import components, hints
        components.observe_page(store, run_id, out["url"], hdrs, surface["scripts"], surface.get("generator"),
                                out["evidence_id"])
        hints.attach(out, hints.observe_page(store, run_id, out))
        store.emit(run_id, "browser.attack_surface", {"url": safe_url(url), "status": out.get("status"),
                                                      "session": signed.get("session"), "forms": len(surface["forms"]),
                                                      "endpoints": len(surface["endpoints"]),
                                                      "tech": out["tech"], "evidence": out["evidence_id"]})
        return out


@op(("run_id", "steps_json"), (),
    "ACTIVE. Run structured steps [{action: goto|fill|click|wait_url|expect_text, selector, value, secret}] in scope.",
    exposure="active")
def browser_interact(run_id, steps_json):
    steps = explore.parse_steps(steps_json)
    needs_secret = any("secret" in s for s in steps)
    with explore.open_session(run_id, True if needs_secret else "try") as (store, scope, session, secrets):
        mc, page = explore.fresh_page(session)
        results = explore.run_steps(page, scope, steps, secrets)
        _after_page(mc)
        try:
            final = explore.clean(safe_url(page.url), 500)
        except Exception:
            final = None
        out = {"ok": all(r["ok"] for r in results) and len(results) == len(steps),
               "steps": results, "final_url": final, **_via(session)}
        store.emit(run_id, "browser.interact", {"steps": len(steps), "ok": out["ok"], "final_url": final})
        return redact.scrub(out)
