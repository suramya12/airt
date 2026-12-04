"""Playwright Chromium contexts, one per (engagement, purpose), with a scope-enforcing router."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from .. import evidence, redact
from ..adapters.burp import chain_active
from ..scope import Scope
from ..store import Store

ADAPTER = "playwright-chromium"


def safe_url(url: str) -> str:
    """Origin + path only: query strings and fragments can carry tokens."""
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path}" if p.scheme in ("http", "https") else url.split(",")[0][:40]


def parse_set_cookie(line: str) -> dict:
    parts = [x.strip() for x in line.split(";")]
    name, _, value = parts[0].partition("=")
    redact.register(value)
    rec = {"name": name.strip(), "secure": False, "httponly": False, "samesite": None,
           "path": None, "domain": None, "cleared": value == ""}
    for attr in parts[1:]:
        k, _, v = attr.partition("=")
        k = k.strip().lower()
        if k == "secure":
            rec["secure"] = True
        elif k == "httponly":
            rec["httponly"] = True
        elif k == "samesite":
            rec["samesite"] = v.strip()
        elif k == "path":
            rec["path"] = v.strip()
        elif k == "domain":
            rec["domain"] = v.strip()
        elif k == "max-age" and v.strip().lstrip("-").isdigit() and int(v) <= 0:
            rec["cleared"] = True
    return rec


class ManagedContext:
    def __init__(self, session: "BrowserSession", purpose: str, ctx):
        self.session, self.purpose, self.ctx = session, purpose, ctx
        self.responses: list = []
        # Set-Cookie metadata captured at the routing layer (covers redirect responses such as the
        # sign-in 302, which page "response" events do not reliably expose).
        self.routed_set_cookies: list[dict] = []
        ctx.on("response", lambda r: self.responses.append(r) if len(self.responses) < 400 else None)

    def new_page(self):
        page = self.ctx.new_page()
        page.set_default_timeout(10_000)
        page.set_default_navigation_timeout(15_000)
        return page

    def reset(self):
        """Fresh state for the next check: close pages, drop cookies and recorded responses."""
        for p in list(self.ctx.pages):
            try:
                p.close()
            except Exception:
                pass
        self.ctx.clear_cookies()
        self.responses.clear()
        self.routed_set_cookies.clear()

    def set_cookie_records(self) -> list[dict]:
        """Set-Cookie metadata from recorded responses (values registered for redaction, not kept)."""
        recs = list(self.routed_set_cookies)
        for r in self.responses:
            try:
                lines = r.header_values("set-cookie")
            except Exception:
                continue
            for line in lines:
                rec = parse_set_cookie(line)
                rec["url"] = safe_url(r.url)
                rec["status"] = r.status
                recs.append(rec)
        return recs

    def cookies(self) -> list[dict]:
        cs = self.ctx.cookies()
        for c in cs:
            redact.register(c.get("value"))
        return cs


class BrowserSession:
    def __init__(self, store: Store, scope: Scope, run_id: str | None, engagement_id: str,
                 headless: bool = True, *, anonymous: bool = False):
        self.store, self.scope, self.run_id = store, scope, run_id
        self.engagement_id, self.headless = engagement_id, headless
        self.anonymous = anonymous
        self._pw = None
        self._ctxs: dict[str, ManagedContext] = {}
        self.via_burp, self.tls_note = False, None

    def start(self):
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        return self

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()

    def profile_dir(self, purpose: str) -> Path:
        safe = lambda s: re.sub(r"[^A-Za-z0-9._-]", "_", s)  # noqa: E731
        root = self.store.data_root / "profiles" / safe(self.engagement_id)
        if self.anonymous:
            root = root / "anonymous" / safe(self.run_id)
        return root / safe(purpose)

    def context(self, purpose: str) -> ManagedContext:
        if purpose in self._ctxs:
            return self._ctxs[purpose]
        udir = self.profile_dir(purpose)
        udir.mkdir(parents=True, exist_ok=True)
        burp = chain_active()      # Burp chaining: the scope router below still gates every request first
        ignore = not self.scope.tls_verify
        extra = {}
        if burp:
            extra["proxy"] = {"server": burp["proxy"], "bypass": "<-loopback>"}   # loopback targets too
            if not burp["ca_cert"]:
                ignore = True
            if ignore:
                self.tls_note = ("browser traffic goes through Burp and certificate errors are ignored because "
                                 + ("the manifest sets tls.verify: false" if not self.scope.tls_verify
                                    else "burp.ca_cert is missing"))
        self.via_burp = bool(burp)
        ctx = self._pw.chromium.launch_persistent_context(
            str(udir), headless=self.headless,
            ignore_https_errors=ignore,
            service_workers="block", accept_downloads=False, **extra,
        )
        mc = ManagedContext(self, purpose, ctx)
        ctx.route("**/*", lambda route, request: self._route(route, request, mc))
        ctx.route_web_socket("**/*", self._route_ws)
        self._ctxs[purpose] = mc
        return mc

    def close_context(self, purpose: str):
        mc = self._ctxs.pop(purpose, None)
        if mc:
            try:
                mc.ctx.close()
            except Exception:
                pass

    def close(self):
        for purpose in list(self._ctxs):
            self.close_context(purpose)
        if self._pw:
            try:
                self._pw.stop()
            except Exception:
                pass
            self._pw = None

    # ---- scope enforcement
    def _blocked(self, url: str, reason: str, kind: str, extra: dict | None = None):
        self.store.emit(self.run_id, "scope.blocked",
                        {"url": safe_url(url), "reason": reason, "kind": kind, **(extra or {})})

    REDIRECT_CODES = (301, 302, 303, 307, 308)
    MAX_HOPS = 8

    def _route(self, route, request, mc: "ManagedContext | None" = None):
        """Gate the request, fetch it without following redirects, and vet the whole redirect chain.

        Playwright never routes redirect hops ("we do not support intercepting redirects"), and the
        browser follows a 3xx we hand it on its own. So before a 3xx reaches the browser, every hop of
        the chain is gated here (later hops are probed with GET, never sent to an out-of-scope origin).
        If any hop fails the gate the original request is aborted and a scope.blocked event is logged.
        """
        ok, reason = self.scope.gate(request.url)
        if not ok:
            self._blocked(request.url, reason, request.resource_type, {"navigation": request.is_navigation_request()})
            route.abort("blockedbyclient")
            return
        try:
            resp = route.fetch(max_redirects=0)
        except Exception:
            route.abort("failed")
            return
        bad = self._vet_redirects(route, request, resp)
        if bad:
            target, why, hops = bad
            self._blocked(target, why, request.resource_type,
                          {"redirect_hop": True, "navigation": request.is_navigation_request(),
                           "redirected_from": safe_url(request.url), "hops": hops})
            route.abort("blockedbyclient")
            return
        if mc is not None and len(mc.routed_set_cookies) < 200:
            for h in resp.headers_array:
                if h["name"].lower() == "set-cookie":
                    for line in h["value"].split("\n"):  # some stacks join multiple cookies with \n
                        if line.strip():
                            rec = parse_set_cookie(line)
                            rec["url"], rec["status"] = safe_url(request.url), resp.status
                            mc.routed_set_cookies.append(rec)
        route.fulfill(response=resp)

    def _vet_redirects(self, route, request, first):
        """None if the redirect chain stays in scope, else (blocked_url, reason, hops_checked)."""
        resp, base, hops = first, request.url, 0
        probe_headers = {k: v for k, v in request.headers.items()
                         if k.lower() not in ("content-type", "content-length")}
        while True:
            loc = resp.headers.get("location")
            if resp.status not in self.REDIRECT_CODES or not loc:
                return None
            target = urljoin(base, loc)
            ok, reason = self.scope.gate(target)
            if not ok:
                return target, reason, hops + 1
            hops += 1
            if hops >= self.MAX_HOPS:
                return target, "redirect chain too long", hops
            try:
                resp = route.fetch(url=target, method="GET", headers=probe_headers, max_redirects=0)
            except Exception:
                resp = None
            if resp is None:
                return target, "redirect could not be checked", hops   # an unchecked hop is not let through
            base = target

    def _route_ws(self, ws):
        ok, reason = self.scope.gate(ws.url)
        if ok:
            ws.connect_to_server()
        else:
            self._blocked(ws.url, reason, "websocket")
            ws.close()


def safe_screenshot(page, data_root, run_id: str, row_id: str):
    """(record|None, reason|None). Skipped when any registered secret is visible in the page."""
    try:
        html = page.content()
        values = page.evaluate(
            "() => Array.from(document.querySelectorAll('input,textarea')).map(e => e.value)")
    except Exception as e:
        return None, f"screenshot skipped: page not readable ({type(e).__name__})"
    if redact.contains(html) or any(redact.contains(v) for v in values):
        return None, "screenshot skipped: page contains a registered secret"
    try:
        png = page.screenshot(type="png")
    except Exception as e:
        return None, f"screenshot failed ({type(e).__name__})"
    return evidence.store_png(data_root, png, adapter=ADAPTER, run_id=run_id, row_id=row_id), None
