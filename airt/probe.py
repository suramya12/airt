"""`send_request`: the model writes one HTTP request (its own payload) and AIRT sends it.

Opt-in per engagement (`model_requests.enabled` in the manifest, off by default). Once the
analyst approves the run-level popup, which names this capability and its limits, the model sends
requests autonomously. The code, not the model, enforces the limits on every call:

- URL must pass the manifest scope (origin, path_allow/path_deny, window); redirects are not followed
  unless follow_redirects is set (max 5 hops, each hop scope-checked and budgeted; the first
  out-of-scope hop stops it)
- method from the manifest allowlist (DELETE only if listed); request budget per run
- no Cookie/Authorization/Host or hop-by-hop headers from the model; no CR/LF in headers
- bounded URL, body and response sizes; the run must not be paused or stopped
- every request and response is stored as evidence and logged in the hash-chained event log
"""
from __future__ import annotations

import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import authz, evidence, redact, sessions
from .adapters.burp import chain_active, chain_declared
from .common import OpError, data_root
from .ops import _truthy, op
from .scope import load_manifest
from .store import Store

BLOCKED_HEADERS = {"cookie", "authorization", "proxy-authorization", "host", "content-length",
                   "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive"}
MAX_URL, MAX_BODY, MAX_READ, EXCERPT = 8192, 64 * 1024, 1024 * 1024, 4000
TIMEOUT = 20
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MAX_HOPS = 5
SLICE_MAX, MAX_HITS, CONTEXT, MAX_MATCH_CHARS, MAX_PATTERN = 20000, 50, 120, 400, 500


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class _ForceProxy(urllib.request.ProxyHandler):
    """Send everything through one proxy (Burp), loopback targets included: urllib's own handler
    skips the proxy for hosts the OS says to bypass, which would silently leave Burp's history."""

    def __init__(self, proxy: str):
        super().__init__({"http": proxy, "https": proxy})

    def proxy_open(self, req, proxy, type):
        orig = req.type
        req.set_proxy(urllib.parse.urlsplit(proxy).netloc, "http")
        return None if orig in ("http", "https") else self.parent.open(req, timeout=req.timeout)


def _ssl_context(scope, burp) -> ssl.SSLContext:
    """Burp re-signs certificates: with a configured burp.ca_cert verify against it, else follow tls.verify."""
    ctx = ssl.create_default_context()
    ca = burp["ca_cert"] if burp else None
    if ca:
        raw = ca.read_bytes()
        try:
            ctx.load_verify_locations(cadata=raw.decode("ascii") if raw.lstrip().startswith(b"-----BEGIN") else raw)
        except (ssl.SSLError, ValueError, UnicodeDecodeError):
            raise OpError("burp.ca_cert could not be loaded (PEM or DER certificate expected)", "bad_config")
    elif not scope.tls_verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


def _headers(headers) -> dict:
    if headers in (None, ""):
        return {}
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except json.JSONDecodeError as e:
            raise OpError(f"headers must be a JSON object: {e}", "bad_input")
    if not isinstance(headers, dict):
        raise OpError("headers must be an object of name -> value", "bad_input")
    out = {}
    for k, v in headers.items():
        k, v = str(k).strip(), str(v)
        if not k or any(c in k + v for c in "\r\n\0") or ":" in k:
            raise OpError(f"header {k!r} has an invalid name or value", "bad_input")
        if k.lower() in BLOCKED_HEADERS:
            raise OpError(f"header {k!r} cannot be set by the model; AIRT manages it", "header_blocked")
        out[k] = v
    return out


def _response_headers(msg) -> list[list[str]]:
    out = []
    for k, v in msg.items():
        if k.lower() == "set-cookie":          # keep the cookie name and flags, never the value
            name, _, rest = v.partition("=")
            attrs = rest.split(";", 1)[1].strip() if ";" in rest else ""
            v = f"{name}=[value withheld]" + (f"; {attrs}" if attrs else "")
        out.append([k, v])
    return out


def _sent_count(store: Store, run_id: str) -> int:
    return store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'",
                              (run_id,)).fetchone()[0]


def _int(value, name: str, default: int, lo: int, hi: int | None = None) -> int:
    if value in (None, ""):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise OpError(f"{name} must be an integer", "bad_input")
    if n < lo or (hi is not None and n > hi):
        raise OpError(f"{name} must be between {lo} and {hi if hi is not None else 'unlimited'}", "bad_input")
    return n


def _pattern(match):
    if match in (None, ""):
        return None
    if len(str(match)) > MAX_PATTERN:
        raise OpError(f"match is longer than {MAX_PATTERN} characters", "bad_input")
    try:
        return re.compile(str(match))
    except re.error as e:
        raise OpError(f"match is not a valid regular expression: {e}", "bad_input")


def _hits(rx, text: str) -> tuple[list[dict], bool]:
    """Up to MAX_HITS matches from the full body, each with CONTEXT characters either side."""
    hits, more = [], False
    for m in rx.finditer(text):
        if len(hits) >= MAX_HITS:
            more = True
            break
        s, e = m.span()
        hits.append({"offset": s, "match": text[s:e][:MAX_MATCH_CHARS], "before": text[max(0, s - CONTEXT):s],
                     "after": text[e:e + CONTEXT]})
    return hits, more


def _fetch(opener, method, url, hdrs, data):
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": "AIRT/send_request", **hdrs})
    t0 = time.monotonic()
    try:
        resp = opener.open(req, timeout=TIMEOUT)   # noqa: S310 (scheme checked by scope)
    except urllib.error.HTTPError as e:            # 3xx/4xx/5xx are results, not failures
        resp = e
    with resp:
        raw = resp.read(MAX_READ + 1)
        status, msg = resp.status if hasattr(resp, "status") else resp.code, resp.headers
    return status, msg, raw, int((time.monotonic() - t0) * 1000)


def perform(store: Store, run_id, method, url, headers=None, body=None, row_id=None, purpose=None, match=None,
            body_offset=None, body_length=None, follow_redirects=False, session=None):
    """Send one model-written request under every send_request rule (op authorization, scope, window,
    budget, pause, method and header rules, redirect handling) and store it as evidence. Returns
    (the send_request result, detail) where detail also carries the unscrubbed body text for
    callers that must inspect it (validate_finding, recheck_scanner_findings)."""
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    scope = load_manifest(eng["manifest_path"])
    mr = scope.model_requests
    if not mr["enabled"]:
        raise OpError("model-written requests are off for this engagement; the analyst must set "
                      "model_requests.enabled in the manifest (a new run then needs approval)",
                      "model_requests_disabled")
    # `auto` pre-authorizes vetted scanners only; this capability always needs the popup approval.
    ok, reason, _ = authz.is_authorized(store, run, "active")
    if not ok:
        raise OpError(f"model-written requests need the analyst's run approval ({reason}); ask them to "
                      f"run `authorize_active --run-id {run_id}`", "active_not_authorized")
    if run["status"] in ("paused", "stopping", "stopped"):
        raise OpError(f"run {run_id} is {run['status']}; nothing is sent until it is resumed", "run_not_active")
    method = str(method).upper().strip()
    if method not in mr["methods"]:
        raise OpError(f"method {method} is not allowed; manifest allows {mr['methods']}", "method_blocked")
    url = str(url).strip()
    if len(url) > MAX_URL:
        raise OpError(f"url longer than {MAX_URL} characters", "bad_input")
    ok, why = scope.check_url(url)
    if not ok or url.startswith(("about:", "data:")):
        store.emit(run_id, "probe.blocked", {"method": method, "url": url, "reason": why})
        raise OpError(f"out of scope: {why}", "out_of_scope")
    ok, why = scope.check_window()
    if not ok:
        raise OpError(why, "out_of_window")
    used = _sent_count(store, run_id)
    if used >= mr["max_requests"]:
        raise OpError(f"model request budget used up ({used}/{mr['max_requests']})", "budget_exhausted")
    mx = scope.budgets.get("max_requests")
    if mx is not None and run["requests_used"] >= int(mx):
        raise OpError("run max_requests budget exhausted", "budget_exhausted")
    hdrs = _headers(headers)
    data = None if body in (None, "") else str(body).encode("utf-8")
    if data is not None and len(data) > MAX_BODY:
        raise OpError(f"body larger than {MAX_BODY} bytes", "bad_input")
    if redact.contains(url) or redact.contains(body) or any(redact.contains(v) for v in hdrs.values()):
        raise OpError("request contains a registered secret; AIRT will not send it", "secret_in_request")
    rx = _pattern(match)
    paged = body_offset not in (None, "") or body_length not in (None, "")
    offset = _int(body_offset, "body_offset", 0, 0)
    length = _int(body_length, "body_length", SLICE_MAX, 1, SLICE_MAX)
    follow = _truthy(follow_redirects)
    sess = sessions.open_jar(store, run_id, session) if session not in (None, "") else None

    burp = chain_active()          # Burp chaining: after every check above, never instead of them
    handlers = [_NoRedirect, urllib.request.HTTPSHandler(context=_ssl_context(scope, burp))]
    if sess:
        handlers.append(urllib.request.HTTPCookieProcessor(sess.jar))
    if burp:
        handlers.append(_ForceProxy(burp["proxy"]))
    opener = urllib.request.build_opener(*handlers)
    via = bool(burp)
    sent, chain, stop = [], [], None            # sent: one entry per request actually sent
    cur_url, cur_method, cur_data = url, method, data
    while True:
        try:
            status, msg, raw, ms = _fetch(opener, cur_method, cur_url, hdrs, cur_data)
        except (urllib.error.URLError, OSError) as e:
            with store.tx():
                for h in sent:
                    store.emit(run_id, "probe.sent", {**h, "via_burp": via})
                store.emit(run_id, "probe.sent", {"method": cur_method, "url": cur_url, "error": type(e).__name__,
                                                  "via_burp": via})
                store.add_requests_used(run_id, run["requests_used"] + len(sent))
            raise OpError(f"request failed: {type(e).__name__}: {getattr(e, 'reason', e)}", "network_error")
        sent.append({"method": cur_method, "url": cur_url, "status": status})
        loc = msg.get("Location")
        if not (follow and loc and status in REDIRECT_STATUSES):
            break
        target = urllib.parse.urljoin(cur_url, loc)
        ok, why = scope.check_url(target)
        if ok:
            ok, why = scope.check_window()
        if not ok:
            stop = "stopped_out_of_scope"
            store.emit(run_id, "probe.blocked", {"method": cur_method, "url": target, "reason": why,
                                                 "via": "redirect"})
        elif len(chain) >= MAX_HOPS:
            stop = "stopped_max_redirects"
        elif used + len(sent) >= mr["max_requests"] or (
                mx is not None and run["requests_used"] + len(sent) >= int(mx)):
            stop = "stopped_budget"
        if stop:
            break
        chain.append({"url": cur_url, "status": status, "location": target})
        if status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
            cur_method, cur_data = "GET", None          # browsers' behaviour; 307/308 keep method and body
        cur_url = target
    if sess:
        sess.save()                 # Set-Cookie answers kept; values registered before anything is stored
    truncated = len(raw) > MAX_READ
    raw = raw[:MAX_READ]
    text = raw.decode("utf-8", "replace")
    redirect = None
    if loc:
        target = urllib.parse.urljoin(cur_url, loc)
        redirect = {"location": target, "in_scope": scope.check_url(target)[0], "followed": False}
        if follow:
            redirect.update({"stopped_out_of_scope": stop == "stopped_out_of_scope",
                             "stopped_max_redirects": stop == "stopped_max_redirects",
                             "stopped_budget": stop == "stopped_budget"})
    response = {"status": status, "headers": _response_headers(msg), "body_bytes": len(raw),
                "body_truncated": truncated, "body_sha256": hashlib.sha256(raw).hexdigest(),
                "body_excerpt": text[:EXCERPT], "body_full": text, "elapsed_ms": ms, "redirect": redirect}
    if follow:
        response.update({"final_url": cur_url, "redirect_chain": chain})
    request = {"method": method, "url": url, "headers": hdrs, "body": body or ""}
    if sess:
        request["session"] = sess.name
    observation = {"request": request, "purpose": purpose or "", "response": response, "via_burp": via}
    rec = evidence.store_json(store.data_root, observation, adapter="send_request", run_id=run_id,
                              row_id=row_id or "", environment=scope.environment, build=run["build"],
                              account_alias=sess.name if sess else "anonymous", extra={"author": "model"})
    with store.tx():
        store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter",
                                                      "run_id", "row_id", "ts_utc")}, replace=True)
        store.add_requests_used(run_id, run["requests_used"] + len(sent))
        for i, h in enumerate(sent):
            payload = {**h, "via_burp": via}
            if sess:
                payload["session"] = sess.name
            if follow:
                payload["hop"] = i
            if i == len(sent) - 1:
                payload.update({"evidence": rec["id"], "row_id": row_id or "", "purpose": (purpose or "")[:200]})
            store.emit(run_id, "probe.sent", payload)
    out = {"run_id": run_id, "evidence_id": rec["id"], "status": status,
           "headers": response["headers"], "body_excerpt": text[:EXCERPT],
           "body_bytes": len(raw), "body_truncated": truncated, "elapsed_ms": ms,
           "redirect": redirect, "via_burp": via, "budget": {"used": used + len(sent), "max": mr["max_requests"]},
           "note": "a request you wrote; AIRT does not set a verdict from it. Report what "
                   "it shows and link the evidence ID."}
    if follow:
        out.update({"final_url": cur_url, "redirect_chain": chain})
    if sess:
        out.update({"session": sess.name, "session_cookies": sorted({c.name for c in sess.jar})})
    if not burp and chain_declared():
        out["burp_chain_note"] = "burp.chain is on but the Burp proxy did not answer; sent directly"
    elif burp and burp["ca_cert_configured"] and not burp["ca_cert"]:
        out["burp_chain_note"] = "burp.ca_cert file not found; TLS verification follows the manifest tls.verify"
    if rx is not None:
        out["matches"], out["matches_truncated"] = _hits(rx, text)
    if paged:
        out.update({"body_slice": text[offset:offset + length], "body_slice_offset": offset,
                    "body_total_chars": len(text)})
    detail = {"evidence_id": rec["id"], "status": status, "headers": response["headers"], "text": text,
              "body_sha256": response["body_sha256"], "redirect": redirect, "via_burp": via}
    return redact.scrub(out), detail


@op(("run_id", "method", "url"),
    ("headers", "body", "row_id", "purpose", "match", "body_offset", "body_length", "follow_redirects", "session",
     "test_class", "test_param", "test_family"),
    "Send ONE HTTP request you wrote (your own payload) to an in-scope URL and get the response. "
    "Only on manifests with model_requests enabled, after the analyst's run approval. Redirects are "
    "not followed unless follow_redirects is true (up to 5 hops, each checked against scope; the first "
    "out-of-scope hop stops it); Cookie/Authorization headers are not allowed. headers is an object; "
    "purpose says what you are testing. The full response body (up to 1 MiB) is stored in the evidence; "
    "match (a regex) returns up to 50 hits from the full body with context, body_offset/body_length "
    "(max 20000) return a slice of it. session names a cookie jar (see session_list, session_from_account): "
    "AIRT adds its matching cookies and keeps Set-Cookie answers; you never see the values. match "
    "already returns up to 120 characters of context either side of each hit (before/match/after), so the "
    "regex needs no `.{0,60}` padding. The URL joins the coverage surface automatically; test_class (one of "
    "the vuln_class names, for example sqli) and test_param (the parameter you are testing, '*' for the "
    "endpoint) attach this request's evidence to that coverage cell (it stays open until record_coverage). "
    "test_family names the payload family this request tries (one of the class's families, see the class "
    "playbook skill and coverage_status.next); record_coverage refuses tested_clean (depth_not_met) until the "
    "requests to that cell cover the class's min_families distinct families. A business_logic request for a "
    "workflow assumption uses test_param like WF1.A2.",
    exposure="active")
def send_request(run_id, method, url, headers=None, body=None, row_id=None, purpose=None, match=None,
                 body_offset=None, body_length=None, follow_redirects=False, session=None,
                 test_class=None, test_param=None, test_family=None):
    from . import coverage
    if test_class not in (None, "") and str(test_class).strip() not in coverage.class_order():
        raise OpError(f"test_class must be one of {coverage.class_order()}", "bad_input")
    coverage.check_family(str(test_class).strip() if test_class not in (None, "") else None, test_family)
    store = Store(data_root())
    try:
        out = perform(store, run_id, method, url, headers, body, row_id, purpose, match,
                      body_offset, body_length, follow_redirects, session)[0]
        try:                                    # bookkeeping never turns a sent request into an error
            scope = load_manifest(store.get_engagement(store.get_run(run_id)["engagement_id"])["manifest_path"])
            out["coverage"] = coverage.note_request(store, scope, run_id, str(method).upper().strip(), str(url).strip(),
                                                    body, out["evidence_id"], test_class, test_param,
                                                    test_family, out.get("session"))
        except Exception as e:
            out["coverage"] = {"error": type(e).__name__}
        return out
    finally:
        store.close()
