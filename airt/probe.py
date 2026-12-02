"""`send_request`: the model writes one HTTP request (its own payload) and AIRT sends it.

Opt-in per engagement (`model_requests.enabled` in the manifest, off by default). Once the
analyst approves the run-level popup, which names this capability and its limits, the model sends
requests autonomously. The code, not the model, enforces the limits on every call:

- URL must pass the manifest scope (origin, path_allow/path_deny, window); redirects are not followed
- method from the manifest allowlist (DELETE only if listed); request budget per run
- no Cookie/Authorization/Host or hop-by-hop headers from the model; no CR/LF in headers
- bounded URL, body and response sizes; the run must not be paused or stopped
- every request and response is stored as evidence and logged in the hash-chained event log
"""
from __future__ import annotations

import hashlib
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import authz, evidence, redact
from .common import OpError, data_root
from .ops import op
from .scope import load_manifest
from .store import Store

BLOCKED_HEADERS = {"cookie", "authorization", "proxy-authorization", "host", "content-length",
                   "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive"}
MAX_URL, MAX_BODY, MAX_READ, EXCERPT = 8192, 64 * 1024, 1024 * 1024, 4000
TIMEOUT = 20


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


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


@op(("run_id", "method", "url"), ("headers", "body", "row_id", "purpose"),
    "Send ONE HTTP request you wrote (your own payload) to an in-scope URL and get the response. "
    "Only on manifests with model_requests enabled, after the analyst's run approval. Redirects are "
    "not followed; Cookie/Authorization headers are not allowed. headers is an object; purpose says "
    "what you are testing.", exposure="active")
def send_request(run_id, method, url, headers=None, body=None, row_id=None, purpose=None):
    store = Store(data_root())
    try:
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

        req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": "AIRT/send_request", **hdrs})
        ctx = ssl.create_default_context()
        if not scope.tls_verify:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
        t0 = time.monotonic()
        try:
            try:
                resp = opener.open(req, timeout=TIMEOUT)   # noqa: S310 (scheme checked by scope)
            except urllib.error.HTTPError as e:            # 3xx/4xx/5xx are results, not failures
                resp = e
            with resp:
                raw = resp.read(MAX_READ + 1)
                status, msg = resp.status if hasattr(resp, "status") else resp.code, resp.headers
        except (urllib.error.URLError, OSError) as e:
            store.emit(run_id, "probe.sent", {"method": method, "url": url, "error": type(e).__name__})
            raise OpError(f"request failed: {type(e).__name__}: {getattr(e, 'reason', e)}", "network_error")
        ms = int((time.monotonic() - t0) * 1000)
        truncated = len(raw) > MAX_READ
        raw = raw[:MAX_READ]
        text = raw.decode("utf-8", "replace")
        loc = msg.get("Location")
        redirect = None
        if loc:
            target = urllib.parse.urljoin(url, loc)
            redirect = {"location": target, "in_scope": scope.check_url(target)[0], "followed": False}
        observation = {
            "request": {"method": method, "url": url, "headers": hdrs, "body": body or ""},
            "purpose": purpose or "",
            "response": {"status": status, "headers": _response_headers(msg), "body_bytes": len(raw),
                         "body_truncated": truncated, "body_sha256": hashlib.sha256(raw).hexdigest(),
                         "body_excerpt": text[:EXCERPT], "elapsed_ms": ms, "redirect": redirect},
        }
        rec = evidence.store_json(store.data_root, observation, adapter="send_request", run_id=run_id,
                                  row_id=row_id or "", environment=scope.environment, build=run["build"],
                                  account_alias="anonymous", extra={"author": "model"})
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter",
                                                          "run_id", "row_id", "ts_utc")}, replace=True)
            store.add_requests_used(run_id, run["requests_used"] + 1)
            store.emit(run_id, "probe.sent", {"method": method, "url": url, "status": status,
                                              "evidence": rec["id"], "row_id": row_id or "",
                                              "purpose": (purpose or "")[:200]})
        return redact.scrub({"run_id": run_id, "evidence_id": rec["id"], "status": status,
                             "headers": observation["response"]["headers"], "body_excerpt": text[:EXCERPT],
                             "body_bytes": len(raw), "body_truncated": truncated, "elapsed_ms": ms,
                             "redirect": redirect, "budget": {"used": used + 1, "max": mr["max_requests"]},
                             "note": "a request you wrote; AIRT does not set a verdict from it. Report what "
                                     "it shows and link the evidence ID."})
    finally:
        store.close()
