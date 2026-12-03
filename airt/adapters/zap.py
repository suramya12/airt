"""Drive OWASP ZAP through its REST API. Recorded responses require fixture opt-in.

AIRT creates a ZAP context from the manifest (origins + path_allow as include regexes, path_deny as
exclude regexes), starts the spider or active scan inside it, polls until it ends or the run is
stopped, and harvests alerts. ZAP's own target traffic does NOT pass through AIRT's proxy or request
budget: the context is what keeps ZAP in scope, and AIRT re-checks every URL and alert it harvests.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
from http.client import HTTPException
from urllib.parse import urlsplit

from .. import redact
from ..common import OpError, tool_setting
from ..credentials import scanner_key
from .base import Adapter, load_fixture
from .http import get

VERSION = "1"
POLL_INTERVAL = 2.0          # seconds between ZAP status polls
PASSIVE_WAIT_S = 60          # max wait for ZAP's passive scan queue to drain


def plain_text(body: str, limit: int = 200) -> str:
    """A response body as one short line of plain text: tags stripped, whitespace collapsed, secrets scrubbed."""
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", str(body))
    text = re.sub(r"<[^>]*>", " ", text)
    return redact.scrub(re.sub(r"\s+", " ", text).strip())[:limit]


def zap_origin(origin: str) -> str:
    """scheme://host[:port] without a default port (ZAP returns no alerts for 'http://host:80')."""
    p = urlsplit(origin)
    default = {"http": 80, "https": 443}.get(p.scheme)
    host = f"[{p.hostname}]" if ":" in (p.hostname or "") else p.hostname
    return f"{p.scheme}://{host}" + (f":{p.port}" if p.port and p.port != default else "")



def start_url(url: str) -> str:
    """A bare origin gets a trailing slash, so ZAP sees a URL inside the run's context."""
    rest = url.split("://", 1)[-1]
    return url if "/" in rest else url + "/"

class ZapAdapter(Adapter):
    name = "zap"
    version = VERSION

    def __init__(self):
        self.forced_fixture = bool(os.environ.get("AIRT_ADAPTER_FIXTURES"))
        self.addr = tool_setting("zap", "addr", "http://127.0.0.1:8080")

    # ---- probe
    def available(self) -> tuple[bool, str]:
        if self.forced_fixture:
            return False, "fixture mode (AIRT_ADAPTER_FIXTURES set)"
        try:
            v = self._get("core", "view", "version", {}, timeout=0.5)
        except OpError as exc:
            if exc.code != "tool_unavailable":
                raise
            return False, str(exc)
        if not v.get("version"):
            return False, "no ZAP version returned; check zap.addr or AIRT_ZAP_ADDR"
        return True, f"ZAP {v['version']} at {self.addr}"

    # ---- live REST (only reached when available())
    def _get(self, comp: str, kind: str, name: str, params: dict, timeout=30) -> dict:
        path = f"/JSON/{comp}/{kind}/{name}/?" + urllib.parse.urlencode(params)
        key = scanner_key(tool_setting("zap", "apikey"))
        try:
            status, body = get(self.addr, path, headers={"X-ZAP-API-Key": key} if key else {}, timeout=timeout)
        except (OSError, HTTPException) as exc:
            raise OpError("ZAP API unavailable; start ZAP and set zap.addr or AIRT_ZAP_ADDR", "tool_unavailable") from exc
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if not isinstance(data, dict):                # not ZAP's JSON: say what it is, never echo a page
            low = body.lower()
            port = urlsplit(self.addr).port
            if "burp suite" in low or "burpsuite" in low:
                raise OpError(f"ZAP not configured; :{port} is Burp (proxy)", "tool_unavailable")
            if status in (400, 401, 403) or "api key" in low or "api_key" in low:
                raise OpError(f"ZAP HTTP {status}: possibly ZAP requiring an API key: set zap.apikey or "
                              "AIRT_ZAP_APIKEY", "zap_auth_failed")
            raise OpError(f"ZAP HTTP {status}: {plain_text(body)}", "zap_http_error")
        message = str(data.get("message") or data.get("code") or body)
        api_error = bool(data.get("code"))
        bad_key = any(s in message.lower().replace(" ", "_") for s in ("bad_api_key", "badapikey", "invalid_api_key"))
        if status >= 300 or not isinstance(data, dict) or api_error:
            code = "zap_auth_failed" if status in (401, 403) or bad_key else "zap_http_error"
            raise OpError(f"ZAP HTTP {status}: {redact.scrub(message)[:500]}", code)
        return data

    # ---- scope: a ZAP context restricted to the manifest. ZAP's own traffic does not pass AIRT's
    # proxy, so this context is what keeps its spider and scanner inside the approved scope.
    @staticmethod
    def context_regexes(scope) -> tuple[list[str], list[str]]:
        origins = [zap_origin(o) for o in scope.origins]
        # "/" also matches the bare origin: ZAP rejects a start URL outside the context (F1).
        include = [re.escape(o) + "(/.*)?" if p == "/" else re.escape(o + p) + ".*"
                   for o in origins for p in scope.path_allow]
        exclude = [re.escape(o + p) + ".*" for o in origins for p in scope.path_deny]
        return include, exclude

    def ensure_context(self, run_id: str, scope) -> dict:
        """Create (or reuse) the context airt-<run_id> with include/exclude regexes from the manifest."""
        name = f"airt-{run_id}"
        known = self._get("context", "view", "contextList", {}).get("contextList") or []
        if name in known:
            info = self._get("context", "view", "context", {"contextName": name}).get("context") or {}
            ctx_id = info.get("id")
        else:
            ctx_id = self._get("context", "action", "newContext", {"contextName": name}).get("contextId")
        if ctx_id in (None, ""):
            raise OpError("ZAP did not return a context id", "zap_http_error")
        include, exclude = self.context_regexes(scope)
        for regex in include:
            self._get("context", "action", "includeInContext", {"contextName": name, "regex": regex})
        for regex in exclude:
            self._get("context", "action", "excludeFromContext", {"contextName": name, "regex": regex})
        self._get("context", "action", "setContextInScope", {"contextName": name, "booleanInScope": "true"})
        return {"name": name, "id": str(ctx_id), "include": include, "exclude": exclude}

    def _start_and_poll(self, comp: str, params: dict, should_stop) -> tuple[str, str | None]:
        """Start spider/ascan, poll status every POLL_INTERVAL until 100 or should_stop() gives a reason
        (then the scan is stopped). Returns (scan_id, stopped_reason)."""
        scan_id = self._get(comp, "action", "scan", params).get("scan")
        if scan_id in (None, ""):
            raise OpError(f"ZAP did not start the {comp} scan", "zap_http_error")
        while True:
            try:
                pct = int(self._get(comp, "view", "status", {"scanId": scan_id})["status"])
            except (KeyError, ValueError, TypeError) as exc:
                raise OpError(f"ZAP returned an invalid {comp} status", "zap_http_error") from exc
            if pct >= 100:
                return str(scan_id), None
            reason = should_stop()
            if reason:
                self._get(comp, "action", "stop", {"scanId": scan_id})
                return str(scan_id), reason
            time.sleep(POLL_INTERVAL)

    # ---- operations: return a normalized {"alerts":[...]} or {"urls":[...]} dict
    def spider(self, target: str, mode: str, ctx: dict | None = None, should_stop=None) -> dict:
        if mode == "fixture":
            return load_fixture("zap", "spider.json")
        if not ctx:
            raise OpError("a ZAP context is required before the spider starts", "zap_no_context")
        scan_id, stopped = self._start_and_poll(
            "spider", {"url": start_url(target), "contextName": ctx["name"], "subtreeOnly": "true", "recurse": "true"},
            should_stop or (lambda: None))
        res = self._get("spider", "view", "results", {"scanId": scan_id})
        return {"urls": res.get("results", res.get("urls", [])), "stopped": stopped, "scan_id": scan_id}

    def passive_alerts(self, base_url: str, mode: str) -> dict:
        if mode == "fixture":
            return load_fixture("zap", "alerts.json")
        deadline = time.monotonic() + PASSIVE_WAIT_S
        while True:
            queue = self._get("pscan", "view", "recordsToScan", {})
            try:
                pending = int(queue["recordsToScan"])
            except (ValueError, KeyError, TypeError) as exc:
                raise OpError("ZAP returned an invalid passive queue count", "zap_http_error") from exc
            if pending == 0:
                break
            if time.monotonic() >= deadline:
                raise OpError(f"ZAP passive queue did not drain within {PASSIVE_WAIT_S} seconds",
                              "zap_passive_timeout")
            time.sleep(POLL_INTERVAL)
        return self._get("alert", "view", "alerts", {"baseurl": base_url})

    def active_alerts(self, base_url: str, mode: str, ctx: dict | None = None, should_stop=None) -> dict:
        if mode == "fixture":
            return load_fixture("zap", "active-alerts.json")
        if not ctx:
            raise OpError("a ZAP context is required before the active scan starts", "zap_no_context")
        scan_id, stopped = self._start_and_poll(
            "ascan", {"url": start_url(base_url), "contextId": ctx["id"], "recurse": "true"}, should_stop or (lambda: None))
        alerts = self._get("alert", "view", "alerts", {"baseurl": base_url})
        return {**alerts, "stopped": stopped, "scan_id": scan_id}

    @staticmethod
    def parse_report(text: str) -> dict:
        """Parse a saved ZAP JSON report into normalized alerts (fully offline)."""
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise OpError(f"zap report is not valid JSON: {e}", "bad_report")
        alerts = []
        for site in data.get("site", []):
            for a in site.get("alerts", []):
                insts = a.get("instances") or [{}]
                for inst in insts:
                    alerts.append({"pluginId": a.get("pluginid") or a.get("pluginId"),
                                   "alert": a.get("alert") or a.get("name"), "riskdesc": a.get("riskdesc", ""),
                                   "risk": a.get("riskcode"), "cweid": a.get("cweid"),
                                   "url": inst.get("uri") or site.get("@name", ""), "instance": inst})
        return {"alerts": alerts}


def normalize_alert(a: dict) -> dict:
    """ZAP alert -> finding fields."""
    risk = a.get("riskdesc") or a.get("risk") or ""
    sev = str(risk).split(" ")[0] if risk else ""
    return {"tool_ref": str(a.get("pluginId") or a.get("pluginid") or ""),
            "title": a.get("alert") or a.get("name") or "ZAP alert",
            "severity": sev, "cwe": str(a.get("cweid") or ""), "url": a.get("url") or a.get("uri") or "",
            "confidence": str(a.get("confidence") or ""), "param": str(a.get("param") or (a.get("instance") or {}).get("param") or "")}
