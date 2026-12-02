"""OWASP ZAP adapter. Live calls use ZAP's REST API over stdlib urllib (no extra dependency);
when ZAP is absent or AIRT_ADAPTER_FIXTURES is set, recorded responses are used instead.

AIRT sets ZAP's scope to the manifest origins and refuses any scan target outside scope. ZAP
does the offensive work; AIRT never composes payloads. zap_active_scan is an active op and is
gated by the run's active-testing authorization at the op boundary.
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request

from ..common import OpError
from .base import Adapter, load_fixture

VERSION = "1"


class ZapAdapter(Adapter):
    name = "zap"
    version = VERSION

    def __init__(self):
        self.addr = os.environ.get("AIRT_ZAP_ADDR", "http://127.0.0.1:8080")
        self.apikey = os.environ.get("AIRT_ZAP_APIKEY", "")
        self.forced_fixture = bool(os.environ.get("AIRT_ADAPTER_FIXTURES"))

    # ---- probe
    def available(self) -> tuple[bool, str]:
        if self.forced_fixture:
            return False, "fixture mode (AIRT_ADAPTER_FIXTURES set)"
        try:
            v = self._get("core", "view", "version", {})
            return True, f"ZAP {v.get('version', '?')} at {self.addr}"
        except Exception as e:
            return False, f"no ZAP daemon at {self.addr} ({type(e).__name__})"

    # ---- live REST (only reached when available())
    def _get(self, comp: str, kind: str, name: str, params: dict) -> dict:
        q = dict(params)
        if self.apikey:
            q["apikey"] = self.apikey
        url = f"{self.addr}/JSON/{comp}/{kind}/{name}/?" + urllib.parse.urlencode(q)
        with urllib.request.urlopen(url, timeout=30) as r:   # noqa: S310 (loopback ZAP, fixed scheme)
            return json.loads(r.read().decode("utf-8"))

    # ---- operations: return a normalized {"alerts":[...]} or {"urls":[...]} dict
    def spider(self, target: str, mode: str) -> dict:
        if mode == "fixture":
            return load_fixture("zap", "spider.json")
        return self._get("spider", "view", "results", {})

    def passive_alerts(self, base_url: str, mode: str) -> dict:
        if mode == "fixture":
            return load_fixture("zap", "alerts.json")
        return self._get("alert", "view", "alerts", {"baseurl": base_url})

    def active_alerts(self, base_url: str, mode: str) -> dict:
        if mode == "fixture":
            return load_fixture("zap", "active-alerts.json")
        return self._get("alert", "view", "alerts", {"baseurl": base_url})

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
                                   "url": inst.get("uri") or site.get("@name", "")})
        return {"alerts": alerts}


def normalize_alert(a: dict) -> dict:
    """ZAP alert -> finding fields."""
    risk = a.get("riskdesc") or a.get("risk") or ""
    sev = str(risk).split(" ")[0] if risk else ""
    return {"tool_ref": str(a.get("pluginId") or a.get("pluginid") or ""),
            "title": a.get("alert") or a.get("name") or "ZAP alert",
            "severity": sev, "cwe": str(a.get("cweid") or ""), "url": a.get("url") or a.get("uri") or "",
            "confidence": str(a.get("confidence") or "")}
