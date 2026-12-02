"""Burp Suite adapter. Offline paths: parse a Burp issue-export XML (no licence needed) and read
recorded scan results. Live path uses Burp's REST API (Professional/Enterprise) over stdlib
urllib; when it is absent or AIRT_ADAPTER_FIXTURES is set, recorded results are used instead.

AIRT only ever targets the manifest's first origin. Burp does the offensive work; AIRT never
composes payloads. burp_scan is an active op, gated by the run's active-testing authorization.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from ..common import OpError
from .base import Adapter, load_fixture

VERSION = "1"


def _text(el, tag: str) -> str:
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


class BurpAdapter(Adapter):
    name = "burp"
    version = VERSION

    def __init__(self):
        self.addr = os.environ.get("AIRT_BURP_ADDR", "http://127.0.0.1:1337").rstrip("/")
        self.forced_fixture = bool(os.environ.get("AIRT_ADAPTER_FIXTURES"))

    # ---- probe
    def available(self) -> tuple[bool, str]:
        if self.forced_fixture:
            return False, "fixture mode (AIRT_ADAPTER_FIXTURES set)"
        try:
            with urllib.request.urlopen(self.addr + "/", timeout=3) as r:   # noqa: S310 (loopback Burp)
                return True, f"Burp REST API at {self.addr} (HTTP {r.status})"
        except urllib.error.HTTPError as e:
            return True, f"Burp REST API at {self.addr} (HTTP {e.code})"
        except Exception as e:
            return False, f"no Burp REST API at {self.addr} ({type(e).__name__})"

    # ---- live REST (only reached when available())
    def _live_scan(self, base_url: str) -> dict:
        body = json.dumps({"urls": [base_url]}).encode("utf-8")
        req = urllib.request.Request(self.addr + "/v0.1/scan", data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:   # noqa: S310
            loc = r.headers.get("Location", "")
        task = loc.rsplit("/", 1)[-1]
        if not task:
            raise OpError("burp: scan was not accepted (no task id)", "adapter_error")
        deadline = time.time() + 1800
        while True:
            with urllib.request.urlopen(f"{self.addr}/v0.1/scan/{task}", timeout=30) as r:   # noqa: S310
                data = json.loads(r.read().decode("utf-8"))
            if data.get("scan_status") in ("succeeded", "failed", "paused") or time.time() > deadline:
                break
            time.sleep(5)
        issues = []
        for ev in data.get("issue_events", []):
            i = ev.get("issue", ev)
            issues.append({"tool_ref": f"burp-{i.get('type_index', '')}", "title": i.get("name", "Burp issue"),
                           "severity": str(i.get("severity", "")).capitalize(), "cwe": "",
                           "url": f"{i.get('origin', '')}{i.get('path', '')}",
                           "confidence": str(i.get("confidence", "")).capitalize()})
        return {"issues": issues}

    # ---- operations: return a normalized {"issues":[...]} dict
    def scan(self, base_url: str, mode: str) -> dict:
        if mode == "fixture":
            return load_fixture("burp", "scan.json")
        return self._live_scan(base_url)

    @staticmethod
    def parse_issues_xml(text: str) -> list[dict]:
        """Parse a Burp issue-export XML into normalized finding dicts (fully offline)."""
        try:
            root = ET.fromstring(text)
        except ET.ParseError as e:
            raise OpError(f"burp issue export is not valid XML: {e}", "bad_report")
        out = []
        for it in root.iter("issue"):
            cls = _text(it, "vulnerabilityClassifications")
            m = re.search(r"CWE-(\d+)", cls)
            out.append({"tool_ref": "burp-" + _text(it, "type"), "title": _text(it, "name") or "Burp issue",
                        "severity": _text(it, "severity"), "cwe": m.group(1) if m else "",
                        "url": _text(it, "host") + _text(it, "path"), "confidence": _text(it, "confidence")})
        return out
