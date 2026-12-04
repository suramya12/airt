"""Postman/Newman adapter. Runs a validated collection file through the newman CLI and extracts
failed assertions from its JSON report. A recorded report requires explicit fixture opt-in.
The newman command is fixed; only a validated file path is
interpolated, never model text. newman_run is an active op (it sends the collection's requests).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from ..common import OpError
from .base import Adapter, load_fixture

VERSION = "1"


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")[:80] or "assertion"


class PostmanAdapter(Adapter):
    name = "postman"
    version = VERSION

    def __init__(self):
        self.forced_fixture = bool(os.environ.get("AIRT_ADAPTER_FIXTURES"))

    def available(self) -> tuple[bool, str]:
        if self.forced_fixture:
            return False, "fixture mode (AIRT_ADAPTER_FIXTURES set)"
        exe = shutil.which("newman")
        if not exe:
            return False, "newman not installed; npm i -g newman. A Postman collection is needed."
        try:
            r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30)
        except Exception as e:
            return False, f"newman probe failed ({type(e).__name__})"
        if r.returncode != 0:
            return False, "newman --version failed"
        return True, f"newman {r.stdout.strip()}"

    def run_collection(self, collection_path: str, mode: str, proxy_url: str | None = None) -> dict:
        if mode == "fixture":
            return load_fixture("postman", "newman-report.json")
        p = Path(collection_path)
        if not p.is_file():
            raise OpError(f"collection not found: {collection_path}", "bad_input")
        exe = shutil.which("newman")
        if not exe:
            raise OpError("newman not installed", "adapter_unavailable")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            env = dict(os.environ)
            if proxy_url:                      # newman honours these; every request then meets the scope proxy
                for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                    env[k] = proxy_url
                env["NO_PROXY"] = env["no_proxy"] = ""
            subprocess.run([exe, "run", str(p), "--ignore-redirects", "--reporters", "json",
                            "--reporter-json-export", str(out)],
                           capture_output=True, text=True, timeout=900, env=env)
            if not out.is_file():
                raise OpError("newman produced no report", "adapter_error")
            return json.loads(out.read_text(encoding="utf-8"))

    @staticmethod
    def parse_report(report: dict) -> list[dict]:
        """Newman JSON report -> one normalized dict per failed assertion (fully offline)."""
        out = []
        run = report.get("run", {}) if isinstance(report, dict) else {}
        for ex in run.get("executions", []):
            u = ex.get("request", {}).get("url", "")
            if isinstance(u, dict):
                u = u.get("raw") or ""
            for a in ex.get("assertions", []):
                if a.get("error"):
                    name = a.get("assertion", "")
                    out.append({"tool_ref": "newman-" + _slug(name), "title": name or "Failed assertion",
                                "severity": "", "cwe": "", "url": str(u), "confidence": ""})
        return out
