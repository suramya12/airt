"""Burp Suite adapter. Offline paths: parse a Burp issue-export XML (no licence needed) and read
recorded scan results. Live path uses Burp's REST API (Professional/Enterprise) over stdlib
urllib. Recorded results require explicit fixture opt-in.

AIRT only ever targets the manifest's first origin. Burp does the offensive work; AIRT never
composes payloads. burp_scan is an active op, gated by the run's active-testing authorization.
"""
from __future__ import annotations

import base64
import io
import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from ..common import OpError, kit_root, load_config, tool_setting
from .base import Adapter, load_fixture

VERSION = "1"


def _text(el, tag: str) -> str:
    c = el.find(tag)
    return (c.text or "").strip() if c is not None and c.text else ""


def _setting_true(v) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")


def chain_active() -> dict | None:
    """Burp chaining: {"proxy": url, "ca_cert": Path|None, "ca_cert_configured": bool} when
    `burp.chain` is on (config.yaml, or AIRT_BURP_CHAIN) and the Burp proxy listener answers; else
    None (traffic then goes direct). AIRT's own scope check always runs before anything is routed."""
    section = load_config().get("burp") or {}
    raw = os.environ.get("AIRT_BURP_CHAIN", section.get("chain", False) if isinstance(section, dict) else False)
    if not _setting_true(raw):
        return None
    proxy = tool_setting("burp", "proxy", "http://127.0.0.1:8080").rstrip("/")
    p = urlsplit(proxy)
    if p.scheme != "http" or not p.hostname:
        raise OpError("burp.proxy must be an http://host:port URL to chain through Burp", "bad_config")
    try:
        socket.create_connection((p.hostname, p.port or 8080), timeout=2).close()
    except OSError:
        return None
    ca = tool_setting("burp", "ca_cert", "").strip()
    path = None
    if ca:
        ref = Path(ca[5:] if ca.startswith("file:") else ca).expanduser()
        ref = ref if ref.is_absolute() else kit_root() / ref
        path = ref if ref.is_file() else None
    return {"proxy": proxy, "ca_cert": path, "ca_cert_configured": bool(ca)}


def chain_declared() -> bool:
    """True when chaining is switched on in settings, whether or not Burp is answering."""
    section = load_config().get("burp") or {}
    return _setting_true(os.environ.get("AIRT_BURP_CHAIN", section.get("chain", False)
                                        if isinstance(section, dict) else False))


class BurpAdapter(Adapter):
    name = "burp"
    version = VERSION

    def __init__(self):
        self.addr = tool_setting("burp", "addr", "http://127.0.0.1:1337").rstrip("/")
        self.proxy = tool_setting("burp", "proxy", "http://127.0.0.1:8080").rstrip("/")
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
        except Exception:
            return False, ("Burp REST API unavailable; configure the Professional REST API and "
                           "set burp.addr in config.yaml or AIRT_BURP_ADDR")

    # ---- live REST (only reached when available())
    def _live_scan(self, base_url: str) -> dict:
        body = json.dumps({"urls": [base_url]}).encode("utf-8")
        req = urllib.request.Request(self.addr + "/v0.1/scan", data=body, method="POST",  # noqa: S310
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
        """Parse a Burp issue-export XML into normalized finding dicts (fully offline). Entity declarations are
        refused."""
        if "<!entity" in text.lower():
            raise OpError("burp issue export declares an XML entity; refused", "bad_report")
        try:
            root = ET.fromstring(text)  # noqa: S314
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


# ---- "Save items" export (Burp Community can write this from Proxy > HTTP history or Target > Site map)
MAX_ITEM_BODY = 256 * 1024
MAX_ITEMS = 500
MAX_PARAMS = 30
_WITHHELD = ("cookie", "authorization", "proxy-authorization")


def _split_http(raw: bytes) -> tuple[str, list[list[str]], bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1").splitlines()
    headers = []
    for ln in lines[1:]:
        k, colon, v = ln.partition(":")
        if not colon:
            continue
        k, v = k.strip(), v.strip()
        if k.lower() in _WITHHELD:
            v = "[value withheld]"
        elif k.lower() == "set-cookie":                 # keep the cookie name and flags, never the value
            name, _, rest = v.partition("=")
            attrs = rest.split(";", 1)[1].strip() if ";" in rest else ""
            v = f"{name}=[value withheld]" + (f"; {attrs}" if attrs else "")
        headers.append([k, v])
    return (lines[0] if lines else ""), headers, body


def _body_text(body: bytes) -> tuple[str, bool]:
    if b"\x00" in body[:1024]:
        return f"[binary content, {len(body)} bytes]", False
    return body[:MAX_ITEM_BODY].decode("utf-8", "replace"), len(body) > MAX_ITEM_BODY


def _part(el) -> bytes:
    if el is None or not el.text:
        return b""
    if str(el.get("base64", "false")).lower() == "true":
        try:
            return base64.b64decode(el.text)
        except ValueError:
            raise OpError("burp items export has an invalid base64 request or response", "bad_report")
    return el.text.encode("utf-8")


def _param_names(url: str, headers, body: bytes) -> list[str]:
    names = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    ctype = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
    text = body[:MAX_ITEM_BODY].decode("utf-8", "replace")
    if "x-www-form-urlencoded" in ctype:
        names += [k for k, _ in parse_qsl(text, keep_blank_values=True)]
    elif "json" in ctype:
        try:
            doc = json.loads(text)
            names += list(doc) if isinstance(doc, dict) else []
        except ValueError:
            pass
    return list(dict.fromkeys(str(n)[:60] for n in names))[:MAX_PARAMS]


def parse_items_xml(data: bytes) -> tuple[list[dict], int]:
    """Parse a Burp 'Save items' XML (base64 or plain request/response) into
    (up to MAX_ITEMS items, total item count). Cookie and Authorization values are withheld and
    bodies are cut at 256 KB. Entity declarations are refused."""
    head = data[:4096].lower()
    if b"<!entity" in head or b"<!doctype" in head and b"[" in head:
        raise OpError("burp items export contains a DTD; refused", "bad_report")
    items, total, saw_root = [], 0, False
    try:
        for ev, el in ET.iterparse(io.BytesIO(data), events=("start", "end")):  # noqa: S314
            if ev == "start":
                if not saw_root:
                    saw_root = True
                    if el.tag != "items":
                        raise OpError("not a Burp items export (root element is not <items>)", "bad_report")
                continue
            if el.tag != "item":
                continue
            total += 1
            if total <= MAX_ITEMS:
                raw_req, raw_resp = _part(el.find("request")), _part(el.find("response"))
                _, req_h, req_b = _split_http(raw_req)
                status_line, resp_h, resp_b = _split_http(raw_resp)
                url = _text(el, "url")
                if not url and _text(el, "host"):
                    port = _text(el, "port")
                    url = f"{_text(el, 'protocol') or 'http'}://{_text(el, 'host')}" + (f":{port}" if port else "") \
                        + _text(el, "path")
                rb, rt = _body_text(req_b)
                sb, st = _body_text(resp_b)
                try:
                    length = int(_text(el, "responselength") or len(resp_b))
                except ValueError:
                    length = len(resp_b)
                m = re.match(r"HTTP/\S+\s+(\d{3})", status_line)
                items.append({"method": (_text(el, "method") or "GET").upper(), "url": url,
                              "status": int(_text(el, "status") or (m.group(1) if m else 0) or 0),
                              "length": length, "mime": _text(el, "mimetype"),
                              "request": {"headers": req_h, "body": rb, "body_truncated": rt},
                              "response": {"headers": resp_h, "body": sb, "body_truncated": st},
                              "params": _param_names(url, req_h, req_b)})
            el.clear()
    except ET.ParseError as e:
        raise OpError(f"burp items export is not valid XML: {e}", "bad_report")
    if not saw_root:
        raise OpError("burp items export is empty", "bad_report")
    return items, total
