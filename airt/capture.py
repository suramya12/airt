"""Captured-session import: cookies from a HAR file or a Burp 'Save items' export into a host-side session jar.

Opt-in (manifest `autonomy.import_sessions`) and inert until the run is approved. The values go only into the jar file
`captured:<name>` (airt/sessions.py); evidence, op results, events and transcripts keep names and flags, as for every
import. Only cookies whose domain matches an in-scope origin or a manifest `login_hosts` entry are kept; the latest
value per name + domain + path wins and expired cookies are dropped. Authorization headers are not stored: the session
store holds cookies only."""
from __future__ import annotations

import io
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from . import optin, redact, sessions
from .adapters import burp

PREFIX = "captured:"
MAX_COOKIES = 200


def plan(store, run, scope, session):
    """None when no session was asked for, else {"name", "enabled", "reason", "records", "dropped"}."""
    if session in (None, ""):
        return None
    name = str(session).strip()
    if name.startswith(PREFIX):
        name = name[len(PREFIX):]
    sessions.check_name(PREFIX + name)
    ok, why = optin.check(store, run, scope, "import_sessions")
    return {"name": name, "enabled": ok, "reason": why, "records": [], "dropped": 0}


def _host_ok(scope, domain: str) -> bool:
    d = domain.lstrip(".").lower()
    hosts = {o.split("://", 1)[1].rsplit(":", 1)[0].strip("[]") for o in list(scope.origins) + list(scope.login_hosts)}
    return any(h == d or h.endswith("." + d) for h in hosts)


def _epoch(value):
    """Epoch seconds from an HTTP date or an ISO time, else None."""
    if not value:
        return None
    try:
        return int(parsedate_to_datetime(str(value)).timestamp())
    except (TypeError, ValueError):
        pass
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return int((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
    except ValueError:
        return None


class Collector:
    def __init__(self):
        self.state: dict = {}                      # (name, domain, path) -> record

    def from_request(self, host: str, pairs):
        """A Cookie request header: the browser's latest value for a cookie we know, else a host-only cookie."""
        for name, value in pairs:
            hits = [k for k in self.state
                    if k[0] == name and (k[1].lstrip(".") == host or host.endswith("." + k[1].lstrip(".")))]
            if hits:
                self.state[hits[-1]]["value"] = value
            elif name and value != "":
                self.state[(name, host, "/")] = {"name": name, "value": value, "domain": host, "path": "/",
                                                 "secure": False, "expires": None, "httpOnly": False,
                                                 "sameSite": None}

    def set_cookie(self, url: str, name: str, value: str, domain=None, path=None, expires=None, max_age=None,
                   secure=False, http_only=False, same_site=None):
        host = urlsplit(url).hostname or ""
        dom = (domain or host).lower()
        if domain and not dom.startswith("."):
            dom = "." + dom
        if not path:
            base = urlsplit(url).path or "/"
            path = (base[:base.rfind("/")] or "/") if "/" in base else "/"
        exp = _epoch(expires)
        if max_age not in (None, ""):
            try:
                exp = int(time.time()) + int(max_age)
            except ValueError:
                pass
        key = (name, dom, path)
        if value == "" or (exp is not None and exp <= time.time()):
            self.state.pop(key, None)              # a cleared or expired cookie is not part of the session
            return
        self.state[key] = {"name": name, "value": value, "domain": dom, "path": path, "secure": bool(secure),
                           "expires": exp, "httpOnly": bool(http_only), "sameSite": same_site}

    def set_cookie_line(self, url: str, line: str):
        parts = [x.strip() for x in str(line).split(";")]
        name, _, value = parts[0].partition("=")
        attrs = {}
        for a in parts[1:]:
            k, _, v = a.partition("=")
            attrs[k.strip().lower()] = v.strip()
        if name.strip():
            self.set_cookie(url, name.strip(), value, attrs.get("domain"), attrs.get("path"), attrs.get("expires"),
                            attrs.get("max-age"), "secure" in attrs, "httponly" in attrs, attrs.get("samesite"))

    def records(self, scope):
        now, kept, dropped = time.time(), [], 0
        for rec in self.state.values():
            if rec["expires"] is not None and rec["expires"] <= now:
                continue
            if _host_ok(scope, rec["domain"]):
                kept.append(rec)
            else:
                dropped += 1
        return kept[:MAX_COOKIES], dropped


def _cookie_header(value: str):
    out = []
    for part in str(value).split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k:
            out.append((k, v))
    return out


def collect_har(pl: dict, entries, scope) -> None:
    col = Collector()
    for entry in entries:
        try:
            req, resp = entry["request"], entry["response"]
            url = req["url"]
            if not scope.check_url(url)[0]:
                continue
            host = urlsplit(url).hostname or ""
            pairs = [(c["name"], str(c.get("value", ""))) for c in req.get("cookies") or []
                     if isinstance(c, dict) and isinstance(c.get("name"), str)]
            for h in req.get("headers") or []:
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "cookie":
                    pairs += _cookie_header(h.get("value", ""))
            col.from_request(host, pairs)
            lines = [h.get("value", "") for h in resp.get("headers") or []
                     if isinstance(h, dict) and str(h.get("name", "")).lower() == "set-cookie"]
            if lines:
                for line in lines:
                    for one in str(line).split("\n"):
                        col.set_cookie_line(url, one)
            else:
                for c in resp.get("cookies") or []:
                    if isinstance(c, dict) and isinstance(c.get("name"), str):
                        col.set_cookie(url, c["name"], str(c.get("value", "")), c.get("domain"), c.get("path"),
                                       c.get("expires"), None, c.get("secure"), c.get("httpOnly"), c.get("sameSite"))
        except (KeyError, TypeError, AttributeError, ValueError):
            continue
    _finish(pl, col, scope)


def _raw_headers(raw: bytes):
    head, sep, _ = raw.partition(b"\r\n\r\n")
    if not sep:
        head = raw.partition(b"\n\n")[0]
    out = []
    for ln in head.decode("iso-8859-1").splitlines()[1:]:
        k, colon, v = ln.partition(":")
        if colon:
            out.append((k.strip().lower(), v.strip()))
    return out


def collect_items(pl: dict, data: bytes, scope) -> None:
    """Cookies of a Burp 'Save items' XML. The caller has already parsed (and so vetted) the same bytes."""
    col = Collector()
    try:
        for _ev, el in burp.ET.iterparse(io.BytesIO(data), events=("end",)):
            if el.tag != "item":
                continue
            url = burp._text(el, "url")
            if not url and burp._text(el, "host"):
                port = burp._text(el, "port")
                url = (f"{burp._text(el, 'protocol') or 'http'}://{burp._text(el, 'host')}"
                       + (f":{port}" if port else "") + burp._text(el, "path"))
            if url and scope.check_url(url)[0]:
                host = urlsplit(url).hostname or ""
                for k, v in _raw_headers(burp._part(el.find("request"))):
                    if k == "cookie":
                        col.from_request(host, _cookie_header(v))
                for k, v in _raw_headers(burp._part(el.find("response"))):
                    if k == "set-cookie":
                        col.set_cookie_line(url, v)
            el.clear()
    except burp.ET.ParseError:
        pass
    _finish(pl, col, scope)


def _finish(pl: dict, col: Collector, scope) -> None:
    pl["records"], pl["dropped"] = col.records(scope)
    # Registered before anything is stored, so a value echoed in a captured body is scrubbed from the evidence too.
    redact.register(*[r["value"] for r in pl["records"] if len(r["value"]) >= sessions.MIN_SECRET])


def commit(store, run_id: str, pl: dict) -> dict:
    """The result fragment for the op; writes the jar when the capability is enabled."""
    if not pl["enabled"]:
        return {"session_import": "disabled", "session_import_reason": pl["reason"]}
    if not pl["records"]:
        return {"session_import": "enabled", "session": PREFIX + pl["name"], "cookies": [],
                "dropped_out_of_scope_cookies": pl["dropped"],
                "session_import_note": "no in-scope cookies were found in the capture; no session was written"}
    name = PREFIX + pl["name"]
    jar = sessions.open_jar(store, run_id, name)
    for rec in pl["records"]:
        jar.jar.set_cookie(sessions._make_cookie(rec))
    jar.save()
    desc = jar.describe()
    store.emit(run_id, "session.created", {"session": name, "via": "captured_import",
                                           "cookies": [c["name"] for c in desc["cookies"]]})
    return {"session_import": "enabled", "session": name, "cookies": desc["cookies"],
            "dropped_out_of_scope_cookies": pl["dropped"],
            "session_import_note": f"use session={name} with send_request and browser_screenshot; values stay inside "
                                   "AIRT. Authorization headers in the capture are not stored (cookies only)."}
