"""HAR 1.2 intake: read a file the analyst exported from browser DevTools or a proxy.

Secrets never reach storage: credential headers, cookie values, secret-looking query/body values and
token-shaped strings are replaced before anything is hashed or written. Imported exchanges are
observations; replaying them needs the normal authorized live path."""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..common import OpError, sha256_bytes

MAX_HAR_BYTES = 50 * 1024 * 1024
MAX_HAR_ENTRIES = 20000
MAX_BODY = 256 * 1024
MAX_PARAMS = 60
WITHHELD = "[value withheld]"
_CREDENTIAL_HEADERS = {"cookie", "authorization", "proxy-authorization", "x-api-key", "api-key", "apikey",
                       "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token"}
_SECRET_NAME = re.compile(r"pass(word|wd)?|pwd|secret|token|api[-_]?key|apikey|auth|session|sess|sid|csrf|xsrf|"
                          r"jwt|otp|credential|signature|private|bearer|cookie", re.I)
_SECRET_TEXT = [re.compile(p) for p in (
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",          # JWT
    r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}", r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}",
    r"\bAKIA[0-9A-Z]{16}\b", r"\b[0-9a-fA-F]{40,}\b")]
_KEYED = re.compile(r'(?i)("?[\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|auth|session|csrf|xsrf|jwt|'
                    r'credential|signature)[\w.-]*"?\s*[:=]\s*)("[^"]*"|[^&\s,;}"]+)')


def secret_name(name) -> bool:
    return bool(_SECRET_NAME.search(str(name or "")))


def mask_text(text: str) -> str:
    """Hide token-shaped strings and the values of secret-named keys in free text."""
    text = _KEYED.sub(lambda m: m.group(1) + ('"' + WITHHELD + '"' if m.group(2).startswith('"') else WITHHELD), text)
    for rx in _SECRET_TEXT:
        text = rx.sub(WITHHELD, text)
    return text


def _pairs(items) -> list[tuple[str, str]]:
    out = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            out.append((item["name"], "" if item.get("value") is None else str(item["value"])))
    return out


def mask_url(url: str) -> str:
    p = urlsplit(url)
    q = urlencode([(k, WITHHELD if secret_name(k) else mask_text(v))
                   for k, v in parse_qsl(p.query, keep_blank_values=True)])
    host = p.hostname or ""
    netloc = (host if ":" not in host else f"[{host}]") + (f":{p.port}" if p.port else "")  # drops userinfo
    return urlunsplit((p.scheme, netloc, p.path, q, ""))


def mask_headers(headers) -> list[list[str]]:
    out = []
    for name, value in _pairs(headers):
        low = name.lower()
        if low == "set-cookie":                          # keep the cookie name and flags, never the value
            cname, _, rest = value.partition("=")
            attrs = rest.split(";", 1)[1].strip() if ";" in rest else ""
            value = f"{cname}={WITHHELD}" + (f"; {attrs}" if attrs else "")
        elif low in _CREDENTIAL_HEADERS or secret_name(name):
            value = WITHHELD
        else:
            value = mask_text(value)
        out.append([name, value])
    return out


def _cookie_names(cookies) -> list[str]:
    return [str(c["name"])[:80] for c in cookies if isinstance(c, dict) and isinstance(c.get("name"), str)][:100]


def _mask_form(text: str) -> str:
    return urlencode([(k, WITHHELD if secret_name(k) else mask_text(v))
                      for k, v in parse_qsl(text, keep_blank_values=True)])


def _body(text, mime: str, encoding: str = "") -> tuple[str, bool, int]:
    """(masked text, truncated, size). Binary or undecodable content is not kept."""
    if text in (None, ""):
        return "", False, 0
    raw = str(text)
    if encoding == "base64":
        try:
            data = base64.b64decode(raw, validate=False)
        except ValueError:
            return "[binary content]", False, len(raw)
        if b"\x00" in data[:1024]:
            return f"[binary content, {len(data)} bytes]", False, len(data)
        raw = data.decode("utf-8", "replace")
    size = len(raw)
    cut = size > MAX_BODY
    raw = raw[:MAX_BODY]
    if "x-www-form-urlencoded" in mime.lower():
        return _mask_form(raw), cut, size
    return mask_text(raw), cut, size


def _json_names(text: str) -> list[str]:
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    return [str(k)[:80] for k in doc][:MAX_PARAMS] if isinstance(doc, dict) else []


def read_har(path) -> dict:
    p = Path(str(path))
    try:
        p = p.resolve(strict=True)
    except (OSError, RuntimeError):
        raise OpError(f"HAR file not found: {path}", "bad_input")
    if not p.is_file():
        raise OpError("the HAR path must be a regular file", "bad_input")
    if p.stat().st_size > MAX_HAR_BYTES:
        raise OpError(f"HAR file is larger than {MAX_HAR_BYTES} bytes", "har_too_large")
    try:
        doc = json.loads(p.read_bytes().decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError) as e:
        raise OpError(f"not a HAR file (invalid JSON): {e}", "bad_har")
    log = doc.get("log") if isinstance(doc, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise OpError("not a HAR file: log.entries is missing", "bad_har")
    if len(entries) > MAX_HAR_ENTRIES:
        raise OpError(f"HAR file has more than {MAX_HAR_ENTRIES} entries", "har_too_many_entries")
    return {"entries": entries, "creator": str((log.get("creator") or {}).get("name", ""))[:80]
            if isinstance(log.get("creator"), dict) else ""}


def parse_entry(entry) -> dict:
    """One HAR entry as a masked exchange. Raises ValueError when the entry is malformed."""
    if not isinstance(entry, dict):
        raise ValueError("entry is not an object")
    req, resp = entry.get("request"), entry.get("response")
    if not isinstance(req, dict) or not isinstance(resp, dict):
        raise ValueError("request or response missing")
    url, method = req.get("url"), req.get("method")
    if not isinstance(url, str) or not isinstance(method, str) or not method.strip():
        raise ValueError("request url or method missing")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("request url is not http(s)")
    status = resp.get("status", 0)
    if not isinstance(status, int) or isinstance(status, bool) or not 0 <= status <= 999:
        raise ValueError("bad status")
    post = req.get("postData") if isinstance(req.get("postData"), dict) else {}
    content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
    req_mime = str(post.get("mimeType") or "")
    if isinstance(post.get("text"), str):
        req_body, req_cut, req_size = _body(post["text"], req_mime)
    else:                                                  # form fields given as params only
        fields = _pairs(post.get("params"))
        req_body, req_cut, req_size = _body(urlencode(fields), "x-www-form-urlencoded") if fields else ("", False, 0)
        req_mime = req_mime or ("application/x-www-form-urlencoded" if fields else "")
    resp_mime = str(content.get("mimeType") or "")
    resp_body, resp_cut, resp_size = _body(content.get("text"), resp_mime, str(content.get("encoding") or ""))
    names = [k for k, _ in parse_qsl(p.query, keep_blank_values=True)]
    if "x-www-form-urlencoded" in req_mime.lower():
        names += [k for k, _ in parse_qsl(req_body, keep_blank_values=True)]
    elif "json" in req_mime.lower():
        names += _json_names(post.get("text") if isinstance(post.get("text"), str) else "")
    url_masked = mask_url(url)
    return {
        "method": method.strip().upper()[:16], "url": url, "url_masked": url_masked, "status": status,
        "params": list(dict.fromkeys(str(n)[:80] for n in names))[:MAX_PARAMS],
        "body_hash": sha256_bytes(req_body.encode("utf-8", "replace")),
        "request": {"headers": mask_headers(req.get("headers")), "cookie_names": _cookie_names(req.get("cookies") or []),
                    "mime": req_mime, "body": req_body, "body_truncated": req_cut, "body_size": req_size},
        "response": {"status": status, "headers": mask_headers(resp.get("headers")),
                     "cookie_names": _cookie_names(resp.get("cookies") or []), "mime": resp_mime,
                     "body": resp_body, "body_truncated": resp_cut, "body_size": resp_size}}


def digest(ex: dict) -> str:
    """Duplicate key: method, URL and request body hash (secret values are already masked in both)."""
    return sha256_bytes(f"{ex['method']}\n{ex['url_masked']}\n{ex['body_hash']}".encode())
