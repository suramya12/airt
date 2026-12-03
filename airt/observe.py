"""Observation functions for agentic hints (P13). Each is a small pure function over data AIRT already has (a parameter
name and value, a response, a cookie, a form, a list of surfaces, findings, cells). They return a finding about the
data, never a verdict. Nothing here sends a request or touches the store."""
from __future__ import annotations

import base64
import binascii
import html
import json
import re
from urllib.parse import unquote, urlsplit

# ------------------------------------------------------------------ param_role
_ROLE_NAMES = (
    ("url", r"(^|_)(url|uri|redirect\w*|return\w*|next|dest\w*|callback|continue|goto|link|site|domain|host|target|forward)$"),
    ("locale", r"^(lang|language|locale|lc|hl|culture|country)$"),
    ("amount", r"(^|_)(amount|amt|qty|quantity|price|total|balance|sum|count|cost|fee|rate)$"),
    ("email", r"(^|_)(e?mail)$"),
    ("date", r"(^|_)(date|dob|birthday|day|expires?|from|until)$|_(date|on|at)$"),
    ("template", r"^(template|tpl|layout|theme|skin|partial|include)$"),
    ("page", r"^(page|view|content|section|tab|module|screen|action|route|show)$"),
    ("file", r"(^|_)(file|filename|doc|document|attachment|img|image|download|read|load|resource)$"),
    ("path", r"(^|_)(path|dir|folder|directory|location)$"),
    ("flag", r"^(is_?\w+|has_?\w+|enable\w*|disable\w*|debug|admin|flag|active|verbose|remember\w*)$"),
    ("id", r"(^|_)(id|uid|num|no|number|ref|account|acct|order|invoice|customer|user|profile)$|id$"),
)
_NOT_ID = re.compile(r"(^|_)(limit|offset|size|per_page|page_size|start|end|skip|take|top|max|min|width|height|w|h|x|y|z|v|"
                     r"ver|version|ts|t|time|timestamp|cb|rand|random|nonce|port|year|month|age|zoom|lat|lng|lon|step|"
                     r"index|idx|depth|level|timeout|delay|retry|retries|score|rating|percent|weight|length|len|_)$")
_TEXT_NAME = re.compile(r"^(comment|message|msg|body|text|title|description|desc|bio|note|notes|subject|search|q|query|keyword|name|"
                       r"firstname|lastname|feedback|review)$")
_FILE_EXT = re.compile(r"\.(txt|html?|jsp|php|aspx?|do|xml|json|ya?ml|conf|cfg|ini|log|bak|pdf|docx?|xlsx?|csv|png|jpe?g|gif)$", re.I)


def param_role(name: str, value: str = "") -> str | None:
    """What a parameter looks like it carries, from its name and its value: url, path, file, page, template, locale,
    id, amount, date, email, text or flag. None when nothing fits."""
    # fromAccount -> from_account, user[id] -> user_id: the name tables below match on word boundaries
    n = re.sub(r"[\[\].\-\s]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(name or "").strip())).strip("_").lower()
    v = str(value if value is not None else "").strip()
    if re.match(r"(?i)^(https?:)?//", v) or re.match(r"(?i)^(ftp|file|gopher|data|javascript):", v):
        return "url"
    if re.fullmatch(r"[^\s@]+@[^\s@]+\.[A-Za-z]{2,}", v):
        return "email"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}([T ].*)?|\d{1,2}[/.]\d{1,2}[/.]\d{2,4}", v):
        return "date"
    for role, pattern in _ROLE_NAMES:
        if re.search(pattern, n):
            if role == "id" and v and not re.fullmatch(r"\d{1,18}|[0-9a-fA-F-]{16,64}", v):
                continue                                       # an id-named field holding prose is not an id
            return role
    if re.search(r"(^|[\\/])\.\.|%2e%2e", v, re.I) or "/" in v or "\\" in v:
        return "path"
    if _FILE_EXT.search(v):
        return "file"
    if re.fullmatch(r"[a-z]{2}[-_][A-Za-z]{2}", v):
        return "locale"
    if v.lower() in ("true", "false", "yes", "no", "on", "off"):
        return "flag"
    if re.fullmatch(r"\d{1,9}", v) and n and not _NOT_ID.search(n):
        return "id"                                            # a short number under a name that is not a counter
    if _TEXT_NAME.search(n) or (len(v) > 20 and " " in v):
        return "text"
    return None


# ------------------------------------------------------------------ value_reflected
def value_reflected(value: str, body: str, headers=(), min_len: int = 3) -> list[str]:
    """Contexts in which `value` comes back: text, attribute, script, header, location. Empty when it does not."""
    v = str(value or "")
    if len(v) < min_len or len(v) > 200:
        return []
    forms = {v, html.escape(v), html.escape(v, quote=False)}
    text = str(body or "")
    found: list[str] = []
    for form in forms:
        start = 0
        while True:
            i = text.find(form, start)
            if i < 0:
                break
            start = i + len(form)
            before = text[:i]
            last_open, last_close = before.rfind("<"), before.rfind(">")
            low = before.lower()
            in_script = low.rfind("<script") > low.rfind("</script")
            if in_script:
                ctx = "script"
            elif last_open > last_close:
                ctx = "attribute"
            else:
                ctx = "text"
            if ctx not in found:
                found.append(ctx)
            if len(found) >= 3:
                break
    for k, val in headers or ():
        if v in str(val):
            ctx = "location" if str(k).lower() == "location" else "header"
            if ctx not in found:
                found.append(ctx)
    return found


# ------------------------------------------------------------------ response_kind
_ERROR = re.compile(
    r"(Traceback \(most recent call last\)|Exception in thread|\bat [\w.$]+\([\w]+\.java:\d+\)|java\.lang\.\w+|"
    r"javax\.servlet|NullPointerException|ORA-\d{4,5}|You have an error in your SQL syntax|SQLSTATE\[|"
    r"Warning: (mysql|pg|oci)\w*\(|Microsoft OLE DB|System\.Data\.\w+|Unhandled Exception|Stack trace:|"
    r"ASP\.NET is configured to show|psycopg2\.\w+|PG::\w+|SQLite3::\w+|ODBC [A-Za-z ]*Driver|Fatal error: .* in /|"
    r"at \w+\.\w+\(.*:\d+:\d+\)|Whitelabel Error Page|Server Error in '/' Application)", re.I)
_API_DOCS = re.compile(r'("openapi"\s*:|"swagger"\s*:|swagger-ui|<wsdl:definitions|<definitions[^>]+wsdl|__schema|'
                       r'graphiql|GraphQL Playground|redoc|openapi:\s*[\'"]?3\.|swagger:\s*[\'"]?2\.)', re.I)
_DIR_LIST = re.compile(r"(<title>Index of /|Directory listing for|Parent Directory</a>|\[To Parent Directory\])", re.I)


def response_kind(status: int, headers, body: str) -> set[str]:
    """Kinds a response shows: error (stack or database text), redirect, json_as_html, api_docs, directory_listing."""
    hdr = {str(k).lower(): str(v) for k, v in (headers or ())}
    text = str(body or "")
    out: set[str] = set()
    if int(status or 0) in (301, 302, 303, 307, 308) and hdr.get("location"):
        out.add("redirect")
    if _ERROR.search(text[:200000]):
        out.add("error")
    if _API_DOCS.search(text[:300000]):
        out.add("api_docs")
    if _DIR_LIST.search(text[:50000]):
        out.add("directory_listing")
    if "html" in hdr.get("content-type", "").lower() and text.lstrip()[:1] in ("{", "["):
        try:
            json.loads(text)
            out.add("json_as_html")
        except ValueError:
            pass
    return out


# ------------------------------------------------------------------ cookie_content
def _readable(raw: bytes) -> bool:
    if len(raw) < 6:
        return False
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    if printable / len(s) < 0.97:
        return False
    return bool(re.search(r"[=:{},&;|\s]", s)) or bool(re.fullmatch(r"[A-Za-z ]{6,}", s))


def cookie_content(value: str) -> str | None:
    """How a cookie value decodes to readable data: jwt, base64, url, hex. None for opaque values."""
    v = str(value or "").strip().strip('"')
    if len(v) < 8:
        return None
    parts = v.split(".")
    if len(parts) == 3 and parts[0].startswith("eyJ"):
        try:
            json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
            return "jwt"
        except (ValueError, binascii.Error):
            pass
    if "%" in v and unquote(v) != v and _readable(unquote(v).encode("utf-8", "ignore")):
        return "url"
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){6,}", v):
        try:
            if _readable(bytes.fromhex(v)):
                return "hex"
        except ValueError:
            pass
        return None
    if re.fullmatch(r"[A-Za-z0-9+/_-]{8,}={0,2}", v):
        try:
            raw = base64.b64decode(v.replace("-", "+").replace("_", "/") + "=" * (-len(v) % 4), validate=False)
        except (ValueError, binascii.Error):
            return None
        if _readable(raw):
            return "base64"
    return None


# ------------------------------------------------------------------ form_kind
_SECRET_NAME = re.compile(r"(passw|pwd|secret|\bpin\b|cvv|cvc|ssn|card|otp|token|api_?key)", re.I)
_VALUE_NAME = re.compile(r"(amount|amt|qty|quantity|price|total|transfer|payment|currency|balance|deposit|withdraw|"
                         r"to_?account|from_?account|credit|debit|sum)", re.I)
_VALUE_PATH = re.compile(r"(transfer|payment|pay\b|checkout|withdraw|deposit|purchase|buy|order|send|refund)", re.I)
_CSRF_NAME = re.compile(r"(csrf|xsrf|authenticity|anti-?forgery|nonce|_token|requestverificationtoken|__vs|viewstate)", re.I)


def _fields(form: dict) -> list[tuple[str, str]]:
    out = []
    for f in form.get("fields") or form.get("inputs") or form.get("params") or []:
        if isinstance(f, dict):
            out.append((str(f.get("name") or ""), str(f.get("type") or f.get("type_hint") or "text").lower()))
        else:
            out.append((str(f), "text"))
    return out


def form_kind(form: dict) -> set[str]:
    """Kinds a form is: secret (password or similar field), value (moves amounts or accounts), file (upload),
    no_csrf_token (a non-GET form with no anti-forgery field)."""
    fields = _fields(form)
    method = str(form.get("method") or "GET").upper()
    action = str(form.get("action") or "")
    out: set[str] = set()
    if any(t == "password" or (_SECRET_NAME.search(n) and t != "hidden") for n, t in fields):
        out.add("secret")
    names = [n for n, _ in fields]
    if sum(1 for n in names if _VALUE_NAME.search(n)) >= 1 and (method != "GET" or _VALUE_PATH.search(urlsplit(action).path)):
        out.add("value")
    elif method != "GET" and _VALUE_PATH.search(urlsplit(action).path) and any(re.search(r"(account|amount|id)", n, re.I) for n in names):
        out.add("value")
    if any(t == "file" for _, t in fields):
        out.add("file")
    if method not in ("GET", "HEAD") and fields and not any(_CSRF_NAME.search(n) for n in names):
        out.add("no_csrf_token")
    return out


# ------------------------------------------------------------------ channel_pair
_ENVELOPE = re.compile(r"^(api|rest|restapi|v\d+(\.\d+)?|mobile|m|web|ajax|json|services?|public|internal)$", re.I)
_EXT = re.compile(r"\.(jsp|php|aspx?|do|action|html?|json|xml)$", re.I)


def _channel(path: str) -> str:
    segs = [s for s in path.lower().split("/") if s]
    if any(re.fullmatch(r"api|rest|restapi|graphql|services?|json", s) or s.endswith(".json") for s in segs):
        return "api"
    if any(s in ("m", "mobile") for s in segs):
        return "mobile"
    return "web"


def _version(path: str) -> str | None:
    m = re.search(r"/(v\d+(?:\.\d+)?)(?=/|$)", path.lower())
    return m.group(1) if m else None


def _resource(path: str) -> str:
    segs = [s for s in path.split("/") if s and s != "{id}" and not _ENVELOPE.fullmatch(s)]
    return "/".join(_EXT.sub("", s).lower() for s in segs)


_VERB = re.compile(r"^(do|show|get|list|view|edit|update|add|create|delete|remove|new|set|save|my)(?=[a-z_]{4})_?")


def _noun(path: str) -> str:
    """The thing a path is about: its last named segment without a leading verb or a plural s
    (/bank/showAccount -> account, /api/accounts/{id} -> account). Empty when too short to mean anything."""
    segs = [s for s in path.split("/") if s and s != "{id}" and not _ENVELOPE.fullmatch(s)]
    if not segs:
        return ""
    last = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", _EXT.sub("", segs[-1])).lower()
    last = _VERB.sub("", last).replace("_", "")
    last = last[:-1] if last.endswith("s") and not last.endswith("ss") else last
    return last if len(last) >= 4 else ""


MAX_PAIRS = 24


def channel_pair(paths) -> list[dict]:
    """Pairs of path templates that look like one resource or action reached through two channels (web page and API
    route, two API versions, mobile and web)."""
    by_key: dict[str, list[str]] = {}
    for p in dict.fromkeys(str(x) for x in paths):
        key = _resource(p)
        if key:
            by_key.setdefault(key, []).append(p)
    out = []
    for key, group in by_key.items():
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if _channel(a) != _channel(b) or (_version(a) and _version(b) and _version(a) != _version(b)):
                    out.append({"resource": key, "a": a, "b": b})
    # a page and an API route about the same thing, named differently (/bank/doTransfer and /api/transfer)
    have = {(x["a"], x["b"]) for x in out}
    by_noun: dict[str, list[str]] = {}
    for p in dict.fromkeys(str(x) for x in paths):
        noun = _noun(p)
        if noun:
            by_noun.setdefault(noun, []).append(p)
    for noun, group in by_noun.items():
        web = [p for p in group if _channel(p) == "web"][:2]
        other = [p for p in group if _channel(p) != "web"][:2]
        out += [{"resource": noun, "a": a, "b": b} for a in web for b in other if (a, b) not in have and (b, a) not in have]
    return out[:MAX_PAIRS]


# ------------------------------------------------------------------ method_accepts
def method_accepts(requests) -> list[dict]:
    """Endpoints that answered both a GET and a POST with the same parameter names. requests: iterable of
    {method, path_template, params (names), status}. Failed answers (status >= 400) do not count."""
    seen: dict[tuple, set[str]] = {}
    for r in requests:
        if int(r.get("status") or 0) >= 400 or not r.get("params"):
            continue
        seen.setdefault((r["path_template"], tuple(sorted(r["params"]))), set()).add(str(r["method"]).upper())
    return [{"path_template": p, "params": list(names), "methods": sorted(m)} for (p, names), m in seen.items()
            if "GET" in m and "POST" in m]


# ------------------------------------------------------------------ body_format
def body_format(body, content_type: str = "") -> str | None:
    """The format of a request body: json, xml, form or multipart. None for no body or anything else."""
    text, ct = ("" if body in (None, "") else str(body)).lstrip(), str(content_type or "").lower()
    if not text:
        return None
    if "multipart/" in ct:
        return "multipart"
    if "json" in ct or text[:1] in "{[":
        try:
            return "json" if isinstance(json.loads(text), (dict, list)) else None
        except ValueError:
            return "json" if "json" in ct else None
    if "xml" in ct or text[:5] == "<?xml" or re.match(r"<[A-Za-z][\w:.-]*[\s>/]", text):
        return "xml"
    if "x-www-form-urlencoded" in ct or re.fullmatch(r"[^=&\s]+=[^&\s]*(&[^=&\s]+=[^&\s]*)*", text):
        return "form"
    return None


# ------------------------------------------------------------------ class_hit and class_tested_once
def class_hit(finding: dict, class_for_cwe) -> dict | None:
    """{class, url, param} for a proposed finding whose CWE maps to a class; class_for_cwe is coverage.class_for_cwe."""
    cls = class_for_cwe(finding.get("cwe")) if finding.get("cwe") else None
    return {"class": cls, "url": finding.get("url") or "", "param": finding.get("param") or ""} if cls else None


def class_tested_once(cells) -> dict | None:
    """For the cells of one parameter ({vuln_class, status}): classes closed (tested_clean or vulnerable) while other
    classes are still open. None when nothing is closed or nothing is open."""
    closed = sorted({c["vuln_class"] for c in cells if c["status"] in ("tested_clean", "vulnerable")})
    open_ = sorted({c["vuln_class"] for c in cells if c["status"] == "open"} - set(closed))
    return {"closed": closed, "open": open_} if closed and open_ else None


# ------------------------------------------------------------------ auth_scheme, source_artifacts, sessions, ...
def auth_scheme(cookie_names=(), token_jars: int = 0, header_names=(), body_has_token: bool = False) -> list[str]:
    """Authentication mechanisms seen: cookie, bearer, api_key; `mixed` is added when there are two or more."""
    found = []
    if any(re.search(r"(sess|sid|auth|token|jwt|login)", str(n), re.I) for n in cookie_names):
        found.append("cookie")
    if token_jars or body_has_token or any(str(h).lower() == "www-authenticate" for h in header_names):
        found.append("bearer")
    if any(re.fullmatch(r"(?i)x-api-key|api-key|x-auth-token", str(h)) for h in header_names):
        found.append("api_key")
    return found + (["mixed"] if len(found) >= 2 else [])


_COMMENT = re.compile(r"<!--(?!\[if|<!\[endif)(.{8,}?)-->", re.S)
_CONFIG = re.compile(r"(window\.__\w+\s*=|var\s+\w*config\w*\s*=|\"(api_?key|secret|token|password|client_?secret)\"\s*:)", re.I)
_STORAGE = re.compile(r"(local|session)Storage\.(setItem|getItem)\(\s*['\"]([\w.-]+)['\"]", re.I)


def source_artifacts(html_text: str = "", hidden_fields=(), comments=(), storage_keys=()) -> set[str]:
    """Artifacts a page carries that are worth reading: comments, hidden_fields, inline_config, source_map,
    storage_keys. Hidden anti-forgery fields do not count."""
    text = str(html_text or "")
    out: set[str] = set()
    if any(len(str(c).strip()) >= 8 for c in comments) or _COMMENT.search(text):
        out.add("comments")
    if [h for h in hidden_fields if not _CSRF_NAME.search(str(h))] or re.search(r"<input[^>]+type=[\"']?hidden", text, re.I):
        out.add("hidden_fields")
    if _CONFIG.search(text):
        out.add("inline_config")
    if "sourceMappingURL=" in text:
        out.add("source_map")
    if list(storage_keys) or _STORAGE.search(text):
        out.add("storage_keys")
    return out


def sessions_seen(names) -> str | None:
    return "two_or_more" if len(list(names)) >= 2 else None


def crawl_done(visited: int, queued: int) -> bool:
    return visited > 0 and queued == 0


def transport(url: str, seen_origins) -> str | None:
    """The origin of `url` the first time it is seen (scheme://host:port), else None."""
    p = urlsplit(str(url))
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    origin = f"{p.scheme}://{p.hostname.lower()}:{p.port or (443 if p.scheme == 'https' else 80)}"
    return None if origin in set(seen_origins) else origin
