"""Deterministic detectors for pilot mode. Pure functions: no I/O, no model, no network.

Every detector compares a baseline summary with a probe summary and returns
    {"signal": str, "strength": "strong" | "weak" | "none", "detail": str}
plus, when a strong or weak signal can be re-proved by a replay, an optional "expect" object
{"regex": ..., "status": ...} that the engine hands to validate_finding.

A summary is a dict: {"status": int, "headers": dict or [[name, value], ...], "body": str, "elapsed_ms": int}
(`length` is optional and defaults to len(body)). A strong signal needs no model opinion; a weak one is only a lead.
"""
from __future__ import annotations

import re
from urllib.parse import unquote_plus, urlsplit

STRONG, WEAK, NONE = "strong", "weak", "none"
TIMING_MARGIN_MS = 4000

# Database error strings (SQL and NoSQL). Each must be new in the probe to count.
SQL_ERRORS = [
    r"You have an error in your SQL syntax", r"check the manual that corresponds to your (?:MySQL|MariaDB)",
    r"Warning: mysqli?_", r"mysql_fetch_\w+", r"SQLSTATE\[\w+\]", r"SQLSTATE\s*=?\s*\d{5}", r"\bORA-\d{5}\b",
    r"PostgreSQL.{0,40}ERROR", r"pg_query\(\)", r"unterminated quoted string", r"syntax error at or near",
    r"Microsoft OLE DB Provider", r"ODBC SQL Server Driver", r"Unclosed quotation mark after the character string",
    r"Incorrect syntax near", r"SQLite3?::", r"sqlite3\.OperationalError", r"near (?:\"|&quot;|&#34;).{0,40}?(?:\"|&quot;|&#34;): syntax error",
    r"unrecognized token: (?:\"|&quot;|&#34;)",
    r"SQLITE_ERROR", r"java\.sql\.SQL\w*Exception", r"com\.mysql\.jdbc", r"org\.postgresql\.util\.PSQLException",
    r"Dynamic SQL Error", r"quoted string not properly terminated",
]
NOSQL_ERRORS = [
    r"MongoError", r"MongoServerError", r"MongoDB.{0,30}(?:error|exception)", r"Cast to ObjectId failed",
    r"\$where", r"unknown (?:top level )?operator: \$\w+", r"BSONTypeError", r"CouchDB",
]
# XPath engine error strings (Java, .NET, PHP, libxml2 and lxml). Each must be new in the probe to count.
XPATH_ERRORS = [
    r"javax\.xml\.xpath\.XPath\w*Exception", r"net\.sf\.saxon\.trans\.XPathException", r"org\.apache\.xpath\.",
    r"com\.sun\.org\.apache\.xpath", r"XPathException", r"XPathParseException",
    r"System\.Xml\.XPath\.XPathException", r"has an invalid token", r"is not a valid XPath expression",
    r"Expression must evaluate to a node-set", r"XPath\s+(?:syntax\s+)?error",
    r"xmlXPathEval: evaluation failed", r"DOMXPath::(?:query|evaluate)\(\)", r"SimpleXMLElement::xpath\(\)",
    r"Unfinished literal", r"Unregistered function", r"XPathEvalError", r"Invalid predicate",
]
LFI_SIGNATURES = [r"root:[x*!]:0:0:", r"\[boot loader\]", r"\[fonts\]", r"\[extensions\]",
                  r"for 16-bit app support", r"daemon:[x*]:\d+:\d+:"]


def summary(status=0, headers=None, body="", elapsed_ms=0) -> dict:
    return {"status": status, "headers": headers or {}, "body": body or "", "elapsed_ms": elapsed_ms}


def result(signal: str, strength: str, detail: str, expect: dict | None = None) -> dict:
    out = {"signal": signal, "strength": strength, "detail": detail[:300]}
    if expect:
        out["expect"] = expect
    return out


def none(signal: str, detail: str = "no signal") -> dict:
    return result(signal, NONE, detail)


def _body(s) -> str:
    return str((s or {}).get("body") or "")


def _headers(s) -> dict:
    """Lower-cased header name -> list of values, from a dict or a list of [name, value] pairs."""
    raw = (s or {}).get("headers") or {}
    pairs = raw.items() if isinstance(raw, dict) else raw
    out: dict = {}
    for item in pairs:
        try:
            name, value = item
        except (TypeError, ValueError):
            continue
        for v in (value if isinstance(value, (list, tuple)) else [value]):
            out.setdefault(str(name).strip().lower(), []).append(str(v))
    return out


def _length(s) -> int:
    n = (s or {}).get("length")
    return int(n) if isinstance(n, int) else len(_body(s))


def _elapsed(s) -> int:
    try:
        return int((s or {}).get("elapsed_ms") or 0)
    except (TypeError, ValueError):
        return 0


def _new_signature(patterns, baseline, probe):
    """(pattern, text) of the first signature present in the probe and absent in the baseline."""
    base, body = _body(baseline), _body(probe)
    for p in patterns:
        m = re.search(p, body, re.I)
        if m and not re.search(p, base, re.I):
            return p, m.group(0)
    return None, None


# ------------------------------------------------------------------ SQL and NoSQL errors
def sql_error(baseline, probe) -> dict:
    p, text = _new_signature(SQL_ERRORS, baseline, probe)
    if p:
        return result("sql_error", STRONG, f"database error text '{text[:80]}' appears only in the probe",
                      {"regex": p})
    p, text = _new_signature(NOSQL_ERRORS, baseline, probe)
    if p:
        return result("nosql_error", STRONG, f"NoSQL error text '{text[:80]}' appears only in the probe",
                      {"regex": p})
    if (probe or {}).get("status", 0) >= 500 and (baseline or {}).get("status", 0) < 500:
        return result("sql_error", WEAK, f"probe answered {probe['status']} where the baseline did not")
    return none("sql_error")


# ------------------------------------------------------------------ XPath errors
def xpath_error(baseline, probe) -> dict:
    p, text = _new_signature(XPATH_ERRORS, baseline, probe)
    if p:
        return result("xpath_error", STRONG, f"XPath engine error text '{text[:80]}' appears only in the probe",
                      {"regex": p})
    if (probe or {}).get("status", 0) >= 500 and (baseline or {}).get("status", 0) < 500:
        return result("xpath_error", WEAK, f"probe answered {probe['status']} where the baseline did not")
    return none("xpath_error")


# ------------------------------------------------------------------ reflection


def reflection(baseline, probe, marker: str, payload: str = "") -> dict:
    """The marker reflected in the probe. Strong: the payload (or markup around the marker) comes back unencoded
    inside HTML or script context. Weak: the marker is reflected but encoded, filtered or only as text."""
    body, base = _body(probe), _body(baseline)
    if not marker or marker not in body or marker in base:
        return none("reflection", "marker not reflected")
    special = bool(payload) and any(c in payload for c in "<>\"'")
    if special and payload in body:
        return result("reflection", STRONG, "payload reflected verbatim with its markup characters",
                      {"regex": re.escape(payload)})
    for m in re.finditer(re.escape(marker), body):
        before, after = body[max(0, m.start() - 80):m.start()], body[m.end():m.end() + 80]
        if re.search(r"<[/!]?$", before):                      # a raw "<" right before the marker: injected markup
            return result("reflection", STRONG, "marker opens an unencoded tag in the response",
                          {"regex": "<" + re.escape(marker)})
        in_script = re.search(r"<script\b[^>]*>(?:(?!</script>).)*$", body[:m.start()], re.I | re.S)
        if in_script and special and re.search(r"[\"']\s*[;)\]},+-]", before[-6:] + after[:6]) and \
                not re.search(r"\\[\"']", before[-3:]):
            return result("reflection", STRONG, "marker escapes a script string unencoded",
                          {"regex": re.escape(marker)})
    return result("reflection", WEAK, "marker reflected, but encoded, filtered or only as text",
                  {"regex": re.escape(marker)})


# ------------------------------------------------------------------ boolean pair
def _close(a, b) -> bool:
    if a.get("status") != b.get("status"):
        return False
    la, lb = _length(a), _length(b)
    return abs(la - lb) <= max(40, int(0.05 * max(la, lb)))


def _different(a, b) -> bool:
    if a.get("status") != b.get("status"):
        return True
    la, lb = _length(a), _length(b)
    return abs(la - lb) > max(60, int(0.10 * max(la, lb)))


def boolean_pair(baseline, true_probe, false_probe) -> dict:
    """True probe close to the baseline and false probe clearly different: strong. The reverse (the true probe
    differs and the false one looks like the baseline) is only weak: a changed page is not yet a condition."""
    if not baseline or not true_probe or not false_probe:
        return none("boolean_pair", "needs a baseline, a true probe and a false probe")
    t_close, f_close = _close(baseline, true_probe), _close(baseline, false_probe)
    if t_close and _different(baseline, false_probe) and _different(true_probe, false_probe):
        return result("boolean_pair", STRONG,
                      f"true probe matches the baseline (status {true_probe['status']}, {_length(true_probe)} bytes); "
                      f"false probe differs (status {false_probe['status']}, {_length(false_probe)} bytes)",
                      {"status": true_probe.get("status")})
    if f_close and _different(baseline, true_probe) and _different(true_probe, false_probe):
        return result("boolean_pair", WEAK,
                      "true probe differs from the baseline and the false probe matches it (reverse pair)")
    return none("boolean_pair", "true and false probes behave alike")


# ------------------------------------------------------------------ timing
def timing(baseline, probe, repeat=None, margin_ms: int = TIMING_MARGIN_MS) -> dict:
    """Probe elapsed at least baseline + margin. One sample is weak; a repeat that is also slow makes it strong."""
    base, slow = _elapsed(baseline), _elapsed(probe)
    if slow < base + margin_ms:
        return none("timing", f"probe took {slow} ms, baseline {base} ms")
    if repeat is None:
        return result("timing", WEAK, f"probe took {slow} ms against a baseline of {base} ms; repeat to confirm")
    again = _elapsed(repeat)
    if again >= base + margin_ms:
        return result("timing", STRONG, f"probe took {slow} ms and {again} ms against a baseline of {base} ms")
    return result("timing", WEAK, f"probe took {slow} ms but the repeat took {again} ms (baseline {base} ms)")


# ------------------------------------------------------------------ path traversal and LFI
def traversal(baseline, probe) -> dict:
    p, text = _new_signature(LFI_SIGNATURES, baseline, probe)
    if p:
        return result("traversal", STRONG, f"file content signature '{text[:60]}' appears only in the probe",
                      {"regex": p})
    return none("traversal")


# ------------------------------------------------------------------ template evaluation
def _expected(payload: str):
    m = re.search(r"(\d{1,4})\s*\*\s*(\d{1,4})", unquote_plus(payload or ""))
    return str(int(m.group(1)) * int(m.group(2))) if m else None


def template_eval(baseline, probe, marker: str, payload: str = "", expected: str | None = None) -> dict:
    """An arithmetic expression the model chose (for example 7*7) comes back evaluated next to the marker."""
    expected = expected or _expected(payload)
    body, base = _body(probe), _body(baseline)
    if not marker or not expected:
        return none("template_eval", "no marker or arithmetic expression to look for")
    rx = re.compile(re.escape(marker) + r"\W{0,6}" + re.escape(expected) + r"(?!\d)")
    m = rx.search(body)
    if not m or rx.search(base):
        return none("template_eval", "expression not evaluated")
    if m.group(0) in unquote_plus(payload or ""):
        return none("template_eval", "the evaluated text is just the payload echoed back")
    return result("template_eval", STRONG, f"'{m.group(0)[:60]}' appears: the expression was evaluated",
                  {"regex": re.escape(m.group(0))})


# ------------------------------------------------------------------ open redirect
def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def open_redirect(baseline, probe, origins) -> dict:
    """Location pointing off the in-scope origin(s). `origins` is a URL or a list of URLs."""
    allowed = {_host(o) for o in ([origins] if isinstance(origins, str) else list(origins or []))}
    allowed.discard("")
    loc = (_headers(probe).get("location") or [""])[0].strip()
    base_loc = (_headers(baseline).get("location") or [""])[0].strip()
    if not loc or loc == base_loc:
        return none("open_redirect", "no new Location header")
    full = "https:" + loc if loc.startswith("//") else loc
    host = _host(full)
    if not host or host in allowed:
        return none("open_redirect", "Location stays on the in-scope origin")
    base_host = _host("https:" + base_loc if base_loc.startswith("//") else base_loc) if base_loc else ""
    if base_host and host == base_host:     # the app already sends its own users there: an allowed destination
        return none("open_redirect", f"Location stays on {host}, where the unmodified request already redirects")
    redirect_status = 300 <= int((probe or {}).get("status") or 0) < 400
    if redirect_status:
        return result("open_redirect", STRONG, f"Location points off origin to {host}",
                      {"regex": re.escape(host), "status": probe.get("status")})
    return result("open_redirect", WEAK, f"Location header names {host} on a non-redirect status")


# ------------------------------------------------------------------ command injection
def command_injection(baseline, probe, marker: str, payload: str = "", repeat=None) -> dict:
    """A shell-style probe prints the marker. The payload must not contain the marker as one piece (the model
    splits it, for example air''tXXXX), so a contiguous marker in the response was produced by a command."""
    body, base = _body(probe), _body(baseline)
    if marker and marker in body and marker not in base:
        if marker in unquote_plus(payload or ""):
            return none("command_injection", "marker is only the payload echoed back")
        return result("command_injection", STRONG, "marker printed by a command, not echoed from the payload",
                      {"regex": re.escape(marker)})
    t = timing(baseline, probe, repeat)
    if t["strength"] != NONE:
        return result("command_injection", t["strength"], "timing: " + t["detail"])
    return none("command_injection")


# ------------------------------------------------------------------ header injection
def header_injection(baseline, probe, name: str, value: str | None = None) -> dict:
    """An injected header (and optionally its value) is present in the probe's response headers only."""
    name = str(name or "").strip().lower()
    if not name:
        return none("header_injection", "no header name given")
    got, base = _headers(probe).get(name, []), _headers(baseline).get(name, [])
    hits = [v for v in got if (value is None or value in v) and v not in base]
    if hits:
        return result("header_injection", STRONG, f"response header {name} carries the injected value",
                      {"regex": re.escape(name)})
    return none("header_injection", "injected header not present")


# ------------------------------------------------------------------ dispatch for the engine
TIMING_FAMILIES = {"time_blind", "time_differential", "where_js_timing", "blind_timing"}
BOOLEAN_FAMILIES = {"boolean_blind", "always_true_filter"}
SQL_CLASSES = {"sqli", "nosqli", "ldap_injection"}
XPATH_PAIR_FAMILIES = {"boolean", "auth_bypass", "blind_extraction"}


def wants_pair(vuln_class: str, family: str) -> bool:
    if vuln_class == "xpath_injection":
        return family in XPATH_PAIR_FAMILIES
    return family in BOOLEAN_FAMILIES and vuln_class in SQL_CLASSES


def detect(vuln_class: str, family: str, baseline, probe, ctx: dict | None = None) -> dict:
    """The detector for a class and family. ctx: marker, payload, origins, probe_false (boolean pairs: `probe` is
    the true probe), repeat (a second timing sample), header_name, header_value."""
    ctx = ctx or {}
    marker, payload = ctx.get("marker", ""), ctx.get("payload", "")
    if wants_pair(vuln_class, family):
        return boolean_pair(baseline, probe, ctx.get("probe_false"))
    if vuln_class == "xpath_injection":
        return xpath_error(baseline, probe)
    if family in TIMING_FAMILIES and vuln_class in SQL_CLASSES | {"command_injection"}:
        return timing(baseline, probe, ctx.get("repeat")) if vuln_class != "command_injection" else \
            command_injection(baseline, probe, marker, payload, ctx.get("repeat"))
    if vuln_class in SQL_CLASSES:
        return sql_error(baseline, probe)
    if vuln_class in ("xss_reflected", "xss_stored"):
        return reflection(baseline, probe, marker, payload)
    if vuln_class == "path_traversal":
        return traversal(baseline, probe)
    if vuln_class == "ssti":
        return template_eval(baseline, probe, marker, payload, ctx.get("expected"))
    if vuln_class == "open_redirect":
        return open_redirect(baseline, probe, ctx.get("origins"))
    if vuln_class == "command_injection":
        return command_injection(baseline, probe, marker, payload, ctx.get("repeat"))
    if vuln_class == "crlf_injection":
        return header_injection(baseline, probe, ctx.get("header_name", ""), ctx.get("header_value"))
    return none(vuln_class or "unknown", "no deterministic detector for this class")
