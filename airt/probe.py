"""`send_request`: the model writes one HTTP request (its own payload) and AIRT sends it.

Opt-in per engagement (`model_requests.enabled` in the manifest, off by default). Once the
analyst approves the run-level popup, which names this capability and its limits, the model sends
requests autonomously. The code, not the model, enforces the limits on every call:

- URL must pass the manifest scope (origin, path_allow/path_deny, window); redirects are not followed
  unless follow_redirects is set (max 5 hops, each hop scope-checked and budgeted; the first
  out-of-scope hop stops it)
- method from the manifest allowlist (DELETE only if listed); request budget per run
- no Cookie/Authorization/Host or hop-by-hop headers from the model; no CR/LF in headers
- bounded URL, body and response sizes; the run must not be paused or stopped
- every request and response is stored as evidence and logged in the hash-chained event log
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from typing import Any

from . import anticsrf, authz, evidence, redact, sessions, slots, token_variants
from .adapters.burp import chain_active, chain_declared
from .common import OpError, data_root, data_root_flag, now_iso, truthy
from .ops import op
from .scope import ExcludedAddress, checked_connect, load_manifest, origin_of
from .store import Store

BLOCKED_HEADERS = {"cookie", "authorization", "proxy-authorization", "host", "content-length",
                   "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive"}
RESERVED_HOSTS = (".invalid", ".example", ".test")      # names nobody can own: a Host header test reaches no third party
_cookie_seen: dict[tuple[str, str], dict] = {}          # (run, cookie name) -> the last value's hash and number; memory only
MAX_URL, MAX_BODY, MAX_READ, EXCERPT = 8192, 64 * 1024, 1024 * 1024, 4000
MASKED_MATCH = ("no match, and this body holds a value AIRT withheld: the stored body has its masked form (for example "
                "AKIA…[20]). If the pattern was meant for that value, match the text around it or the masked form.")
TIMEOUT = 20
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MAX_HOPS = 5
SLICE_MAX, MAX_HITS, CONTEXT, MAX_MATCH_CHARS, MAX_PATTERN = 20000, 50, 120, 400, 500
HEALTH_ERROR_THRESHOLD, HEALTH_INITIAL_SECONDS, HEALTH_MAX_SECONDS = 5, 30, 600
TARGET_DOWN_SECONDS = 600           # a failing streak this long is the analyst's to look at, not the model's to wait out


class _PinnedHTTP(urllib.request.HTTPHandler):
    def __init__(self, scope):
        super().__init__()
        self._scope = scope

    def _conn(self, cls):
        def make(host, **kw):
            c = cls(host, **kw)
            c._create_connection = checked_connect(self._scope)
            return c
        return make

    def http_open(self, req):
        return self.do_open(self._conn(http.client.HTTPConnection), req)


class _PinnedHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, scope, context):
        super().__init__(context=context)
        self._scope, self._ctx = scope, context

    def https_open(self, req):
        return self.do_open(_PinnedHTTP._conn(self, http.client.HTTPSConnection), req, context=self._ctx)   # type: ignore[arg-type]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class _ForceProxy(urllib.request.ProxyHandler):
    """Send everything through one proxy (Burp), loopback targets included: urllib's own handler
    skips the proxy for hosts the OS says to bypass, which would silently leave Burp's history."""

    def __init__(self, proxy: str):
        super().__init__({"http": proxy, "https": proxy})

    def proxy_open(self, req, proxy, type):
        orig = req.type
        req.set_proxy(urllib.parse.urlsplit(proxy).netloc, "http")
        return None if orig in ("http", "https") else self.parent.open(req, timeout=req.timeout)


def _ssl_context(scope, burp) -> ssl.SSLContext:
    """Burp re-signs certificates: with a configured burp.ca_cert verify against it, else follow tls.verify."""
    ctx = ssl.create_default_context()
    ca = burp["ca_cert"] if burp else None
    if ca:
        raw = ca.read_bytes()
        try:
            ctx.load_verify_locations(cadata=raw.decode("ascii") if raw.lstrip().startswith(b"-----BEGIN") else raw)
        except (ssl.SSLError, ValueError, UnicodeDecodeError):
            raise OpError("burp.ca_cert could not be loaded (PEM or DER certificate expected)", "bad_config")
    elif not scope.tls_verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


def _host_allowed(value: str, scope) -> bool:
    host = urllib.parse.urlsplit("//" + value.strip().lower()).hostname or ""
    return host.endswith(RESERVED_HOSTS) or host in {urllib.parse.urlsplit(o).hostname for o in scope.origins}


def _headers(headers, scope=None) -> dict:
    """The model's own headers. `Host` is accepted only with a scope, and only a name that reaches nobody else."""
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
        k = str(k).strip()
        if v is None and k and k.lower() not in BLOCKED_HEADERS and not any(c in k for c in "\r\n\0:"):
            continue                            # null: "send no such header", how a session's own is left out
        v = str(v)
        if not k or any(c in k + v for c in "\r\n\0") or ":" in k:
            raise OpError(f"header {k!r} has an invalid name or value", "bad_input")
        if k.lower() == "host" and scope is not None:
            if not _host_allowed(v, scope):
                raise OpError(f"a Host header may name a reserved test name ({', '.join(RESERVED_HOSTS)}) or a host "
                              "of this scope, nothing else", "header_blocked")
        elif k.lower() in BLOCKED_HEADERS:
            raise OpError(f"header {k!r} cannot be set by the model; AIRT manages it", "header_blocked")
        out[k] = v
    return out


def _derived(value: str, now: float) -> str | None:
    """A session id made from a small counter or the clock, checked without showing the id."""
    low = value.lower()
    for name in ("md5", "sha1", "sha256"):
        if len(low) != hashlib.new(name).digest_size * 2:
            continue
        if any(hashlib.new(name, str(n).encode()).hexdigest() == low for n in range(0, 5000)):
            return f"{name} of a small counter"
        if any(hashlib.new(name, str(int(now) + d).encode()).hexdigest() == low for d in range(-300, 301)):
            return f"{name} of the clock"
    return None


def _cookie_facts(run_id: str, msg) -> list[dict]:
    """What judging a session id needs, without the id: its length and alphabet, how it relates to the last value
    this run was given under the same name, and whether it follows a counter or the clock."""
    out, now = [], time.time()
    for raw in msg.get_all("Set-Cookie") or []:
        name, _, rest = raw.partition("=")
        name, value = name.strip(), rest.split(";", 1)[0].strip().strip('"')
        if not name or not value:
            continue
        number = int(value) if value.isdigit() and len(value) <= 18 else None
        fact: dict[str, Any] = {"name": name, "length": len(value),
                                "alphabet": "digits" if value.isdigit() else "hex" if re.fullmatch("[0-9a-fA-F]+", value)
                                else "letters" if value.isalpha() else "mixed"}
        digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
        last = _cookie_seen.get((run_id, name))
        if last:
            fact["same_as_last"] = last["digest"] == digest
            if number is not None and last["number"] is not None:
                fact["step_from_last"] = number - last["number"]
        if number is not None and abs(number - now) <= 300:
            fact["follows"] = "the clock"
        elif _derived(value, now):
            fact["follows"] = _derived(value, now)
        _cookie_seen[(run_id, name)] = {"digest": digest, "number": number}
        out.append(fact)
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


def _target_health(store: Store, run_id: str) -> dict:
    errors, last_error, first_error, saw_response, answer = 0, None, None, False, None
    from . import branches
    mine, ids = branches.runs_sql(store, run_id)            # a target's health is that of every branch on it
    for row in store.conn.execute("SELECT ts_utc,payload_json FROM events "  # noqa: S608
                                  f"WHERE {mine} AND type='probe.sent' ORDER BY id DESC", ids):
        payload = json.loads(row["payload_json"])
        if payload.get("error"):
            errors += 1
            last_error = last_error or row["ts_utc"]
            first_error = row["ts_utc"]
        elif payload.get("evidence"):
            saw_response, answer = True, {"evidence": payload["evidence"], "at": row["ts_utc"]}
            break                               # redirect hops alone do not complete an operation
    backoff, retry_after = 0, 0
    if errors >= HEALTH_ERROR_THRESHOLD:
        exponent = min(errors - HEALTH_ERROR_THRESHOLD, HEALTH_MAX_SECONDS.bit_length())
        backoff = min(HEALTH_MAX_SECONDS, HEALTH_INITIAL_SECONDS * 2 ** exponent)
        elapsed = (datetime.fromisoformat(now_iso()) - datetime.fromisoformat(str(last_error))).total_seconds()
        retry_after = max(0, math.ceil(backoff - max(0, elapsed)))
    down = 0
    if errors >= HEALTH_ERROR_THRESHOLD:
        down = max(0, int((datetime.fromisoformat(now_iso()) - datetime.fromisoformat(str(first_error))).total_seconds()))
    return {"run_id": run_id, "consecutive_network_errors": errors,
            "last_network_error_at": last_error, "backoff_seconds": backoff, "retry_after_seconds": retry_after,
            "failing_since": first_error if errors >= HEALTH_ERROR_THRESHOLD else None, "failing_seconds": down,
            "last_answer": answer if errors else None,
            "state": ("target_unavailable" if retry_after else "network_error" if errors else
                      "response_received" if saw_response else "unknown")}


def _local_target(store: Store, run_id: str) -> bool:
    """Every origin of the run's manifest is a loopback or private address: the target is on this machine or its
    own network. A name is not resolved for this; `localhost` and names under it are loopback by definition."""
    try:
        origins = load_manifest(store.get_engagement(store.get_run(run_id)["engagement_id"])["manifest_path"]).origins
    except (OpError, OSError, KeyError, TypeError):
        return False
    hosts = [(urllib.parse.urlsplit(str(o)).hostname or "").lower() for o in origins]

    def local(host: str) -> bool:
        if host == "localhost" or host.endswith(".localhost"):      # reserved for loopback; nothing is resolved
            return True
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return addr.is_loopback or addr.is_private
    return bool(hosts) and all(local(h) for h in hosts)


RESTART_ADVICE = ("the target is on this host or its own network, so the service may need a restart: that is the "
                  "analyst's to do, not yours")


def target_down(store: Store, run_id: str) -> str | None:
    """Why the run cannot go on when the target has failed every request for TARGET_DOWN_SECONDS, else None. One
    completed response clears it (`target_health` with probe true sends one when the hold has run out)."""
    h = _target_health(store, run_id)
    if h["failing_seconds"] < TARGET_DOWN_SECONDS:
        return None
    last = h["last_answer"]
    seen = f"the last answer AIRT has is evidence {last['evidence']} at {last['at']}" if last else "it never answered"
    return (f"the target has not answered since {h['failing_since']} ({h['consecutive_network_errors']} requests in a "
            f"row failed); {seen}. Stop and tell the analyst"
            + (f"; {RESTART_ADVICE}" if _local_target(store, run_id) else ", who can check whether the target is down"))


def _require_target_available(store: Store, run_id: str):
    after = _target_health(store, run_id)["retry_after_seconds"]
    if after:
        down = target_down(store, run_id)
        raise OpError(f"model requests paused after consecutive network errors; retry after {after} seconds"
                      + (f". {down[0].upper() + down[1:]}" if down else "")
                      + ". target_health with wait_seconds waits here and then checks the target; its `meanwhile` "
                        "lists work that needs no answer from it", "target_unavailable")


def _canary_urls(store: Store, run_id: str, scope) -> dict:
    """One static and one dynamic URL to probe with: the run's own surfaces when it has them (query dropped), else the
    primary origin's /favicon.ico and /."""
    def pick(static: bool) -> str:
        for r in store.conn.execute(
                "SELECT example_url FROM surface WHERE run_id=? AND method='GET' AND example_url IS NOT NULL "  # noqa: S608
                "AND path_template " + ("" if static else "NOT ") + "LIKE '%{static}' ORDER BY first_seen, id", (run_id,)):
            sp = urllib.parse.urlsplit(r["example_url"])
            url = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path or "/", "", ""))
            if scope.check_url(url)[0]:
                return url
        return scope.primary_origin.rstrip("/") + ("/favicon.ico" if static else "/")
    return {"static": pick(True), "dynamic": pick(False)}


@op(("run_id",), ("probe", "wait_seconds"),
    "Read the model-request backoff and last recorded outcome. Sends no traffic by default. With probe true it "
    "sends one static and one dynamic in-scope GET canary (counted in the request budget, same rules as "
    "send_request, so it needs model requests approved) and reports each answer; while a back-off hold is running "
    "nothing is sent. A completed response ends the back-off and re-opens coverage cells recorded blocked with "
    "target_unavailable. `failing_since` and `last_answer` say when the failing streak began and which evidence "
    "holds the last answer; a streak of ten minutes becomes the run's hard stop, for the analyst to look at. While "
    "the state is target_unavailable, `before_silence` lists what ran just before the target stopped answering, and "
    "`possible_block` says when that looked like a rate limit or a block: the requests came fast, or carried a "
    "session; `meanwhile` lists work that sends nothing to the target (report fields, reading stored answers, "
    "related leads). wait_seconds makes AIRT wait here first, for the hold's remaining seconds and at most 45 in one "
    "call (`waited_seconds`), and then probe: use it to sit out a hold, never a sleeping run_shell command. Once "
    "the target answers again, `lifted` lists the unanswered GET requests that asked no work of the server and may "
    "go out once more (their cells recorded blocked with preceded_outage re-open, counted in `reopened_cells`); a "
    "request that makes the server work, or is no GET, stays refused, and so does one that began a second silence.",
    exposure="passive")
def target_health(run_id, probe=False, wait_seconds=None):
    from . import recovery
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        health = _target_health(store, run_id)
        waited = None
        if wait_seconds not in (None, ""):
            waited = recovery.wait(wait_seconds, health["retry_after_seconds"])
            probe = True
        canary = None
        if truthy(probe):
            scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
            canary = {}
            for kind, url in _canary_urls(store, run_id, scope).items():
                if _target_health(store, run_id)["retry_after_seconds"]:
                    canary[kind] = {"url": url, "skipped": "back-off hold running; nothing was sent"}
                    continue
                try:
                    out = perform(store, run_id, "GET", url, purpose=f"target_health canary ({kind})")[0]
                    canary[kind] = {"url": url, "status": out["status"], "evidence_id": out["evidence_id"]}
                except OpError as e:
                    canary[kind] = {"url": url, "error": e.code, "detail": str(e)[:200]}
            health = _target_health(store, run_id)
        from . import coverage, silence
        if health["state"] == "response_received":
            health["reopened_cells"] = coverage.reopen_unavailable(store, run_id)
            lifted = silence.lift(store, run_id)
            if lifted:
                from . import branches
                kept = silence.suspects(store, run_id)
                health["reopened_cells"] += coverage.reopen_outage(store, run_id, lifted, kept)
                for other in branches.family(store, run_id):        # a lift happens once: the branches' cells too
                    if other != run_id:
                        coverage.reopen_outage(store, other, lifted, kept)
                health["lifted"] = {
                    "count": len(lifted),
                    "requests": [{k: r[k] for k in ("method", "url", "test_class", "test_family", "evidence_id")}
                                 for r in lifted[:5]],
                    "note": "the target answers again. These GET requests got no answer before it went silent and "
                            "ask no work of the server: each may go out once more, and the cells recorded blocked "
                            "with preceded_outage for them are open again. One that begins a second silence stays "
                            "closed for the rest of the run"}
        found = silence.suspects(store, run_id)
        if found:
            health["suspects"] = {"count": len(found), "requests": found[:5],
                                  "note": "requests that got no answer before the target stopped answering; each is "
                                          "refused (preceded_outage) if sent again in this run"}
        if health["state"] == "target_unavailable":
            latest = (silence.streaks(store, run_id) or [None])[-1]
            if latest:
                health["before_silence"] = {
                    "began": latest["began"], "unanswered": latest["unanswered"],
                    "classes_before": latest["classes_before"], "other_activity": latest["other_activity"],
                    "last_requests": latest["before"][-5:],
                    "note": ("AIRT cannot tell an outage from a block. Tell the analyst what ran just before"
                             + (f"; {RESTART_ADVICE}." if _local_target(store, run_id)
                                else ", and to check the target from another network.")
                             + " Do not try to get around it.")}
                from . import pace
                note = pace.block_note(store, run_id, latest["before"])
                if note:
                    health["possible_block"] = note
            health["meanwhile"] = recovery.meanwhile(store, run_id, health["retry_after_seconds"])
        return {**health, **({"waited_seconds": waited} if waited is not None else {}),
                **({"canary": canary} if canary is not None else {})}
    finally:
        store.close()


def _int(value, name: str, default: int, lo: int, hi: int | None = None) -> int:
    if value in (None, ""):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise OpError(f"{name} must be an integer", "bad_input")
    if n < lo or (hi is not None and n > hi):
        raise OpError(f"{name} must be between {lo} and {hi if hi is not None else 'unlimited'}", "bad_input")
    return n


def _pattern(match):
    if match in (None, ""):
        return None
    if len(str(match)) > MAX_PATTERN:
        raise OpError(f"match is longer than {MAX_PATTERN} characters", "bad_input")
    try:
        return re.compile(str(match))
    except re.error as e:
        raise OpError(f"match is not a valid regular expression: {e}", "bad_input")


MATCH_EXCERPT, EXCERPT_MAX = 600, 4000


def excerpt_length(excerpt_chars, match) -> int | None:
    """Characters of body_excerpt to return: excerpt_chars (0 to 4000), else 600 when match is given, else None
    (the usual excerpt)."""
    if excerpt_chars not in (None, ""):
        try:
            n = int(excerpt_chars)
        except (TypeError, ValueError):
            raise OpError("excerpt_chars must be a whole number from 0 to 4000", "bad_input")
        if not 0 <= n <= EXCERPT_MAX:
            raise OpError("excerpt_chars must be a whole number from 0 to 4000", "bad_input")
        return n
    return MATCH_EXCERPT if match not in (None, "") else None


def _hits(rx, text: str) -> tuple[list[dict], bool]:
    """Up to MAX_HITS matches from the full body, each with CONTEXT characters either side."""
    hits: list[dict] = []
    more = False
    for m in rx.finditer(text):
        if len(hits) >= MAX_HITS:
            more = True
            break
        s, e = m.span()
        hits.append({"offset": s, "match": text[s:e][:MAX_MATCH_CHARS], "before": text[max(0, s - CONTEXT):s],
                     "after": text[e:e + CONTEXT]})
    return hits, more


def _fetch(opener, method, url, hdrs, data):
    req = urllib.request.Request(url, data=data, method=method, headers={"User-Agent": "AIRT/send_request", **hdrs})  # noqa: S310
    t0 = time.monotonic()
    try:
        resp = opener.open(req, timeout=TIMEOUT)   # noqa: S310 (scheme checked by scope)
    except urllib.error.HTTPError as e:            # 3xx/4xx/5xx are results, not failures
        resp = e
    with resp:
        raw = resp.read(MAX_READ + 1)
        status, msg = resp.status if hasattr(resp, "status") else resp.code, resp.headers
    return status, msg, raw, int((time.monotonic() - t0) * 1000)


def _dig(obj, path: str):
    """A value from parsed JSON by a dotted path (dict keys and list indexes), or None."""
    for part in path.split("."):
        if isinstance(obj, dict) and part in obj:
            obj = obj[part]
        elif isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        else:
            return None
    return obj


def _capture_spec(capture_token):
    """Validated capture_token: {name (token:<n>), source (json|header), where, header, scheme}."""
    if capture_token in (None, "", {}):
        return None
    if isinstance(capture_token, str):
        try:
            capture_token = json.loads(capture_token)
        except ValueError:
            raise OpError("capture_token must be a JSON object", "bad_input")
    if not isinstance(capture_token, dict):
        raise OpError("capture_token must be an object", "bad_input")
    extra = set(capture_token) - {"session", "from", "inject_header", "scheme"}
    if extra:
        raise OpError(f"capture_token has unknown keys {sorted(extra)}", "bad_input")
    name = str(capture_token.get("session") or "").strip()
    name = name if name.startswith(sessions.TOKEN_PREFIX) else sessions.TOKEN_PREFIX + name
    source = str(capture_token.get("from") or "")
    kind, _, where = source.partition(":")
    if kind not in ("json", "header") or not where.strip():
        raise OpError('capture_token.from is "json:<dotted.path>" or "header:<Name>"', "bad_input")
    scheme = str(capture_token.get("scheme") or "").strip()
    if scheme not in ("", "Bearer"):
        raise OpError('capture_token.scheme is "" or "Bearer"', "bad_input")
    return {"name": name, "kind": kind, "where": where.strip(),
            "header": sessions.check_token_header(capture_token.get("inject_header")), "scheme": scheme}


def replay_variant(req: dict, session) -> dict | None:
    """The token variant a stored request went out with, for a replay in a token jar. A replay in any other session
    (a control that is anonymous, another account) sends no token, so it carries no variant."""
    spec = req.get("token_variant")
    return spec if spec and str(session or "").startswith(sessions.TOKEN_PREFIX) else None


def _variant_spec(token_variant, session) -> dict | None:
    """Validated token_variant (an object or a JSON string of one); only valid with a token jar session."""
    if token_variant in (None, "", {}):
        return None
    if isinstance(token_variant, str):
        try:
            token_variant = json.loads(token_variant)
        except ValueError:
            raise OpError("token_variant must be a JSON object", "bad_input")
    spec = token_variants.check_spec(token_variant)
    if session in (None, "") or not str(session).strip().startswith(sessions.TOKEN_PREFIX):
        raise OpError("token_variant needs session=token:<name> (a token jar from capture_token)", "bad_input")
    return spec


def _capture(store: Store, run_id: str, spec: dict, text: str, msg, url: str) -> dict:
    """Pull the token out of the response and keep it host-side, bound to the origin that issued it. Registers the
    value before anything is stored."""
    tok = sessions.open_token(store, run_id, spec["name"])
    if spec["kind"] == "header":
        value = msg.get(spec["where"])
    else:
        try:
            value = _dig(json.loads(text), spec["where"])
        except ValueError:
            value = None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or any(c in value for c in "\r\n\0"):
        return {"captured": False, "session": spec["name"], "reason": "no usable token at that place in the response"}
    tok.store_value(value.strip(), spec["header"], spec["scheme"], origin_of(url) or "")
    return {"captured": True, "session": spec["name"], "hash_prefix": tok.describe()["hash_prefix"],
            "inject_header": spec["header"], "scheme": spec["scheme"]}


REDIRECTS = (301, 302, 303, 307, 308)


def _prime(store: Store, run_id: str, session: str, url: str, prime_url) -> dict | None:
    """First POST in a cookie jar: GET the start page in that jar first (the cookie a login form sets), once."""
    marker = sessions._file(store, run_id, session).with_suffix(".primed")
    if marker.exists():
        return None
    parts = urllib.parse.urlsplit(url)
    target = str(prime_url).strip() if prime_url not in (None, "") else f"{parts.scheme}://{parts.netloc}/"
    out = perform(store, run_id, "GET", target, None, None, None, "AIRT jar priming (first POST in this session)",
                  session=session, prime_url=False)[0]
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(now_iso(), encoding="utf-8")
    return {"url": target, "evidence_id": out["evidence_id"], "status": out["status"]}


def request_fingerprint(method, url, data: bytes | None) -> str:
    """sha256 hex of the method, the whole URL and the body bytes: what makes two requests the same request."""
    h = hashlib.sha256()
    for part in (str(method).upper().strip().encode(), str(url).strip().encode("utf-8"), data or b""):
        h.update(len(part).to_bytes(8, "big") + part)
    return h.hexdigest()


def _refuse_repeat(store: Store, run_id, fingerprint: str, method: str = "", url: str = "", test_meta=None) -> None:
    """A request that got no answer and was followed by a stretch of silence is not sent again in this run. When it
    was a test whose class makes the server do work (batch.SERVER_WORK_CLASSES), the class and family are closed on
    that method and path too: a variant of the probe (another body or query) is refused as well."""
    from .batch import SERVER_WORK_CLASSES
    meta = test_meta or {}
    cls = str(meta.get("test_class") or "").strip()
    family = str(meta.get("test_family") or "").strip() or None
    wide = cls in SERVER_WORK_CLASSES
    seen_before = store.conn.execute("SELECT 1 FROM events WHERE run_id=? AND type='probe.sent' AND payload_json LIKE ? "
                                     "LIMIT 1", (run_id, f"%{fingerprint}%")).fetchone()
    if not seen_before and not (wide and store.conn.execute(
            "SELECT 1 FROM events WHERE run_id=? AND type='probe.sent' AND json_extract(payload_json,'$.error') "
            "IS NOT NULL LIMIT 1", (run_id,)).fetchone()):
        return                          # the usual case: nothing of this kind went unanswered, nothing to read
    from . import silence
    path = urllib.parse.urlsplit(str(url)).path or "/"
    for s in silence.suspects(store, run_id):
        seen = f" (evidence {s['evidence_id']})" if s["evidence_id"] else ""
        if s["fingerprint"] == fingerprint:
            raise OpError("this request got no answer and the target stopped answering after it; it is not sent again "
                          f"in this run. Record the outage once as an availability observation, citing{seen or ' the run'}"
                          ", and tell the analyst. Do not alter the request to get past this refusal", "preceded_outage")
        if (wide and s["test_class"] == cls and (s["test_family"] or None) == family
                and str(s["method"]).upper() == str(method).upper()
                and (urllib.parse.urlsplit(str(s["url"])).path or "/") == path):
            raise OpError(f"a {cls} request (family {family or 'none'}) to {str(method).upper()} {path} got no answer "
                          f"and the target stopped answering after it{seen}; {cls} with that family is closed on this "
                          "surface for the rest of the run, whatever the body or the query. Record the cell `blocked` "
                          "with the code preceded_outage and the evidence id, record the outage once as an "
                          "availability observation, and tell the analyst. Do not alter the request to get past "
                          "this refusal", "preceded_outage")


def perform(store: Store, run_id, method, url, *args, withhold=None, **kw):
    """`_perform`, for a caller that sends a value on purpose that is a registered secret or becomes one (a password
    from the sign-in catalog). `withhold` lists such values: they pass the secret check, are masked in everything
    stored and returned, and leave the registry again afterwards unless they were registered before."""
    values = [v for v in (withhold or ()) if isinstance(v, str) and v]
    if not values:
        return _perform(store, run_id, method, url, *args, **kw)
    kept = redact.registered(values)
    try:
        return _perform(store, run_id, method, url, *args, _withheld=values, **kw)
    finally:
        redact.release([v for v in values if v not in kept])


def _perform(store: Store, run_id, method, url, headers=None, body=None, row_id=None, purpose=None, match=None,
             body_offset=None, body_length=None, follow_redirects=False, session=None, save_body=False,
             capture_token=None, prime_url=None, undo_method=None, token_variant=None, test_meta=None, *,
             _withheld=()):
    """Send one model-written request under every send_request rule (op authorization, scope, window,
    budget, pause, method and header rules, redirect handling) and store it as evidence. Returns
    (the send_request result, detail) where detail also carries the unscrubbed body text for
    callers that must inspect it (validate_finding, recheck_scanner_findings)."""
    capture = _capture_spec(capture_token)
    variant = _variant_spec(token_variant, session)
    primed = None
    if (str(method).upper().strip() == "POST" and prime_url is not False and session not in (None, "")
            and not str(session).strip().startswith(sessions.TOKEN_PREFIX)):
        primed = _prime(store, run_id, sessions.check_name(session), str(url), prime_url)
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    scope = load_manifest(eng["manifest_path"], run_started_at=run["created_at"])
    mr = scope.model_requests
    if not mr["enabled"]:
        raise OpError("model-written requests are off for this engagement; the analyst must set "
                      "model_requests.enabled in the manifest (a new run then needs approval)",
                      "model_requests_disabled")
    # `auto` pre-authorizes vetted scanners only; this capability always needs the popup approval.
    ok, reason, _ = authz.is_authorized(store, run, "active")
    if not ok:
        raise OpError(f"model-written requests need the analyst's run approval ({reason}); ask them to "
                      f"run `authorize_active --run-id {run_id}{data_root_flag()}`", "active_not_authorized")
    if run["status"] in ("paused", "stopping", "stopped"):
        raise OpError(f"run {run_id} is {run['status']}; nothing is sent until it is resumed", "run_not_active")
    method = str(method).upper().strip()
    if method not in mr["methods"] and method != undo_method:      # undo_method: the recorded undo of a sent step
        raise OpError(f"method {method} is not allowed; manifest allows {mr['methods']}", "method_blocked")
    url = str(url).strip()
    if len(url) > MAX_URL:
        raise OpError(f"url longer than {MAX_URL} characters", "bad_input")
    ok, why = scope.check_url(url)
    if ok and scope.excluded_address(url):
        ok, why = False, str(scope.excluded_address(url))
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
    hdrs = _headers(headers, scope)
    if any(k.lower() == "host" for k in hdrs) and truthy(follow_redirects):
        raise OpError("a Host header and follow_redirects cannot be used together", "bad_input")
    data = None if body in (None, "") else str(body).encode("utf-8")
    if data is not None and len(data) > MAX_BODY:
        raise OpError(f"body larger than {MAX_BODY} bytes", "bad_input")
    if (redact.contains(url, _withheld) or redact.contains(body, _withheld)
            or any(redact.contains(v, _withheld) for v in hdrs.values())):
        raise OpError("request contains a registered secret; AIRT will not send it", "secret_in_request")
    redact.register(*_withheld)                  # a value sent on purpose is masked in all that is stored or returned
    rx = _pattern(match)
    paged = body_offset not in (None, "") or body_length not in (None, "")
    offset = _int(body_offset, "body_offset", 0, 0)
    length = _int(body_length, "body_length", SLICE_MAX, 1, SLICE_MAX)
    follow = truthy(follow_redirects)
    fingerprint = request_fingerprint(method, url, data)
    _refuse_repeat(store, run_id, fingerprint, method, url, test_meta)
    _require_target_available(store, run_id)
    # The session's anti-CSRF header (airt/anticsrf.py). After every check on this request, so a refused write
    # costs no read; before the jar is opened, because the read is a request of its own in the same jar.
    csrf = anticsrf.for_request(store, run_id, session, method, url, headers)
    if csrf and _sent_count(store, run_id) >= mr["max_requests"]:
        raise OpError("model request budget used up: the read of the anti-CSRF value took the last request",
                      "budget_exhausted")
    sess = tok = None
    if session not in (None, ""):
        if str(session).strip().startswith(sessions.TOKEN_PREFIX):
            tok = sessions.open_token(store, run_id, str(session).strip())
            if not tok.exists:
                raise OpError(f"no token jar '{tok.name}' in this run (capture one with capture_token)", "not_found")
        else:
            sessions.check_gained(scope, str(session).strip())
            sess = sessions.open_jar(store, run_id, session)
    if tok and (not tok.origin or origin_of(url) != tok.origin):   # a token goes only to the origin that issued it
        raise OpError(f"token jar '{tok.name}' belongs to {tok.origin or 'an unknown origin'}; it is not sent to "
                      "another origin", "token_origin_mismatch")
    send_hdrs = {**hdrs, tok.header: tok.header_value} if tok else hdrs      # injected here, never recorded
    if tok and variant:                          # the jar's token, changed by a fixed variant; the jar stays as it is
        built = token_variants.apply(tok.data["value"], variant)
        redact.register(built)                   # exactly as a captured token: it can never appear in any output
        scheme = tok.data.get("scheme") or ""
        send_hdrs = {**hdrs, tok.header: f"{scheme} {built}".strip()}
    if csrf and csrf.get("value"):               # added here like a token: the stored request never holds the value
        send_hdrs = {**send_hdrs, csrf["header"]: csrf.pop("value")}
    left_out = {k: None for k, v in anticsrf.named(headers).items() if v is None}
    shown_hdrs = {**hdrs, **left_out} if left_out else hdrs     # a replay leaves the same headers out
    shown_variant = {"variant": variant["variant"], **({"claim": variant["claim"]} if "claim" in variant else {})} \
        if variant else None
    cookies_before = len(list(sess.jar)) if sess else 0

    burp = chain_active()          # Burp chaining: after every check above, never instead of them
    handlers: list[Any] = [_NoRedirect, urllib.request.HTTPSHandler(context=_ssl_context(scope, burp))]
    if scope.net.ex_nets and not burp:          # through Burp the connection is Burp's; the check above still ran
        handlers = [_NoRedirect, _PinnedHTTP(scope), _PinnedHTTPS(scope, _ssl_context(scope, burp))]
    if sess:
        handlers.append(urllib.request.HTTPCookieProcessor(sess.jar))
    if burp:
        handlers.append(_ForceProxy(burp["proxy"]))
    opener = urllib.request.build_opener(*handlers)
    via = bool(burp)
    sent: list[dict] = []                       # one entry per request actually sent
    chain: list[dict] = []
    stop = None
    cur_url, cur_method, cur_data = url, method, data
    if not store.charge_requests(run_id, 1, mx):        # reserved before the send, in one statement
        raise OpError("run max_requests budget exhausted", "budget_exhausted")
    while True:
        try:
            own_origin = origin_of(cur_url) == origin_of(url)       # a redirect to another origin gets no secret header
            hop_hdrs = send_hdrs if own_origin or not (tok or (csrf and csrf["sent"])) else hdrs
            with slots.slot(store, run_id, scope.budgets.get("max_concurrency"), signed=bool(sess)):
                status, msg, raw, ms = _fetch(opener, cur_method, cur_url, hop_hdrs, cur_data)
        except (urllib.error.URLError, OSError) as e:
            excluded = e if isinstance(e, ExcludedAddress) else getattr(e, "reason", None)
            if isinstance(excluded, ExcludedAddress):
                store.emit(run_id, "probe.blocked", {"method": cur_method, "url": cur_url, "reason": str(excluded)})
                raise OpError(f"out of scope: {excluded}", "out_of_scope")
            holder = sess or tok
            meta = test_meta or {}
            miss: dict = {"request": {"method": method, "url": url, "headers": shown_hdrs, "body": body or "",
                                **({"session": holder.name} if holder else {})},
                    "purpose": purpose or "", "via_burp": via,
                    "response": {"status": None, "headers": [], "body_bytes": 0, "body_excerpt": "", "body_full": "",
                                 "note": "no answer", "error": type(e).__name__}}
            rec = evidence.store_json(store.data_root, miss, adapter="send_request", run_id=run_id,
                                      row_id=row_id or "", environment=scope.environment, build=run["build"],
                                      account_alias=holder.name if holder else "anonymous", extra={"author": "model"})
            with store.tx():
                store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter",
                                                              "run_id", "row_id", "ts_utc")}, replace=True)
                for h in sent:
                    store.emit(run_id, "probe.sent", {**h, "via_burp": via})
                store.emit(run_id, "probe.sent", {
                    "method": cur_method, "url": cur_url, "error": type(e).__name__, "via_burp": via,
                    "purpose": (purpose or "")[:200], "test_class": meta.get("test_class") or None,
                    "test_param": meta.get("test_param") or None, "test_family": meta.get("test_family") or None,
                    "row_id": row_id or "", **({"session": holder.name} if holder else {}), "unanswered": True,
                    "fingerprint": fingerprint, "evidence_id": rec["id"]})
            _require_target_available(store, run_id)
            raise OpError(f"request failed: {type(e).__name__}: {getattr(e, 'reason', e)} (no answer; evidence "
                          f"{rec['id']})", "network_error")
        sent.append({"method": cur_method, "url": cur_url, "status": status})
        loc = msg.get("Location")
        if not (follow and loc and status in REDIRECT_STATUSES):
            break
        target = urllib.parse.urljoin(cur_url, loc)
        ok, why = scope.check_url(target)
        if ok and scope.excluded_address(target):
            ok, why = False, str(scope.excluded_address(target))
        if ok:
            ok, why = scope.check_window()
        if not ok:
            stop = "stopped_out_of_scope"
            store.emit(run_id, "probe.blocked", {"method": cur_method, "url": target, "reason": why,
                                                 "via": "redirect"})
        elif len(chain) >= MAX_HOPS:
            stop = "stopped_max_redirects"
        elif used + len(sent) >= mr["max_requests"] or not store.charge_requests(run_id, 1, mx):
            stop = "stopped_budget"                     # the next hop is reserved here, before it is sent
        if stop:
            break
        chain.append({"url": cur_url, "status": status, "location": target})
        if status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
            cur_method, cur_data = "GET", None          # browsers' behaviour; 307/308 keep method and body
        cur_url = target
    if sess:
        sess.save()                 # Set-Cookie answers kept; values registered before anything is stored
        sessions._file(store, run_id, sess.name).with_suffix(".primed").write_text(now_iso(), encoding="utf-8")
    truncated = len(raw) > MAX_READ
    raw = raw[:MAX_READ]
    text = raw.decode("utf-8", "replace")
    captured = _capture(store, run_id, capture, text, msg, cur_url) if capture else None   # registers the value first
    from . import leaks                 # a secret the target leaked is masked before the body is stored
    stored_text, withheld = redact.scrub(text), 0
    try:
        stored_text, withheld = leaks.withhold(stored_text, stored=True)
    except Exception:                   # a broken catalog never fails a request
        withheld = 0
    excerpt = stored_text[:EXCERPT]
    lengths = {"body_truncated": truncated or len(excerpt) < len(stored_text),
               "excerpt_chars": len(excerpt), "body_length_total": None if truncated else len(stored_text),
               "body_capture_truncated": truncated}
    redirect = None
    if loc:
        target = urllib.parse.urljoin(cur_url, loc)
        redirect = {"location": target, "in_scope": scope.check_url(target)[0], "followed": False}
        if follow:
            redirect.update({"stopped_out_of_scope": stop == "stopped_out_of_scope",
                             "stopped_max_redirects": stop == "stopped_max_redirects",
                             "stopped_budget": stop == "stopped_budget"})
    cookie_facts = _cookie_facts(run_id, msg)
    response = {"status": status, "headers": _response_headers(msg), "body_bytes": len(raw),
                **lengths, "body_sha256": hashlib.sha256(raw).hexdigest(),
                "body_excerpt": excerpt, "body_full": stored_text, "elapsed_ms": ms, "redirect": redirect}
    if cookie_facts:
        response["set_cookie_facts"] = cookie_facts
    if follow:
        response.update({"final_url": cur_url, "redirect_chain": chain})
    request = {"method": method, "url": url, "headers": shown_hdrs, "body": body or ""}
    if csrf and csrf["sent"]:
        request["anti_csrf"] = csrf["header"]    # the name only: a replay reads its own fresh value
    holder = sess or tok                         # the jar or the token the request went out with, if any
    if holder:
        request["session"] = holder.name
    if shown_variant:
        request["token_variant"] = dict(variant or {})   # the whole spec, so a replay builds the same token; never
        #                                                  the token that went out
    observation = {"request": request, "purpose": purpose or "", "response": response, "via_burp": via}
    rec = evidence.store_json(store.data_root, observation, adapter="send_request", run_id=run_id,
                              row_id=row_id or "", environment=scope.environment, build=run["build"],
                              account_alias=holder.name if holder else "anonymous",
                              extra={"author": "model"})
    with store.tx():
        store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter",
                                                      "run_id", "row_id", "ts_utc")}, replace=True)
        for i, h in enumerate(sent):
            payload = {**h, "via_burp": via}
            if holder:
                payload["session"] = holder.name
            if follow:
                payload["hop"] = i
            if i == len(sent) - 1:
                payload.update({"evidence": rec["id"], "row_id": row_id or "", "purpose": (purpose or "")[:200]})
            store.emit(run_id, "probe.sent", payload)
    out = {"run_id": run_id, "evidence_id": rec["id"], "status": status,
           "headers": response["headers"], "body_excerpt": excerpt,
           "body_bytes": len(raw), **lengths, "elapsed_ms": ms,
           "redirect": redirect, "via_burp": via, "budget": {"used": used + len(sent), "max": mr["max_requests"]},
           "note": "a request you wrote; AIRT does not set a verdict from it. Report what "
                   "it shows and link the evidence ID."}
    if cookie_facts:
        out["set_cookie_facts"] = cookie_facts
    if follow:
        out.update({"final_url": cur_url, "redirect_chain": chain})
    if sess:
        out.update({"session": sess.name, "session_cookies": sorted({c.name for c in sess.jar})})
    if tok:
        out["session"] = tok.name
    if shown_variant:
        out["token_variant"] = shown_variant
    if captured:
        out["token_capture"] = captured
    if primed:
        out["primed"] = primed
    if sess and sess.name.startswith(sessions.GAINED_PREFIX) and not cookies_before and list(sess.jar):
        store.emit(run_id, "session.gained", {"session": sess.name, "evidence_id": out["evidence_id"]})
        out["session_gained"] = {"session": sess.name, "evidence_id": out["evidence_id"]}
        from . import hints as _hints
        _hints.attach(out, _hints.fire(store, run_id, "session_gained"))
        from . import reopen
        others = reopen.other_sign_ins(store, run_id, cur_url)
        if others:                               # the same weakness often sits in the API's sign-in too
            out["other_sign_ins"] = others
    if captured and captured.get("captured") and capture:
        store.emit(run_id, "session.token_captured", {
            "session": capture["name"], "evidence_id": out["evidence_id"],
            "from": f"{capture['kind']}:{capture['where']}", "inject_header": capture["header"],
            "scheme": capture["scheme"]})
        from . import hints as _hints
        _hints.attach(out, _hints.fire(store, run_id, "token_captured"))
    if csrf:
        out["anti_csrf"] = csrf
    hint = _login_hint(method, status, sess, cookies_before) or anticsrf.hint(method, status, text, session, csrf)
    if hint:
        out["hint"] = hint
    if not burp and chain_declared():
        out["burp_chain_note"] = "burp.chain is on but the Burp proxy did not answer; sent directly"
    elif burp and burp["ca_cert_configured"] and not burp["ca_cert"]:
        out["burp_chain_note"] = "burp.ca_cert file not found; TLS verification follows the manifest tls.verify"
    if truthy(save_body):
        out["saved_body"] = _save_body(store, run_id, rec["id"], stored_text, truncated)
    if withheld:
        out["secrets_masked"] = withheld
    if rx is not None:
        out["matches"], out["matches_truncated"] = _hits(rx, stored_text)
        in_headers = [f"{k}: {v}"[:300] for k, v in response["headers"] if rx.search(f"{k}: {v}")]
        if in_headers:
            out["header_matches"] = in_headers[:MAX_HITS]
        if withheld and not out["matches"]:
            out["match_note"] = MASKED_MATCH
    if paged:
        out.update({"body_slice": stored_text[offset:offset + length], "body_slice_offset": offset,
                    "body_total_chars": len(stored_text)})
    detail = {"evidence_id": rec["id"], "status": status, "headers": response["headers"], "text": text,
              "stored_text": stored_text,
              "body_sha256": response["body_sha256"], "redirect": redirect, "via_burp": via}
    return redact.scrub(out), detail


def _login_hint(method, status: int, sess, cookies_before: int) -> str | None:
    """A POST that fails on the server or redirects does not always mean the login failed: say what to check."""
    if sess is None or str(method).upper().strip() != "POST":
        return None
    gained = len(list(sess.jar)) > cookies_before
    if gained and sess.name.startswith(sessions.GAINED_PREFIX) and status < 500:
        return ("the application set a cookie in this session. Check a page that needs sign-in with a GET in this "
                "session. If it is signed in, map and test what the sign-in protects with session=%s (crawl, "
                "attack surface, sweeps, access control), and name the finding that gave the session in every "
                "finding made with it. If the result lists other_sign_ins, send the same request shape to each "
                "(an API sign-in takes it as JSON) with capture_token, so the API cells are tested with a token. "
                "session_reopen gets this session back if a test ends it." % sess.name)
    if status >= 500 and gained:
        return ("the POST answered %d but the session gained a cookie: the sign-in may have worked. Check an "
                "authenticated page (a GET with this session) before concluding it failed." % status)
    if (status >= 500 or status in REDIRECTS) and not list(sess.jar):
        return ("the POST answered %d and the session jar is still empty: the login probably did not take. Check "
                "an authenticated page and the form's required fields before concluding either way." % status)
    return None


def _save_body(store: Store, run_id: str, evidence_id: str, text: str, capture_truncated: bool) -> dict:
    """Write the sanitized response body (the whole capture, not the excerpt) into the run's workspace folder.
    Only responses to in-scope requests get here: perform checks scope before anything is sent."""
    folder = store.data_root / "workspace" / run_id / "bodies"
    folder.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    (folder / f"{evidence_id}.body").write_bytes(data)
    return {"path": f"bodies/{evidence_id}.body", "relative_to": f"workspace/{run_id}",
            "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "capture_truncated": capture_truncated}


@op(("run_id", "method", "url"),
    ("headers", "body", "row_id", "purpose", "match", "body_offset", "body_length", "follow_redirects", "session",
     "test_class", "test_param", "test_family", "save_body", "capture_token", "prime_url",
     "state_changing", "finding_id", "before_evidence_id", "undo_of", "excerpt_chars", "token_variant"),
    "Send ONE HTTP request you wrote (your own payload) to an in-scope URL and get the response. "
    "Only on manifests with model_requests enabled, after the analyst's run approval. Redirects are "
    "not followed unless follow_redirects is true (up to 5 hops, each checked against scope; the first "
    "out-of-scope hop stops it); Cookie/Authorization headers are not allowed. headers is an object; "
    "purpose says what you are testing. get_evidence returns a view and the verified file path for the stored "
    "body (capture capped at 1 MiB). body_truncated covers both the excerpt and capture limits. "
    "match (a regex) returns up to 50 hits from the full body with context, body_offset/body_length "
    "(max 20000) return a slice of it. session names a cookie jar (see session_list, session_from_account): "
    "AIRT adds its matching cookies and keeps Set-Cookie answers; you never see the values. A response that "
    "sets a cookie returns set_cookie_facts (length, alphabet, same_as_last, step_from_last, follows): facts "
    "about the value, never the value. A Host header may name a reserved test name (.invalid, .example, .test) "
    "or a host of the scope, and not with follow_redirects. match also reads the response headers "
    "(header_matches). With match, body_excerpt is cut to 600 characters (the hits carry the context); "
    "excerpt_chars (0 to 4000) sets the excerpt length explicitly. match "
    "already returns up to 120 characters of context either side of each hit (before/match/after), so the "
    "regex needs no `.{0,60}` padding. The URL joins the coverage surface automatically; test_class (one of "
    "the vuln_class names, for example sqli) and test_param (the parameter you are testing, '*' for the "
    "endpoint) attach this request's evidence to that coverage cell (it stays open until record_coverage). "
    "test_family names the payload family this request tries (one of the class's families: class_families lists "
    "them with the minimum, see also the class playbook skill and coverage_status.next); record_coverage refuses tested_clean (depth_not_met) until the "
    "requests to that cell cover the class's min_families distinct families. A business_logic request for a "
    "workflow assumption uses test_param like WF1.A2. save_body (true) writes the full sanitized response body "
    "into the run's workspace folder and returns saved_body {path (relative to the run's workspace folder), "
    "sha256, bytes}; use get_evidence for the stored body otherwise. capture_token {session, from "
    "(json:<dotted.path> or header:<Name>), inject_header (default Authorization), scheme ('' or Bearer)} keeps a "
    "token from the response host-side in the jar token:<session> (you see only its hash prefix); "
    "session=token:<name> then adds that header to the request. Your own Authorization header stays refused. "
    "The first POST in a cookie jar is preceded by a GET of the start page (or prime_url) in that jar. A hint "
    "in the result says when a failing POST may still have signed in. state_changing true (with finding_id) marks "
    "a transfer or account or user change: it needs the analyst's approved decision for that exact request "
    "(request_state_change first), is allowed once, and records the undo request; before_evidence_id cites your "
    "earlier read. state_changing and follow_redirects cannot be used together. undo_of (the decision_id of a "
    "state change this run sent) sends that step's recorded undo, once: the request must be the recorded one, "
    "and its method is let through even where the manifest's list leaves it out. token_variant {variant, case, "
    "claim, value} (an object or a JSON string; only with session=token:<name>) makes AIRT apply one fixed change "
    "to the JSON Web Token that jar holds and send that: signature_changed (the control: a correct server refuses "
    "it), signature_removed, alg_none (case lower, capital or upper), expiry_removed, expiry_extended, claim_set "
    "(claim and value required) and claim_set_unsigned. The result names the variant, never the value sent; "
    "token_facts shows the token's algorithm, claim names and expiry. The jar keeps the original token.",
    exposure="active")
def send_request(run_id, method, url, headers=None, body=None, row_id=None, purpose=None, match=None,
                 body_offset=None, body_length=None, follow_redirects=False, session=None,
                 test_class=None, test_param=None, test_family=None, save_body=False, capture_token=None,
                 prime_url=None, state_changing=False, finding_id=None, before_evidence_id=None, undo_of=None,
                 excerpt_chars=None, token_variant=None):
    from . import coverage, state_change
    if test_class not in (None, "") and str(test_class).strip() not in coverage.class_order():
        raise OpError(f"test_class must be one of {coverage.class_order()}", "bad_input")
    excerpt_len = excerpt_length(excerpt_chars, match)
    if truthy(state_changing) and token_variant not in (None, "", {}):
        raise OpError("token_variant is a test of how the token is checked; a state-changing request goes out with "
                      "the session as it is. Nothing was sent", "bad_input")
    coverage.check_family(str(test_class).strip() if test_class not in (None, "") else None, test_family)
    store = Store(data_root())
    try:
        from . import agents                    # an agent class goes through a channel, a channel takes its classes
        agents.owner(store, run_id, test_class, test_param)
        approved = None
        if truthy(state_changing):
            if truthy(follow_redirects):
                raise OpError("follow_redirects cannot be used with state_changing true", "bad_input")
            fid = str(finding_id or "").strip()
            if not fid:
                raise OpError("state_changing needs finding_id (the finding this request proves)", "bad_input")
            before = str(before_evidence_id or "").strip()
            if before and not store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND run_id=?",
                                                 (before, run_id)).fetchone():
                raise OpError(f"before_evidence_id {before} is not evidence of this run", "bad_input")
            approved = state_change.consume(store, run_id, fid, state_change.request_hash(
                str(method), str(url), _headers(headers), body, session))
        elif finding_id not in (None, "") or before_evidence_id not in (None, ""):
            raise OpError("finding_id and before_evidence_id apply only with state_changing true", "bad_input")
        undone = None
        if undo_of not in (None, ""):
            if approved or truthy(follow_redirects):
                raise OpError("undo_of cannot be used with state_changing or follow_redirects", "bad_input")
            undone = state_change.consume_undo(store, run_id, str(undo_of).strip(), state_change.request_hash(
                str(method), str(url), _headers(headers), body, session))
        out, detail = perform(store, run_id, method, url, headers, body, row_id, purpose, match,
                              body_offset, body_length, follow_redirects, session, save_body, capture_token,
                              prime_url, undo_method=undone["method"] if undone else None,
                              token_variant=token_variant,
                              test_meta={"test_class": str(test_class or "").strip(), "test_param": str(test_param or "").strip(),
                                         "test_family": str(test_family or "").strip()})
        if excerpt_len is not None:
            stored = detail.get("stored_text") or ""
            out["body_excerpt"] = stored[:excerpt_len]
            out["excerpt_chars"] = len(out["body_excerpt"])
            out["body_truncated"] = bool(out.get("body_capture_truncated")) or len(stored) > excerpt_len
        if undone:
            store.emit(run_id, "state_change.undo_sent", {"decision_id": undone["decision_id"],
                                                          "evidence_id": out["evidence_id"], "status": out["status"]})
            out["undo_of"] = {"decision_id": undone["decision_id"], "evidence_id": out["evidence_id"],
                              "note": "the recorded undo is sent; it cannot be sent again"}
        if approved:
            note = {"decision_id": approved["decision"]["id"], "finding_id": str(finding_id).strip(),
                    "evidence_id": out["evidence_id"], "status": out["status"],
                    "before_evidence_id": str(before_evidence_id or "").strip() or None,
                    "undo": approved["requested"]["undo"], "request_sha256": approved["requested"]["request_sha256"]}
            store.emit(run_id, "state_change.sent", note)
            out["state_change"] = {**note, "note": "this approval is used up. Cite the evidence ids as before and "
                                   "after proof; the recorded undo is yours to send: the same send_request with "
                                   "undo_of set to this decision_id (that also lets a method through that the "
                                   "manifest's list leaves out)."}
        from . import waf                       # a firewall block is labelled and kept out of the depth count
        blocked = waf.observe(store, run_id, str(method), str(url).strip(), detail, out, test_class, test_param, test_family)
        try:                                    # a secret the target leaked reaches the model masked, never whole
            from . import leaks
            out["body_excerpt"], n_masked = leaks.withhold(out.get("body_excerpt") or "")
            if n_masked:
                out["secrets_masked"] = int(out.get("secrets_masked") or 0) + n_masked
        except Exception:
            out["body_excerpt"] = ""
            out["body_excerpt_note"] = "withheld: the excerpt could not be checked for leaked secrets; use get_evidence"
        try:                                    # bookkeeping never turns a sent request into an error
            scope = load_manifest(store.get_engagement(store.get_run(run_id)["engagement_id"])["manifest_path"])
            out["coverage"] = coverage.note_request(store, scope, run_id, str(method).upper().strip(), str(url).strip(),
                                                    body, out["evidence_id"], test_class, test_param,
                                                    test_family, out.get("session"), waf_blocked=bool(blocked),
                                                    status=out.get("status"))
            from . import agent_sweep           # a code sweep_agent_inputs planted, showing in this answer
            try:                                # its own failure never costs the request its coverage record
                tags = agent_sweep.watch(store, run_id, str(method).upper().strip(), str(url).strip(), body, detail, out)
            except Exception as e:
                tags = [{"error": type(e).__name__}]
            if tags:
                out["agent_tags"] = tags
            coverage.observe_response(store, run_id, str(method), str(url).strip(), headers, body, detail)
            coverage.reopen_unavailable(store, run_id)
            if detail.get("secrets_seen"):
                out["secrets_seen"] = detail["secrets_seen"]
            from . import hints
            hints.attach(out, hints.observe_http(store, run_id, str(method), str(url).strip(), body, headers, detail))
        except Exception as e:
            out["coverage"] = {"error": type(e).__name__}
        return out
    finally:
        store.close()
