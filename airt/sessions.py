"""Session jars: signed-in testing without ever showing cookie values to the model.

A jar is a cookie store kept per run and name at <data_root>/sessions/<run_id>/<name>.json, with
http.cookiejar semantics (domain, path, secure, expiry). `send_request` / `validate_finding` take
`session` and AIRT adds the matching cookies and keeps Set-Cookie answers. Values are registered
with the redaction registry whenever a jar is loaded or changed, so they are scrubbed from op
output and evidence; ops show names, flags and expiry only. `session_from_account` fills a jar
`account:<alias>` from AIRT's own browser sign-in journey for that account.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import credentials, redact, token_variants
from .common import OpError, data_root, projects_dir
from .ops import op
from .scope import load_manifest
from .store import Store

NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,40}")
MIN_SECRET = 4                      # cookie values shorter than this are not worth (or safe) scrubbing
_FIELDS = ("version", "name", "value", "port", "port_specified", "domain", "domain_specified",
           "domain_initial_dot", "path", "path_specified", "secure", "expires", "discard", "comment",
           "comment_url", "rfc2109")


def check_name(name) -> str:
    name = str(name or "").strip()
    if not NAME_RE.fullmatch(name) or set(name) <= {"."}:
        raise OpError("session must be 1 to 40 characters from A-Z a-z 0-9 _ . : -", "bad_input")
    return name


def _file(store: Store, run_id: str, name: str) -> Path:
    # ':' is not a safe file name character on Windows (alternate data streams); the prefix keeps
    # device names such as CON out of play. Names cannot contain '%', so the encoding is one-to-one.
    return store.data_root / "sessions" / run_id / f"s_{name.replace(':', '%3A')}.json"


def _name_from_file(p: Path) -> str:
    return p.stem[2:].replace("%3A", ":")


def _check_case(path: Path, name: str) -> None:
    collision = None
    for existing in path.parent.glob("[st]_*.json"):
        if existing.name == path.name:
            return
        saved = TOKEN_PREFIX + existing.stem[2:] if existing.name.startswith("t_") else _name_from_file(existing)
        if saved.casefold() == name.casefold():
            collision = saved
    if collision is not None:
        raise OpError(f"session '{name}' differs only in case from existing session '{collision}'", "bad_input")


def _save_jar(store: Store, path: Path, name: str, data) -> None:
    with store.tx():
        _check_case(path, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, path)


class Jar:
    def __init__(self, store: Store, run_id: str, name: str):
        self.name, self.path = name, _file(store, run_id, name)
        self._store = store
        _check_case(self.path, name)
        self.jar = http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(
            strict_ns_domain=http.cookiejar.DefaultCookiePolicy.DomainStrictNonDomain))
        if self.path.is_file():
            try:
                for rec in json.loads(self.path.read_text(encoding="utf-8")):
                    rest = rec.pop("rest", {}) or {}
                    self.jar.set_cookie(http.cookiejar.Cookie(**rec, rest=rest))
            except (OSError, ValueError, TypeError, KeyError):
                raise OpError(f"session '{name}' could not be read; clear it with session_clear", "bad_session")
        self.jar.clear_expired_cookies()
        self.register()

    def register(self) -> None:
        for c in self.jar:
            if c.value and len(c.value) >= MIN_SECRET:
                redact.register(c.value)

    def save(self) -> None:
        self.register()
        self.jar.clear_expired_cookies()
        recs = []
        for c in self.jar:
            rec = {k: getattr(c, k) for k in _FIELDS}
            rec["rest"] = dict(getattr(c, "_rest", {}) or {})
            recs.append(rec)
        _save_jar(self._store, self.path, self.name, recs)

    def describe(self) -> dict:
        cookies = []
        for c in self.jar:
            exp = (datetime.fromtimestamp(c.expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                   if c.expires else None)
            cookies.append({"name": c.name, "domain": c.domain.removesuffix(".local"), "path": c.path,
                            "secure": bool(c.secure),
                            "http_only": c.has_nonstandard_attr("HttpOnly") or "httponly" in
                            {k.lower() for k in getattr(c, "_rest", {})},
                            "expires": exp, "session_cookie": not c.expires})
        return {"session": self.name, "cookies": cookies}


def open_jar(store: Store, run_id: str, name) -> Jar:
    name = check_name(name)
    if name.startswith(TOKEN_PREFIX):
        raise OpError("token jars only work with send_request and validate_finding (session=token:<name>)",
                      "bad_input")
    return Jar(store, run_id, name)


# ------------------------------------------------------------------ token jars (G1)
TOKEN_PREFIX = "token:"  # noqa: S105
GAINED_PREFIX = "gained:"           # a session the application gave through a sign-in flaw the run proved
TOKEN_REFUSED_HEADERS = {"cookie", "host", "content-length", "transfer-encoding", "connection", "upgrade", "te",
                         "trailer", "keep-alive"}


def _token_file(store: Store, run_id: str, name: str) -> Path:
    short = name[len(TOKEN_PREFIX):]
    return store.data_root / "sessions" / run_id / f"t_{short}.json"


def check_token_header(name) -> str:
    name = str(name or "Authorization").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,40}", name) or name.lower() in TOKEN_REFUSED_HEADERS:
        raise OpError("inject_header must be a plain header name (not Cookie, Host or a framing header)", "bad_input")
    return name


class TokenJar:
    """A host-side header value (a bearer token, an API key) captured from a response. The value is registered
    with the redaction registry whenever the jar is loaded or saved; ops show only its hash prefix."""

    def __init__(self, store: Store, run_id: str, name: str):
        self.name = check_name(name)
        short = self.name[len(TOKEN_PREFIX):]
        if not self.name.startswith(TOKEN_PREFIX) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,30}", short) \
                or set(short) <= {"."}:
            raise OpError("a token jar is named token:<name> (letters, digits, _ . -)", "bad_input")
        self.path = _token_file(store, run_id, self.name)
        self._store = store
        _check_case(self.path, self.name)
        self.data: dict = {}
        if self.path.is_file():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
                str(self.data["value"]), str(self.data["header"])
            except (OSError, ValueError, KeyError, TypeError):
                raise OpError(f"token jar '{name}' could not be read; drop it with session_drop", "bad_session")
        self.register()

    @property
    def exists(self) -> bool:
        return bool(self.data)

    def register(self) -> None:
        if self.data.get("value"):
            redact.register(self.data["value"])

    @property
    def header(self) -> str:
        return self.data["header"]

    @property
    def header_value(self) -> str:
        scheme = self.data.get("scheme") or ""
        return f"{scheme} {self.data['value']}".strip()

    @property
    def origin(self) -> str:
        return str(self.data.get("origin") or "")

    def store_value(self, value: str, header: str, scheme: str, origin: str = "") -> None:
        self.data = {"value": value, "header": header, "scheme": scheme, "origin": origin, "captured_at": _now()}
        self.register()
        _save_jar(self._store, self.path, self.name, self.data)

    def describe(self) -> dict:
        digest = hashlib.sha256(str(self.data.get("value", "")).encode()).hexdigest()[:8]
        return {"session": self.name, "kind": "token", "origin": self.origin or None,
                "inject_header": self.data.get("header"),
                "scheme": self.data.get("scheme") or "", "hash_prefix": digest,
                "captured_at": self.data.get("captured_at"), "cookies": []}


def check_gained(scope, name: str) -> None:
    """A `gained:` jar holds a session nobody handed to the run, so only an autonomous run may keep one, and a
    manifest can switch it off."""
    if not str(name).startswith(GAINED_PREFIX):
        return
    if not getattr(scope, "autonomous", False):
        raise OpError("a gained: session needs autonomous mode (manifest autonomy: full). Nothing was sent",
                      "gained_session_disabled")
    if not scope.autonomy.get("gained_sessions", True):
        raise OpError("the manifest sets autonomy.gained_sessions: false: a sign-in flaw is proved and reported, "
                      "and the run does not go on behind it. Nothing was sent", "gained_session_disabled")


def gained_by(store: Store, run_id: str) -> dict[str, str]:
    """Jar name -> the evidence id of the request that first put a cookie in it."""
    out: dict[str, str] = {}
    for _, payload in store.events(run_id, "session.gained"):
        out.setdefault(str(payload.get("session")), str(payload.get("evidence_id")))
    return out


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def open_token(store: Store, run_id: str, name) -> TokenJar:
    return TokenJar(store, run_id, name)


def token_names(store: Store, run_id: str) -> list[str]:
    folder = store.data_root / "sessions" / run_id
    return sorted(TOKEN_PREFIX + p.stem[2:] for p in folder.glob("t_*.json")) if folder.is_dir() else []


def redaction_values(store: Store, run_id: str) -> set[str]:
    """Load current jar values for host-side output redaction, including short values."""
    folder = store.data_root / "sessions" / run_id
    values = {cookie.value for path in folder.glob("s_*.json")
              for cookie in open_jar(store, run_id, _name_from_file(path)).jar if cookie.value}
    values |= {t.data["value"] for t in (open_token(store, run_id, n) for n in token_names(store, run_id))
               if t.data.get("value")}
    return values


def _make_cookie(c: dict) -> http.cookiejar.Cookie:
    """A Playwright cookie dict -> http.cookiejar.Cookie (host-only unless the domain starts with a dot)."""
    domain = str(c["domain"])
    initial_dot = domain.startswith(".")
    bare = domain.lstrip(".")
    if not initial_dot and "." not in bare and not re.fullmatch(r"[\d.]+|\[?[0-9a-fA-F:]+\]?", bare):
        domain = bare + ".local"                    # http.cookiejar's own name for dotless hosts
    exp = c.get("expires")
    exp = int(exp) if isinstance(exp, (int, float)) and exp > 0 else None
    rest = {"HttpOnly": None} if c.get("httpOnly") else {}
    if c.get("sameSite"):
        rest["SameSite"] = str(c["sameSite"])
    return http.cookiejar.Cookie(0, c["name"], c["value"], None, False, domain, initial_dot, initial_dot,
                                 c.get("path") or "/", True, bool(c.get("secure")), exp, exp is None,
                                 None, None, rest)


def _in_scope_host(scope, domain: str) -> bool:
    d = domain.lstrip(".").lower()
    hosts = {o.split("://", 1)[1].rsplit(":", 1)[0].strip("[]") for o in scope.origins}
    return any(h == d or h.endswith("." + d) for h in hosts)


def ever(store: Store, run_id: str) -> list[str]:
    """Every session this run has had at any time: the ones it holds now, and the ones it signed in, imported or
    gained earlier and no longer holds. A run that once had a session can open one again."""
    seen = dict.fromkeys(names(store, run_id))
    for kind in ("session.created", "session.gained", "session.token_captured"):
        for _, payload in store.events(run_id, kind):
            if payload.get("session"):
                seen.setdefault(str(payload["session"]))
    return list(seen)


def names(store: Store, run_id: str) -> list[str]:
    """Every session this run holds: cookie jars and token jars."""
    folder = store.data_root / "sessions" / run_id
    jars = [_name_from_file(p) for p in sorted(folder.glob("s_*.json"))] if folder.is_dir() else []
    return jars + list(token_names(store, run_id))


@op(("run_id",), (), "List this run's session jars: names, cookie names, domains, flags and expiry. "
                     "Cookie values are never shown. gained_by is the evidence id of the request that gave a "
                     "gained: session its first cookie.")
def session_list(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        folder = store.data_root / "sessions" / run_id
        sessions = [Jar(store, run_id, _name_from_file(p)).describe()
                    for p in sorted(folder.glob("s_*.json"))] if folder.is_dir() else []
        sessions += [open_token(store, run_id, n).describe() for n in token_names(store, run_id)]
        origin = gained_by(store, run_id)
        from . import anticsrf
        for s in sessions:
            if s["session"] in origin:
                s["gained_by"] = origin[s["session"]]
            carried = None if s["session"].startswith(TOKEN_PREFIX) else anticsrf.shown(
                anticsrf.config(store, run_id, s["session"]))
            if carried:
                s["anti_csrf"] = carried
        return {"run_id": run_id, "sessions": sessions,
                "how_to_use": "pass session=<name> to send_request or validate_finding"}
    finally:
        store.close()


@op(("run_id", "session"), (),
    "Facts about a bearer token AIRT holds (session=token:<name>), never its value: for a JSON Web Token the "
    "algorithm, header member names, claim names and types, the exp, nbf and iat times, whether it has expired and "
    "the signature length; for any other token only its length. Use it to choose the token_variant checks of "
    "send_request.")
def token_facts(run_id, session):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        name = check_name(session)
        if not name.startswith(TOKEN_PREFIX):
            raise OpError("token_facts takes a token jar (session=token:<name>, see session_list)", "bad_input")
        tok = open_token(store, run_id, name)
        if not tok.exists:
            raise OpError(f"no token jar '{tok.name}' in this run (capture one with capture_token)", "not_found")
        return {"run_id": run_id, "session": tok.name, "origin": tok.origin or None,
                **token_variants.facts(tok.data["value"])}
    finally:
        store.close()


@op(("run_id",), ("session",), "Delete one session jar (session=<name>) or all of this run's jars.")
def session_clear(run_id, session=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        folder = store.data_root / "sessions" / run_id
        if session in (None, ""):
            files = sorted(folder.glob("s_*.json")) if folder.is_dir() else []
            tokens = sorted(folder.glob("t_*.json")) if folder.is_dir() else []
        elif check_name(session).startswith(TOKEN_PREFIX):
            f = _token_file(store, run_id, check_name(session))
            files, tokens = [], ([f] if f.is_file() else [])
        else:
            f = _file(store, run_id, check_name(session))
            files, tokens = ([f] if f.is_file() else []), []
        removed = [_name_from_file(f) for f in files] + [TOKEN_PREFIX + f.stem[2:] for f in tokens]
        files = [*files, *tokens]
        for f in files:
            f.unlink()
            f.with_suffix(".csrf").unlink(missing_ok=True)      # the jar's anti-CSRF setting (airt/anticsrf.py)
        store.emit(run_id, "session.cleared", {"sessions": removed})
        return {"run_id": run_id, "cleared": removed}
    finally:
        store.close()


@op(("run_id", "name"), (), "Delete one session jar by its full name (for example captured:<name>, from session_list).")
def session_drop(run_id, name):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        name = check_name(name)
        f = _token_file(store, run_id, name) if name.startswith(TOKEN_PREFIX) else _file(store, run_id, name)
        if not f.is_file():
            raise OpError(f"no session jar named '{name}' in this run (see session_list)", "not_found")
        f.unlink()
        f.with_suffix(".csrf").unlink(missing_ok=True)
        store.emit(run_id, "session.cleared", {"sessions": [str(name).strip()]})
        return {"run_id": run_id, "dropped": str(name).strip()}
    finally:
        store.close()


@op(("run_id", "account"), (),
    "Sign in as a manifest account (alias) with AIRT's own browser journey and keep its in-scope cookies "
    "in the session jar `account:<alias>`, so send_request can test as that user. Credentials are resolved "
    "by AIRT; you never see them or the cookie values.", exposure="active")
def session_from_account(run_id, account):
    from .adapters.burp import chain_active
    from .browser.adapter import BrowserSession
    from .browser.journeys import load_journeys, run_journey
    from .handoff import handoff_hint
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        account = str(account).strip()
        if account not in scope.accounts:
            raise OpError(f"account '{account}' is not in the manifest; accounts: {sorted(scope.accounts)}", "bad_input")
        if run["status"] in ("paused", "stopping", "stopped"):
            raise OpError(f"run {run_id} is {run['status']}; nothing is sent until it is resumed", "run_not_active")
        ok, why = scope.check_window()
        if not ok:
            raise OpError(why, "out_of_window")
        project_dir = projects_dir() / eng["project"]
        secrets = credentials.resolve(credentials.load_profile(run["credential_profile"], project_dir), account)
        journeys = load_journeys(project_dir)
        scope.requests_used = run["requests_used"]
        with BrowserSession(store, scope, run_id, eng["id"], headless=True) as bs:
            mc = bs.context(f"session_{account}")
            mc.reset()
            res = run_journey(mc.new_page(), scope, "sign_in", journeys, secrets)
            cookies = [c for c in mc.cookies() if _in_scope_host(scope, str(c.get("domain", "")))]
        if not res.ok or not cookies:
            reason = res.error or "sign-in finished without any in-scope cookie"
            raise OpError(redact.scrub(f"sign-in for '{account}' did not produce a session: {reason}. "
                                       "If the page asks for MFA or a CAPTCHA, hand it to the analyst. ")
                          + handoff_hint(run_id, "browser",
                                         f"Tell the analyst that sign-in as {account} needs MFA or a CAPTCHA "
                                         "in the visible browser; do not type any code yourself.", "text"),
                          "sign_in_failed")
        name = f"account:{account}"
        jar = open_jar(store, run_id, name)
        for c in list(jar.jar):
            jar.jar.clear(c.domain, c.path, c.name)
        for c in cookies:
            jar.jar.set_cookie(_make_cookie(c))
        jar.save()
        desc = jar.describe()
        store.emit(run_id, "session.created", {"session": name, "cookies": [c["name"] for c in desc["cookies"]]})
        return {"run_id": run_id, **desc, "via_burp": bool(chain_active()),
                "note": f"use session={name} with send_request; cookie values stay inside AIRT"}
    finally:
        store.close()

