"""The anti-CSRF header of a cookie session.

Many applications refuse a write (POST, PUT, PATCH, DELETE) that does not carry a value they handed out before, in
a header such as X-CSRF-Token. `session_csrf` tells a session which header that is and where the value comes from:

- `cookie:<name>`: a cookie of the session (the application compares header and cookie);
- `json:<dotted.path>`, `header:<Name>` or `html:<name>` with a `url`: a field of a JSON answer, a response header,
  or a `<meta name=...>` / `<input name=...>` of a page. AIRT reads that URL in the session before every write.

AIRT then adds the header to every write of the session, in the request path itself (airt/probe.py), so
`send_request`, the sweeps, `validate_finding` and every other replay carry it. The value is never part of the
stored request: a replay reads a fresh one, and a value that has run out cannot fail it. Only the configuration
is kept beside the jar, never a value.

A read (GET, HEAD, OPTIONS, TRACE) gets no header. A request that sets the header itself is left alone, and a
request that gives the header the JSON value null goes out without it: that is how the application's own check is
tested. The value is not a credential and is not masked.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import sessions
from .common import OpError, data_root
from .ops import op
from .scope import origin_of
from .store import Store

SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
KINDS = ("cookie", "json", "header", "html")
PURPOSE = "AIRT anti-CSRF value (read before a write in this session)"
LOOKS_LIKE = re.compile(r"csrf|xsrf|forgery|authenticity", re.I)
REFUSED = (400, 403, 419)


def _file(store: Store, run_id: str, name: str) -> Path:
    return sessions._file(store, run_id, name).with_suffix(".csrf")


def config(store: Store, run_id: str, name: str) -> dict | None:
    try:
        cfg = json.loads(_file(store, run_id, name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return cfg if isinstance(cfg, dict) and cfg.get("header") and cfg.get("kind") in KINDS else None


def shown(cfg: dict | None) -> dict | None:
    if not cfg:
        return None
    return {"header": cfg["header"], "source": f"{cfg['kind']}:{cfg['where']}",
            **({"url": cfg["url"]} if cfg.get("url") else {})}


def _usable(value) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or any(c in value for c in "\r\n\0"):
        return None
    return value.strip()


def _attr(tag: str, name: str) -> str | None:
    m = re.search(rf"""\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", tag, re.I)
    return next((g for g in m.groups() if g is not None), None) if m else None


def _from_html(text: str, name: str) -> str | None:
    for tag in re.findall(r"<(?:meta|input)\b[^>]*>", text or "", re.I):
        if (_attr(tag, "name") or "").lower() == name.lower():
            value = _attr(tag, "content") if tag.lower().startswith("<meta") else _attr(tag, "value")
            if value:
                return value
    return None


def _dig(obj, path: str):
    for part in path.split("."):
        if isinstance(obj, dict) and part in obj:
            obj = obj[part]
        elif isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        else:
            return None
    return obj


def _from_answer(cfg: dict, detail: dict) -> str | None:
    kind, where = cfg["kind"], cfg["where"]
    if kind == "header":
        return _usable(next((v for k, v in detail.get("headers") or [] if str(k).lower() == where.lower()), None))
    if kind == "html":
        return _usable(_from_html(detail.get("text") or "", where))
    try:
        return _usable(_dig(json.loads(detail.get("text") or ""), where))
    except ValueError:
        return None


def _from_cookie(store: Store, run_id: str, name: str, where: str, url: str) -> str | None:
    import urllib.parse
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    for c in sessions.open_jar(store, run_id, name).jar:
        domain = c.domain.removesuffix(".local").lstrip(".").lower()
        if c.name == where and (host == domain or host.endswith("." + domain)):
            return _usable(c.value)
    return None


def value(store: Store, run_id: str, name: str, cfg: dict, url: str) -> tuple[str | None, str | None]:
    """(a fresh value, None) or (None, why there is none). A source with a URL costs one GET in the session."""
    if cfg["kind"] == "cookie":
        got = _from_cookie(store, run_id, name, cfg["where"], url)
        return (got, None) if got else (None, f"no value: the session has no cookie {cfg['where']} for this host")
    if origin_of(url) != origin_of(cfg["url"]):
        return None, "the value belongs to another origin and is not sent to this one"
    from . import probe
    detail = probe.perform(store, run_id, "GET", cfg["url"], None, None, None, PURPOSE, session=name,
                           prime_url=False)[1]
    got = _from_answer(cfg, detail)
    return (got, None) if got else (None, f"no value at {cfg['kind']}:{cfg['where']} in the answer of {cfg['url']} "
                                           f"(status {detail.get('status')})")


def named(headers) -> dict:
    """The request's own headers as given, before any check: {lower-case name: value}. A null value is kept."""
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except ValueError:
            return {}
    return {str(k).strip().lower(): v for k, v in headers.items()} if isinstance(headers, dict) else {}


def for_request(store: Store, run_id: str, session, method: str, url: str, headers) -> dict | None:
    """What to do about the header for one request: None when the session has none to carry or the request is a
    read; else {header, sent, value?, reason?}."""
    if session in (None, "") or str(session).strip().startswith(sessions.TOKEN_PREFIX):
        return None
    if str(method).upper().strip() in SAFE_METHODS:
        return None
    name = sessions.check_name(session)
    cfg = config(store, run_id, name)
    if not cfg:
        return None
    own = named(headers)
    key = cfg["header"].lower()
    if key in own:
        return {"header": cfg["header"], "sent": False,
                "reason": "left out by the request" if own[key] is None else "the request sent its own"}
    got, why = value(store, run_id, name, cfg, url)
    return {"header": cfg["header"], "sent": bool(got), **({"value": got} if got else {"reason": why})}


def control_gap(proof: dict, control: dict, control_method, control_session) -> str | None:
    """validate_finding: the proof went out with the anti-CSRF header, and the control was a write in a session
    that sent none. Its refusal may then be the application's CSRF check, which shows nothing about the weakness."""
    if not (proof.get("anti_csrf") or {}).get("sent") or (control.get("anti_csrf") or {}).get("sent"):
        return None
    name = str(control_session or "").strip()
    if not name or name.startswith(sessions.TOKEN_PREFIX) or str(control_method or "GET").upper() in SAFE_METHODS:
        return None
    return (f"the control went out in session '{name}' without the anti-CSRF header the proof carried, so the "
            "application's CSRF check may be what refused it. Set session_csrf for that session, or use "
            "control_session anonymous, and validate again")


def hint(method: str, status: int, text: str, session, plan: dict | None) -> str | None:
    """A refused write in a session that carries no anti-CSRF header, when the answer names the reason."""
    if plan is not None or session in (None, "") or str(method).upper() in SAFE_METHODS or status not in REFUSED:
        return None
    if not LOOKS_LIKE.search(text or ""):
        return None
    return ("the application refused this write and its answer speaks of an anti-CSRF value. session_csrf tells "
            "this session which header to send and where the value comes from (a cookie, a JSON field, a response "
            "header or a page); AIRT then adds a fresh value to every write, also when a finding is replayed")


@op(("run_id", "session", "source"), ("header", "url"),
    "Tell a cookie session which anti-CSRF header the application wants on a write and where its value comes "
    "from. source is cookie:<name> (a cookie of the session), json:<dotted.path>, header:<Name> or html:<name> "
    "(a field of a JSON answer, a response header, or a meta or input tag of a page; these need url, an in-scope "
    "page AIRT reads in that session), or off. header defaults to X-CSRF-Token. From then on AIRT reads a fresh "
    "value before every POST, PUT, PATCH and DELETE of that session and adds the header as it sends, also when "
    "validate_finding, a sweep or a retest replays the request; one GET per write for a source with a url, "
    "counted in the request budget. The stored request holds the header's name, never the value. To test the "
    "application's own check, send a write with that header set to null (left out) or to your own value: the "
    "result's anti_csrf says what went out. Needs the run approval, like send_request.",
    exposure="active")
def session_csrf(run_id, session, source, header=None, url=None):
    return set_for(run_id, session, header, source, url)


def set_for(run_id: str, session, header=None, source=None, url=None) -> dict:
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        text = str(session or "").strip()
        if text.startswith(sessions.TOKEN_PREFIX):
            raise OpError("a token session carries one header already; the anti-CSRF header belongs to a cookie "
                          "session", "bad_input")
        name = sessions.check_name(text)
        if not sessions._file(store, run_id, name).is_file():
            raise OpError(f"no session '{name}' in this run (session_list shows them)", "not_found")
        path = _file(store, run_id, name)
        src = str(source or "").strip()
        if src.lower() == "off":
            path.unlink(missing_ok=True)
            store.emit(run_id, "session.anti_csrf", {"session": name, "anti_csrf": None})
            return {"run_id": run_id, "session": name, "anti_csrf": None}
        kind, _, where = src.partition(":")
        if kind not in KINDS or not where.strip():
            raise OpError('source is "cookie:<name>", "json:<dotted.path>", "header:<Name>", "html:<name>" or "off"',
                          "bad_input")
        try:
            head = sessions.check_token_header(header or "X-CSRF-Token")
        except OpError:
            raise OpError("header must be a plain header name (not Cookie, Host or a framing header)",
                          "bad_input") from None
        if head.lower() == "authorization":
            raise OpError("Authorization is a token session's header (capture_token), not an anti-CSRF header",
                          "bad_input")
        cfg: dict = {"header": head, "kind": kind, "where": where.strip()}
        if kind != "cookie":
            if url in (None, ""):
                raise OpError(f"source {kind}: needs url, the page or endpoint AIRT reads the value from", "bad_input")
            from .scope import load_manifest
            scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"],
                                  run_started_at=run["created_at"])
            in_scope, reason = scope.check_url(str(url).strip())
            if not in_scope:
                raise OpError(f"out of scope: {reason}", "out_of_scope")
            cfg["url"] = str(url).strip()
        got, why = value(store, run_id, name, cfg, cfg.get("url") or scope_origin(store, run))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cfg), encoding="utf-8")
        store.emit(run_id, "session.anti_csrf", {"session": name, "anti_csrf": shown(cfg), "value_found": bool(got)})
        out = {"run_id": run_id, "session": name, "anti_csrf": shown(cfg), "value_found": bool(got),
               "note": ("every write of this session now carries the header with a fresh value. To test the "
                        "application's own check, send a write with this header set to null (left out) or to a "
                        "value of your own")}
        if not got:
            out["note"] = (f"{why}. The setting is kept, but a write goes out without the header until a value "
                           "is found: check the source, or sign the session in first")
        return out
    finally:
        store.close()


def scope_origin(store: Store, run) -> str:
    return str(store.get_engagement(run["engagement_id"])["target_url"] or "")
