"""Getting a session back. A run that got behind a sign-in loses that session when a test ends it (sign-out,
rotation, an expiry) or the jar is cleared. `session_reopen` opens it again the way it was opened the first time:
it replays the request that gave the session, from that request's own evidence, through the same door as every
other request. A manifest account is signed in again by AIRT's browser journey. Nothing here guesses a credential
or changes a request: a replay that no longer gives a session is reported as that, and left.

The second half is for the API behind a sign-in flaw. When one sign-in request gives a session, the same weakness
often sits in the application's other sign-in endpoints (the API's login next to the form's). `other_sign_ins`
lists them from the run's own surface map, so the model tries the proven request shape there and keeps the token
with `capture_token`."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from . import probe, sessions
from .common import OpError, data_root
from .ops import op
from .store import Store

ACCOUNT_PREFIX = "account:"
EVENT_TOKEN = "session.token_captured"  # noqa: S105  (an event name)
EVENT_REOPENED = "session.reopened"
SIGN_IN_PATH = re.compile(r"(?i)(log[-_]?in|sign[-_]?in|signon|auth|token|session|sso|oauth)")
SECRET_PARAM = re.compile(r"(?i)(pass(word|wd)?|pwd|passcode|secret)")
MAX_OTHERS = 8


def token_source(store: Store, run_id: str, name: str) -> dict | None:
    """The request that last put a token in this jar, and where in its answer the token was."""
    found = None
    for _, payload in store.events(run_id, EVENT_TOKEN):
        if payload.get("session") == name:
            found = payload
    return found


def _stored_request(store: Store, run_id: str, evidence_id: str) -> dict:
    from . import review
    return review._stored_request(store, run_id, evidence_id, "the request that opened the session")[0]


def other_sign_ins(store: Store, run_id: str, url: str) -> list[dict]:
    """The run's other sign-in endpoints: surfaces that take a password-like parameter or are named like a sign-in,
    leaving out the one that was just used."""
    used = urlsplit(str(url)).path or "/"
    out = []
    for r in store.conn.execute("SELECT id, method, path_template, params, example_url FROM surface WHERE run_id=? "
                                "AND method NOT IN ('GET','HEAD','OPTIONS') ORDER BY first_seen", (run_id,)):
        template = str(r["path_template"])
        if template.startswith(("host:", "svc:")) or template == used:
            continue
        try:
            params = json.loads(r["params"] or "[]")
        except ValueError:
            params = []
        names = [str(p.get("name") if isinstance(p, dict) else p) for p in params]
        if any(SECRET_PARAM.search(n) for n in names) or SIGN_IN_PATH.search(template.rsplit("/", 1)[-1]):
            out.append({"surface_id": r["id"], "method": r["method"], "path_template": template,
                        "example_url": r["example_url"]})
    return out[:MAX_OTHERS]


def lost(store: Store, run_id: str) -> list[str]:
    """Sessions this run had and no longer holds."""
    held = set(sessions.names(store, run_id))
    return [n for n in sessions.ever(store, run_id) if n not in held]


@op(("run_id", "session"), (),
    "Open again a session this run had and lost (a test ended it, it expired, or the jar was cleared). "
    "gained:<name>: AIRT replays the request that first gave the session, from its own evidence, into an empty jar "
    "of that name. token:<name>: AIRT replays the request the token was captured from and captures it again. "
    "account:<alias>: AIRT signs the manifest account in again (the same as session_from_account). The result "
    "says `reopened` true or false; false means the replay was answered and gave no session, which is a result "
    "to report (the weakness may be fixed: recheck_findings), never something to work around. A manual: or "
    "captured: session is the analyst's to renew. Counts against the request budget like any request.",
    exposure="active")
def session_reopen(run_id, session):
    name = sessions.check_name(session)
    if name.startswith(ACCOUNT_PREFIX):
        return {**sessions.session_from_account(run_id, name[len(ACCOUNT_PREFIX):]), "reopened": True}
    store = Store(data_root())
    try:
        store.get_run(run_id)
        if name.startswith(sessions.TOKEN_PREFIX):
            src = token_source(store, run_id, name)
            if not src:
                raise OpError(f"this run has no record of the request that gave '{name}'; send the sign-in request "
                              "again with capture_token", "not_found")
            req = _stored_request(store, run_id, src["evidence_id"])
            within = req.get("session") if req.get("session") in sessions.names(store, run_id) else None
            capture = {"session": name, "from": src["from"], "inject_header": src["inject_header"],
                       "scheme": src["scheme"]}
            out, _ = probe.perform(store, run_id, req.get("method") or "GET", req["url"], req.get("headers") or None,
                                   req.get("body") or None, None, f"session_reopen {name}", session=within,
                                   capture_token=capture)
            ok = bool((out.get("token_capture") or {}).get("captured"))
        elif name.startswith(sessions.GAINED_PREFIX):
            first = sessions.gained_by(store, run_id).get(name)
            if not first:
                raise OpError(f"this run has no record of a request that gave '{name}' (session_list shows "
                              "gained_by for the ones it has)", "not_found")
            req = _stored_request(store, run_id, first)
            jar = sessions.open_jar(store, run_id, name)
            jar.jar.clear()                              # the old cookies are not sent with the sign-in again
            jar.save()
            out, _ = probe.perform(store, run_id, req.get("method") or "GET", req["url"], req.get("headers") or None,
                                   req.get("body") or None, None, f"session_reopen {name}", session=name)
            ok = bool(out.get("session_cookies"))
        else:
            raise OpError(f"'{name}' was not opened by a request AIRT can send again. A manual: session is renewed "
                          "by the analyst (request_browser_login); a captured: session by importing a new capture",
                          "not_reopenable")
        store.emit(run_id, EVENT_REOPENED, {"session": name, "reopened": ok, "evidence_id": out["evidence_id"],
                                            "status": out.get("status")})
        return {"run_id": run_id, "session": name, "reopened": ok, "status": out.get("status"),
                "evidence_id": out["evidence_id"],
                **({"session_cookies": out["session_cookies"]} if out.get("session_cookies") else {}),
                "next": (f"check one page that needs sign-in with session={name}, then go on with the cells that "
                         "need it") if ok else
                        ("the request was answered and gave no session. Call recheck_findings for the finding that "
                         "gave it once and report the answer; do not change the request to get in again")}
    finally:
        store.close()
