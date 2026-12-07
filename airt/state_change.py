"""State-changing proof requests (P12d G9).

A model-written request that changes state on the target (a transfer, an account or user change) needs the analyst
first. `request_state_change` records the exact request and the undo request as a pending decision (kind
`state_change`, bound to the finding) and returns the `decide` command. The analyst approves in the popup. After that
`send_request` with state_changing true and the finding_id sends that one request, exactly once: the approval is
single use and is matched on method, URL, headers, body and session. The result and the `state_change.sent` event
carry the request's evidence (the "after" evidence), the "before" evidence the model cites and the recorded undo.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone

from . import decisions, redact
from .common import OpError, data_root, data_root_flag, launcher
from .ops import op
from .probe import MAX_BODY, _headers
from .scope import load_manifest
from .store import Store

KIND = "state_change"
CHECK_ID = "state_change"
STATE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
TTL_MINUTES = 60


def request_hash(method, url, headers, body, session) -> str:
    canon = {"method": str(method).upper().strip(), "url": str(url).strip(),
             "headers": {str(k).lower(): str(v) for k, v in sorted((headers or {}).items())},
             "body": "" if body in (None, "") else str(body), "session": str(session or "").strip()}
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


NO_UNDO = "none"                                # undo: {"none": "<why nothing reverses it>"}, master approval only


def _no_undo(value) -> str | None:
    """The reason of an undo given as {"none": "<why>"}, or None when it is a request."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if isinstance(value, dict) and set(value) == {NO_UNDO}:
        why = " ".join(str(value[NO_UNDO] or "").split())
        if len(why) < 12:
            raise OpError('undo {"none": "..."} needs the reason nothing reverses this step, in a sentence', "bad_input")
        return redact.scrub(why)[:300]
    return None


def _shape(value, name: str, scope, run_id: str, any_method: bool = False) -> dict:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise OpError(f"{name} must be an object with method and url", "bad_input")
    if not isinstance(value, dict):
        raise OpError(f"{name} must be an object with method and url", "bad_input")
    method, url = str(value.get("method") or "").upper().strip(), str(value.get("url") or "").strip()
    if method not in STATE_METHODS:
        raise OpError(f"{name}.method must be one of {list(STATE_METHODS)}; use send_request for anything else",
                      "bad_input")
    if method not in scope.model_requests["methods"] and not any_method:
        raise OpError(f"{name}.method {method} is not allowed by the manifest ({scope.model_requests['methods']})",
                      "method_blocked")
    ok, why = scope.check_url(url)
    if not ok:
        raise OpError(f"{name}.url is out of scope: {why}", "out_of_scope")
    headers = _headers(value.get("headers"))
    body = "" if value.get("body") in (None, "") else str(value["body"])
    if len(body.encode("utf-8")) > MAX_BODY:
        raise OpError(f"{name}.body is larger than {MAX_BODY} bytes", "bad_input")
    if redact.contains(url) or redact.contains(body) or any(redact.contains(v) for v in headers.values()):
        raise OpError(f"{name} contains a registered secret; AIRT will not send it", "secret_in_request")
    return {"method": method, "url": url, "headers": headers, "body": body,
            "session": str(value.get("session") or "").strip()}


def _public(req: dict) -> dict:
    return {"method": req["method"], "url": redact.scrub(req["url"]), "header_names": sorted(req["headers"]),
            "body": redact.scrub(req["body"])[:2000], "body_bytes": len(req["body"].encode("utf-8")),
            "session": req["session"] or None}


@op(("run_id", "finding_id", "request", "undo"), (),
    "Ask the analyst to approve ONE state-changing request (transfer, account or user change) as proof for a finding. "
    "request and undo are objects {method (POST|PUT|PATCH|DELETE), url, headers, body, session}; undo is the request "
    "that reverses the change. This records a pending decision and returns the exact `decide` command for the "
    "analyst; nothing is sent. After they approve, call send_request with the same method, url, headers, body and "
    "session plus state_changing true and finding_id: it is allowed exactly once. Cite a read you made before it as "
    "before_evidence_id. Send the undo afterwards with send_request and undo_of set to the decision_id. Under the "
    "analyst's master approval (authz_status says approval: master) the answer is approved at once: send, and go "
    "on; the undo may then use a method the manifest's list leaves out, and a step nothing reverses takes "
    'undo {"none": "<why nothing reverses it>"}.')
def request_state_change(run_id, finding_id, request, undo):
    return propose(run_id, finding_id, request, undo, "state_changes")


def propose(run_id, finding_id, request, undo, category):
    """request_state_change for a caller inside AIRT. category names the standing approval (airt/standing.py)
    that may cover the request; without one the decision waits for the analyst's popup."""
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        if not scope.model_requests["enabled"]:
            raise OpError("model-written requests are off for this engagement", "model_requests_disabled")
        f = store.conn.execute("SELECT run_id, review_status FROM findings WHERE id=?", (str(finding_id),)).fetchone()
        if not f or f["run_id"] != run_id:
            raise OpError(f"finding {finding_id} is not in this run", "finding_wrong_run")
        if f["review_status"] in ("duplicate", "false_positive", "model_false_positive"):
            raise OpError(f"finding {finding_id} is {f['review_status']}", "bad_input")
        from . import standing
        whole_run = bool(standing.master(store, run))   # master approval: the undo rules below are wider
        req = _shape(request, "request", scope, run_id)
        nothing = _no_undo(undo)
        if nothing and not whole_run:
            raise OpError("a step with no undo needs the analyst's master approval for this run; without it, name "
                          "the request that reverses the change", "undo_required")
        # under master approval the undo may use a method the manifest left out: it only takes back AIRT's own step
        back = None if nothing else _shape(undo, "undo", scope, run_id, any_method=whole_run)
        digest = request_hash(req["method"], req["url"], req["headers"], req["body"], req["session"])
        undo_digest = (request_hash(back["method"], back["url"], back["headers"], back["body"], back["session"])
                       if back else None)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(minutes=TTL_MINUTES)
        if scope.window:
            expires = min(expires, scope.window[1])
        pub = _public(req)
        pub_undo = {**_public(back), "sha256": undo_digest} if back else {NO_UNDO: nothing}
        def shown(p):                                   # the analyst approves what they can read
            text = " ".join(p["body"].split())
            return f"body {p['body_bytes']} bytes" + ((": " + text[:240] + ("..." if len(text) > 240 else ""))
                                                      if text else "")
        undo_text = (f"Recorded undo: {back['method']} {pub_undo['url']} ({shown(pub_undo)})" if back
                     else f"No undo: {nothing}")
        action = (f"Send ONE state-changing request as proof for finding {finding_id}: {req['method']} {pub['url']} "
                  f"({shown(pub)}; session {pub['session'] or 'none'}; request sha256 {digest}). {undo_text}. "
                  "The approval covers this exact request and is used up by one send.")
        prior = standing.reuse(store, run, scope, KIND, str(finding_id), action, category) if category else None
        if prior:                                       # the same request, approved already and not sent yet
            return {"run_id": run_id, "decision_id": prior[0]["id"], "finding_id": str(finding_id),
                    "status": "approved", "request_sha256": digest, "standing": prior[1],
                    "note": "This exact request is already approved and not sent yet. One send_request with "
                            "state_changing true and this finding_id is allowed."}
        d = {"id": "D-" + secrets.token_hex(5), "run_id": run_id, "row_id": str(finding_id), "kind": KIND,
             "status": "pending", "created_at": decisions.iso(now), "check_id": CHECK_ID, "action": action,
             "account_alias": run["account_alias"], "environment": scope.environment,
             "manifest_digest": run["manifest_digest"],
             "reason": "A model-written request would change data on the target; it proves the finding.",
             "effect_if_declined": "The request is not sent; the finding stays unproven by a state change.",
             "expires_at": decisions.iso(expires), "nonce": secrets.token_hex(16)}
        proposal = decisions.proposal_digest(d)
        with store.tx():
            store.insert("decisions", d)
            store.emit(run_id, "decision.proposed", {"decision_id": d["id"], "row_id": d["row_id"],
                                                     "check_id": CHECK_ID, "proposal_digest": proposal,
                                                     "expires_at": d["expires_at"]})
            store.emit(run_id, "state_change.requested", {"decision_id": d["id"], "finding_id": str(finding_id),
                                                          "request_sha256": digest, "request": pub, "undo": pub_undo})
        grant = standing.cover(store, run, scope, d["id"], category)
        if grant:
            return {"run_id": run_id, "decision_id": d["id"], "finding_id": str(finding_id), "status": "approved",
                    "request_sha256": digest, "standing": grant,
                    "note": standing.note(grant) + " One send_request with state_changing true and this "
                            "finding_id is allowed."}
        command = f"{launcher()} decide --decision-id {d['id']}{data_root_flag()}"
        return {"run_id": run_id, "decision_id": d["id"], "finding_id": str(finding_id), "status": "pending",
                "request_sha256": digest, "waiting_for": "the analyst", "command": command,
                "note": "Ask the analyst to run this command in their own terminal and approve the popup. After that "
                        "one send_request with state_changing true and this finding_id is allowed."}
    finally:
        store.close()


def consume_undo(store: Store, run_id: str, decision_id: str, digest: str) -> dict:
    """The recorded undo of a state change that was sent, matched to this exact request and marked sent. One send.
    Returns {decision_id, method}: the caller may send that method even where the manifest's list leaves it out."""
    req = _requested(store, str(decision_id))
    sent = store.conn.execute("SELECT 1 FROM events WHERE run_id=? AND type='state_change.sent' AND "
                              "json_extract(payload_json,'$.decision_id')=?", (run_id, str(decision_id))).fetchone()
    if not req or not sent:
        raise OpError(f"{decision_id} is not a state change this run sent; undo_of names the decision_id of one",
                      "undo_not_recorded")
    undo = req.get("undo") or {}
    if not undo.get("sha256") or undo["sha256"] != digest:
        raise OpError("this is not the undo recorded with that state change (method, url, headers, body and session "
                      "must be the same)", "undo_mismatch")
    if store.conn.execute("SELECT 1 FROM events WHERE run_id=? AND type='state_change.undo_sent' AND "
                          "json_extract(payload_json,'$.decision_id')=?", (run_id, str(decision_id))).fetchone():
        raise OpError("the undo of that state change was already sent", "already_used")
    return {"decision_id": str(decision_id), "method": undo["method"]}


def _requested(store: Store, decision_id: str) -> dict | None:
    r = store.conn.execute("SELECT payload_json FROM events WHERE type='state_change.requested' AND "
                           "json_extract(payload_json,'$.decision_id')=? ORDER BY id LIMIT 1", (decision_id,)).fetchone()
    return json.loads(r[0]) if r else None


def consume(store: Store, run_id: str, finding_id: str, digest: str) -> dict:
    """The approved, unused state_change decision for this finding and exact request, marked used. Fail closed."""
    run = store.get_run(run_id)
    now = datetime.now(timezone.utc)
    seen = []
    for row in store.conn.execute("SELECT * FROM decisions WHERE run_id=? AND row_id=? AND kind=? ORDER BY rowid DESC",
                                  (run_id, finding_id, KIND)):
        d = dict(row)
        req = _requested(store, d["id"])
        if not req or req["request_sha256"] != digest:
            continue
        ok, reason = _verify(store, d, run, now)
        seen.append(reason)
        if ok:
            decisions.mark_used(store, d["id"])               # single use: raises already_used on a second try
            return {"decision": d, "requested": req}
    hint = f" (latest answer: {seen[0]})" if seen else ""
    raise OpError("no approved state-change decision for this finding and this exact request" + hint +
                  "; call request_state_change and ask the analyst to run the decide command", "state_change_not_approved")


def _verify(store: Store, d: dict, run, now: datetime) -> tuple[bool, str]:
    if d["status"] == "declined":
        return False, "declined"
    if d["status"] != "approved" or not d.get("approved_digest"):
        return False, "not_approved" if d["status"] != "used" else "already_used"
    proposed = decisions._event_payload(store, "decision.proposed", d["id"])
    current = decisions.proposal_digest(d)
    if not proposed or d["approved_digest"] != current or proposed.get("proposal_digest") != current:
        return False, "digest_mismatch"
    try:
        if now >= decisions.parse_ts(d["expires_at"]):
            return False, "expired"
    except (ValueError, TypeError):
        return False, "expired"
    if d["manifest_digest"] != run["manifest_digest"]:
        return False, "stale_manifest"
    if decisions._event_payload(store, "decision.used", d["id"]):
        return False, "already_used"
    return True, "ok"
