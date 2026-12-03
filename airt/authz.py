"""Run-level active-testing authorization.

One approval authorizes a whole class of active operations (ZAP/Burp active scan, API
collection runs, payload checks) for one run against the current scope, until it expires or
is revoked. It mirrors airt/decisions.py but is reusable within the run (not single use):
the gate for routine active work, so the analyst approves once instead of per request.

Like decisions, `status` is informational; an approval counts only if `approved_digest`
equals the digest of the proposal as it stands now and as recorded in the hash-chained
`authorization.proposed` event. Fail closed.
"""
from __future__ import annotations

import getpass
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from .common import OpError, sha256_bytes
from .decisions import iso, parse_ts
from .store import Store

DEFAULT_TTL_MINUTES = 480
PAYLOAD_KEYS = ("auth_id", "run_id", "exposure_class", "scope_digest", "origins", "account",
                "expires_at", "nonce")


def canonical_payload(auth) -> bytes:
    d = dict(auth)
    aid = d.get("auth_id") or d["id"]
    body = {"v": 1}
    for k in PAYLOAD_KEYS:
        body[k] = aid if k == "auth_id" else d.get(k)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def auth_digest(auth) -> str:
    return sha256_bytes(canonical_payload(auth))


# ------------------------------------------------------------------ reads
def get_authorization(store: Store, auth_id: str) -> dict:
    r = store.conn.execute("SELECT * FROM authorizations WHERE id=?", ((auth_id or "").strip(),)).fetchone()
    if not r:
        raise OpError(f"unknown authorization '{auth_id}'", "authorization_not_found")
    return dict(r)


def latest_for_class(store: Store, run_id: str, exposure_class: str, active_only: bool = False) -> dict | None:
    q = "SELECT * FROM authorizations WHERE run_id=? AND exposure_class=?"
    if active_only:
        q += " AND status IN ('pending','approved','declined')"
    r = store.conn.execute(q + " ORDER BY rowid DESC LIMIT 1", (run_id, exposure_class)).fetchone()
    return dict(r) if r else None


def _event_payload(store: Store, type_: str, auth_id: str) -> dict | None:
    r = store.conn.execute(
        "SELECT payload_json FROM events WHERE type=? AND json_extract(payload_json,'$.auth_id')=? "
        "ORDER BY id LIMIT 1", (type_, auth_id)).fetchone()
    return json.loads(r[0]) if r else None


def public_view(a: dict) -> dict:
    """Authorization fields safe to show a model: never approval internals."""
    keys = ("id", "run_id", "exposure_class", "scope_digest", "origins", "account", "reason",
            "effect_if_declined", "created_at", "decided_at", "expires_at", "nonce", "status")
    out = {k: a.get(k) for k in keys}
    out["auth_id"] = out.pop("id")
    return out


def popup_proposal(a: dict) -> dict:
    """Shape the authorization for the approval popup (same keys the provider renders)."""
    return {"id": a["id"], "action": a["action_text"], "account_alias": a["account"],
            "environment": a["environment"], "row_id": "(run-level)", "check_id": a["exposure_class"] + "-testing",
            "reason": a["reason"], "expires_at": a["expires_at"], "effect_if_declined": a["effect_if_declined"]}


def _model_requests_text(scope) -> str:
    mr = getattr(scope, "model_requests", None) or {}
    if not mr.get("enabled"):
        return ""
    text = (f". ALSO lets the AI model write and send its own requests and payloads (up to "
            f"{mr['max_requests']}, methods {', '.join(mr['methods'])}) to in-scope URLs")
    au = getattr(scope, "autonomy", None) or {}
    if au.get("mode") == "full":
        text += (f", and run shell commands and pentest tools on this computer (up to "
                 f"{au['max_shell_commands']}) with their web traffic forced through AIRT's scope proxy. "
                 f"AUTONOMOUS MODE: it will not ask again this run")
    else:
        text += " without asking again"
    return text


def _optin_text(scope) -> str:
    """Opt-in capabilities of autonomous mode, each named in the popup (and so part of what is approved)."""
    au = getattr(scope, "autonomy", None) or {}
    if au.get("mode") != "full":
        return ""
    text = ""
    if au.get("import_sessions"):
        text += (". ALSO lets the AI model import cookies from HAR or Burp captures into session jars kept on this "
                 "computer (it never sees the values) and then send requests as that session")
    if au.get("share_traces"):
        text += (". ALSO lets the AI model's parallel chat workers read each other's tool calls and results "
                 "(secrets removed) and post notes to one another")
    return text


def needs_popup(scope) -> bool:
    """`auto` pre-authorizes vetted scanners only. Model-written requests and autonomous mode
    always need the popup."""
    return (scope.active_testing != "auto" or bool((getattr(scope, "model_requests", None) or {}).get("enabled"))
            or getattr(scope, "autonomous", False))


def approval_command(run_id: str) -> str:
    launcher = ".\\airt.cmd" if os.name == "nt" else "./airt.sh"
    return f"{launcher} authorize_active --run-id {run_id}"


def _budget_text(scope) -> str:
    limits = [f"{label}: {scope.budgets[key]}" for key, label in
              (("max_requests", "requests"), ("max_minutes", "minutes"), ("max_concurrency", "concurrency"))
              if key in scope.budgets]
    return ". Run budgets: " + ", ".join(limits) if limits else ""


# ------------------------------------------------------------------ state changes (each with its event)
def create_authorization(store: Store, run, scope, exposure_class: str = "active",
                         now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    account = run["account_alias"] or "anonymous"
    origins = ", ".join(scope.origins)
    ttl = float(((scope.data.get("decisions") or {}).get("ttl_minutes")) or DEFAULT_TTL_MINUTES)
    expires = now + timedelta(minutes=ttl)
    if scope.window:
        expires = min(expires, scope.window[1])
    a = {
        "id": "AUTH-" + secrets.token_hex(5), "run_id": run["run_id"], "exposure_class": exposure_class,
        "status": "pending", "created_at": iso(now), "scope_digest": run["manifest_digest"],
        "origins": origins, "account": account, "environment": scope.environment,
        "action_text": (f"Run active security tests ({exposure_class} scans, API collection runs, "
                        f"payload checks) against {origins} as {account}" + _model_requests_text(scope)
                        + _optin_text(scope) + _budget_text(scope)),
        "reason": "Active testing sends crafted traffic to the target; it needs the analyst's go-ahead once per run.",
        "effect_if_declined": "All active rows become not assessed ('active testing declined'); passive results still delivered.",
        "expires_at": iso(expires), "nonce": secrets.token_hex(16),
    }
    digest = auth_digest(a)
    cols = {k: a[k] for k in ("id", "run_id", "exposure_class", "status", "created_at", "scope_digest",
                              "origins", "account", "environment", "action_text", "reason",
                              "effect_if_declined", "expires_at", "nonce")}
    with store.tx():
        store.insert("authorizations", cols)
        store.emit(run["run_id"], "authorization.proposed",
                   {"auth_id": a["id"], "exposure_class": exposure_class, "auth_digest": digest,
                    "origins": origins, "expires_at": a["expires_at"]})
    return get_authorization(store, a["id"])


def approve(store: Store, auth_id: str, approved_digest: str, via: str = "popup",
            now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    with store.tx():
        a = get_authorization(store, auth_id)
        if a["status"] != "pending":
            raise OpError(f"authorization {auth_id} is {a['status']}, not pending", "bad_state")
        user = getpass.getuser()
        store.conn.execute(
            "UPDATE authorizations SET status='approved', approved_digest=?, approved_via=?, "
            "approver_os_user=?, decided_at=? WHERE id=?", (approved_digest, via, user, iso(now), auth_id))
        store.emit(a["run_id"], "authorization.approved",
                   {"auth_id": auth_id, "exposure_class": a["exposure_class"], "approved_digest": approved_digest,
                    "approved_via": via, "approver_os_user": user})
    return get_authorization(store, auth_id)


def decline(store: Store, auth_id: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    with store.tx():
        a = get_authorization(store, auth_id)
        if a["status"] != "pending":
            raise OpError(f"authorization {auth_id} is {a['status']}, not pending", "bad_state")
        user = getpass.getuser()
        store.conn.execute("UPDATE authorizations SET status='declined', approver_os_user=?, decided_at=? WHERE id=?",
                           (user, iso(now), auth_id))
        store.emit(a["run_id"], "authorization.declined", {"auth_id": auth_id, "approver_os_user": user})
    return get_authorization(store, auth_id)


def revoke(store: Store, auth_id: str, reason: str = "revoked") -> None:
    with store.tx():
        a = get_authorization(store, auth_id)
        if a["status"] in ("approved", "pending"):
            store.conn.execute("UPDATE authorizations SET status='revoked' WHERE id=?", (auth_id,))
            store.emit(a["run_id"], "authorization.revoked", {"auth_id": auth_id, "reason": reason})


def revoke_active(store: Store, run_id: str, reason: str) -> None:
    """Revoke every live authorization for a run (used by stop/pause)."""
    rows = store.conn.execute(
        "SELECT id FROM authorizations WHERE run_id=? AND status IN ('approved','pending')", (run_id,)).fetchall()
    for r in rows:
        revoke(store, r["id"], reason)


# ------------------------------------------------------------------ verification
def verify(auth, run, now: datetime, *, store: Store) -> tuple[bool, str]:
    """Fail closed. (True, "ok") only for a live, unrevoked approval of the proposal as it stands."""
    a = dict(auth)
    if a.get("status") == "declined":
        return False, "declined"
    if a.get("status") == "revoked":
        return False, "revoked"
    if a.get("status") != "approved" or not a.get("approved_digest"):
        return False, "not_approved"
    proposed = _event_payload(store, "authorization.proposed", a.get("auth_id") or a["id"])
    current = auth_digest(a)
    if not proposed or a["approved_digest"] != current or proposed.get("auth_digest") != current:
        return False, "digest_mismatch"
    try:
        if now >= parse_ts(a["expires_at"]):
            return False, "expired"
    except (ValueError, TypeError):
        return False, "expired"
    if a["run_id"] != run["run_id"]:
        return False, "stale_run"
    eng = store.get_engagement(run["engagement_id"])
    try:
        on_disk = sha256_bytes(open(eng["manifest_path"], "rb").read())
    except (OSError, TypeError):
        on_disk = None
    if a["scope_digest"] != run["manifest_digest"] or on_disk != a["scope_digest"]:
        return False, "stale_manifest"
    return True, "ok"


def is_authorized(store: Store, run, exposure_class: str = "active",
                  now: datetime | None = None) -> tuple[bool, str, dict | None]:
    """True only if a current approved authorization covers this class for this run. Creates nothing."""
    now = now or datetime.now(timezone.utc)
    a = latest_for_class(store, run["run_id"], exposure_class)
    if a is None:
        return False, "no_authorization", None
    if a["status"] != "approved":
        return False, a["status"], a
    ok, reason = verify(a, run, now, store=store)
    return (ok, reason, a) if ok else (False, reason, a)


def ensure_proposal(store: Store, run, scope, exposure_class: str = "active",
                    now: datetime | None = None) -> dict:
    """Return the live pending/approved authorization for the class, creating a pending one if none."""
    now = now or datetime.now(timezone.utc)
    with store.tx():
        a = latest_for_class(store, run["run_id"], exposure_class)
        if a and a["status"] in ("pending", "approved"):
            if a["status"] == "pending":
                try:
                    if now >= parse_ts(a["expires_at"]):
                        revoke(store, a["id"], "expired")
                        return create_authorization(store, run, scope, exposure_class, now)
                except (ValueError, TypeError):
                    pass
            return a
        return create_authorization(store, run, scope, exposure_class, now)
