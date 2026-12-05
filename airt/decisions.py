"""Decisions: proposals, popup approval, and fail-closed verification.

The `status` column is informational. An approval counts only if `approved_digest` equals the digest
of the proposal as it stands now and as recorded in the hash-chained `decision.proposed` event.
"""
from __future__ import annotations

import getpass
import json
import secrets
from datetime import datetime, timedelta, timezone

from .checklist import mapping
from .common import OpError, sha256_bytes
from .store import Store

DEFAULT_TTL_MINUTES = 480
PAYLOAD_KEYS = ("decision_id", "run_id", "row_id", "check_id", "action", "account_alias", "environment",
                "manifest_digest", "expires_at", "nonce")
# Rejections after which the proposal is dead and a fresh one is made.
REPLACE_REASONS = {"expired", "stale_run", "stale_manifest", "stale_check", "digest_mismatch", "already_used"}
# Rejections that only mean "this approval attempt is void"; the proposal goes back to pending.
RESET_REASONS = {"not_approved"}


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(s: str) -> datetime:
    dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _did(d) -> str:
    return d.get("decision_id") or d["id"]


def canonical_payload(decision) -> bytes:
    d = dict(decision)
    body = {"v": 1}
    for k in PAYLOAD_KEYS:
        body[k] = _did(d) if k == "decision_id" else d.get(k)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def proposal_digest(decision) -> str:
    return sha256_bytes(canonical_payload(decision))


# ------------------------------------------------------------------ reads
def get_decision(store: Store, decision_id: str) -> dict:
    r = store.conn.execute("SELECT * FROM decisions WHERE id=?", ((decision_id or "").strip(),)).fetchone()
    if not r:
        raise OpError(f"unknown decision '{decision_id}'", "decision_not_found")
    return dict(r)


def latest_for_row(store: Store, run_id: str, row_id: str, active_only: bool = False) -> dict | None:
    q = "SELECT * FROM decisions WHERE run_id=? AND row_id=?"
    if active_only:
        q += " AND status IN ('pending','approved','declined')"
    r = store.conn.execute(q + " ORDER BY rowid DESC LIMIT 1", (run_id, row_id)).fetchone()
    return dict(r) if r else None


def _event_payload(store: Store, type_: str, decision_id: str) -> dict | None:
    r = store.conn.execute(
        "SELECT payload_json FROM events WHERE type=? AND json_extract(payload_json,'$.decision_id')=? "
        "ORDER BY id LIMIT 1", (type_, decision_id)).fetchone()
    return json.loads(r[0]) if r else None


def public_view(d: dict) -> dict:
    """Decision fields safe to show a model: never approval internals."""
    keys = ("id", "run_id", "row_id", "check_id", "action", "account_alias", "environment", "manifest_digest",
            "reason", "effect_if_declined", "created_at", "expires_at", "nonce", "status")
    out = {k: d.get(k) for k in keys}
    out["decision_id"] = out.pop("id")
    return out


# ------------------------------------------------------------------ state changes (each with its event)
def create_proposal(store: Store, run, row, scope, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    tpl = (mapping.load_checks().get(row["check_id"]) or {}).get("decision")
    if not tpl:
        raise OpError(f"check '{row['check_id']}' has no decision block", "no_decision_required")
    ttl = float(((scope.data.get("decisions") or {}).get("ttl_minutes")) or DEFAULT_TTL_MINUTES)
    expires = now + timedelta(minutes=ttl)
    if scope.window:
        expires = min(expires, scope.window[1])
    fields = dict(account_alias=run["account_alias"], environment=scope.environment)
    d = {
        "id": "D-" + secrets.token_hex(5), "run_id": run["run_id"], "row_id": row["row_id"], "kind": "action",
        "status": "pending", "created_at": iso(now), "check_id": row["check_id"],
        "action": str(tpl["action"]).format(**fields), "account_alias": fields["account_alias"],
        "environment": fields["environment"], "manifest_digest": run["manifest_digest"],
        "reason": str(tpl["reason"]).format(**fields), "effect_if_declined": str(tpl["effect_if_declined"]).format(**fields),
        "expires_at": iso(expires), "nonce": secrets.token_hex(16),
    }
    digest = proposal_digest(d)
    with store.tx():
        store.insert("decisions", d)
        store.emit(run["run_id"], "decision.proposed",
                   {"decision_id": d["id"], "row_id": d["row_id"], "check_id": d["check_id"],
                    "proposal_digest": digest, "expires_at": d["expires_at"]})
    return get_decision(store, d["id"])


def approve(store: Store, decision_id: str, approved_digest: str, via: str = "popup",
            now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    with store.tx():
        d = get_decision(store, decision_id)
        if d["status"] != "pending":
            raise OpError(f"decision {decision_id} is {d['status']}, not pending", "bad_state")
        user = getpass.getuser()
        store.conn.execute(
            "UPDATE decisions SET status='approved', approved_digest=?, approved_via=?, approver_os_user=?, "
            "decided_at=? WHERE id=?", (approved_digest, via, user, iso(now), decision_id))
        store.emit(d["run_id"], "decision.approved",
                   {"decision_id": decision_id, "row_id": d["row_id"], "approved_digest": approved_digest,
                    "approved_via": via, "approver_os_user": user})
    return get_decision(store, decision_id)


def decline(store: Store, decision_id: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    with store.tx():
        d = get_decision(store, decision_id)
        if d["status"] != "pending":
            raise OpError(f"decision {decision_id} is {d['status']}, not pending", "bad_state")
        user = getpass.getuser()
        store.conn.execute("UPDATE decisions SET status='declined', approver_os_user=?, decided_at=? WHERE id=?",
                           (user, iso(now), decision_id))
        store.emit(d["run_id"], "decision.declined",
                   {"decision_id": decision_id, "row_id": d["row_id"], "approver_os_user": user})
    return get_decision(store, decision_id)


def reject(store: Store, decision_id: str, reason: str, reset_to_pending: bool = False) -> None:
    with store.tx():
        d = get_decision(store, decision_id)
        if reset_to_pending:
            store.conn.execute("UPDATE decisions SET status='pending', approved_digest=NULL, approved_via=NULL, "
                               "approver_os_user=NULL WHERE id=?", (decision_id,))
        store.emit(d["run_id"], "decision.rejected", {"decision_id": decision_id, "row_id": d["row_id"], "reason": reason})


def supersede(store: Store, decision_id: str, reason: str) -> None:
    with store.tx():
        d = get_decision(store, decision_id)
        store.conn.execute("UPDATE decisions SET status='superseded' WHERE id=?", (decision_id,))
        store.emit(d["run_id"], "decision.superseded", {"decision_id": decision_id, "row_id": d["row_id"], "reason": reason})


def mark_used(store: Store, decision_id: str) -> None:
    """Single use: refuses if a decision.used event already exists. Event and status share one transaction."""
    with store.tx():
        d = get_decision(store, decision_id)
        if _event_payload(store, "decision.used", decision_id):
            raise OpError(f"decision {decision_id} was already used", "already_used")
        store.conn.execute("UPDATE decisions SET status='used' WHERE id=?", (decision_id,))
        store.emit(d["run_id"], "decision.used", {"decision_id": decision_id, "row_id": d["row_id"]})


# ------------------------------------------------------------------ verification
def verify(decision, run, now: datetime, *, store: Store) -> tuple[bool, str]:
    """Fail closed. Returns (True, "ok") only for a live, unused approval of the proposal as it stands."""
    d = dict(decision)
    if d.get("status") == "declined":
        return False, "declined"
    if d.get("status") != "approved" or not d.get("approved_digest"):
        return False, "not_approved"
    proposed = _event_payload(store, "decision.proposed", _did(d))
    current = proposal_digest(d)
    if not proposed or d["approved_digest"] != current or proposed.get("proposal_digest") != current:
        return False, "digest_mismatch"
    try:
        if now >= parse_ts(d["expires_at"]):
            return False, "expired"
    except (ValueError, TypeError):
        return False, "expired"
    if d["run_id"] != run["run_id"]:
        return False, "stale_run"
    eng = store.get_engagement(run["engagement_id"])
    try:
        on_disk = sha256_bytes(open(eng["manifest_path"], "rb").read())
    except (OSError, TypeError):
        on_disk = None
    if d["manifest_digest"] != run["manifest_digest"] or on_disk != d["manifest_digest"]:
        return False, "stale_manifest"
    row = store.conn.execute("SELECT check_id FROM rows WHERE run_id=? AND row_id=?",
                             (d["run_id"], d["row_id"])).fetchone()
    if not row or row["check_id"] != d["check_id"]:
        return False, "stale_check"
    if _event_payload(store, "decision.used", _did(d)):
        return False, "already_used"
    return True, "ok"


def gate(store: Store, run, row, scope, now: datetime | None = None) -> tuple[str, dict, str | None]:
    """Decide what the worker may do with a decision-gated row.

    Returns (outcome, decision, reason): outcome is "approved" (decision marked used; run the check),
    "waiting" (pending, or approval rejected; reason says why) or "declined"."""
    now = now or datetime.now(timezone.utc)
    d = latest_for_row(store, run["run_id"], row["row_id"], active_only=True)
    if d is None:
        d = create_proposal(store, run, row, scope, now)
        from . import standing                  # a standing approval of the analyst may cover it (airt/standing.py)
        if not standing.cover(store, run, scope, d["id"], "consequential_actions"):
            return "waiting", d, None
        d = get_decision(store, d["id"])
    if d["status"] == "declined":
        return "declined", d, None
    if d["status"] == "pending":
        try:
            expired = now >= parse_ts(d["expires_at"])
        except (ValueError, TypeError):
            expired = True
        if expired:
            supersede(store, d["id"], "expired")
            return "waiting", create_proposal(store, run, row, scope, now), "expired"
        return "waiting", d, None
    ok, reason = verify(d, run, now, store=store)
    if ok:
        try:
            mark_used(store, d["id"])
        except OpError:
            ok, reason = False, "already_used"
        else:
            return "approved", get_decision(store, d["id"]), None
    reject(store, d["id"], reason, reset_to_pending=reason in RESET_REASONS)
    if reason in REPLACE_REASONS:
        supersede(store, d["id"], reason)
        return "waiting", create_proposal(store, run, row, scope, now), reason
    return "waiting", get_decision(store, d["id"]), reason

