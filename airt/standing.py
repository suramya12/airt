"""Standing approvals: what the analyst approves once, at the start of a run, with a number each.

The manifest's `standing` section asks ("up to 5 proof markers"). The authorization popup lists each entry with
its own tick box, and the ticks are recorded with the authorization. During the run a decision of a ticked
category is approved under that grant until its number is used up; every use is its own event. Past the number,
and for anything the analyst did not tick, the decision waits for the analyst exactly as before.

Nothing here is an operation: a model cannot call it, raise a number or tick a box. The numbers live in the
manifest, whose digest the authorization and every decision carry.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import authz, decisions
from .common import OpError
from .store import Store

# category -> (what the popup says it covers, the manifest section that must be on)
CATEGORIES: dict[str, tuple[str, str | None]] = {
    "consequential_actions": ("consequential checklist actions (a logout and similar one-off steps)", None),
    "state_changes": ("state-changing proof requests the model writes during the run (you do not see each one "
                      "first; each is recorded with the undo request the model names)", "model_requests"),
    "proof_markers": ("proof markers in the destinations the client approved (one synthetic record each, removed "
                      "again by its undo)", "markers"),
    "identity_checks": ("identity-only checks of leaked credentials (each sends that one credential once to the "
                        "provider that issued it)", "secret_checks"),
}
MAX_EACH = 500
PREFIX = "standing:"
EVENT_GRANTED, EVENT_USED = "authorization.standing", "standing.used"
VIA = "standing"


def parse(raw: Any, enabled: dict[str, bool]) -> dict[str, int]:
    """The manifest's optional `standing` section: {category: how many}. Zero or absent means ask each time."""
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise OpError(f"manifest standing must be a mapping of {sorted(CATEGORIES)} to whole numbers", "bad_manifest")
    out: dict[str, int] = {}
    for key, value in raw.items():
        name = str(key)
        if name not in CATEGORIES:
            raise OpError(f"manifest standing has no entry '{name}'; it takes {sorted(CATEGORIES)}", "bad_manifest")
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_EACH:
            raise OpError(f"manifest standing.{name} must be a whole number from 0 to {MAX_EACH}", "bad_manifest")
        needs = CATEGORIES[name][1]
        if value and needs and not enabled.get(needs):
            raise OpError(f"manifest standing.{name} needs {needs} to be enabled in the same manifest", "bad_manifest")
        if value:
            out[name] = value
    return out


def requested(scope) -> dict[str, int]:
    return dict(getattr(scope, "standing", None) or {})


def options(scope, used: dict[str, int] | None = None) -> list[dict]:
    """[{id, label}] for the popup: one tick box per category the manifest asks for, with its number. The number
    is for the whole run: a later approval of the same run says how many are already used."""
    used = used or {}
    return [{"id": PREFIX + name,
             "label": f"Up to {n} {CATEGORIES[name][0]}, without asking again"
                      + (f" ({used[name]} already used in this run)" if used.get(name) else "")}
            for name, n in requested(scope).items()]


def popup_text(scope) -> str:
    asked = requested(scope)
    if not asked:
        return ""
    return (f". APPROVED UP FRONT, if you leave the box ticked: {len(asked)} kinds of step that otherwise ask each "
            "time; each is listed below with its number for the whole run. Past its number AIRT asks you again")


def record(store: Store, a: dict, scope, ticked, via: str = "popup") -> dict[str, int]:
    """Write which standing approvals the analyst ticked for this authorization (append-only, hash-chained)."""
    asked = requested(scope)
    if not asked:
        return {}
    marks = set(ticked or [])
    granted = {name: n for name, n in asked.items() if PREFIX + name in marks}
    store.emit(a["run_id"], EVENT_GRANTED,
               {"auth_id": a["id"], "requested": asked, "granted": granted,
                "not_granted": sorted(set(asked) - set(granted)), "via": via})
    return granted


def _grant(store: Store, run, scope) -> tuple[str | None, dict[str, int]]:
    """(authorization id, {category: limit}) in force for this run. Fail closed: no approved authorization, or no
    record of the ticks, means nothing is granted. A number is never larger than the manifest's own."""
    asked = requested(scope)
    if not asked:
        return None, {}
    a = authz.latest_for_class(store, run["run_id"], "active")
    if not a or a["status"] != "approved":
        return None, {}
    ok, _, current = authz.is_authorized(store, run, "active")
    if not ok or current is None or current["id"] != a["id"]:
        return None, {}
    granted = _ticks(store, a["id"])
    if granted is None:
        return None, {}
    return a["id"], {name: min(int(n), asked[name]) for name, n in granted.items()
                     if name in asked and isinstance(n, int) and n > 0}


def _ticks(store: Store, auth_id: str) -> dict | None:
    """What the latest record of ticks for this authorization granted; None when there is no record."""
    r = store.conn.execute("SELECT payload_json FROM events WHERE type=? AND "
                           "json_extract(payload_json,'$.auth_id')=? ORDER BY id DESC LIMIT 1",
                           (EVENT_GRANTED, auth_id)).fetchone()
    if not r:
        return None
    granted = json.loads(r[0]).get("granted")
    return granted if isinstance(granted, dict) else {}


def _used(store: Store, run_id: str, category: str) -> int:
    """Uses in the whole run. A number is for the run: a renewed or re-issued authorization does not start it again."""
    return int(store.conn.execute(
        "SELECT COUNT(*) FROM events WHERE run_id=? AND type=? AND json_extract(payload_json,'$.category')=?",
        (run_id, EVENT_USED, category)).fetchone()[0])


def used_counts(store: Store, run_id: str, scope) -> dict[str, int]:
    return {name: _used(store, run_id, name) for name in requested(scope)}


def carry(store: Store, old_auth_id: str, new_auth: dict, scope, via: str = "amend_scope") -> dict[str, int]:
    """Record for a re-issued authorization (a scope amendment) the ticks of the one it replaces. Nothing new is
    granted: the same categories, capped by the manifest's numbers, and the run's count of uses goes on."""
    old = _ticks(store, old_auth_id) or {}
    return record(store, new_auth, scope, [PREFIX + name for name in old], via)


def reuse(store: Store, run, scope, kind: str, row_id: str, action: str, category: str) -> tuple[dict, dict] | None:
    """(decision, grant) when this exact step was already approved under the standing approval and is not used
    yet: the caller hands that approval back and no further unit is spent."""
    r = store.conn.execute(
        "SELECT * FROM decisions WHERE run_id=? AND kind=? AND row_id=? AND action=? AND status='approved' AND "
        "approved_via=? AND manifest_digest=? ORDER BY created_at DESC LIMIT 1",
        (run["run_id"], kind, str(row_id), action, VIA, run["manifest_digest"])).fetchone()
    if not r:
        return None
    d = dict(r)
    try:
        if datetime.now(timezone.utc) >= decisions.parse_ts(d["expires_at"]):
            return None
    except (ValueError, TypeError):
        return None
    _, limits = _grant(store, run, scope)
    return d, {"category": category, "used": _used(store, run["run_id"], category),
               "limit": limits.get(category, 0), "reused": True}


def usage(store: Store, run, scope) -> dict[str, dict[str, int]]:
    """{category: {asked, limit, used}} for the status view. limit is 0 for a box the analyst did not tick."""
    asked = requested(scope)
    if not asked:
        return {}
    auth_id, limits = _grant(store, run, scope)
    return {name: {"asked": n, "limit": limits.get(name, 0),
                   "used": _used(store, run["run_id"], name)}
            for name, n in asked.items()}


def cover(store: Store, run, scope, decision_id: str, category: str) -> dict | None:
    """Approve one pending decision under the standing approval of its category. Returns {category, used, limit},
    or None when nothing covers it (not asked for, not ticked, or used up): the decision then stays pending."""
    if category not in CATEGORIES or category not in requested(scope):
        return None
    with store.tx():
        auth_id, limits = _grant(store, run, scope)
        limit = limits.get(category, 0)
        if not auth_id or not limit:
            return None
        used = _used(store, run["run_id"], category)
        if used >= limit:
            return None
        d = decisions.get_decision(store, decision_id)
        if d["status"] != "pending" or d["run_id"] != run["run_id"]:
            return None
        store.emit(run["run_id"], EVENT_USED, {"auth_id": auth_id, "category": category, "decision_id": decision_id,
                                               "used": used + 1, "limit": limit})
        decisions.approve(store, decision_id, decisions.proposal_digest(d), VIA)
    return {"category": category, "used": used + 1, "limit": limit}


def note(grant: dict) -> str:
    return (f"Approved under the analyst's standing approval for {grant['category']} "
            f"({grant['used']} of {grant['limit']} used). Go on without asking.")
