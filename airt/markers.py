"""Proof markers: a synthetic record AIRT writes into a place the client approved, to prove a write was possible.

The manifest opts in (`markers: {enabled, owner, ttl_hours, destinations}`, airt/scope.py). `plan_marker` builds the marker
text, puts it into the request and hands that request to `request_state_change`, so the analyst approves the exact
request in the popup. Nothing here sends traffic and nothing here approves anything. A marker's status is derived from
the decision and the events (`state_change.sent`, `marker.cleanup`); each placed marker is tracked until it is removed
or the client agreed to leave it, and `complete_run` refuses while one is open."""
from __future__ import annotations

import hashlib
import json
import posixpath
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote, urlsplit

from . import decisions, redact
from .common import OpError, data_root
from .ops import op
from .scope import load_manifest
from .store import Store

PLANNED, CLEANUP = "marker.planned", "marker.cleanup"
SENT = "state_change.sent"
PLACEHOLDER = "{{marker}}"
ID_PLACEHOLDER = "{{marker_id}}"
OUTCOMES = ("removed", "left_by_agreement", "cleanup_failed")
CLOSED = ("removed", "left_by_agreement")
BY_MIN, BY_MAX, NOTE_MAX = 2, 100, 300
NOTE = ("A marker is synthetic data AIRT wrote into a destination the client approved, to show that a write was "
        "possible. It proves that and nothing more. Each placed marker is tracked until it is removed.")


def _stamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value, what: str, limit: int) -> str:
    out = " ".join(str(value or "").split())
    if len(out) > limit:
        raise OpError(f"{what} is at most {limit} characters", "bad_input")
    return redact.scrub(out)


def _person(value, what: str, required: bool) -> str | None:
    out = " ".join(str(value or "").split())
    if not out:
        if required:
            raise OpError(f"{what} is required ({BY_MIN} to {BY_MAX} characters)", "bad_input")
        return None
    if not BY_MIN <= len(out) <= BY_MAX:
        raise OpError(f"{what} must be {BY_MIN} to {BY_MAX} characters", "bad_input")
    return redact.scrub(out)


def _request_obj(value, name: str) -> dict:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise OpError(f"{name} must be an object with method and url", "bad_input")
    if not isinstance(value, dict):
        raise OpError(f"{name} must be an object with method and url", "bad_input")
    return dict(value)


def _inside(url: str, prefix: str) -> bool:
    """The URL sits under the destination: same origin, and its path continues the prefix's path after a `/`, once
    `..` and %2e are resolved. A prefix without a trailing `/` also names itself. A path with a backslash or a doubly
    encoded character is refused."""
    u, p = urlsplit(str(url)), urlsplit(str(prefix))
    if (u.scheme.lower(), u.netloc.lower()) != (p.scheme.lower(), p.netloc.lower()):
        return False
    low = u.path.lower()
    if "\\" in low or "%5c" in low or "%25" in low:
        return False
    path, base = posixpath.normpath(unquote(u.path or "/")), posixpath.normpath(unquote(p.path or "/"))
    return path.startswith(base.rstrip("/") + "/") or (path == base and not p.path.endswith("/"))


# ------------------------------------------------------------------ the derived state
def markers(store: Store, run_id: str, now: datetime | None = None) -> list[dict]:
    """Each marker of the run with its status (planned, declined, approved, placed, removed, left_by_agreement,
    cleanup_failed or expired_not_removed), the after-evidence id and the latest cleanup record."""
    now = now or datetime.now(timezone.utc)
    sent: dict[str, tuple[str, dict]] = {}
    for ts, p in store.events(run_id, SENT):
        sent.setdefault(str(p.get("decision_id")), (ts, p))
    cleanup: dict[str, dict] = {}
    for ts, p in store.events(run_id, CLEANUP):
        cleanup[str(p.get("marker_id"))] = {"outcome": p.get("outcome"), "evidence_id": p.get("evidence_id"),
                                            "by": p.get("by"), "note": p.get("note"), "at": ts}
    out = []
    for ts, p in store.events(run_id, PLANNED):
        mid, did = str(p.get("marker_id")), str(p.get("decision_id"))
        hit, clean = sent.get(did), cleanup.get(mid)
        if hit:
            try:
                late = now >= decisions.parse_ts(p["expires_at"])
            except (KeyError, ValueError, TypeError):
                late = False
            status = clean["outcome"] if clean else ("expired_not_removed" if late else "placed")
        else:
            clean = None
            row = store.conn.execute("SELECT status FROM decisions WHERE id=?", (did,)).fetchone()
            st = row["status"] if row else "pending"
            status = "declined" if st == "declined" else "approved" if st in ("approved", "used") else "planned"
        out.append({"marker_id": mid, "finding_id": p.get("finding_id"), "decision_id": did,
                    "destination": p.get("destination"), "url": p.get("url"), "owner": p.get("owner"),
                    "expires_at": p.get("expires_at"), "text_sha256": p.get("text_sha256"), "note": p.get("note"),
                    "planned_at": ts, "status": status, "placed_at": hit[0] if hit else None,
                    "after_evidence_id": hit[1].get("evidence_id") if hit else None, "cleanup": clean,
                    "undo": p.get("undo")})
    return out


def open_ids(store: Store, run_id: str) -> list[str]:
    """Placed markers with no removed or left_by_agreement record."""
    return [m["marker_id"] for m in markers(store, run_id)
            if m["placed_at"] and (m["cleanup"] or {}).get("outcome") not in CLOSED]


def report_data(store: Store, run_id: str) -> list[dict]:
    """What the report's proof-marker table needs: every marker of the run, with its derived status."""
    return markers(store, run_id)


# ------------------------------------------------------------------ operations
@op(("run_id", "finding_id", "destination", "request", "undo"), ("note",),
    "Plan ONE proof marker for a finding and ask the analyst to approve it. A marker is synthetic and goes only into a "
    "destination the client approved (the manifest's markers.destinations, named by destination); never change or "
    "append to an existing business record; a marker proves that a write was possible and nothing more. request and "
    "undo are objects {method (POST|PUT|PATCH|DELETE), url, headers, body, session} as for request_state_change; "
    "request.url must start with the destination's url_prefix and request.body must contain the placeholder "
    "{{marker}} exactly once: AIRT replaces it with the marker text (engagement, finding, marker id, placed and "
    "expires times, owner; nothing else). undo is required: the request that removes the marker; in its url and body "
    "{{marker_id}} becomes the marker id and {{marker}} the marker text, so the undo can name the record. Without markers "
    "enabled in the manifest this answers markers_not_enabled. Passive: it records the plan and the pending decision "
    "and sends nothing. Returns what request_state_change returns plus marker_id, marker_text, expires_at and "
    "send_this (the exact request to send with send_request, state_changing true and this finding_id, once the "
    "analyst has approved). Afterwards record the removal with record_marker_cleanup.", exposure="passive")
def plan_marker(run_id, finding_id, destination, request, undo, note=None):
    from .state_change import propose
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        cfg = scope.markers
        if not cfg["enabled"]:
            raise OpError("proof markers are not enabled for this engagement (manifest markers.enabled)",
                          "markers_not_enabled")
        name = " ".join(str(destination or "").split())
        dest = next((d for d in cfg["destinations"] if d["name"] == name), None)
        if not dest:
            raise OpError(f"unknown destination '{name}'; the manifest lists "
                          f"{[d['name'] for d in cfg['destinations']]}", "bad_input")
        if undo in (None, "", {}):
            raise OpError("undo is required: the request that removes the marker", "bad_input")
        req = _request_obj(request, "request")
        url = str(req.get("url") or "").strip()
        if not _inside(url, dest["url_prefix"]):
            raise OpError(f"request.url must start with the destination's url_prefix {dest['url_prefix']}",
                          "marker_destination_mismatch")
        body = "" if req.get("body") in (None, "") else str(req["body"])
        headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        if PLACEHOLDER in url or any(PLACEHOLDER in str(v) for v in headers.values()) or body.count(PLACEHOLDER) != 1:
            raise OpError(f"request.body must contain {PLACEHOLDER} exactly once, and the url and headers must not "
                          "contain it", "bad_input")
        why = _text(note, "note", NOTE_MAX) or None
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=cfg["ttl_hours"])
        marker_id = "MK-" + secrets.token_hex(4)
        text = (f"AIRT-MARKER engagement={scope.engagement_id} finding={str(finding_id).strip()} marker={marker_id} "
                f"placed={_stamp(now)} expires={_stamp(expires)} owner={cfg['owner']}")
        sent_req = dict(req, body=body.replace(PLACEHOLDER, text))
        back = _request_obj(undo, "undo")                # the undo may name the marker it removes
        for key in ("url", "body"):
            if isinstance(back.get(key), str):
                back[key] = back[key].replace(ID_PLACEHOLDER, marker_id).replace(PLACEHOLDER, text)
        if not _inside(str(back.get("url") or ""), dest["url_prefix"]):
            raise OpError(f"undo.url must be inside the destination '{dest['name']}' ({dest['url_prefix']}): the undo "
                          "removes the marker and touches nothing else", "marker_destination_mismatch")
        undo_key = {"method": str(back.get("method") or "").upper(), "url": str(back.get("url") or "")}
    finally:
        store.close()
    # the one approval path: the analyst's popup shows this request, unless their standing approval covers it
    out = propose(run_id, finding_id, sent_req, back, "proof_markers")
    from .coverage import blank_query
    store = Store(data_root())
    try:
        store.emit(run_id, PLANNED, {"marker_id": marker_id, "finding_id": str(finding_id).strip(),
                                     "decision_id": out["decision_id"], "destination": dest["name"],
                                     "url": blank_query(url), "expires_at": _stamp(expires), "owner": cfg["owner"],
                                     "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "note": why,
                                     "undo": {"method": undo_key["method"], "url": blank_query(undo_key["url"])}})
    finally:
        store.close()
    return {**out, "marker_id": marker_id, "marker_text": text, "expires_at": _stamp(expires),
            "send_this": {k: sent_req.get(k) for k in ("method", "url", "headers", "body", "session")},
            "undo_this": {k: back.get(k) for k in ("method", "url", "headers", "body", "session")}}


@op(("run_id",), (),
    "List the run's proof markers: for each the marker id, finding, destination, address (query blanked), owner, "
    "expiry, status, the after-evidence id and the cleanup record. Status is derived: planned (the decision is "
    "pending), declined, approved (not sent yet), placed (sent), then removed, left_by_agreement or cleanup_failed "
    "once a cleanup was recorded; a placed marker past its expiry with no cleanup record shows expired_not_removed. "
    "open counts the placed markers without a removed or left_by_agreement record: complete_run refuses while open "
    "is above zero. Reads only; sends nothing.", exposure="passive")
def list_markers(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        found = markers(store, run_id)
        ids = open_ids(store, run_id)
        return {"run_id": run_id, "count": len(found), "markers": found, "open": len(ids), "open_ids": ids,
                "note": NOTE}
    finally:
        store.close()


@op(("run_id", "marker_id", "outcome"), ("evidence_id", "note"),
    "Record what became of a placed marker. outcome: removed (needs evidence_id: the evidence of the undo request "
    "planned with the marker, sent after it was placed and answered 2xx; any other evidence is refused with "
    "marker_undo_mismatch or marker_undo_failed) or cleanup_failed (the marker is still open). Leaving a "
    "marker in place is the client's agreement and not yours to record: the analyst does that with leave_marker in "
    "their own terminal, and this operation answers analyst_only for left_by_agreement. Only a placed marker can get "
    "a cleanup record, and a removed or left_by_agreement marker is closed. Passive: it records and sends nothing; "
    "send the undo request yourself with send_request first.", exposure="passive")
def record_marker_cleanup(run_id, marker_id, outcome, evidence_id=None, note=None):
    if str(outcome or "").strip().lower() == "left_by_agreement":
        raise OpError("left_by_agreement records what the client agreed to. The analyst records it, in their own "
                      "terminal, with leave_marker.", "analyst_only")
    return _cleanup(run_id, marker_id, outcome, evidence_id, None, note)


@op(("run_id", "marker_id"), ("by", "note"),
    "Analyst only: record that the client agreed to leave a placed marker where it is. by names who at the client "
    "agreed (2 to 100 characters). The marker is then closed and no longer holds up complete_run. Passive: it "
    "records and sends nothing.", human_only=True, exposure="passive")
def leave_marker(run_id, marker_id, by=None, note=None):
    return _cleanup(run_id, marker_id, "left_by_agreement", None, by, note)


def _undo_went_through(store: Store, m: dict, ev: str) -> None:
    """`removed` is a claim about one request: the undo the analyst approved with the marker, answered without an
    error. Any other evidence proves nothing about the marker."""
    from .coverage import blank_query
    from .evidence import checked_bytes
    row = store.conn.execute("SELECT rowid AS seq, * FROM evidence WHERE id=?", (ev,)).fetchone()
    raw, state = checked_bytes(store.data_root, row)
    try:
        seen = json.loads(raw.decode("utf-8")).get("observation") or {} if state == "ok" and raw else {}
    except ValueError:
        seen = {}
    sent, answer, undo = seen.get("request") or {}, seen.get("response") or {}, m.get("undo") or {}
    same = (str(sent.get("method") or "").upper() == undo.get("method")
            and blank_query(str(sent.get("url") or "")) == undo.get("url"))
    try:
        ok = 200 <= int(answer.get("status") or 0) < 300
    except (TypeError, ValueError):
        ok = False
    if not same or ev == m.get("after_evidence_id"):
        raise OpError(f"evidence {ev} is not the undo request planned for {m['marker_id']} ({undo.get('method')} "
                      f"{undo.get('url')}). Send that request, then cite its evidence.", "marker_undo_mismatch")
    # a request sent before the marker was placed cannot undo it. Timestamps tick in milliseconds, so compare the
    # order the rows were stored in against the placing request's row; the timestamp only when that row is gone
    placing = store.conn.execute("SELECT rowid AS seq FROM evidence WHERE id=?", (m.get("after_evidence_id"),)).fetchone()
    early = row["seq"] < placing["seq"] if placing else str(row["ts_utc"] or "") <= str(m.get("placed_at") or "")
    if early:
        raise OpError(f"evidence {ev} is the request sent before {m['marker_id']} was placed, so it cannot be its "
                      "undo. Send the undo request after the marker is placed, then cite that evidence.",
                      "marker_undo_mismatch")
    if not ok:
        raise OpError(f"the undo for {m['marker_id']} answered {answer.get('status')}: record cleanup_failed, and tell "
                      "the analyst the marker is still in place", "marker_undo_failed")


def _cleanup(run_id, marker_id, outcome, evidence_id, by, note):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        mid = str(marker_id or "").strip()
        mine = {m["marker_id"]: m for m in markers(store, run_id)}
        if mid not in mine:
            raise OpError(f"unknown marker '{mid}' in this run", "marker_not_found")
        result = str(outcome or "").strip().lower()
        if result not in OUTCOMES:
            raise OpError(f"outcome must be one of {list(OUTCOMES)}", "bad_input")
        m = mine[mid]
        if not m["placed_at"]:
            raise OpError(f"marker {mid} is {m['status']}, not placed: only a placed marker can get a cleanup record",
                          "bad_input")
        if (m["cleanup"] or {}).get("outcome") in CLOSED:
            raise OpError(f"marker {mid} is already {m['cleanup']['outcome']}", "bad_input")
        ev = str(evidence_id or "").strip() or None
        if result == "removed" and not ev:
            raise OpError("removed needs evidence_id: the evidence of the undo request planned with the marker",
                          "bad_input")
        if ev and not store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND run_id=?", (ev, run_id)).fetchone():
            raise OpError(f"evidence_id {ev} is not evidence of this run", "bad_input")
        if result == "removed":
            _undo_went_through(store, m, str(ev))
        who = _person(by, "by", result == "left_by_agreement")
        payload = {"marker_id": mid, "outcome": result, "evidence_id": ev, "by": who,
                   "note": _text(note, "note", NOTE_MAX) or None}
        store.emit(run_id, CLEANUP, payload)
        return {"run_id": run_id, **payload, "open": len(open_ids(store, run_id))}
    finally:
        store.close()
