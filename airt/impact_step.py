"""The impact step: for a proved finding of a class that leads somewhere, show what it gives an attacker, or say why
the run stopped. The questions and the harmless demonstrations are in catalog/impact-steps.yaml. AIRT keeps the state
and gates completion on it (coverage_status `impact_open`, critique gate G12, complete_run); what to do is the model's
job. A finding is `shown` (a gained session that answered a later request, a finding chained from it, or a
`record_impact` record with evidence beyond the proof's own), `stopped` (a stop line names it, or a record says the
step was not reachable or not permitted, with a reason of 20+ characters) or `open`. Nothing here sends traffic."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

import yaml

from . import findings, hints, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "impact-steps.yaml"
ACCEPTS = ("gained_session", "chained_finding", "impact_evidence", "stop_line")
OUTCOMES = ("shown", "not_reachable", "not_permitted")
MIN_REASON = 20
MAX_LISTED = 10
PROVED = ("validated", "confirmed")
DEAD = ("duplicate", "false_positive", "model_false_positive")


@lru_cache(maxsize=1)
def catalog() -> dict:
    """{class id: {ask, step, accepts}} from impact-steps.yaml, checked."""
    try:
        doc = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise OpError(f"impact-steps.yaml: cannot read the catalog: {e}", "bad_catalog")
    classes = doc.get("classes") if isinstance(doc, dict) else None
    if not isinstance(classes, dict) or not classes:
        raise OpError("impact-steps.yaml: no classes", "bad_catalog")
    for cid, entry in classes.items():
        if not isinstance(entry, dict) or not str(entry.get("ask") or "").strip() or not str(entry.get("step") or "").strip():
            raise OpError(f"impact-steps.yaml: {cid} needs an ask and a step", "bad_catalog")
        accepts = entry.get("accepts")
        if not isinstance(accepts, list) or not accepts or not set(accepts) <= set(ACCEPTS) or "stop_line" not in accepts:
            raise OpError(f"impact-steps.yaml: {cid} accepts must be a list from {list(ACCEPTS)} that includes stop_line",
                          "bad_catalog")
    return {str(c): e for c, e in classes.items()}


def _proof_ids(store: Store, f: dict) -> set[str]:
    """Every evidence id that is the proof of the finding itself: its own, its validation replays and its instances'."""
    view = findings.finding_view(f)
    ids = set(view["evidence_ids"]) | set(view["validation_evidence"])
    for i in findings.list_instances(store, f["id"]):
        ids |= set(i["evidence_ids"]) | set(i["validation_evidence"])
    return {str(i) for i in ids}


def _gained(store: Store, run_id: str) -> list[tuple[int, str, str]]:
    """(event id, session, evidence id of the sign-in request) of each session.gained event, for sessions that later
    answered a request: the answer is a probe.sent event of that session with an HTTP status after the gain."""
    gained: list[tuple[int, str, str]] = []
    last_answer: dict[str, int] = {}
    for r in store.conn.execute("SELECT id, type, payload_json FROM events WHERE run_id=? AND type IN "
                                "('session.gained','probe.sent') ORDER BY id", (run_id,)):
        try:
            p = json.loads(r["payload_json"])
        except ValueError:
            continue
        if not isinstance(p, dict) or not p.get("session"):
            continue
        if r["type"] == "session.gained":
            gained.append((r["id"], str(p["session"]), str(p.get("evidence_id") or "")))
        elif isinstance(p.get("status"), int):
            last_answer[str(p["session"])] = r["id"]
    return [g for g in gained if last_answer.get(g[1], 0) > g[0]]


def _records(store: Store, run_id: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in store.conn.execute("SELECT * FROM impact_steps WHERE run_id=? ORDER BY rowid", (run_id,)):
        try:
            ids = [str(i) for i in json.loads(r["evidence_ids"] or "[]")]
        except ValueError:
            ids = []
        out.setdefault(r["finding_id"], []).append({"outcome": r["outcome"], "evidence_ids": ids,
                                                    "note": str(r["note"] or "")})
    return out


def _run_evidence(store: Store, run_id: str, ids) -> set[str]:
    return {str(i) for i in ids if store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND run_id=?",
                                                       (i, run_id)).fetchone()}


def state(store: Store, run_id: str) -> list[dict]:
    """One entry for each finding that is validated or confirmed, not a duplicate, and of a class in the catalog:
    {finding_id, vuln_class, status shown|stopped|open, by (what closed it, or None), ask, step}."""
    from . import coverage, paths
    cat = catalog()
    live = [f for f in findings.list_findings(store, run_id) if (f.get("review_status") or "proposed") not in DEAD]
    chained: dict[str, str] = {}
    for f in live:
        for parent in findings._jl(f.get("chained_from")):
            chained.setdefault(str(parent), f["id"])
    stops = {str(s.get("finding_id")) for s in paths.stop_lines(store, run_id)}
    records, gained = _records(store, run_id), _gained(store, run_id)
    out = []
    for f in live:
        if (f.get("review_status") or "proposed") not in PROVED or f.get("duplicate_of"):
            continue
        cls = coverage.finding_class(store, f)
        if cls not in cat:
            continue
        entry = cat[cls]
        accepts, proof = set(entry["accepts"]), _proof_ids(store, f)
        status, by = "open", None
        recs = records.get(f["id"], [])
        shown = [r for r in recs if r["outcome"] == "shown"
                 and (_run_evidence(store, run_id, r["evidence_ids"]) - proof)]
        if "chained_finding" in accepts and f["id"] in chained:
            status, by = "shown", "chained_finding"
        elif "gained_session" in accepts and any(ev in proof for _, _, ev in gained):
            status, by = "shown", "gained_session"
        elif "impact_evidence" in accepts and shown:
            status, by = "shown", "impact_evidence"
        elif f["id"] in stops or any(r["outcome"] != "shown" and len(r["note"].strip()) >= MIN_REASON for r in recs):
            status, by = "stopped", "stop_line"
        out.append({"finding_id": f["id"], "vuln_class": cls, "status": status, "by": by,
                    "ask": " ".join(str(entry["ask"]).split()), "step": " ".join(str(entry["step"]).split())})
    return out


def summary(store: Store, run_id: str, limit: int = MAX_LISTED) -> dict:
    """What coverage_status carries: the open findings (at most `limit`) and how many there are."""
    open_ = [s for s in state(store, run_id) if s["status"] == "open"]
    return {"impact_open": [{k: s[k] for k in ("finding_id", "vuln_class", "ask", "step")} for s in open_[:limit]],
            "impact_open_total": len(open_)}


def line(entry: dict | None, records: list[dict] | None = None) -> str | None:
    """The report's one line for a finding, from its state entry; None when its class asks for no step."""
    if not entry:
        return None
    if entry["status"] == "shown":
        how = {"chained_finding": "a finding chained from it", "gained_session": "a gained session"}.get(
            str(entry["by"]), "")
        ids = sorted({i for r in records or [] if r["outcome"] == "shown" for i in r["evidence_ids"]})
        return "Impact shown: yes (" + (", ".join(ids) if ids else how) + ")"
    if entry["status"] == "stopped":
        why = next((r["note"].strip() for r in reversed(records or []) if r["outcome"] != "shown"), "")
        return "Impact shown: not taken: " + (redact.scrub(why)[:300] if why else "a stop line records the next step")
    return "Impact shown: not yet (the impact step is open)"


def report_lines(store: Store, run_id: str) -> dict[str, str]:
    """finding id -> the report's impact line, for the findings whose class asks for an impact step."""
    records = _records(store, run_id)
    return {s["finding_id"]: str(line(s, records.get(s["finding_id"]))) for s in state(store, run_id)}


@op(("run_id", "finding_id", "outcome"), ("evidence_ids", "note"),
    "Record the impact step of one proved finding (coverage_status lists `impact_open`, each with the question and "
    "the harmless step to take). outcome `shown`: you took the step (a page behind the sign-in, an identity answer, "
    "the names of tables or one record, one file); needs evidence_ids of this run that are not the finding's own "
    "proof. outcome `not_reachable` or `not_permitted`: the step could not be taken, or the rules forbid it; needs a "
    "note of at least 20 characters saying why (a stop line, record_stop_line, closes it as well). A gained session "
    "that answered a later request, and a finding proposed with chained_from, close it without this call. Passive: it "
    "sends nothing. Returns the finding's new state and `impact_open_total`.", exposure="passive")
def record_impact(run_id, finding_id, outcome, evidence_ids=None, note=""):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        fid, outcome = str(finding_id or "").strip(), str(outcome or "").strip().lower()
        if outcome not in OUTCOMES:
            raise OpError(f"outcome must be one of {list(OUTCOMES)}", "bad_input")
        f = store.conn.execute("SELECT * FROM findings WHERE id=? AND run_id=?", (fid, run_id)).fetchone()
        if not f:
            raise OpError(f"unknown finding '{fid}' in this run", "finding_not_found")
        mine = next((s for s in state(store, run_id) if s["finding_id"] == fid), None)
        if mine is None:
            raise OpError(f"finding {fid} has no impact step: it is not validated or confirmed, or it is a duplicate, "
                          "or its class leads nowhere (validate_finding first)", "bad_input")
        ids = hints._evidence_ids(store, run_id, evidence_ids)
        note = " ".join(str(note or "").split())
        if outcome == "shown":
            if not set(ids) - _proof_ids(store, dict(f)):
                raise OpError("shown needs at least one evidence id of this run that is not the finding's own proof: "
                              "take the step with send_request (or the browser) and cite that evidence", "bad_input")
        elif len(note) < MIN_REASON:
            seen = f"the note has {len(note)} characters" if note else "no note was given"
            raise OpError(f"{outcome} needs a note of at least {MIN_REASON} characters saying why the step cannot or "
                          f"must not be taken ({seen})", "bad_input")
        with store.tx():
            store.conn.execute("INSERT INTO impact_steps(run_id,finding_id,outcome,evidence_ids,note,created_at) "
                               "VALUES (?,?,?,?,?,?)",
                               (run_id, fid, outcome, json.dumps(ids), redact.scrub(note)[:500], now_iso()))
            store.emit(run_id, "impact.recorded", {"finding_id": fid, "outcome": outcome, "evidence_ids": ids})
        after = state(store, run_id)
        now = next((s for s in after if s["finding_id"] == fid), mine)
        return {"run_id": run_id, "finding_id": fid, "outcome": outcome,
                "state": {k: now[k] for k in ("finding_id", "vuln_class", "status", "by")},
                "impact_open_total": sum(1 for s in after if s["status"] == "open")}
    finally:
        store.close()
