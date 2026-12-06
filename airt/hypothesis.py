"""Hypothesis ledger: before testing, the model writes down what it suspects and what it would see if the idea is wrong
(the oracle, written first); afterwards it closes the idea with evidence. AIRT only keeps the ideas and checks that a
verdict carries what it needs; what to suspect is the model's job. A confirmed idea is not a finding: it goes on to
`propose_finding`. Nothing here sends traffic."""
from __future__ import annotations

import json
import uuid

from . import hints, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

STATUSES = ("active", "confirmed", "killed", "deferred")
ORIGINS = ("model", "playbook", "hint")
TEXT_MIN, TEXT_MAX = 15, 300
NOTE_MIN, NOTE_MAX = 20, 500
LIST_MAX = 50


def counts(store: Store, run_id: str) -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    for r in store.conn.execute("SELECT status, COUNT(*) n FROM hypotheses WHERE run_id=? GROUP BY status", (run_id,)):
        out[r["status"]] = r["n"]
    return out


def open_count(store: Store, run_id: str) -> int:
    return counts(store, run_id)["active"]


def _text(value, field: str, low: int = TEXT_MIN, high: int = TEXT_MAX, required: bool = True) -> str:
    text = " ".join(str(value or "").split())
    if not text and not required:
        return ""
    if not low <= len(text) <= high:
        raise OpError(f"{field} must be {low} to {high} characters (it has {len(text)})", "bad_input")
    return text


def _new_id(store: Store, run_id: str) -> str:
    while True:
        hid = "HY-" + uuid.uuid4().hex[:8]
        if "13" not in hid and not store.conn.execute("SELECT 1 FROM hypotheses WHERE run_id=? AND id=?",
                                                       (run_id, hid)).fetchone():
            return hid


@op(("run_id", "statement", "disprove_if"), ("signal", "vuln_class", "surface_id", "origin", "evidence_ids"),
    "Write down an idea of your own before you test it. `statement` says what you suspect (15 to 300 characters); "
    "`disprove_if` is required and says what you will see if the idea is wrong (15 to 300 characters; write it before "
    "the test, it is your oracle); `signal` says what made you suspect it (a status, length, timing or header that "
    "surprised you). `vuln_class` (a class id of the coverage rules), `surface_id` (a surface of this run), `origin` "
    "(model, playbook or hint) and `evidence_ids` of this run are optional. Close it later with hypothesis_verdict. "
    "Passive: sends nothing.", exposure="passive")
def hypothesis(run_id, statement, disprove_if, signal="", vuln_class="", surface_id="", origin="model", evidence_ids=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        statement = _text(statement, "statement")
        disprove_if = _text(disprove_if, "disprove_if (what you will see if the idea is wrong)")
        signal = _text(signal, "signal", 0, TEXT_MAX, required=False)
        origin = str(origin or "model").strip()
        if origin not in ORIGINS:
            raise OpError(f"origin must be one of {list(ORIGINS)}", "bad_input")
        vuln_class = str(vuln_class or "").strip()
        if vuln_class:
            from . import coverage
            known = sorted((coverage.rules().get("classes") or {}))
            if vuln_class not in known:
                raise OpError(f"vuln_class {vuln_class!r} is not a class of the coverage rules; one of {known}", "bad_input")
        surface_id = str(surface_id or "").strip()
        if surface_id and not store.conn.execute("SELECT 1 FROM surface WHERE run_id=? AND id=?",
                                                 (run_id, surface_id)).fetchone():
            raise OpError(f"surface {surface_id} is not in this run", "bad_input")
        ids = hints._evidence_ids(store, run_id, evidence_ids)
        now = now_iso()
        with store.tx():
            hid = _new_id(store, run_id)
            store.conn.execute(
                "INSERT INTO hypotheses(run_id,id,statement,signal,disprove_if,vuln_class,surface_id,origin,status,"
                "verdict_note,evidence_ids,revisit_when,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,'active','',?,'',?,?)",
                (run_id, hid, redact.scrub(statement), redact.scrub(signal), redact.scrub(disprove_if), vuln_class,
                 surface_id, origin, json.dumps(ids), now, now))
            store.emit(run_id, "hypothesis.recorded", {"hypothesis_id": hid, "origin": origin, "vuln_class": vuln_class,
                                                       "surface_id": surface_id, "evidence_ids": ids})
        return {"run_id": run_id, "hypothesis_id": hid, "status": "active", "counts": counts(store, run_id),
                "next": "Test it, then close it with hypothesis_verdict (confirmed, killed or deferred) and the evidence."}
    finally:
        store.close()


@op(("run_id", "hypothesis_id", "status"), ("evidence_ids", "note", "revisit_when"),
    "Close or reopen one hypothesis. status `confirmed` needs evidence_ids of this run; `killed` needs evidence_ids of "
    "this run (the evidence that refuted it) and a note of at least 20 characters saying what it showed; `deferred` "
    "needs `revisit_when` of at least 20 characters (what must change before you look again) and no evidence; `active` "
    "reopens. A confirmed hypothesis is not a finding: go on with propose_finding. Passive: sends nothing.",
    exposure="passive")
def hypothesis_verdict(run_id, hypothesis_id, status, evidence_ids=None, note="", revisit_when=""):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        row = store.conn.execute("SELECT id FROM hypotheses WHERE run_id=? AND id=?",
                                 (run_id, str(hypothesis_id or "").strip())).fetchone()
        if not row:
            raise OpError(f"hypothesis {hypothesis_id} is not in this run (list_hypotheses shows them)", "not_found")
        status = str(status or "").strip()
        if status not in STATUSES:
            raise OpError(f"status must be one of {list(STATUSES)}", "bad_input")
        ids = hints._evidence_ids(store, run_id, evidence_ids)
        note = " ".join(str(note or "").split())[:NOTE_MAX]
        revisit_when = " ".join(str(revisit_when or "").split())[:NOTE_MAX]
        if status in ("confirmed", "killed") and not ids:
            raise OpError(f"{status} needs evidence_ids of this run" +
                          (" (the evidence that refuted the idea)" if status == "killed" else ""), "bad_input")
        if status == "killed" and len(note) < NOTE_MIN:
            raise OpError(f"killed needs a note of at least {NOTE_MIN} characters saying what the evidence showed "
                          f"(it has {len(note)})", "bad_input")
        if status == "deferred":
            if ids:
                raise OpError("deferred takes no evidence_ids: it is not tested yet", "bad_input")
            if len(revisit_when) < NOTE_MIN:
                raise OpError(f"deferred needs revisit_when of at least {NOTE_MIN} characters (what must change before "
                              f"you look again; it has {len(revisit_when)})", "bad_input")
        keep = store.conn.execute("SELECT evidence_ids, verdict_note, revisit_when FROM hypotheses WHERE run_id=? AND id=?",
                                  (run_id, row["id"])).fetchone()
        ev_json, kept_note, kept_when = keep["evidence_ids"], keep["verdict_note"], keep["revisit_when"]
        if status in ("confirmed", "killed"):
            ev_json, kept_note, kept_when = json.dumps(ids), redact.scrub(note), ""
        elif status == "deferred":
            ev_json, kept_note, kept_when = "[]", redact.scrub(note), redact.scrub(revisit_when)
        with store.tx():
            store.conn.execute("UPDATE hypotheses SET status=?, evidence_ids=?, verdict_note=?, revisit_when=?, "
                               "updated_at=? WHERE run_id=? AND id=?",
                               (status, ev_json, kept_note, kept_when, now_iso(), run_id, row["id"]))
            store.emit(run_id, "hypothesis.verdict", {"hypothesis_id": row["id"], "status": status, "evidence_ids": ids})
        out = {"run_id": run_id, "hypothesis_id": row["id"], "status": status, "counts": counts(store, run_id)}
        if status == "confirmed":
            out["next"] = "A confirmed hypothesis is not a finding: go on with propose_finding and cite the evidence."
        return out
    finally:
        store.close()


@op(("run_id",), ("status",),
    "The hypotheses of a run, newest first (at most 50): id, statement, signal, disprove_if, vuln_class, surface_id, "
    "origin, status, verdict_note, evidence_ids and revisit_when. `status` filters (active, confirmed, killed or "
    "deferred). Read-only: sends nothing.", exposure="passive")
def list_hypotheses(run_id, status=""):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        status = str(status or "").strip()
        if status and status not in STATUSES:
            raise OpError(f"status must be one of {list(STATUSES)}", "bad_input")
        rows = store.conn.execute(
            "SELECT * FROM hypotheses WHERE run_id=? AND (?='' OR status=?) ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (run_id, status, status, LIST_MAX)).fetchall()
        return {"run_id": run_id, "counts": counts(store, run_id),
                "hypotheses": [row_view(r) for r in rows]}
    finally:
        store.close()


def row_view(r) -> dict:
    """One row as the model and the report see it; the text passes the redaction again."""
    out = {k: redact.scrub(str(r[k] or "")) for k in ("id", "statement", "signal", "disprove_if", "vuln_class",
                                                      "surface_id", "origin", "status", "verdict_note", "revisit_when",
                                                      "created_at", "updated_at")}
    try:
        out["evidence_ids"] = [str(x) for x in json.loads(r["evidence_ids"] or "[]")]
    except ValueError:
        out["evidence_ids"] = []
    return out
