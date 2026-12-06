"""Remediation retests: plan a retest of a finding in a new, separately authorized run, record what it shows,
let the model propose an outcome, and let only the analyst decide it (approval popup, like `review_finding`).

Nothing here changes the original finding: its status, evidence and confirmation stay as they were. A
`fixed` outcome shows up as a remediation status derived from the decided retest (`remediation_status`)."""
from __future__ import annotations

import getpass
import json
import re
import secrets
import sys
from urllib.parse import urlsplit

from . import coverage, findings, probe, redact
from .common import OpError, data_root, now_iso
from .evidence import checked_bytes
from .ops import op
from .review import _expectation, _finding, _jlist, _own_evidence, _stored_request, _text, id_list
from .scope import load_manifest
from .store import Store
from .trust.provider import PresenceUnavailable, get_platform_provider

OUTCOMES = ("reproduced", "fixed", "inconclusive")
RETESTABLE = ("validated", "confirmed")
REMEDIATION = {"reproduced": "open", "fixed": "fixed", "inconclusive": "inconclusive"}
_LOGIN = re.compile(r"(?i)/(log-?in|sign-?in|signin|sso|auth(enticate)?)(/|\?|$)")


def _retest(store: Store, retest_id) -> dict:
    r = store.conn.execute("SELECT * FROM retests WHERE id=?", (str(retest_id).strip(),)).fetchone()
    if not r:
        raise OpError(f"unknown retest '{retest_id}'", "retest_not_found")
    return dict(r)


def _view(r) -> dict:
    d = dict(r)
    d["evidence_ids"] = _jlist(d["evidence_ids"])
    return redact.scrub(d)


def _scope_of(store: Store, run_id: str):
    run = store.get_run(run_id)
    return run, load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])


def _outcome(value, name="outcome") -> str:
    v = str(value or "").strip().lower()
    if v not in OUTCOMES:
        raise OpError(f"{name} must be one of {', '.join(OUTCOMES)}", "bad_input")
    return v


def remediation_status(store: Store, finding_id: str) -> dict | None:
    """The latest analyst-decided whole-finding retest as a remediation status, or None."""
    r = store.conn.execute("SELECT * FROM retests WHERE finding_id=? AND instance_id IS NULL AND status='decided' "
                           "ORDER BY decided DESC, rowid DESC LIMIT 1", (finding_id,)).fetchone()
    if not r:
        return None
    return {"status": REMEDIATION[r["outcome"]], "retest_id": r["id"], "date": r["decided"],
            "retest_run": r["retest_run_id"]}


# ------------------------------------------------------------------ plan
@op(("finding_id", "retest_run_id"), ("instance_id",),
    "Plan a retest of a validated or confirmed finding in a different run (a new, separately authorized run of an "
    "engagement whose manifest covers the finding's affected URLs; otherwise out_of_scope). Copies no permissions: "
    "the retest run needs its own authorize_active. Then send requests in that run and call record_retest, or "
    "retest_replay. The analyst decides the outcome with decide_retest.")
def plan_retest(finding_id, retest_run_id, instance_id=None):
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        if f["review_status"] not in RETESTABLE:
            raise OpError(f"finding {f['id']} is {f['review_status']}; only validated or confirmed findings are "
                          "retested", "finding_not_retestable")
        retest_run_id = str(retest_run_id).strip()
        if retest_run_id == f["run_id"]:
            raise OpError("a retest needs a different run than the one that found the issue", "same_run")
        run, scope = _scope_of(store, retest_run_id)
        inst = None
        if instance_id not in (None, ""):
            inst = store.conn.execute("SELECT * FROM finding_instances WHERE id=? AND finding_id=?",
                                      (str(instance_id).strip(), f["id"])).fetchone()
            if not inst:
                raise OpError(f"finding {f['id']} has no affected URL '{instance_id}'", "instance_not_found")
        urls = [inst["url"]] if inst else [i["url"] for i in findings.list_instances(store, f["id"])
                                           if i["status"] != "false_positive"] or [f["url"]]
        urls = [u for u in urls if u]
        if not urls:
            raise OpError(f"finding {f['id']} has no affected URL to retest", "bad_input")
        for u in urls:
            ok, why = scope.check_url(u)
            if not ok:
                raise OpError(f"{coverage.blank_query(u)} is outside the scope of run {retest_run_id}: {why}",
                              "out_of_scope")
        if store.conn.execute("SELECT 1 FROM retests WHERE finding_id=? AND COALESCE(instance_id,'')=? "
                              "AND retest_run_id=?", (f["id"], inst["id"] if inst else "", retest_run_id)).fetchone():
            raise OpError("this finding is already planned for retest in that run", "retest_exists")
        rid = "RT-" + secrets.token_hex(4)
        with store.tx():
            store.insert("retests", {"id": rid, "finding_id": f["id"], "instance_id": inst["id"] if inst else None,
                                     "original_run_id": f["run_id"], "retest_run_id": retest_run_id,
                                     "build": run["build"], "status": "planned", "evidence_ids": "[]",
                                     "proposed_by": "model", "created": now_iso()})
            store.emit(retest_run_id, "retest.planned", {"retest_id": rid, "finding_id": f["id"],
                                                         "original_run": f["run_id"]})
        out = _view(store.conn.execute("SELECT * FROM retests WHERE id=?", (rid,)).fetchone())
        out["note"] = (f"planned; nothing is sent yet. Run {retest_run_id} needs its own approval "
                       "(authorize_active) before retest_replay or send_request; the analyst decides with decide_retest")
        return out
    finally:
        store.close()


# ------------------------------------------------------------------ record
def _signin_reason(store: Store, ids: list[str], f) -> str | None:
    """A simple check for 'the page was not reached': 401/403, or a redirect to a sign-in path."""
    login_page = bool(_LOGIN.search(urlsplit(f["url"] or "").path))
    for eid in ids:
        row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        if not row or row["kind"] != "json":
            continue
        raw, state = checked_bytes(store.data_root, row)
        if state != "ok":
            raise OpError(f"evidence {eid} is {state}", "evidence_tampered" if state == "mismatch" else "evidence_not_found")
        try:
            resp = (json.loads(raw.decode("utf-8")).get("observation") or {}).get("response") or {}
        except ValueError:
            continue
        status = resp.get("status")
        if status in (401, 403):
            return f"{eid} answered {status}: the tested page was not reached (not signed in or not allowed)"
        if login_page:
            continue
        loc = ((resp.get("redirect") or {}).get("location") or "") if isinstance(status, int) and 300 <= status < 400 \
            else ""
        if _LOGIN.search(urlsplit(loc).path) or _LOGIN.search(urlsplit(resp.get("final_url") or "").path):
            return f"{eid} led to a sign-in page instead of the tested page"
    return None


def _observe(store: Store, rt: dict, f, ids: list[str], proposed: str, note: str, by: str) -> dict:
    """Store the observation and the proposed outcome. The model never sets `outcome`."""
    if rt["status"] == "decided":
        raise OpError(f"retest {rt['id']} was decided by the analyst; plan a new retest", "retest_decided")
    _own_evidence(store, rt["retest_run_id"], ids)
    reason = None
    if proposed != "inconclusive" and not ids:
        proposed, reason = "inconclusive", "no retest evidence was cited"
    elif not (proposed == "reproduced" and ids):
        if f["retest"] in ("needs_state", "one_time"):
            proposed = "inconclusive"
            reason = (f"the finding is marked {f['retest']}"
                      + (f" ({f['retest_note']})" if f["retest_note"] else "")
                      + ": a replay without that state proves nothing")
        elif proposed != "inconclusive":
            reason = _signin_reason(store, ids, f)
            if reason:
                proposed = "inconclusive"
    have = _jlist(rt["evidence_ids"])
    merged = have + [i for i in ids if i not in have]
    with store.tx():
        build = store.get_run(rt["retest_run_id"])["build"]       # the build the retest run has seen by now
        store.conn.execute("UPDATE retests SET status='observed', proposed_outcome=?, reason=?, evidence_ids=?, "
                           "note=?, proposed_by=?, build=COALESCE(?, build) WHERE id=?",
                           (proposed, reason, json.dumps(merged), note or rt["note"], by, build, rt["id"]))
        store.emit(rt["retest_run_id"], "retest.observed", {"retest_id": rt["id"], "finding_id": f["id"],
                                                            "evidence": ids, "proposed_outcome": proposed,
                                                            "reason": reason})
    out = _view(store.conn.execute("SELECT * FROM retests WHERE id=?", (rt["id"],)).fetchone())
    out["note_to_model"] = ("a proposal only: the analyst decides with decide_retest"
                            + (f"; proposed outcome changed to inconclusive because {reason}" if reason else ""))
    return out


@op(("retest_id", "evidence_ids", "proposed_outcome"), ("note",),
    "Record what the retest run showed: evidence ids from the retest run (send_request or screenshots) and your "
    "proposed_outcome (reproduced, fixed, inconclusive) with a note. It is only a proposal. It is turned into "
    "inconclusive, with a reason, when the finding's retest field is needs_state or one_time, when the evidence "
    "shows a 401/403 or a redirect to sign-in, or when there is no evidence; only reproduced backed by evidence "
    "is kept. The analyst decides with decide_retest.")
def record_retest(retest_id, evidence_ids, proposed_outcome, note=""):
    proposed = _outcome(proposed_outcome, "proposed_outcome")
    store = Store(data_root())
    try:
        rt = _retest(store, retest_id)
        return _observe(store, rt, _finding(store, rt["finding_id"]), id_list(evidence_ids), proposed,
                        _text(note, "note", 2000), "model")
    finally:
        store.close()


def _replay_source(store: Store, rt: dict, f) -> tuple[dict, str, str]:
    inst = None
    if rt["instance_id"]:
        inst = store.conn.execute("SELECT * FROM finding_instances WHERE id=?", (rt["instance_id"],)).fetchone()
    cands = (_jlist(inst["validation_evidence"]) + _jlist(inst["evidence_ids"])) if inst else []
    cands += _jlist(f["validation_evidence"]) + _jlist(f["evidence_ids"])
    for eid in dict.fromkeys(cands):
        try:
            req, row = _stored_request(store, rt["original_run_id"], eid, "evidence_id")
        except OpError:
            continue
        return req, row, eid
    raise OpError(f"finding {f['id']} has no stored send_request evidence to replay", "bad_input")


@op(("run_id", "retest_id"), ("expect_regex", "expect_status", "session"),
    "Replay the finding's original request in the retest run (same scope, budget, pause and header rules as "
    "validate_finding; run_id is the retest run and needs its own approval). Give expect_regex and/or "
    "expect_status describing the vulnerable response: a match proposes reproduced, no match proposes fixed "
    "(turned into inconclusive when the finding needs state or the replay hit a sign-in page). Records the "
    "evidence and a proposal; the analyst decides with decide_retest.", exposure="active")
def retest_replay(run_id, retest_id, expect_regex=None, expect_status=None, session=None):
    store = Store(data_root())
    try:
        rt = _retest(store, retest_id)
        if rt["retest_run_id"] != run_id:
            raise OpError(f"retest {rt['id']} belongs to run {rt['retest_run_id']}", "retest_wrong_run")
        if rt["status"] == "decided":
            raise OpError(f"retest {rt['id']} was decided by the analyst; plan a new retest", "retest_decided")
        f = _finding(store, rt["finding_id"])
        rx = probe._pattern(expect_regex)
        status = None if expect_status in (None, "") else probe._int(expect_status, "expect_status", 0, 100, 599)
        req, ev_row, src = _replay_source(store, rt, f)
        use = session if session not in (None, "") else req.get("session")
        _, got = probe.perform(store, run_id, req.get("method") or "GET", req["url"], req.get("headers") or None,
                               req.get("body") or None, f["row_id"] or ev_row or None,
                               f"retest_replay {rt['id']} of {f['id']}", session=use,
                               token_variant=probe.replay_variant(req, use))
        if rx is None and status is None:
            proposed, note = "inconclusive", f"replay of {src}; no expectation was given"
        else:
            hit = _expectation(got, rx, status)["all"]
            proposed = "reproduced" if hit else "fixed"
            note = f"replay of {src}: the vulnerable response was {'seen again' if hit else 'not seen'}"
        out = _observe(store, rt, f, [got["evidence_id"]], proposed, note, "model")
        out["replay_evidence_id"] = got["evidence_id"]
        return out
    finally:
        store.close()


# ------------------------------------------------------------------ decide (human only)
def decide_retest_with_provider(provider, retest_id, outcome, note="") -> dict:
    """Core of `decide_retest`. The provider is a parameter so tests can inject one; the registered op always
    passes the platform provider, which needs a person at this machine's popup."""
    outcome = _outcome(outcome)
    store = Store(data_root())
    try:
        rt = _retest(store, retest_id)
        f = _finding(store, rt["finding_id"])
        note = _text(note, "note", 2000)
        if rt["status"] == "decided":
            raise OpError(f"retest {rt['id']} is already decided ({rt['outcome']})", "retest_decided")
        if rt["status"] != "observed":
            raise OpError(f"retest {rt['id']} has no observation yet; record_retest or retest_replay first",
                          "retest_not_observed")
        env = store.get_engagement(store.get_run(rt["retest_run_id"])["engagement_id"])["environment"]
        proposal = {"id": rt["id"], "action": f"Record retest {rt['id']} of finding {f['id']} '{f['title']}' "
                                              f"({f['severity']}) as {outcome}",
                    "account_alias": "n/a", "environment": env, "row_id": f["row_id"] or "-",
                    "check_id": "retest decision",
                    "reason": "The analyst's outcome appears in the retest report; the original finding stays "
                              "unchanged" + (f": {note}" if note else ""),
                    "expires_at": "when answered", "effect_if_declined": "The retest stays undecided"}
        print(f"\nAIRT retest decision {rt['id']}: {proposal['action']}\n", file=sys.stderr, flush=True)
        if not provider.available():
            return {"retest_id": rt["id"], "status": "pending", "reason": "provider_unavailable"}
        try:
            answer = provider.confirm(proposal)
        except PresenceUnavailable as e:
            return {"retest_id": rt["id"], "status": "pending", "reason": f"provider_unavailable: {e}"}
        if answer != "approved":
            return {"retest_id": rt["id"], "status": "declined" if answer == "declined" else "pending",
                    "reason": answer if answer != "declined" else "analyst declined"}
        who, ts = getpass.getuser(), now_iso()
        with store.tx():
            store.conn.execute("UPDATE retests SET outcome=?, status='decided', decided_by=?, decided=?, "
                               "decision_note=? WHERE id=?", (outcome, who, ts, note or None, rt["id"]))
            store.emit(rt["retest_run_id"], "retest.decided", {"retest_id": rt["id"], "finding_id": f["id"],
                                                               "outcome": outcome, "decided_by": who, "note": note})
        return {"retest_id": rt["id"], "status": "recorded", "outcome": outcome, "decided_by": who, "decided": ts,
                "remediation_status": remediation_status(store, f["id"]),
                "finding_review_status": _finding(store, f["id"])["review_status"]}
    finally:
        store.close()


@op(("retest_id", "outcome"), ("note",),
    "HUMAN ONLY. The analyst's outcome of a retest: reproduced, fixed or inconclusive. Confirmed in a popup on this "
    "machine. A fixed outcome never closes or changes the original finding; it adds a remediation status.",
    human_only=True)
def decide_retest(retest_id, outcome, note=""):
    return decide_retest_with_provider(get_platform_provider(), retest_id, outcome, note)


@op((), ("finding_id", "run_id"),
    "List retests with their status, the model's proposed outcome and the analyst's outcome. Filter by finding_id "
    "and/or run_id (the original run or the retest run).")
def list_retests(finding_id=None, run_id=None):
    store = Store(data_root())
    try:
        where, args = [], []
        if finding_id not in (None, ""):
            where.append("finding_id=?")
            args.append(_finding(store, finding_id)["id"])
        if run_id not in (None, ""):
            store.get_run(run_id)
            where.append("(original_run_id=? OR retest_run_id=?)")
            args += [run_id, run_id]
        rows = store.conn.execute("SELECT * FROM retests" + (" WHERE " + " AND ".join(where) if where else "")  # noqa: S608
                                  + " ORDER BY created, rowid", args).fetchall()
        return {"count": len(rows), "retests": [_view(r) for r in rows]}
    finally:
        store.close()


# ------------------------------------------------------------------ report section
def _row(store: Store, d: dict, final: bool, pngs: dict, f, rt) -> dict:
    inst = None
    if rt and rt["instance_id"]:
        inst = store.conn.execute("SELECT * FROM finding_instances WHERE id=?", (rt["instance_id"],)).fetchone()
    orig = (_jlist(inst["evidence_ids"]) + _jlist(inst["validation_evidence"])) if inst else \
        _jlist(f["evidence_ids"]) + _jlist(f["validation_evidence"])
    state = rt["status"] if rt else "not retested"
    shown = bool(rt) and (rt["status"] == "decided" or not final)
    figures, ev = [], (_jlist(rt["evidence_ids"]) if shown else [])
    for eid in ev:
        row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        raw, st = checked_bytes(store.data_root, row) if row else (None, "missing")
        if st != "ok":
            if eid not in d["integrity_warnings"]:
                d["integrity_warnings"].append(eid)
        elif row["kind"] in ("png", "jpeg"):
            pngs.setdefault(eid, raw)
            figures.append({"evidence_id": eid})
    decided = bool(rt) and rt["status"] == "decided"
    return redact.scrub({
        "finding_id": f["id"], "title": f["title"], "severity": f["severity"],
        "affected": findings.endpoint_display((inst["url"] if inst else f["url"]) or "",
                                              (inst["param"] if inst else f["param"]) or ""),
        "original_evidence": list(dict.fromkeys(orig)), "retest_id": rt["id"] if rt else None,
        "retest_run": rt["retest_run_id"] if rt else None, "build": rt["build"] if rt else None,
        "date": (rt["decided"] if decided else rt["created"]) if rt else None, "state": state,
        "proposed_outcome": rt["proposed_outcome"] if shown else None,
        "outcome": rt["outcome"] if decided else None,
        "outcome_text": (rt["outcome"] if decided else "awaiting analyst decision") if rt else "not retested",
        "reason": rt["reason"] if shown else None, "note": rt["note"] if shown else None,
        "decision_note": rt["decision_note"] if decided else None, "decided_by": rt["decided_by"] if decided else None,
        "retest_evidence": ev, "figures": figures})


def report_section(store: Store, d: dict, final: bool, pngs: dict, retest_of=None) -> dict | None:
    """Rows for the report's "Retest results". Normal report: the retests of this run's findings. With retest_of:
    every confirmed finding of the original run and its retest state in this (retest) run."""
    run_id = d["header"]["run_id"]
    rows = []
    if retest_of:
        retest_of = str(retest_of).strip()
        store.get_run(retest_of)
        if retest_of == run_id:
            raise OpError("retest_of must be the original run, not this run", "bad_input")
        for f in store.conn.execute("SELECT * FROM findings WHERE run_id=? AND review_status='confirmed' "
                                    "ORDER BY rowid", (retest_of,)):
            mine = store.conn.execute("SELECT * FROM retests WHERE finding_id=? AND retest_run_id=? ORDER BY created, "
                                      "rowid", (f["id"], run_id)).fetchall()
            rows += [_row(store, d, final, pngs, f, rt) for rt in mine] or [_row(store, d, final, pngs, f, None)]
        return {"mode": "retest", "original_run": retest_of, "rows": rows}
    for rt in store.conn.execute("SELECT * FROM retests WHERE original_run_id=? ORDER BY created, rowid", (run_id,)):
        f = _finding(store, rt["finding_id"])
        if not final or f["review_status"] == "confirmed":
            rows.append(_row(store, d, final, pngs, f, rt))
    return {"mode": "original", "original_run": None, "rows": rows} if rows else None
