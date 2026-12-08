"""Changes seen during the test: a finding that reproduced earlier in the run and does not now.

Defenders may fix or block a weakness while AIRT tests, and nobody sends AIRT a verdict. `recheck_findings` replays the
requests of a finding's successful validations, once each and exactly as `validate_finding` did, and applies the
expectation that validation stored (`finding.validated` carries `expect`). A finding can be proved at several URLs: each
distinct replayed request (method and URL) is its own check. Each answer is one `finding.rechecked` event: holds or
changed. A replay that cannot be sent is one `finding.recheck_failed` event (no answer). Nothing here changes a
finding's validation, review status or severity, and nothing here retries a request in another shape: one identical
replay per check. `list_drift` and the report read the events back."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from . import infra_validate, probe, redact, review, waf
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

EVENT = "finding.rechecked"
FAILED = "finding.recheck_failed"
VALIDATED = "finding.validated"
GAP = timedelta(minutes=5)             # the least time between two checks of one finding and request
SWEEP_MAX = 20                         # replays per sweep
DEAD = ("duplicate", "false_positive", "model_false_positive")
# Codes of a refused replay that concern the whole run, not that one request (airt/probe.py perform): model requests
# off for the engagement, no run approval or an expired one, the run paused or stopped, outside the engagement window,
# a request budget used up, and the target hold after consecutive network errors. A sweep stops at the first of these.
# Every other code (out_of_scope, method_blocked, not_found for a dropped session, network_error, ...) concerns one
# request: it is recorded as a failed attempt and the sweep goes on.
RUN_STOP_CODES = ("model_requests_disabled", "active_not_authorized", "run_not_active", "out_of_window",
                  "budget_exhausted", "target_unavailable")
CHANGED_NOTE = ("{n} finding(s) reproduced earlier and do not now. The defenders may have fixed or blocked them. Do "
                "not try to get around the change: it is recorded, move on to other work.")
SESSION_NOTE = (" A changed answer that used a signed-in session can also mean the session ended: check it with "
                "session_list, sign in again with the same test account if it did, and recheck once after the wait.")
STATUS_NOTE = (" {n} answer(s) had no stored pattern: the same status came back, which does not show the proof is "
               "still there. Validate such a finding again with a pattern to recheck it properly.")
FAILED_NOTE = (" {n} replay(s) could not be sent and are listed under failed (recorded; they count for the wait "
               "between checks).")


def _ts(value) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _key(req: dict) -> tuple[str, str]:
    return str(req.get("method") or "GET").upper(), str(req.get("url") or "")


def _target(url) -> str:
    """The replayed URL with its query and fragment removed."""
    p = urlsplit(str(url or ""))
    return redact.scrub(f"{p.scheme}://{p.netloc}{p.path}")


class _State:
    """What the run's events say: the HTTP validations of each finding by replayed request, and every attempt."""

    def __init__(self, store: Store, run_id: str):
        self.http: dict[str, dict[tuple, dict]] = {}       # finding -> (method, url) -> latest validation
        self.other: set[str] = set()                       # findings with a validation that is not an HTTP replay
        self.rechecks: dict[tuple, list[dict]] = {}        # (finding, key) -> answers, oldest first
        self.failures: dict[tuple, list[dict]] = {}        # (finding, key) -> failed attempts
        cache: dict[str, tuple | None] = {}

        def key_of(evidence_id, target) -> tuple:
            if evidence_id not in cache:
                try:
                    cache[evidence_id] = _key(review._stored_request(store, run_id, str(evidence_id), "evidence_id")[0])
                except OpError:
                    cache[evidence_id] = None
            return cache[evidence_id] or ("", str(target or ""))

        for ts, p in store.events(run_id, VALIDATED):
            fid, evidence = str(p.get("finding_id")), p.get("evidence") or []
            if p.get("method") == "recheck" or not evidence or infra_validate.is_recon_evidence(store, evidence[0]):
                self.other.add(fid)                        # a scan re-check: never replaced by or replacing a replay
                continue
            try:
                req, ev_row = review._stored_request(store, run_id, evidence[0], "evidence_id")
            except OpError:
                self.other.add(fid)
                continue
            self.http.setdefault(fid, {})[_key(req)] = {"ts": ts, "payload": p, "req": req, "ev_row": ev_row}
        for kind, into in ((EVENT, self.rechecks), (FAILED, self.failures)):
            for _, p in store.events(run_id, kind):
                into.setdefault((str(p.get("finding_id")), key_of(p.get("baseline_evidence_id"), p.get("target"))),
                                []).append(p)

    def attempts(self, fid: str, key: tuple) -> list[str]:
        return sorted(str(p.get("checked_at") or "") for p in
                      self.rechecks.get((fid, key), []) + self.failures.get((fid, key), []))


def _plan(entry: dict, attempts: list[str], now: datetime) -> tuple[str, str]:
    """('ok', '') when this validated request can be rechecked now, else (reason code, message)."""
    payload = entry["payload"]
    fid = payload.get("finding_id")
    if not isinstance(payload.get("expect"), dict):
        return "no_expectation", (f"finding {fid} was validated before AIRT stored the expectation; validate it "
                                  "again to recheck it")
    if payload["expect"].get("decision"):
        return "no_expectation", (f"finding {fid} was validated by decision replay: one replay of an answer that "
                                  "varies shows nothing. Run validate_finding again with the same decision "
                                  "arguments to recheck it")
    if payload["expect"].get("withheld"):
        return "no_expectation", (f"finding {fid} was validated with a pattern AIRT does not keep (it holds a "
                                  "secret); it cannot be rechecked")
    last = _ts(attempts[-1]) if attempts else None
    if last and now - last < GAP:
        return "recheck_too_soon", (f"finding {fid} ({_target(entry['req'].get('url'))}) was checked at {attempts[-1]}; "
                                    f"wait {int(GAP.total_seconds() // 60)} minutes between checks")
    return "ok", ""


def _recheck(store: Store, run_id: str, finding: dict, entry: dict) -> dict:
    """One identical replay of the validation's request, judged by its stored expectation. Records one event."""
    payload, req = entry["payload"], entry["req"]
    baseline, expect = payload["evidence"][0], payload["expect"]
    rx = probe._pattern(expect.get("regex"))
    status = expect.get("status")
    row_id = finding["row_id"] or entry["ev_row"] or None
    _, got = probe.perform(store, run_id, req.get("method") or "GET", req["url"], req.get("headers") or None,
                           req.get("body") or None, row_id, f"recheck_findings {finding['id']}",
                           session=req.get("session"), token_variant=probe.replay_variant(req, req.get("session")))
    holds = bool(review._expectation(got, rx, status)["all"])
    blocked = waf.classify(got.get("status"), got.get("headers"), got.get("text")) is not None
    record = {"finding_id": finding["id"], "outcome": "holds" if holds else "changed",
              "evidence_id": got["evidence_id"], "baseline_evidence_id": baseline, "http_status": got.get("status"),
              "blocked": blocked, "session": req.get("session") or None, "target": _target(req["url"]),
              "basis": "pattern" if expect.get("regex") else "status", "checked_at": now_iso()}
    store.emit(run_id, EVENT, record)
    return {k: record[k] for k in ("finding_id", "outcome", "evidence_id", "http_status", "blocked", "session",
                                   "target", "basis", "checked_at")}


def _failed(store: Store, run_id: str, finding: dict, entry: dict, code: str) -> dict:
    store.emit(run_id, FAILED, {"finding_id": finding["id"], "code": code, "target": _target(entry["req"].get("url")),
                                "baseline_evidence_id": entry["payload"]["evidence"][0], "checked_at": now_iso()})
    return {"finding_id": finding["id"], "code": code}


@op(("run_id",), ("finding_id",),
    "Check again whether a proven finding still reproduces, once, and record the answer. AIRT replays each request "
    "that a successful validation of the finding proved (a finding proved at several URLs has several, each replayed "
    "once) exactly as it was (same scope, budget, pause and header rules as validate_finding) and applies the "
    "expectation that validation stored. holds: it still reproduces. changed: it does not now; the defenders may have "
    "fixed or blocked it, and blocked says the answer is a firewall block. Each row of the result carries its target "
    "(the URL without its query) and its basis: pattern when the validation had a pattern, status when it checked "
    "only the HTTP status; a holds answer on basis status shows only that the same status came back, not that the "
    "proof is still there, so validate such a finding again with a pattern. The finding's validation, review status "
    "and severity never change, and the replay is never altered, repeated or retried to get around a change: record "
    "it and move on. With finding_id it replays every due request of that finding (recheck_too_soon when none is "
    "due, not_validated without a successful validation, no_expectation when it was validated before the expectation "
    "was stored); a replay the rules refuse is an error and nothing is recorded for it. Without finding_id it checks "
    "every validated request not checked in the last 5 minutes, oldest check first, at most 20 replays per call; "
    "skipped counts the ones not due and deferred the ones over the cap. In a sweep, a refusal that concerns the whole "
    "run (budget used up, run paused or stopped, run not authorized, outside the window, model requests off, target hold) "
    "stops the sweep and says stopped_by. Any other refusal concerns one request, for example a dropped session: it "
    "is recorded as a failed attempt (finding.recheck_failed), listed under failed, counts for the wait and for the "
    "order, and the sweep goes on.", exposure="active")
def recheck_findings(run_id, finding_id=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        now = datetime.now(timezone.utc)
        st = _State(store, run_id)
        checked: list[dict] = []
        failed: list[dict] = []
        skipped = deferred = 0
        stopped_by = None
        if finding_id not in (None, ""):
            f = dict(review._finding(store, finding_id))
            if f["run_id"] != run_id:
                raise OpError(f"finding {f['id']} belongs to another run", "finding_wrong_run")
            if f["review_status"] in DEAD:
                raise OpError(f"finding {f['id']} is {f['review_status']}", "bad_input")
            keys = st.http.get(f["id"])
            if not keys:
                raise OpError(f"finding {f['id']} has no successful validation of a request to replay (run "
                              "validate_finding; a scan re-check is not replayed here)", "not_validated")
            todo, reasons = [], []
            for key, entry in keys.items():
                why, message = _plan(entry, st.attempts(f["id"], key), now)
                if why == "ok":
                    todo.append(entry)
                else:
                    reasons.append((why, message))
            if not todo:
                pick = next((r for r in reasons if r[0] == "recheck_too_soon"), reasons[0])
                raise OpError(pick[1], pick[0])
            for entry in todo:
                checked.append(_recheck(store, run_id, f, entry))
        else:
            due: list[tuple[str, dict, dict]] = []
            for f in (dict(r) for r in store.conn.execute("SELECT * FROM findings WHERE run_id=? ORDER BY rowid", (run_id,))):
                if f["review_status"] in DEAD:
                    continue
                keys = st.http.get(f["id"])
                if not keys:
                    skipped += f["id"] in st.other         # validated by a scan re-check: not replayed here
                    continue
                for key, entry in keys.items():
                    attempts = st.attempts(f["id"], key)
                    if _plan(entry, attempts, now)[0] == "ok":
                        due.append((attempts[-1] if attempts else "", f, entry))   # never tried first, then the oldest
                    else:
                        skipped += 1
            due.sort(key=lambda t: t[0])
            deferred = max(0, len(due) - SWEEP_MAX)
            for _, f, entry in due[:SWEEP_MAX]:
                try:
                    checked.append(_recheck(store, run_id, f, entry))
                except OpError as e:
                    if e.code in RUN_STOP_CODES:
                        stopped_by = e.code
                        break
                    failed.append(_failed(store, run_id, f, entry, e.code))
        changed = sum(1 for c in checked if c["outcome"] == "changed")
        n_findings = len({c["finding_id"] for c in checked if c["outcome"] == "changed"})
        holds = [c for c in checked if c["outcome"] == "holds"]
        weak = sum(1 for c in holds if c["basis"] == "status")
        if changed:
            note = CHANGED_NOTE.format(n=n_findings)
        elif checked:
            note = ("Every finding checked still reproduces." if not weak
                    else "Every request checked got the expected answer.")
        else:
            note = "Nothing was due for a check."
        if failed:
            note += FAILED_NOTE.format(n=len(failed))
        if any(c["outcome"] == "changed" and c["session"] and not c["blocked"] for c in checked):
            note += SESSION_NOTE
        if weak:
            note += STATUS_NOTE.format(n=weak)
        out = {"run_id": run_id, "checked": checked, "failed": failed, "changed": changed, "skipped": skipped,
               "deferred": deferred, "note": note}
        if stopped_by:
            out["stopped_by"] = stopped_by
        return out
    finally:
        store.close()


def drift(store: Store, run_id: str) -> dict:
    """{"findings": [...], "counts": {...}, "unchecked": n, "failed": [...]}: one row per finding and replayed request."""
    st = _State(store, run_id)
    rows = []
    for (fid, key), checks in st.rechecks.items():
        r = store.conn.execute("SELECT title, severity FROM findings WHERE id=? AND run_id=?", (fid, run_id)).fetchone()
        if not r:
            continue
        streak = None                                         # the first check of the current run of changed results
        for c in checks:
            streak = (streak or c.get("checked_at")) if c.get("outcome") == "changed" else None
        last = checks[-1]
        rows.append({"finding_id": fid, "target": last.get("target") or _target(key[1]), "title": r["title"],
                     "severity": r["severity"], "validated_at": (st.http.get(fid, {}).get(key) or {}).get("ts"),
                     "checks": len(checks), "last_checked_at": last.get("checked_at"),
                     "state": "changed" if last.get("outcome") == "changed" else "holding", "changed_at": streak,
                     "blocked": bool(last.get("blocked")), "http_status": last.get("http_status"),
                     "basis": last.get("basis"), "evidence_id": last.get("evidence_id")})
    status = {r["id"]: r["review_status"] for r in store.conn.execute(
        "SELECT id, review_status FROM findings WHERE run_id=?", (run_id,))}
    unchecked = 0
    for fid, keys in st.http.items():
        if fid not in status or status[fid] in DEAD:
            continue
        if any(isinstance(e["payload"].get("expect"), dict) and not e["payload"]["expect"].get("withheld")
               and not e["payload"]["expect"].get("decision")          # rechecked by validating again, not here
               and (fid, k) not in st.rechecks for k, e in keys.items()):
            unchecked += 1
    latest: dict[str, dict] = {}                              # per finding: the latest failure nothing later answered
    for (fid, key), fails in st.failures.items():
        at = str(fails[-1].get("checked_at") or "")
        if any(str(c.get("checked_at") or "") > at for c in st.rechecks.get((fid, key), [])):
            continue
        if fid not in latest or at > latest[fid]["at"]:
            latest[fid] = {"finding_id": fid, "code": fails[-1].get("code"), "at": at}
    counts = {"holding": sum(1 for x in rows if x["state"] == "holding"),
              "changed": sum(1 for x in rows if x["state"] == "changed"),
              "findings_changed": len({x["finding_id"] for x in rows if x["state"] == "changed"})}
    return {"findings": rows, "counts": counts, "unchecked": unchecked, "failed": list(latest.values())}


def report_data(store: Store, run_id: str) -> list[dict]:
    """What the report's "Changes seen during the test" table needs: one row per rechecked finding and request."""
    return drift(store, run_id)["findings"]


@op(("run_id",), (),
    "What recheck_findings has seen in this run. One row for each finding and replayed request (target, the URL "
    "without its query) rechecked at least once: finding_id, target, title, severity, validated_at, the number of "
    "checks, last_checked_at, state (holding when the latest check holds, changed when it does not), changed_at (the "
    "time of the first check of the current run of changed results, else null), blocked (the latest answer was a "
    "firewall block), http_status, basis (pattern, or status when the validation checked only the HTTP status: a "
    "holding row then shows only that the same status came back) and the latest evidence_id. Also counts {holding, "
    "changed, findings_changed} (rows, rows, and distinct findings with a changed row), unchecked (validated findings "
    "with a request never rechecked) and failed: for each finding the latest replay that could not be sent and has "
    "no later answer, as {finding_id, code, at}. Reads only; sends nothing.", exposure="passive")
def list_drift(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        return {"run_id": run_id, **drift(store, run_id)}
    finally:
        store.close()
