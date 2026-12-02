"""Findings the model can record and prove, and the analyst's final word on them.

propose_finding records a model-claimed finding (status `proposed`) backed by evidence. validate_finding
replays a stored send_request through the very same send path (airt/probe.py::perform), so scope,
window, budget, pause, method and header rules all apply, and checks an expectation plus an optional
control. triage_finding is the model's own verdict; only review_finding (human only, confirmed in the
approval popup) can set `confirmed` or `false_positive`. annotate_row attaches a model-proposed verdict
to a checklist row without touching AIRT's own verdict. recheck_scanner_findings flags scanner findings
whose URL is a 404 page.
"""
from __future__ import annotations

import getpass
import json
import math
import re
import secrets
import sys
from urllib.parse import urlsplit

from . import evidence as evidence_store
from . import findings, probe, redact
from .common import OpError, data_root, now_iso
from .ops import op, parse_row
from .scope import load_manifest
from .store import Store
from .trust.provider import PresenceUnavailable, get_platform_provider

SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("proposed", "validated", "model_false_positive", "confirmed", "false_positive", "duplicate")
HUMAN_FINAL = ("confirmed", "false_positive")
ROW_VERDICTS = ("pass", "fail", "not_applicable", "inconclusive")
MAX_TEXT = 8000


# ------------------------------------------------------------------ CVSS 3.1 base score (no dependency)
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0},
      "I": {"H": 0.56, "L": 0.22, "N": 0.0}, "A": {"H": 0.56, "L": 0.22, "N": 0.0}}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_ALLOWED = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}


def _roundup(x: float) -> float:
    n = round(x * 100000)
    return n / 100000.0 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10.0


def cvss_parse(vector: str) -> dict:
    """Validate a CVSS:3.1 vector string; returns {metric: value}. OpError(bad_input) when malformed."""
    parts = str(vector).strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise OpError("cvss_vector must start with CVSS:3.1/", "bad_input")
    metrics: dict = {}
    for p in parts[1:]:
        k, _, v = p.partition(":")
        if k not in _ALLOWED or v == "" or len(v) != 1 or v not in _ALLOWED[k] or k in metrics:
            raise OpError(f"cvss_vector has an invalid or repeated metric '{p}'", "bad_input")
        metrics[k] = v
    missing = [m for m in _METRICS if m not in metrics]
    if missing:
        raise OpError(f"cvss_vector lacks base metric(s) {missing}", "bad_input")
    return metrics


def cvss_score(vector: str) -> float:
    m = cvss_parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[m["S"]][m["PR"]] * _W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1.0) * (impact + expl), 10))


def cvss_severity(score: float) -> str:
    return ("info" if score == 0 else "low" if score < 4 else "medium" if score < 7
            else "high" if score < 9 else "critical")


# ------------------------------------------------------------------ helpers
def _text(value, name: str, limit=MAX_TEXT, required=False) -> str:
    v = "" if value is None else str(value).strip()
    if required and not v:
        raise OpError(f"{name} is required", "bad_input")
    if len(v) > limit:
        raise OpError(f"{name} is longer than {limit} characters", "bad_input")
    return redact.scrub(v)


def id_list(value, name="evidence_ids") -> list[str]:
    """A list of ids from a JSON array, a JSON string of one, or 'A,B' text."""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("["):
            try:
                value = json.loads(v)
            except ValueError as e:
                raise OpError(f"{name} must be a JSON list of ids: {e}", "bad_input")
        else:
            value = [x for x in re.split(r"[,;\s]+", v) if x]
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise OpError(f"{name} must be a list of evidence ids", "bad_input")
    return list(dict.fromkeys(x.strip() for x in value))


def _own_evidence(store: Store, run_id: str, ids: list[str], name="evidence_ids") -> None:
    for i in ids:
        r = store.conn.execute("SELECT run_id FROM evidence WHERE id=?", (i,)).fetchone()
        if not r:
            raise OpError(f"{name}: unknown evidence id '{i}'", "evidence_not_found")
        if r["run_id"] != run_id:
            raise OpError(f"{name}: evidence '{i}' belongs to another run", "evidence_wrong_run")


def _finding(store: Store, finding_id: str):
    r = store.conn.execute("SELECT * FROM findings WHERE id=?", (str(finding_id).strip(),)).fetchone()
    if not r:
        raise OpError(f"unknown finding '{finding_id}'", "finding_not_found")
    return r


def _jlist(value) -> list:
    try:
        return json.loads(value) if value else []
    except ValueError:
        return []


def _set(store: Store, finding_id: str, **cols) -> None:
    sets = ",".join(f"{k}=?" for k in cols)
    store.conn.execute(f"UPDATE findings SET {sets} WHERE id=?", [*cols.values(), finding_id])


def _editable(f) -> None:
    if f["review_status"] in HUMAN_FINAL:
        raise OpError(f"finding {f['id']} was decided by the analyst ({f['review_status']}); only the analyst "
                      "can reopen it", "already_reviewed")
    if f["review_status"] == "duplicate":
        raise OpError(f"finding {f['id']} is a duplicate of {f['duplicate_of']}; work on the original",
                      "is_duplicate")


# ------------------------------------------------------------------ propose_finding
@op(("run_id", "title", "severity", "evidence_ids"),
    ("cwe", "owasp", "cvss_vector", "url", "param", "row_id", "description", "reproduction"),
    "Record a finding you can show evidence for (status 'proposed', source 'model'). severity is critical, "
    "high, medium, low or info; evidence_ids is a list of evidence ids from this run (for example from "
    "send_request); url must be in scope; cvss_vector is CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H style. "
    "A repeat of an existing finding (same CWE or title, URL path and parameter) is marked duplicate. "
    "Then run validate_finding to prove it with a replay; only the analyst can confirm it.")
def propose_finding(run_id, title, severity, evidence_ids, cwe="", owasp="", cvss_vector="", url="", param="",
                    row_id=None, description="", reproduction=""):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        title = _text(title, "title", 200, required=True)
        sev = str(severity).strip().lower()
        if sev not in SEVERITIES:
            raise OpError(f"severity must be one of {list(SEVERITIES)}", "bad_input")
        ids = id_list(evidence_ids)
        if not ids:
            raise OpError("evidence_ids needs at least one evidence id; a finding must be provable", "bad_input")
        _own_evidence(store, run_id, ids)
        cwe = findings._norm_cwe(cwe)
        if cwe and not re.fullmatch(r"\d{1,5}", cwe):
            raise OpError("cwe must look like 79 or CWE-79", "bad_input")
        score = None
        if cvss_vector not in (None, ""):
            cvss_vector = str(cvss_vector).strip()
            score = cvss_score(cvss_vector)
        url = _text(url, "url", 2048)
        if url:
            ok, why = scope.check_url(url)
            if not ok or url.startswith(("about:", "data:")):
                raise OpError(f"url is out of scope: {why}", "out_of_scope")
        param = _text(param, "param", 200)
        if row_id not in (None, ""):
            row_id = parse_row(row_id)
            store.get_row(run_id, row_id)
        else:
            row_id = None
        dup = findings.find_duplicate(store, run_id, title=title, cwe=cwe, url=url, param=param)
        extra = {"source_kind": "model", "review_status": "duplicate" if dup else "proposed",
                 "cvss_vector": cvss_vector or None, "owasp": _text(owasp, "owasp", 100) or None,
                 "description": _text(description, "description"), "reproduction": _text(reproduction, "reproduction"),
                 "evidence_ids": json.dumps(ids), "validation_evidence": "[]", "duplicate_of": dup,
                 "row_id": row_id}
        with store.tx():
            f = findings.record_finding(store, run_id, source="model", adapter="model", live_or_fixture="live",
                                        title=title, severity=sev, cwe=cwe, url=url, param=param,
                                        evidence_id=ids[0], confidence="", scope=scope, extra=extra)
            store.emit(run_id, "finding.proposed", {"finding_id": f["id"], "severity": sev, "evidence": ids,
                                                    "duplicate_of": dup, "row_id": row_id})
        out = {"run_id": run_id, "finding_id": f["id"], "review_status": extra["review_status"],
               "severity": sev, "duplicate_of": dup, "row_id": row_id}
        if score is not None:
            out.update({"cvss_score": score, "cvss_severity": cvss_severity(score)})
        out["note"] = (f"duplicate of {dup}: recorded and linked, not counted again" if dup else
                       "recorded as proposed; run validate_finding to prove it, the analyst confirms with review_finding")
        return out
    finally:
        store.close()


# ------------------------------------------------------------------ validate_finding
def _header_text(headers) -> str:
    return "\n".join(f"{k}: {v}" for k, v in headers)


def _expectation(detail: dict, rx, status) -> dict:
    got = {}
    if status is not None:
        got["status"] = detail["status"] == status
    if rx is not None:
        got["regex"] = bool(rx.search(detail["text"]) or rx.search(_header_text(detail["headers"])))
    got["all"] = all(got.values())
    return got


def _stored_request(store: Store, run_id: str, evidence_id: str, name: str) -> tuple[dict, str]:
    _own_evidence(store, run_id, [evidence_id], name)
    row = store.conn.execute("SELECT path,kind FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    try:
        if row["kind"] != "json":
            raise ValueError("not a JSON evidence")
        doc = evidence_store.read_json(store.data_root, row["path"])
    except (OSError, ValueError):
        raise OpError(f"{name} {evidence_id} is not a send_request evidence", "bad_input")
    req = (doc.get("observation") or {}).get("request")
    if doc.get("adapter") != "send_request" or not isinstance(req, dict) or not req.get("url"):
        raise OpError(f"{name} {evidence_id} is not a send_request evidence", "bad_input")
    return req, doc.get("row") or ""


@op(("run_id", "finding_id", "evidence_id"), ("expect_regex", "expect_status", "control_evidence_id", "session"),
    "Prove a finding: AIRT replays the stored request of a send_request evidence (same scope, budget, "
    "pause and header rules as send_request) and checks expect_regex (matches the full response body or "
    "headers) and/or expect_status. control_evidence_id is a harmless send_request that is replayed too; "
    "the expectation must NOT match it. session (a cookie jar name) replays as that signed-in user; "
    "without it each replay reuses the session its stored request used, if any. On success the finding "
    "becomes 'validated'.", exposure="active")
def validate_finding(run_id, finding_id, evidence_id, expect_regex=None, expect_status=None,
                     control_evidence_id=None, session=None):
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        if f["run_id"] != run_id:
            raise OpError(f"finding {finding_id} belongs to another run", "finding_wrong_run")
        _editable(f)
        rx = probe._pattern(expect_regex)
        status = None if expect_status in (None, "") else probe._int(expect_status, "expect_status", 0, 100, 599)
        if rx is None and status is None:
            raise OpError("give expect_regex and/or expect_status", "bad_input")
        req, ev_row = _stored_request(store, run_id, evidence_id, "evidence_id")
        control = None
        if control_evidence_id not in (None, ""):
            control = _stored_request(store, run_id, control_evidence_id, "control_evidence_id")[0]
        row_id = f["row_id"] or ev_row or None
        purpose = f"validate_finding {f['id']}"

        def replay(r):
            return probe.perform(store, run_id, r.get("method") or "GET", r["url"], r.get("headers") or None,
                                 r.get("body") or None, row_id, purpose,
                                 session=session if session not in (None, "") else r.get("session"))

        _, main = replay(req)
        new_ids, checks = [main["evidence_id"]], {"expectation": _expectation(main, rx, status)}
        passed, why = checks["expectation"]["all"], ""
        if not passed:
            why = f"expectation not met on the replay (status {main['status']}): {checks['expectation']}"
        elif control is not None:
            _, ctl = replay(control)
            new_ids.append(ctl["evidence_id"])
            checks["control"] = _expectation(ctl, rx, status)
            if checks["control"]["all"]:
                passed, why = False, "the control request also matched the expectation, so it proves nothing"
        have = _jlist(f["validation_evidence"])
        with store.tx():
            if passed:
                _set(store, f["id"], review_status="validated", triage_note=None,
                     validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
                if evidence_id not in _jlist(f["evidence_ids"]):
                    _set(store, f["id"], evidence_ids=json.dumps(_jlist(f["evidence_ids"]) + [evidence_id]))
            else:
                _set(store, f["id"], triage_note=_text(f"validation failed: {why}"[:1000], "note", 1000),
                     validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
            store.emit(run_id, "finding.validated" if passed else "finding.validation_failed",
                       {"finding_id": f["id"], "evidence": new_ids, "checks": checks})
        return redact.scrub({"run_id": run_id, "finding_id": f["id"], "passed": passed,
                             "review_status": "validated" if passed else f["review_status"],
                             "replay_evidence_ids": new_ids, "checks": checks, "note": why or
                             "validated by replay; the analyst still confirms with review_finding"})
    finally:
        store.close()


# ------------------------------------------------------------------ triage_finding
@op(("finding_id", "verdict"), ("evidence_ids", "note"),
    "Your own verdict on a finding: confirmed or false_positive, with the evidence ids that show it. "
    "'confirmed' becomes 'validated' only when the evidence includes a validate_finding replay; "
    "otherwise it stays 'proposed' and the note says so. false_positive becomes 'model_false_positive'. "
    "The analyst has the final word (review_finding).")
def triage_finding(finding_id, verdict, evidence_ids=None, note=""):
    verdict = str(verdict).strip().lower()
    if verdict not in ("confirmed", "false_positive"):
        raise OpError("verdict must be confirmed or false_positive", "bad_input")
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        _editable(f)
        ids = id_list(evidence_ids)
        _own_evidence(store, f["run_id"], ids)
        note = _text(note, "note", 2000)
        validation = _jlist(f["validation_evidence"])
        if verdict == "false_positive":
            status, msg = "model_false_positive", note
        elif f["review_status"] == "validated" or set(ids) & set(validation):
            status, msg = "validated", note
        else:
            status = "proposed"
            msg = (note + " " if note else "") + ("[not validated: no validate_finding replay among the evidence; "
                                                  "run validate_finding]")
        have = _jlist(f["evidence_ids"])
        with store.tx():
            _set(store, f["id"], review_status=status, triage_note=msg or None,
                 evidence_ids=json.dumps(have + [i for i in ids if i not in have]))
            store.emit(f["run_id"], "finding.triaged", {"finding_id": f["id"], "verdict": verdict,
                                                        "review_status": status, "evidence": ids})
        return {"finding_id": f["id"], "verdict": verdict, "review_status": status,
                "validated": status == "validated", "note": msg}
    finally:
        store.close()


# ------------------------------------------------------------------ review_finding (human only)
def review_finding_with_provider(provider, finding_id, decision, note="") -> dict:
    """Core of `review_finding`. The provider is a parameter so tests can inject one; the registered op
    always passes the platform provider, which needs a person at this machine's popup."""
    decision = str(decision).strip().lower()
    if decision not in ("confirmed", "false_positive", "reopen"):
        raise OpError("decision must be confirmed, false_positive or reopen", "bad_input")
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        note = _text(note, "note", 2000)
        proposal = {"id": f["id"], "action": f"Mark finding {f['id']} '{f['title']}' ({f['severity']}) as {decision}",
                    "account_alias": "n/a", "environment": store.get_engagement(
                        store.get_run(f["run_id"])["engagement_id"])["environment"],
                    "row_id": f["row_id"] or "-", "check_id": "finding review",
                    "reason": "The analyst's decision is final and appears in the report" + (f": {note}" if note else ""),
                    "expires_at": "when answered", "effect_if_declined": "The finding status stays unchanged"}
        print(f"\nAIRT finding review {f['id']}: {proposal['action']}\n", file=sys.stderr, flush=True)
        if not provider.available():
            return {"finding_id": f["id"], "status": "pending", "reason": "provider_unavailable"}
        try:
            answer = provider.confirm(proposal)
        except PresenceUnavailable as e:
            return {"finding_id": f["id"], "status": "pending", "reason": f"provider_unavailable: {e}"}
        if answer != "approved":
            return {"finding_id": f["id"], "status": "declined" if answer == "declined" else "pending",
                    "reason": answer if answer != "declined" else "analyst declined"}
        status = "proposed" if decision == "reopen" else decision
        who, ts = getpass.getuser(), now_iso()
        with store.tx():
            _set(store, f["id"], review_status=status, reviewer=who, reviewed_at=ts,
                 triage_note=note or f["triage_note"])
            store.emit(f["run_id"], "finding.reviewed", {"finding_id": f["id"], "decision": decision,
                                                         "review_status": status, "reviewer": who, "note": note})
        return {"finding_id": f["id"], "status": "recorded", "review_status": status, "reviewer": who,
                "reviewed_at": ts}
    finally:
        store.close()


@op(("finding_id", "decision"), ("note",),
    "HUMAN ONLY. The analyst's final word on a finding: confirmed, false_positive or reopen. Confirmed in a "
    "popup on this machine; records the reviewer and time.", human_only=True)
def review_finding(finding_id, decision, note=""):
    return review_finding_with_provider(get_platform_provider(), finding_id, decision, note)


# ------------------------------------------------------------------ recheck_scanner_findings
_STOP_CODES = ("budget_exhausted", "run_not_active", "out_of_window", "active_not_authorized",
               "model_requests_disabled")


@op(("run_id",), (),
    "Re-check high and critical scanner findings: GET each finding's URL once (same rules and budget as "
    "send_request) and flag it as a likely false positive when it returns 404 or the same bytes as the "
    "site's not-found page. Returns the list.", exposure="active")
def recheck_scanner_findings(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        todo = [r for r in store.conn.execute(
            "SELECT * FROM findings WHERE run_id=? AND COALESCE(source_kind,'tool')='tool' AND url!='' "
            "AND COALESCE(review_status,'proposed')!='duplicate' ORDER BY rowid", (run_id,))
            if str(r["severity"]).strip().lower() in ("high", "critical")]
        notfound: dict = {}               # origin -> detail of the not-found probe (or None)
        results, stopped = [], None
        for f in todo:
            item = {"finding_id": f["id"], "url": f["url"], "checked": False, "likely_false_positive": None}
            results.append(item)
            if stopped:
                item["skipped"] = stopped
                continue
            try:
                _, got = probe.perform(store, run_id, "GET", f["url"], purpose=f"recheck {f['id']}",
                                       row_id=f["row_id"])
                p = urlsplit(f["url"])
                origin = f"{p.scheme}://{p.netloc}"
                if origin not in notfound:
                    try:
                        notfound[origin] = probe.perform(store, run_id, "GET",
                                                         f"{origin}/airt-404-probe-{secrets.token_hex(6)}",
                                                         purpose="recheck not-found probe")[1]
                    except OpError as e:
                        if e.code in _STOP_CODES:
                            raise
                        notfound[origin] = None
            except OpError as e:
                item["skipped"] = e.code
                if e.code in _STOP_CODES:
                    stopped = e.code
                continue
            item.update({"checked": True, "status": got["status"], "evidence_id": got["evidence_id"]})
            ref, reason = notfound.get(origin), None
            if got["status"] == 404:
                reason = "the URL returns 404 (not found), so the scanner's evidence does not point at a real page"
            elif ref is not None and got["body_sha256"] == ref["body_sha256"]:
                reason = (f"the response is byte-identical to the site's not-found page (status {ref['status']} "
                          "for a random path)")
            if reason:
                with store.tx():
                    _set(store, f["id"], likely_false_positive=reason)
                    store.emit(run_id, "finding.likely_false_positive", {"finding_id": f["id"], "reason": reason,
                                                                         "evidence": got["evidence_id"]})
                item["likely_false_positive"] = reason
        return {"run_id": run_id, "rechecked": sum(1 for r in results if r["checked"]), "candidates": len(results),
                "flagged": sum(1 for r in results if r["likely_false_positive"]), "stopped_reason": stopped,
                "findings": results}
    finally:
        store.close()


# ------------------------------------------------------------------ annotate_row
@op(("run_id", "row_id", "proposed_verdict"), ("evidence_ids", "note"),
    "Attach your proposed verdict (pass, fail, not_applicable, inconclusive) and evidence ids to a "
    "checklist row. It is shown next to AIRT's own verdict as 'model-proposed' and never replaces it.")
def annotate_row(run_id, row_id, proposed_verdict, evidence_ids=None, note=""):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        rid = parse_row(row_id)
        row = store.get_row(run_id, rid)
        verdict = str(proposed_verdict).strip().lower()
        if verdict not in ROW_VERDICTS:
            raise OpError(f"proposed_verdict must be one of {list(ROW_VERDICTS)}", "bad_input")
        ids = id_list(evidence_ids)
        _own_evidence(store, run_id, ids)
        note = _text(note, "note", 2000)
        with store.tx():
            store.insert("row_annotations", dict(run_id=run_id, row_id=rid, proposed_verdict=verdict,
                                                 evidence_ids=json.dumps(ids), note=note, author="model",
                                                 created_at=now_iso()))
            store.emit(run_id, "row.annotated", {"row": rid, "proposed_verdict": verdict, "evidence": ids})
        return {"run_id": run_id, "row_id": rid, "model_proposed": verdict, "airt_verdict": row["verdict"],
                "note": "shown as model-proposed; AIRT's own verdict is unchanged"}
    finally:
        store.close()


def latest_annotations(store: Store, run_id: str) -> dict:
    """row_id -> newest annotation (latest wins)."""
    out = {}
    for r in store.conn.execute("SELECT * FROM row_annotations WHERE run_id=? ORDER BY rowid", (run_id,)):
        out[r["row_id"]] = {"proposed_verdict": r["proposed_verdict"], "evidence_ids": _jlist(r["evidence_ids"]),
                            "note": r["note"] or "", "author": r["author"], "created_at": r["created_at"]}
    return out


__all__ = ["propose_finding", "validate_finding", "triage_finding", "review_finding", "annotate_row",
           "recheck_scanner_findings", "cvss_score"]
