"""Critique gates: deterministic checks on the model's own findings, run before the analyst sees them.

`critique_findings` evaluates every proposed or validated model finding of a run against twelve gates (G1-G9, G11,
G12; G10, open hints, is added by the operation), stores
PASS/FAIL with a reason per gate, and changes nothing else. `coverage_status` evaluates the same gates live and
lists findings with a FAIL as incomplete, so the model keeps working until each one is fixed or withdrawn. The
report shows the result as a "Reviewer checks" box per finding. Scanner findings (source tool) are leads and are
not critiqued here. Nothing in this module sends traffic or decides a verdict: it only reads.
"""
from __future__ import annotations

import json
import re

from . import coverage, findings, impact_step, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

GATES = {
    "G1": "Hygiene-only issue rated above Low",
    "G2": "Speculative claim without proving evidence",
    "G3": "Dismissal notes without a browser attempt or WAF evidence",
    "G4": "Class playbook skill not read in this run",
    "G5": "Severity above the CVSS band without a severity note",
    "G6": "Single instance while the class has untested surfaces",
    "G7": "Validated without a control request",
    "G8": "Duplicate path of another finding",
    "G9": "Report fields or figures missing",
    "G11": "High or Critical severity on a claim nobody verified",
    "G12": "Proved finding with no impact step, chain or stop line",
}
RUN_GATES = {"G10": "Hints neither tested nor dismissed"}      # run-level: warns, never blocks a finding
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEAD_STATUSES = ("tested_clean", "not_applicable")
HYGIENE_CWES = {"16", "693", "1021", "1004", "614", "524", "525", "1275", "346"}
_HYGIENE = re.compile(
    r"missing (security )?headers?|x-frame-options|clickjacking|strict-transport|\bhsts\b|content-security-policy|"
    r"\bcsp\b|x-content-type|referrer-policy|permissions-policy|httponly|secure flag|samesite|cookie (flag|attribute)|"
    r"server (banner|header|version)|version disclosure|x-powered-by|cache-control|autocomplete|banner|"
    r"security header", re.I)
_SPECULATION = re.compile(r"\b(could|might|possibly|future work)\b", re.I)
_DEAD = re.compile(r"not vulnerable|\bdead\b|unreachable|not exploitable|not affected|no longer (exist|work|reachable)",
                   re.I)
_WAF = re.compile(r"\bwaf\b|web application firewall", re.I)
LIVE = ("proposed", "validated")


def _gate(code: str, ok: bool, reason: str) -> dict:
    return {"gate": code, "name": GATES[code], "result": "PASS" if ok else "FAIL", "reason": reason}


def finding_class(store: Store, f) -> str | None:
    return coverage.finding_class(store, f)


def _skills_read(store: Store, run_id: str) -> set[str]:
    out = set()
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='skill.read'", (run_id,)):
        try:
            out.add(str(json.loads(r["payload_json"]).get("name")))
        except ValueError:
            continue
    return out


def _band(f):
    from . import review
    vec = f.get("cvss_vector") or ""
    try:
        if str(vec).startswith("CVSS:4.0/"):
            return review.cvss_severity(float(f["cvss_score"])) if f.get("cvss_score") is not None else None
        return review.cvss_severity(review.cvss_score(vec)) if vec else None
    except (OpError, TypeError, ValueError):
        return None


def _cells(store: Store, run_id: str, cls: str) -> list:
    return store.conn.execute("SELECT * FROM coverage WHERE run_id=? AND vuln_class=?", (run_id, cls)).fetchall()


def _dismissal_problem(store: Store, c) -> bool:
    note = str(c["note"] or "")
    if not _DEAD.search(note) or _WAF.search(note):
        return False
    for ev in json.loads(c["evidence_ids"] or "[]"):
        r = store.conn.execute("SELECT adapter FROM evidence WHERE id=?", (ev,)).fetchone()
        if r and str(r["adapter"] or "").startswith("browser"):
            return False
    return True


def evaluate_run(store: Store, run_id: str, statuses=LIVE) -> dict:
    """{finding_id: {finding_id, title, severity, review_status, gates: [...], fails: [codes]}} for the run's live
    model findings. Reads only."""
    allf = findings.list_findings(store, run_id)
    live = [f for f in allf if (f.get("source_kind") or "tool") == "model"
            and (f.get("review_status") or "proposed") in statuses]
    if not live:
        return {}
    skills, controlled = _skills_read(store, run_id), findings.controlled_ids(store, run_id)
    shown = findings.demonstrated_ids(store, run_id)
    no_impact = {s["finding_id"] for s in impact_step.state(store, run_id) if s["status"] == "open"}
    try:
        from . import review_skills
        existing = set(review_skills.names())
    except Exception:
        existing = set()
    pos = {f["id"]: n for n, f in enumerate(allf)}
    others = [f for f in allf if (f.get("review_status") or "proposed") not in
              ("duplicate", "false_positive", "model_false_positive")]
    out = {}
    for f in live:
        cls, status = finding_class(store, f), f.get("review_status") or "proposed"
        sev = str(f.get("severity") or "").strip().lower()
        gates = []
        # G1
        text = f"{f['title']} {f.get('description') or ''}"
        hygiene = str(findings._norm_cwe(f["cwe"])) in HYGIENE_CWES or bool(_HYGIENE.search(f["title"]))
        gates.append(_gate("G1", not (hygiene and SEV_RANK.get(sev, 0) > 1),
                           f"a header, cookie-flag or banner issue is rated {sev}; hygiene issues are Low at most"
                           if hygiene and SEV_RANK.get(sev, 0) > 1 else "not a hygiene-only issue, or rated Low or below"))
        # G2
        words = sorted({m.group(1).lower() for m in _SPECULATION.finditer(text)})
        proved = status == "validated" or bool(json.loads(f.get("validation_evidence") or "[]"))
        gates.append(_gate("G2", not words or proved,
                           f"the claim says {words} and no validate_finding replay proves it; state only what the "
                           "evidence shows, or validate it" if words and not proved else
                           "no speculative wording, or the claim is proved by a replay"))
        # G3
        weak = [c for c in _cells(store, run_id, cls) if c["status"] in DEAD_STATUSES
                and _dismissal_problem(store, c)] if cls else []
        gates.append(_gate("G3", not weak,
                           f"{len(weak)} {cls} cell(s) were dismissed as not vulnerable/dead/unreachable with no "
                           "browser attempt and no WAF evidence (surfaces "
                           + ", ".join(sorted({c['surface_id'] for c in weak})[:6]) + "); retry in the browser "
                           "(browser_interact) or record the WAF evidence" if weak else
                           "no unsupported dismissals in this class"))
        # G4
        skill = coverage.playbook_skill(cls) if cls else None
        # Only enforceable when this run's client reads skills through read_skill (the built-in chat). Claude Code and
        # Codex open skill files directly, which AIRT cannot see: there G4 is informational, never a blocking FAIL.
        need = bool(skill) and skill in existing and bool(skills)
        gates.append(_gate("G4", not need or skill in skills,
                           f"the playbook {skill} was not read in this run (read_skill with run_id) before testing "
                           "and reporting this class" if need and skill not in skills else
                           "playbook read in this run" if need else "no playbook skill for this class"))
        # G5
        band = _band(f)
        over = band is not None and SEV_RANK.get(sev, 0) > SEV_RANK.get(band, 0)
        gates.append(_gate("G5", not over or bool(str(f.get("severity_note") or "").strip()),
                           f"severity {sev} is above the CVSS band {band} and no severity_note explains why "
                           "(update_finding severity_note, or fix the vector)" if over and not
                           str(f.get("severity_note") or "").strip() else
                           "severity matches the CVSS band" if band else "no CVSS vector to compare"))
        # G6
        n_inst = len(findings.list_instances(store, f["id"]))
        open_cells = [c for c in _cells(store, run_id, cls) if c["status"] == "open"] if cls else []
        gates.append(_gate("G6", not (n_inst <= 1 and open_cells),
                           f"one affected URL while {len(open_cells)} {cls} cell(s) are untested: apply the sweep "
                           "rule and test the class on every other surface" if n_inst <= 1 and open_cells else
                           "several instances, or no untested surface of this class"))
        # G7
        need7 = status in ("validated", "confirmed")
        gates.append(_gate("G7", not need7 or f["id"] in controlled,
                           "validated without a control request: run validate_finding again with "
                           "control_evidence_id" if need7 and f["id"] not in controlled else
                           "control request used" if need7 else "not validated yet"))
        # G8
        mine = {(findings._loc(i["url"]), (i["param"] or "").casefold()) for i in findings.list_instances(store, f["id"])}
        key = cls or ("cwe-" + findings._norm_cwe(f["cwe"]) if f["cwe"] else f["title"].casefold())
        dup = None
        for o in others:
            if o["id"] == f["id"] or pos[o["id"]] >= pos[f["id"]]:
                continue
            okey = finding_class(store, o) or ("cwe-" + findings._norm_cwe(o["cwe"]) if o["cwe"] else o["title"].casefold())
            if okey == key and mine & {(findings._loc(i["url"]), (i["param"] or "").casefold())
                                       for i in findings.list_instances(store, o["id"])}:
                dup = o["id"]
                break
        gates.append(_gate("G8", dup is None, f"same class, endpoint and parameter as {dup}: merge them or withdraw "
                           "one (triage_finding false_positive)" if dup else "no other finding on this path"))
        # G9
        miss = findings.missing_report_fields(f) if status in ("validated", "confirmed") else []
        gates.append(_gate("G9", not miss, f"missing report fields or figures: {miss}" if miss else
                           "report fields present" if status in ("validated", "confirmed") else "report fields are due at validation"))
        # G11: severity follows what was shown (the permission, the asset, the exposure), never how loud the test was.
        level = findings.claim_level(f, shown, controlled)
        unproved = SEV_RANK.get(sev, 0) >= 3 and level == "discovered" and not str(f.get("severity_note") or "").strip()
        gates.append(_gate("G11", not unproved,
                           f"{sev} on a claim that is only discovered: prove it with validate_finding, or lower the "
                           "severity, or say in severity_note which permission and which asset the evidence shows"
                           if unproved else f"claim is {level}" if SEV_RANK.get(sev, 0) >= 3 else "not high or critical"))
        # G12: a proved flaw of a class that leads somewhere shows what it gives an attacker, or says why not.
        gates.append(_gate("G12", f["id"] not in no_impact,
                           "proved, and nothing shows what it gives an attacker: take the impact step for its class "
                           "(coverage_status impact_open) and record_impact, or chain a finding from it, or record a "
                           "stop line" if f["id"] in no_impact else
                           "impact shown, stopped with a reason, or no step for this class"))
        out[f["id"]] = {"finding_id": f["id"], "title": f["title"], "severity": f["severity"], "review_status": status,
                        "claim_level": level,
                        "vuln_class": cls, "gates": gates, "fails": [g["gate"] for g in gates if g["result"] == "FAIL"]}
    return out


def failing(store: Store, run_id: str) -> list[dict]:
    """Findings with at least one FAIL: [{finding_id, title, fails: [{gate, reason}]}] (used by coverage_status)."""
    return [{"finding_id": r["finding_id"], "title": r["title"],
             "fails": [{"gate": g["gate"], "reason": g["reason"]} for g in r["gates"] if g["result"] == "FAIL"]}
            for r in evaluate_run(store, run_id).values() if r["fails"]]


def hint_gate(store: Store, run_id: str) -> dict:
    """G10 open hints: hints raised for this run that are neither tested nor dismissed. A warning; it never blocks."""
    from . import hints
    h = hints.open_hints(store, run_id, limit=10)
    return {"gate": "G10", "name": RUN_GATES["G10"], "result": "PASS" if not h["total"] else "WARN",
            "reason": "no open hints" if not h["total"] else
            f"{h['total']} hint(s) open: answer each with ack_hint (tested with evidence, or not_applicable with a reason)",
            "open_hints": [{"hint_id": x["hint_id"], "id": x["id"], "target": x["target"]} for x in h["hints"]]}


@op(("run_id",), (),
    "Critique your own findings before the analyst sees them (deterministic, read-only apart from storing the "
    "result). For every proposed or validated finding of the run, returns PASS or FAIL with a reason for nine "
    "gates: G1 hygiene-only issue rated above Low; G2 speculative wording (could, might, possibly, future work) "
    "without proving evidence; G3 'not vulnerable/dead/unreachable' notes with no browser attempt or WAF "
    "evidence; G4 no playbook skill read in this run for the class (read_skill with run_id); G5 severity above "
    "the CVSS band without a severity_note; G6 single instance while the class has untested surfaces (sweep "
    "rule); G7 validated without a control request; G8 duplicate of another finding's path; G9 report fields or "
    "figures missing; G12 proved finding with no impact step, chain or stop line (record_impact). coverage_status lists findings with a FAIL as incomplete; fix each (more testing, "
    "update_finding, validate_finding with a control, or withdraw it), then call this again.")
def critique_findings(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        res = evaluate_run(store, run_id)
        ts = now_iso()
        with store.tx():
            store.conn.execute("DELETE FROM finding_checks WHERE run_id=?", (run_id,))
            for r in res.values():
                for g in r["gates"]:
                    store.conn.execute("INSERT OR REPLACE INTO finding_checks(run_id,finding_id,gate,result,reason,ts) "
                                       "VALUES (?,?,?,?,?,?)", (run_id, r["finding_id"], g["gate"], g["result"],
                                                                 redact.scrub(g["reason"])[:500], ts))
            store.emit(run_id, "critique.run", {"findings": len(res), "failing": sum(1 for r in res.values() if r["fails"])})
        bad = [r for r in res.values() if r["fails"]]
        g10 = hint_gate(store, run_id)
        return redact.scrub({
            "run_id": run_id, "findings": list(res.values()), "failing": len(bad), "passing": len(res) - len(bad),
            "run_gates": [g10],
            "note": ("every finding passes all gates" if not bad else
                     f"{len(bad)} finding(s) have a FAIL; fix them before ending the run: " +
                     "; ".join(f"{r['finding_id']} {','.join(r['fails'])}" for r in bad[:10]))})
    finally:
        store.close()


def box(store: Store, run_id: str, finding_id: str, cache: dict | None = None) -> list[dict]:
    """The gate rows the report shows for one finding (live evaluation)."""
    res = cache if cache is not None else evaluate_run(store, run_id)
    return list((res.get(finding_id) or {}).get("gates") or [])
