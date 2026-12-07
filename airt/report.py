"""`build_report`: the engagement record as HTML, PDF, DOCX, Markdown, JSON and SARIF (report v2).

Written to <data_root>/exports/<run_id>/. Every string that came from the model, the target or a scanner is
escaped for the format it lands in. The report is portable: no absolute path of this machine appears in any
file (screenshots are embedded, cited evidence is copied to exports/<run_id>/evidence/ and referenced by
relative path). A draft shows validated and confirmed findings; `final` shows only analyst-confirmed ones.
The coverage numbers must add up to the checklist total or the report is refused.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from pathlib import Path

from . import __version__, auditlog, components, report_cells, report_engagement, coverage as coverage_engine, critique, drift, findings, impact_step, paths, markers, reach, report_approvals, report_components, report_drift, report_hypotheses, report_leads, report_markers, report_paths, report_reach, report_scorecard, report_silence, report_surface, scorecard, silence, standing
from .common import OpError, data_root, local_stamp, now_iso, time_display, truthy
from .evidence import checked_bytes
from .ops import op
from .report_doc import build_docx, build_html, build_pdf
from .retest import remediation_status, report_section
from .review import cvss_score, cvss_severity, latest_annotations
from .scope import load_manifest
from .store import Store, row_counts

FORMATS = ("html", "pdf", "docx", "md", "json", "sarif")
DEFAULT_FORMATS = "html,pdf,docx,json,sarif"
FILE_NAMES = {"html": "report.html", "pdf": "report.pdf", "docx": "report.docx", "md": "report.md",
              "json": "findings.json", "sarif": "findings.sarif"}
SEV_ORDER = ("critical", "high", "medium", "low", "info", "unrated")
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
             "unrated": "Unrated"}
REJECTED = ("model_false_positive", "false_positive")
SCANNER_EVENTS = ("zap.spider", "zap.passive_read", "zap.active_scan", "zap.import_report", "burp.scan",
                  "burp.import_issues", "newman.run")
SCHEMA = "airt.findings/1"
SCHEMA_DOC = {
    "schema": "airt.findings/1: this file. findings[] lists every finding of the run, duplicates included "
              "(analyst-confirmed ones only in a final report).",
    "findings[].finding_id": "AIRT finding id (F-...).",
    "findings[].layer": "infrastructure (supported by evidence of a recon operation; assets[] lists the hosts and "
                        "services that evidence covers) or application.",
    "attack_surface": "in_scope false with a note when the manifest has no network block. Otherwise: network_scope, "
                      "powers {requested, granted, not_granted}, counts, assets[] (host, address, state, scanned, "
                      "ports, evidence), web_applications[] (origin, state, services, evidence, cells), "
                      "recon_requested (false: the manifest asks for no port scan, infrastructure was not tested "
                      "and only a proved finding closes a cell), not_scanned[] {asset, why}, unapproved[] (found, never approved, untested), "
                      "recon_complete, cells {total, tested, not_applicable, not_tested, open, by_class}, open_cells[] "
                      "{asset, vuln_class, why}, untested[] (not_applicable or blocked, with the recorded reason). "
                      "Lists stop at 200 "
                      "entries; the *_total fields give the full count.",
    "components": "Libraries and products AIRT could name from the target's traffic and from a client dependency list, "
                  "one row per component and version: component, ecosystem, version ('' when only its presence was "
                  "seen), confidence (read, declared or seen), how[] (url, body, header, manifest:<file>, client_sbom), "
                  "seen[] {url, how, evidence_id} and leads[] {cve, severity, cwe, summary, confirm, opens}. A lead is a "
                  "version that falls in a known-vulnerable range of AIRT's list, not a finding. Empty when none.",
    "attack_paths": "Chains of live findings (chained_from) from the first finding to the last: steps[] {hop, "
                    "finding_id, title, severity, vuln_class, review_status, url, evidence_ids} and stop_lines[] "
                    "{stop_id, finding_id, asset, next_step, performed (always false), tier (observed|inferred|assumed), "
                    "why_stopped (stop_line|hop_limit|scope|budget), reasons[], evidence_ids[], opens}. A stop line "
                    "records a further step AIRT found possible and did not take.",
    "reach_map": "For each in-scope asset three separate claims: reach (it answered AIRT), access (it accepted a "
                 "sign-in or a session) and permission (it allowed a named operation), each with its evidence ids. "
                 "assets[] {asset, kind, reach, access, permission, level, verdict, findings}, not_reached[], onward[] "
                 "(stop lines: performed is always false, hop, beyond_hop_limit), decoys[], limits, counts and note. "
                 "Reach never implies access and access never implies permission; AIRT maps from its own position only.",
    "controls": "waf: the firewall blocks AIRT met {blocks, by_waf, by_class, first_block}, or null when there were none. "
                "Blocked requests are never counted as tests.",
    "detection_scorecard": "The actions AIRT sent to the target (each with a correlation id A-nnnnnn) and the verdicts the "
                           "defenders gave: actions, reviewed, by_verdict {not_reviewed, detected, detected_late, not_detected, "
                           "telemetry_unavailable}, by_technique[] and by_class[] {actions, blocked_by_control, verdicts, first_ts, "
                           "last_ts}, response_observations {blocked_by_control, by_control} and window. Verdicts come only from the "
                           "defenders; not_reviewed means nobody looked.",
    "secret_leads": "Secrets the target's responses showed, masked only: kind, rule, masked, fingerprint, opens, seen[], "
                    "evidence_ids[], validation (untested|suspected|client_confirmed|invalid), validation_by, validation_at "
                    "and identity_check (null, or {outcome accepted|rejected|error, provider, at, identity, proves, "
                    "does_not_prove} from one approved request to the issuing provider). The value is never kept.",
    "proof_markers": "Synthetic records AIRT wrote into a destination the client approved: marker_id, finding_id, "
                     "destination, status (planned|declined|approved|placed|removed|left_by_agreement|cleanup_failed|"
                     "expired_not_removed), placed_at, expires_at, owner and cleanup. A marker shows a write was possible "
                     "and nothing more.",
    "drift": "Findings that were rechecked during the run (recheck_findings): finding_id, title, severity, validated_at, "
             "checks, last_checked_at, state (holding|changed), changed_at (when the current run of changed answers "
             "began, else null), blocked (the latest answer was a firewall block), http_status and evidence_id. A "
             "changed finding reproduced earlier and did not at the latest check: a fix, a block or an outage. "
             "Times in the data stay UTC.",
    "hypotheses": "The model's hypothesis ledger: total, counts (active|confirmed|killed|deferred) and ruled_out[] "
                  "(killed and deferred ideas: statement, disprove_if, verdict_note, revisit_when, evidence_ids). A "
                  "confirmed idea is not a finding; it is counted only.",
    "related_leads": "What AIRT saw beside the run's work list and did not test: total, leads[] (lead_id, kind "
                     "chain|same_engagement, from_run, scope, lead, findings[] finding ids, and for a sibling run "
                     "surfaces[] with surfaces_total) and left_out, the number of leads that point at another "
                     "engagement on the data folder. Those are counted and never listed in a report.",
    "findings[].severity": "critical|high|medium|low|info as given by the source; unrated when empty.",
    "findings[].source_kind": "tool (scanner import), model (propose_finding) or analyst.",
    "findings[].review_status": "proposed|validated|model_false_positive|confirmed|false_positive|duplicate. "
                                "Only confirmed and false_positive are the analyst's decision.",
    "findings[].claim_level": "discovered (AIRT or a tool saw a sign of it), verified (AIRT replayed the proof with a "
                              "control request, or the analyst confirmed it) or demonstrated (its effect was shown "
                              "with a change the analyst approved).",
    "findings[].evidence": "[{id, path}] evidence cited by the finding; path is relative to this report folder "
                           "(evidence/<id>.<ext>).",
    "findings[].validation_evidence": "[{id, path}] replays made by validate_finding.",
    "findings[].instances": "[{instance_id, method, url, endpoint, param, status}] the affected URLs (endpoint: no query values); status is "
                            "proposed|validated|false_positive.",
    "findings[].screenshots": "[{evidence_id, caption}] report figures (PNG evidence).",
    "findings[].likely_false_positive": "reason text from recheck_scanner_findings, or null.",
    "findings[].duplicate_of": "id of the finding this one repeats, or null.",
    "findings[].chained_from": "ids of the findings this one builds on (escalation chain); chain_from / chain_to "
                               "give [{finding_id, title}] both ways.",
    "findings[].impact_step": "One line for a proved finding of a class that leads somewhere: `Impact shown: yes (evidence "
                              "ids)`, `Impact shown: not taken: <reason>` or `Impact shown: not yet`; null when the class "
                              "needs no impact step.",
    "findings[].reviewer_checks": "[{gate, name, result PASS|FAIL, reason}] AIRT's critique gates G1-G9 for the "
                                  "finding (model findings only); review_notes holds the reviewer's notes.",
    "findings[].cvss_score": "CVSS 3.1 base score computed from cvss_vector (or the stored score of a 4.0 "
                             "vector), or null.",
    "coverage": "Checklist rows by outcome; the parts add up to total.",
    "row_counts": "Row counts by state (the same numbers status and export_csv give).",
    "coverage_matrix": "Test cells (surface x parameter x vulnerability class) by status and class, frontier, gaps.",
    "fixture_warning": "true when any finding or scanner result came from sample data (fixture mode).",
}
_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s\"'<>|]*")


# ------------------------------------------------------------------ escaping
def _md(value) -> str:
    """Escape only what breaks Markdown here: backslash, backtick, *, [, ], <, | and _ at a word edge."""
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = re.sub(r"([\\`*\[\]|])", r"\\\1", text)
    text = re.sub(r"<([^<>]*)>", r"\\<\1\\>", text)          # a tag-looking <...> is neutralised at both ends
    text = re.sub(r"(?<!\\)<", r"\\<", text)
    return re.sub(r"(?<!\w)_|_(?!\w)", r"\\_", text)


def _portable(obj, root: str):
    """No absolute local paths in any report file: drive paths and the data folder become file names."""
    if isinstance(obj, str):
        for variant in {root, root.replace("\\", "/"), root.replace("/", "\\")}:
            if variant and variant in obj:
                obj = obj.replace(variant, "<data>")
        return _PATH_RE.sub(lambda m: re.split(r"[\\/]", m.group(0).rstrip("\\/"))[-1], obj)
    if isinstance(obj, dict):
        return {k: _portable(v, root) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_portable(v, root) for v in obj]
    return obj


# ------------------------------------------------------------------ data
def _sev(value) -> str:
    v = str(value or "").strip().lower()
    v = "info" if v in ("informational", "information") else v
    return v if v in SEV_ORDER else "unrated"


def _quarantine(store: Store, path: Path) -> None:
    if path.exists() or path.is_symlink():
        folder = store.data_root / "integrity_quarantine"
        folder.mkdir(parents=True, exist_ok=True)
        os.replace(path, folder / f"{uuid.uuid4().hex}-{path.name}")


def _evidence_refs(store: Store, ids, out_dir: Path, warnings: set) -> list[dict]:
    """Cited evidence, copied into <report folder>/evidence/ and referenced by relative path."""
    out = []
    for i in ids:
        r = store.conn.execute("SELECT * FROM evidence WHERE id=?", (i,)).fetchone()
        rel = None
        if r:
            src = store.data_root / r["path"]
            raw, state = checked_bytes(store.data_root, r)
            dst = out_dir / "evidence" / f"{i}{src.suffix}"
            if state == "ok":
                (out_dir / "evidence").mkdir(parents=True, exist_ok=True)
                if dst.is_symlink():
                    state = "mismatch"
                elif dst.exists():
                    try:
                        if hashlib.sha256(dst.read_bytes()).hexdigest() != r["sha256"]:
                            state = "mismatch"
                    except OSError:
                        state = "missing"
                else:
                    dst.write_bytes(raw)
                if state == "ok":
                    rel = f"evidence/{i}{src.suffix}"
            if state != "ok":
                _quarantine(store, dst)
        if not rel:
            warnings.add(i)
        out.append({"id": i, "path": rel})
    return out


def coverage(rows: list[dict], annotations: dict) -> dict:
    parts = dict(airt_verdict=0, airt_inconclusive=0, model_proposed_only=0, model_testing=0, not_applicable=0,
                 blocked_by_scope=0, needs_evidence=0, unfinished=0)
    for r in rows:
        if r["verdict"] in ("pass", "fail"):
            parts["airt_verdict"] += 1
        elif r["state"] == "finished" and r["verdict"] == "inconclusive":
            parts["airt_inconclusive"] += 1
        elif r["row_id"] in annotations:
            parts["model_proposed_only"] += 1
        elif r["state"] == "model_testing":
            parts["model_testing"] += 1
        elif r["route"] == "not_applicable":
            parts["not_applicable"] += 1
        elif "scope" in (r["reason"] or "").lower():
            parts["blocked_by_scope"] += 1
        elif r["route"] != "live" or r["needs"]:
            parts["needs_evidence"] += 1
        else:
            parts["unfinished"] += 1
    if sum(parts.values()) != len(rows):
        raise OpError("report coverage does not add up to the checklist total", "report_inconsistent")
    return {"total": len(rows), **parts}


def _events(store: Store, run_id: str, types) -> list[dict]:
    marks = ",".join("?" for _ in types)
    return [{"type": r["type"], "ts_utc": r["ts_utc"], **json.loads(r["payload_json"])} for r in store.conn.execute(
        f"SELECT type,ts_utc,payload_json FROM events WHERE run_id=? AND type IN ({marks}) ORDER BY id",  # noqa: S608
        (run_id, *types))]


def _shell_isolation(store: Store, run_id: str) -> str:
    """Which mode the run's shell commands used: `docker` (sealed container, only path out is the scope proxy) or
    `host` (proxy variables only: a program that ignores them is not blocked)."""
    modes = [e.get("isolation", "host") for e in _events(store, run_id, ("shell.run",))]
    docker, host = modes.count("docker"), modes.count("host")
    if not modes:
        return "no shell commands were run"
    if not host:
        return f"docker: all {docker} commands ran in a sealed container whose only network path was AIRT's scope proxy"
    if not docker:
        return (f"host: {host} commands ran on the analyst's computer with HTTP(S)_PROXY pointing at AIRT's scope "
                "proxy; a program that ignores proxy settings is not blocked")
    return f"mixed: {docker} commands in a sealed container, {host} on the host (proxy variables only)"


def _count(store: Store, run_id: str, type_: str) -> int:
    return store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type=?", (run_id, type_)).fetchone()[0]


def _finding_entry(store: Store, f: dict, out_dir: Path, warnings: set, checks: dict | None = None) -> dict:
    v = findings.finding_view(f, findings.demonstrated_ids(store, f["run_id"]))
    score, version = None, None
    if v["cvss_vector"] and str(v["cvss_vector"]).startswith("CVSS:4.0/"):
        score, version = f.get("cvss_score"), "4.0"
    elif v["cvss_vector"]:
        version = "3.1"
        try:
            score = cvss_score(v["cvss_vector"])
        except OpError:
            score = None
    insts = [{**{k: i[k] for k in ("instance_id", "method", "url", "param", "status", "evidence_ids")},
              "endpoint": findings.endpoint_display(i["url"], i["param"]),
              "validated": i["status"] == "validated"} for i in findings.list_instances(store, f["id"])]
    band = cvss_severity(score) if score is not None else None
    sev = v["severity_override"] or band or v["severity"]
    alerts = findings.scanner_counts(store, f["id"]) if v["source_kind"] == "tool" else {}
    ids = list(v["evidence_ids"]) + list(v["validation_evidence"])
    ids += [s["evidence_id"] for s in v["screenshots"]]
    ids += [i for inst in insts for i in inst["evidence_ids"]]
    refs = {r["id"]: r for r in _evidence_refs(store, dict.fromkeys(ids), out_dir, warnings)}
    bad = [i for i in dict.fromkeys(ids) if not refs[i]["path"]]
    return {**v, "severity": _sev(sev), "severity_as_given": f["severity"], "confidence": f["confidence"],
            "description": f.get("description") or "", "reproduction": f.get("reproduction") or "",
            "evidence": [refs[i] for i in v["evidence_ids"]],
            "validation_evidence": [refs[i] for i in v["validation_evidence"]],
            "screenshots": [s for s in v["screenshots"] if refs[s["evidence_id"]]["path"]],
            "integrity_warnings": bad, "retest": f.get("retest"), "retest_note": f.get("retest_note"),
            "remediation_status": remediation_status(store, f["id"]),
            "instances": insts,
            "alerts_by_url": alerts,
            "reviewer_checks": list(((checks or {}).get(f["id"]) or {}).get("gates") or []),
            "cvss_score": score, "cvss_version": version,
            "cvss_severity": band,
            "created_at": f["created_at"]}


def _last_activity(store: Store, run_id: str):
    return store.conn.execute("SELECT MAX(ts_utc) FROM events WHERE run_id=?", (run_id,)).fetchone()[0]


def collect(store: Store, run_id: str, out_dir: Path | None = None) -> dict:
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    scope = load_manifest(eng["manifest_path"])
    out_dir = out_dir or store.data_root / "exports" / run_id
    if out_dir.is_symlink():
        _quarantine(store, out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if (out_dir / "evidence").is_symlink():
        _quarantine(store, out_dir / "evidence")
    rows = store.list_rows(run_id)
    notes = latest_annotations(store, run_id)
    warnings = set()
    checks = critique.evaluate_run(store, run_id, ("proposed", "validated", "confirmed"))
    entries = [_finding_entry(store, f, out_dir, warnings, checks) for f in findings.list_findings(store, run_id)]
    by_id = {e["finding_id"]: e for e in entries}
    impact_lines = impact_step.report_lines(store, run_id)
    for e in entries:          # chains: what this finding builds on, and what builds on it
        e["impact_step"] = impact_lines.get(e["finding_id"])
        e["chain_from"] = [{"finding_id": i, "title": by_id[i]["title"]} for i in e["chained_from"] if i in by_id]
        e["chain_to"] = [{"finding_id": o["finding_id"], "title": o["title"]} for o in entries
                         if e["finding_id"] in o["chained_from"]]
    scanner = _events(store, run_id, SCANNER_EVENTS)
    fixture_why = []
    if any(e["live_or_fixture"] == "fixture" for e in entries):
        fixture_why.append("findings taken from sample data (fixture mode)")
    if any(s.get("mode") == "fixture" for s in scanner):
        fixture_why.append("scanner operations answered from sample data (fixture mode)")
    ended = run["status"] in ("finished", "stopped")
    verify = auditlog.verify(store.conn)
    probes = _events(store, run_id, ("probe.sent",))
    limits = ["Rows without an AIRT verdict are not passed: see the coverage section.",
              "Model-proposed findings and row verdicts are claims until the analyst confirms them "
              "(review_finding); only 'confirmed' and 'false_positive' are the analyst's decision."]
    if probes or _count(store, run_id, "shell.run") or any(e["source_kind"] == "model" for e in entries):
        limits.append("Requests from send_request and run_shell go out without the account's session unless a "
                      "session was named: by default they test unauthenticated surfaces only.")
    if any(s.get("mode") == "live" for s in scanner):
        limits.append("ZAP and Burp traffic does not pass AIRT's scope proxy or request budget; AIRT re-checks "
                      "every URL it imports.")
    if fixture_why:
        limits.append("Some results are sample data, not observations of the target.")
    cov = coverage_engine.status_data(store, run_id, 10)
    cov.update(coverage_engine.provenance_summary(store.conn, run_id))
    surface = report_surface.collect(store, run_id, scope, run, entries)
    if surface["in_scope"] and not surface["recon_requested"]:
        limits.append("Infrastructure was not tested: the manifest does not ask for port scanning, so no host was "
                      "mapped. This report covers the web application only.")
    elif surface["in_scope"] and (surface["cells"]["open"] or not surface["recon_complete"] or surface["not_scanned"]):
        limits.append("Infrastructure coverage is not complete: the attack surface section lists what was not "
                      "scanned and every open cell with its reason.")
    if surface["in_scope"] and surface["unapproved"]:
        limits.append(f"{surface['unapproved_total']} asset(s) were found and never approved: they were not tested.")
    d = {
        "schema": SCHEMA, "schema_doc": SCHEMA_DOC, "generated_at": now_iso(),
        "header": {
            "engagement": scope.engagement_id, "authorization_ref": scope.authorization_ref,
            "environment": scope.environment, "origins": scope.origins, "path_allow": scope.path_allow,
            "path_deny": scope.path_deny,
            "window": {"start": scope.window[0].isoformat(), "end": scope.window[1].isoformat()} if scope.window else None,
            "run_id": run_id, "airt_version": __version__, "run_status": run["status"], "started_at": run["created_at"],
            **({"assessor": scope.assessor} if scope.assessor else {}),
            "ended_at": run["updated_at"] if ended else None, "worker_ended_at": run["worker_ended_at"],
            "last_activity": _last_activity(store, run_id), "build_seen": run["build"] or "not observed",
            "account": run["account_alias"] or "none (open target)", "scope_digest": scope.digest,
            "checklist": store.conn.execute("SELECT name,sha256 FROM inputs WHERE id=?", (run["input_id"],)).fetchone()
            and dict(store.conn.execute("SELECT name,sha256 FROM inputs WHERE id=?", (run["input_id"],)).fetchone())},
        "fixture_warning": bool(fixture_why), "fixture_reasons": fixture_why,
        "coverage": coverage(rows, notes), "row_counts": row_counts(rows), "coverage_matrix": cov,
        "attack_surface": surface,
        "components": components.report_data(store, run_id),
        **paths.report_data(store, run_id),
        "reach_map": reach.report_data(store, run_id, scope),
        "detection_scorecard": scorecard.report_data(store, run_id),
        "proof_markers": markers.report_data(store, run_id),
        "approved_up_front": standing.report_data(store, run_id),
        "silence": silence.streaks(store, run_id),
        "not_tested": coverage_engine.not_tested(store, run_id)["groups"],
        "engagement_runs": report_engagement.data(store, run_id),
        "drift": drift.report_data(store, run_id),
        "hypotheses": report_hypotheses.report_data(store, run_id),
        "related_leads": report_leads.report_data(store, run_id),
        "model_verdicts": [{"row_id": r["row_id"], "title": r["title"], "airt_verdict": r["verdict"],
                            **notes[r["row_id"]]} for r in rows if r["row_id"] in notes],
        "findings": entries, "scanner_imports": scanner, "integrity_warnings": sorted(warnings),
        "autonomous_activity": {"send_request_requests": len(probes), "run_shell_commands": _count(store, run_id, "shell.run"),
                                "shell_isolation": _shell_isolation(store, run_id),
                                "blocked_connections": _count(store, run_id, "scope.blocked") + _count(store, run_id, "probe.blocked"),
                                "model_findings": sum(1 for e in entries if e["source_kind"] == "model")},
        "audit": {"verify_log_ok": verify.get("ok"), "events": verify.get("events"), "head_hash": verify.get("head"),
                  "detail": None if verify.get("ok") else verify.get("reason")},
        "limitations": limits,
    }
    return _portable(d, str(store.data_root))


def _tools(store: Store, run_id: str) -> list[str]:
    names = []
    for label, like in (("Playwright browser", "browser.%"), ("send_request", "probe.sent"), ("run_shell", "shell.run"),
                        ("OWASP ZAP", "zap.%"), ("Burp Suite", "burp.%"), ("newman", "newman.%"),
                        ("evidence screenshots", "evidence.screenshot")):
        if store.conn.execute("SELECT 1 FROM events WHERE run_id=? AND type LIKE ? LIMIT 1", (run_id, like)).fetchone():
            names.append(label)
    return names


# ------------------------------------------------------------------ what the document shows
def override_text(e: dict) -> str:
    if not e["severity_override"]:
        return ""
    band = e["cvss_severity"] or "unrated"
    return f"Severity override {e['severity_override']} (CVSS band {band}). {e['override_reason']}"


def prepare(store: Store, d: dict, final: bool, retest_of=None) -> tuple[dict, dict]:
    """(ctx, pngs): the reportable findings in order with figures numbered through the whole report."""
    ok_status = ("confirmed",) if final else ("validated", "confirmed")
    entries = d["findings"]
    key = lambda e: (SEV_ORDER.index(e["severity"]), -(e["cvss_score"] if e["cvss_score"] is not None else -1),  # noqa: E731
                     e["title"].lower())
    details_src = sorted([e for e in entries if e["review_status"] in ok_status], key=key)
    pngs: dict = {}
    details, n = [], 0
    for e in details_src:
        figs = []
        for s in e["screenshots"]:
            row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (s["evidence_id"],)).fetchone()
            raw, state = checked_bytes(store.data_root, row) if row else (None, "missing")
            if state != "ok" or row["kind"] not in ("png", "jpeg"):
                if s["evidence_id"] not in e["integrity_warnings"]:
                    e["integrity_warnings"].append(s["evidence_id"])
                if s["evidence_id"] not in d["integrity_warnings"]:
                    d["integrity_warnings"].append(s["evidence_id"])
                if row:
                    _quarantine(store, store.data_root / "exports" / d["header"]["run_id"] / "evidence" /
                                f"{s['evidence_id']}{Path(row['path']).suffix}")
                for ref in e["evidence"] + e["validation_evidence"]:
                    if ref["id"] == s["evidence_id"]:
                        ref["path"] = None
                continue
            pngs.setdefault(s["evidence_id"], raw)
            n += 1
            figs.append({"n": n, "evidence_id": s["evidence_id"], "caption": s.get("caption") or ""})
        e["screenshots"] = [s for s in e["screenshots"] if s["evidence_id"] in pngs]
        insts = [i for i in e["instances"] if i["status"] != "false_positive" and (i["validated"] or not final)]
        vec = e["cvss_vector"]
        refs = e["references"]
        if not refs and e["cwe"]:
            from .reference import cwe_name
            name = cwe_name(e["cwe"])
            if name:
                ident = str(e["cwe"])
                refs = [{"title": f"{ident if ident.upper().startswith('CWE-') else 'CWE-' + ident}: {name}", "url": ""}]
                e["references"] = refs
        details.append({
            "finding_id": e["finding_id"], "title": e["title"], "severity": e["severity"], "status": e["review_status"],
            "claim": e.get("claim_level") or "discovered", "override_text": override_text(e),
            "cwe_text": f"CWE-{e['cwe']}" if e["cwe"] else "Not provided", "owasp_text": e["owasp"] or "Not provided",
            "cvss_text": f"{e['cvss_score']} (CVSS {e['cvss_version']})" if e["cvss_score"] is not None else "Not provided",
            "vector_text": vec or "Not provided", "observation": e["observation"], "impact": e["impact"],
            "scenario": e["scenario"], "remediation": e["remediation"], "references": refs,
            "integrity_warnings": e["integrity_warnings"], "retest": e["retest"], "retest_note": e["retest_note"],
            "reviewer_checks": e["reviewer_checks"], "review_notes": e["review_notes"],
            "chain_from": e["chain_from"], "chain_to": e["chain_to"],
            "figures": figs, "instances": insts, "evidence_ids": [r["id"] for r in e["evidence"]],
            "cvss_sort": e["cvss_score"]})
    counts: dict = {}
    for x in details:
        counts[x["severity"]] = counts.get(x["severity"], 0) + 1
    ctx = {"final": final, "details": details, "sev_counts": counts, "tools": [],
           "leads": [{**e, "override_text": override_text(e)} for e in entries
                     if not e["superseded_by"] and (e["review_status"] == "proposed"
                     or (final and e["review_status"] == "validated"))],
           "scanner_issues": [e for e in entries if e["alerts_by_url"]],
           "rejected": [e for e in entries if e["review_status"] in REJECTED]}
    ctx["retests"] = d["retests"] = report_section(store, d, final, pngs, retest_of)
    return ctx, pngs


def _md_retests(section: dict) -> list[str]:
    if section["mode"] == "retest":
        out = ["## Retest results", "", f"Retest of run {_md(section['original_run'])}: every analyst-confirmed "
               "finding of that run and its retest state in this run.", ""]
    else:
        out = ["## Retest results", ""]
    if not section["rows"]:
        return out + ["No confirmed findings in the original run.", ""]
    for r in section["rows"]:
        out.append(f"- **{_md(r['title'])}** ({r['finding_id']}, {_md(r['severity'])}) on {_md(r['affected'])}: "
                   f"{_md(r['state'])}; analyst outcome: **{_md(r['outcome_text'])}**")
        if r["retest_id"]:
            out.append(f"  - Retest {r['retest_id']} in run {_md(r['retest_run'])}, build {_md(r['build'] or 'not observed')}, "
                       f"{_md(r['date'])}")
        out.append("  - Original evidence: " + (_md(", ".join(r["original_evidence"])) or "none"))
        if r["proposed_outcome"]:
            out.append("  - Proposed outcome (model, not decided): " + _md(r["proposed_outcome"])
                       + (f" ({_md(r['reason'])})" if r["reason"] else ""))
        if r["retest_evidence"]:
            out.append("  - Retest evidence: " + _md(", ".join(r["retest_evidence"])))
        for label, key in (("Note", "note"), ("Analyst note", "decision_note")):
            if r[key]:
                out.append(f"  - {label}: {_md(r[key])}")
    return out + [""]


# ------------------------------------------------------------------ Markdown
def _md_finding(e: dict, dups: dict) -> list[str]:
    out = [f"#### {_md(e['title'])} ({e['finding_id']})", ""]
    meta = [f"status: **{e['review_status']}**", f"claim: {e.get('claim_level') or 'discovered'}", f"source: {e['source_kind']}"]
    for label, key in (("CWE", "cwe"), ("OWASP", "owasp"), ("param", "param")):
        if e[key]:
            meta.append(f"{label}: {_md(e[key])}")
    if e["cvss_vector"]:
        meta.append(f"CVSS: {_md(e['cvss_vector'])}" + (f" ({e['cvss_score']})" if e["cvss_score"] is not None else ""))
    out.append("- " + "; ".join(meta))
    if e["severity_override"]:
        out.append("- " + _md(override_text(e)))
    if e["integrity_warnings"]:
        out.append("- **Integrity warning:** " + _md(", ".join(e["integrity_warnings"])))
    if e["retest"]:
        out.append("- Retest: " + _md(e["retest"]) + (" — " + _md(e["retest_note"]) if e["retest_note"] else ""))
    if e["url"]:
        out.append(f"- URL: {_md(e['url'])}")
    if e["likely_false_positive"]:
        out.append(f"- **Likely false positive:** {_md(e['likely_false_positive'])}")
    if e["observation"]:
        out.append(f"- Observation: {_md(e['observation'])}")
    if e["impact"]:
        out.append(f"- Potential impact: {_md(e['impact'])}")
    if e["reproduction"]:
        out.append(f"- Reproduction: {_md(e['reproduction'])}")
    for label, key in (("Exploitation scenario", "scenario"), ("Remediation", "remediation")):
        if e[key]:
            out += [f"- {label}:"] + [f"  - {_md(x)}" for x in e[key]]
    if len(e["instances"]) > 0:
        out += ["- Affected URLs:"] + [
            f"  - {i['method']} {_md(i['endpoint'])}" + (f" (parameter: {_md(i['param'])})" if i["param"] else "")
            + ("" if i["validated"] else " (not validated)") for i in e["instances"]]
    for s in e["screenshots"]:
        out.append(f"- Figure: {_md(s.get('caption') or s['evidence_id'])} ({s['evidence_id']})")
    if e["references"]:
        out += ["- References:"] + [f"  - {_md(r['title'])}: {_md(r['url'])}" for r in e["references"]]
    if e["chain_from"] or e["chain_to"]:
        out.append("- Chain: " + "; ".join(
            [f"builds on {c['finding_id']} {_md(c['title'])}" for c in e["chain_from"]]
            + [f"leads to {c['finding_id']} {_md(c['title'])}" for c in e["chain_to"]]))
    if e.get("impact_step"):
        out.append(f"- {_md(e['impact_step'])}")
    if e["reviewer_checks"]:
        bad = [g for g in e["reviewer_checks"] if g["result"] == "FAIL"]
        out.append(f"- Reviewer checks: {len(e['reviewer_checks']) - len(bad)}/{len(e['reviewer_checks'])} passed")
        out += [f"  - {g['gate']} FAIL: {_md(g['reason'])}" for g in bad]
    for n in e["review_notes"]:
        out.append(f"- Review note ({_md(n.get('author'))}): {_md(n.get('text'))}")
    if e["triage_note"]:
        out.append(f"- Triage note: {_md(e['triage_note'])}")
    if e["reviewer"]:
        out.append(f"- Reviewed by {_md(e['reviewer'])} at {_md(local_stamp(e['reviewed_at']))}")
    for label, refs in (("Evidence", e["evidence"]), ("Validation evidence", e["validation_evidence"])):
        if refs:
            out.append(f"- {label}: " + "; ".join(f"{r['id']} ({_md(r['path'] or 'not available')})" for r in refs))
    for dd in dups.get(e["finding_id"], []):
        out.append(f"- Duplicate: {dd['finding_id']} {_md(dd['title'])} ({_md(dd['url'])})")
    return out + [""]


def render_md(d: dict, ctx: dict) -> str:
    h, c = d["header"], d["coverage"]
    dups: dict = {}
    for e in d["findings"]:
        if e["review_status"] == "duplicate" or e["superseded_by"]:
            dups.setdefault(e["duplicate_of"], []).append(e)
    out = [f"# AIRT report: {_md(h['engagement'])} ({'FINAL' if ctx['final'] else 'DRAFT'})", "",
           f"Times are in {time_display()[1]}.", ""]
    if not ctx["final"]:
        out += ["> **DRAFT**: includes findings validated by AIRT that the analyst has not confirmed yet.", ""]
    if d["fixture_warning"]:
        out += ["> **WARNING: this report contains sample data.** " + _md("; ".join(d["fixture_reasons"])) +
                " Fixture results are not observations of the target.", ""]
    if d["integrity_warnings"]:
        out += ["## Integrity warnings", "", _md(", ".join(d["integrity_warnings"])), ""]
    if report_engagement.has_section(d.get("engagement_runs")):
        out += report_engagement.render_md(d["engagement_runs"])
    out += ["## Engagement", ""]
    for label, val in (("Authorization reference", h["authorization_ref"]), ("Environment", h["environment"]),
                       *((("Assessor", h["assessor"]),) if h.get("assessor") else ()),
                       ("Origins", ", ".join(h["origins"])), ("Paths allowed", ", ".join(h["path_allow"])),
                       ("Paths denied", ", ".join(h["path_deny"]) or "none"),
                       ("Window", f"{local_stamp(h['window']['start'])} to {local_stamp(h['window']['end'])}" if h["window"] else "none"),
                       ("Run", h["run_id"]), ("Run status", h["run_status"]), ("AIRT version", h["airt_version"]),
                       ("Started", local_stamp(h["started_at"])),
                       ("Worker ended", local_stamp(h["worker_ended_at"]) if h["worker_ended_at"] else "not ended"),
                       ("Last activity", local_stamp(h["last_activity"]) if h["last_activity"] else "none"),
                       ("Run ended", local_stamp(h["ended_at"]) if h["ended_at"] else "not ended"),
                       ("Build seen", h["build_seen"]), ("Account", h["account"])):
        out.append(f"- {label}: {_md(val)}")
    if d.get("attack_surface"):
        out += [""] + report_surface.render_md(d["attack_surface"], ctx["details"], d["findings"])[:-1]
    if report_paths.has_section(d.get("attack_paths"), d.get("controls")):
        out += [""] + report_paths.render_md(d["attack_paths"], d["controls"])[:-1]
    if report_reach.has_section(d.get("reach_map")):
        out += [""] + report_reach.render_md(d["reach_map"])[:-1]
    if report_scorecard.has_section(d.get("detection_scorecard")):
        out += [""] + report_scorecard.render_md(d["detection_scorecard"])[:-1]
    if report_markers.has_section(d.get("proof_markers")):
        out += [""] + report_markers.render_md(d["proof_markers"])[:-1]
    if report_approvals.has_section(d.get("approved_up_front")):
        out += [""] + report_approvals.render_md(d["approved_up_front"])[:-1]
    if report_silence.has_section(d.get("silence")):
        out += [""] + report_silence.render_md(d["silence"])[:-1]
    if report_drift.has_section(d.get("drift")):
        out += [""] + report_drift.render_md(d["drift"])[:-1]
    if report_hypotheses.has_section(d.get("hypotheses")):
        out += [""] + report_hypotheses.render_md(d["hypotheses"])[:-1]
    if d.get("components"):
        out += [""] + report_components.render_md(d["components"])[:-1]
    if d.get("secret_leads"):
        out += [""] + report_paths.render_secrets_md(d["secret_leads"])[:-1]
    out += ["", "## Coverage", "", f"Checklist rows: **{c['total']}**", ""]
    for label, key in (("Rows with an AIRT verdict (pass or fail)", "airt_verdict"),
                       ("Rows AIRT finished as inconclusive", "airt_inconclusive"),
                       ("Rows with a model-proposed verdict only", "model_proposed_only"),
                       ("Rows still waiting for the model", "model_testing"),
                       ("Rows needing other evidence or specialist work", "needs_evidence"),
                       ("Rows blocked by scope", "blocked_by_scope"), ("Not applicable", "not_applicable"),
                       ("Unfinished", "unfinished")):
        out.append(f"- {label}: {c[key]}")
    cm = d["coverage_matrix"]
    out.append("- Provenance: " + ", ".join(f"{k}: {v}" for k, v in cm["provenance_counts"].items()))
    out.append("- Seen in source, not yet observed: " + _md(", ".join(cm["source_only"]) or "none"))
    out += ["", _md(report_cells.cells_sentence(cm["cells"])) + f" Surfaces {cm['surfaces']}; pages left to crawl "
            f"{cm['frontier']['queued']}."]
    if not cm["complete"]:
        out.append("**Coverage is not complete:** " + _md("; ".join(cm["incomplete_because"])) +
                   (f". Hard stop: {_md(cm['hard_stop'])}" if cm["hard_stop"] else ""))
    if d["not_tested"]:
        out += ["", "### " + report_cells.NOT_TESTED_TITLE, "", report_cells.NOT_TESTED_NOTE, ""]
        out += ["| " + " | ".join(report_cells.NOT_TESTED_HEAD) + " |", "|" + " --- |" * len(report_cells.NOT_TESTED_HEAD)]
        out += ["| " + " | ".join(_md(v) for v in r) + " |" for r in report_cells.not_tested_rows(d["not_tested"])]
        more = report_cells.not_tested_more(d["not_tested"])
        out += [more] if more else []
    out += ["", "## Findings", ""]
    if not ctx["details"]:
        out += ["No findings to report.", ""]
    by_sev: dict = {}
    for x in ctx["details"]:
        by_sev.setdefault(x["severity"], []).append(x["finding_id"])
    entries = {e["finding_id"]: e for e in d["findings"]}
    for sev in SEV_ORDER:
        if sev in by_sev:
            out += [f"### {SEV_LABEL[sev]} ({len(by_sev[sev])})", ""]
            for fid in by_sev[sev]:
                out += _md_finding(entries[fid], dups)
    if ctx["retests"]:
        out += _md_retests(ctx["retests"])
    if ctx["leads"]:
        out += ["## Unvalidated leads", ""]
        for e in ctx["leads"]:
            out += _md_finding(e, dups)
    if report_leads.has_section(d.get("related_leads")):
        out += report_leads.render_md(d["related_leads"])
    if ctx["rejected"]:
        out += ["## Rejected findings (false positives)", ""]
        for e in ctx["rejected"]:
            out += _md_finding(e, dups)
    if d["model_verdicts"]:
        out += ["## Model-proposed row verdicts", ""]
        for m in d["model_verdicts"]:
            out.append(f"- {m['row_id']} {_md(m['title'])}: model proposes **{m['proposed_verdict']}**, AIRT verdict "
                       f"{m['airt_verdict']}. {_md(m['note'])} {_md(', '.join(m['evidence_ids']))}")
        out.append("")
    out += ["## Scanner imports", ""]
    for s in d["scanner_imports"] or []:
        out.append(f"- {s['type']} ({_md(s.get('mode', ''))}): {s.get('source_alerts', '-')} source alerts, "
                   f"{s.get('findings', '-')} findings, {s.get('duplicates_merged', '-')} duplicates merged, "
                   f"{s.get('out_of_scope_dropped', '-')} out of scope dropped")
    if not d["scanner_imports"]:
        out.append("- none")
    if ctx["scanner_issues"]:
        out += ["", "### Scanner issues", "", "| Issue | Tool | Affected URLs | Alerts |", "| --- | --- | ---: | ---: |"]
        for e in ctx["scanner_issues"]:
            counts = e["alerts_by_url"]
            out.append(f"| {e['finding_id']} {_md(e['title'])} | {_md(e['adapter'])} | {sum(bool(u) for u in counts)} | "
                       f"{sum(counts.values())} |")
    a = d["autonomous_activity"]
    out += ["", "## Autonomous activity", "", f"- send_request requests: {a['send_request_requests']}",
            f"- run_shell commands: {a['run_shell_commands']}", f"- run_shell isolation: {_md(a['shell_isolation'])}",
            f"- blocked connections: {a['blocked_connections']}",
            "", "## Audit log", "", f"- verify_log: {'ok' if d['audit']['verify_log_ok'] else 'FAILED'}",
            f"- events: {d['audit']['events']}", f"- head hash: {d['audit']['head_hash']}", "",
            "## Known limitations", ""] + [f"- {_md(x)}" for x in d["limitations"]]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ SARIF
def _rule_id(e: dict) -> str:
    return f"CWE-{e['cwe']}" if e["cwe"] else "AIRT-" + hashlib.sha1(e["title"].lower().encode("utf-8"), usedforsecurity=False).hexdigest()[:8]


def render_sarif(d: dict) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning"}
    rules, results = {}, []
    for e in d["findings"]:
        if e["review_status"] == "duplicate" or e["superseded_by"]:
            continue
        rid = _rule_id(e)
        rules.setdefault(rid, {"id": rid, "name": e["title"][:120], "shortDescription": {"text": e["title"][:200]},
                               "properties": {"cwe": e["cwe"] or None}})
        res = {"ruleId": rid, "level": level.get(e["severity"], "note"),
               "message": {"text": (e["title"] + (": " + e["observation"] if e["observation"] else ""))[:2000]},
               "properties": {"findingId": e["finding_id"], "reviewStatus": e["review_status"],
                              "severity": e["severity"], "sourceKind": e["source_kind"],
                              "severityOverride": e["severity_override"], "overrideReason": e["override_reason"],
                              "cvssSeverity": e["cvss_severity"],
                              "evidenceIds": [r["id"] for r in e["evidence"]],
                              "likelyFalsePositive": e["likely_false_positive"]}}
        urls = list(dict.fromkeys([i["url"] for i in e["instances"] if i["url"]] or ([e["url"]] if e["url"] else [])))
        if urls:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": u}}} for u in urls]
        if e["review_status"] in REJECTED:
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": e["triage_note"] or e["review_status"]}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "AIRT", "version": d["header"]["airt_version"],
                                          "rules": list(rules.values())}},
                      "automationDetails": {"id": d["header"]["run_id"]}, "results": results}]}


# ------------------------------------------------------------------ op
@op(("run_id",), ("formats", "final", "retest_of"),
    "Write the engagement report to <data_root>/exports/<run_id>/: report.html (one self-contained file), "
    "report.pdf, report.docx, report.md, findings.json (schema airt.findings/1) and findings.sarif (SARIF "
    "2.1.0). formats is a comma list (default html,pdf,docx,json,sarif). final=false (default) makes a DRAFT "
    "with validated and confirmed findings; final=true shows only analyst-confirmed findings and validated "
    "affected URLs. Per finding: observation, impact, exploitation scenario, numbered figures, affected URLs, "
    "remediation, references (see update_finding, capture_evidence_screenshot). Also coverage, scanner imports, "
    "autonomous activity, the audit log check and known limitations. The report is portable: screenshots are "
    "embedded and cited evidence is copied next to it. A format built earlier and still in the folder is written "
    "again (`refreshed`), so no file there is older than the others. When other runs in the data folder tested the "
    "same target, the report opens with an engagement summary of all of them and the result lists them as "
    "`other_runs`: each run has its own report.")
def build_report(run_id, formats=DEFAULT_FORMATS, final=False, retest_of=None):
    wanted = [x.strip().lower() for x in re.split(r"[,;\s]+", str(formats or "")) if x.strip()] or \
        DEFAULT_FORMATS.split(",")
    bad = [x for x in wanted if x not in FORMATS]
    if bad:
        raise OpError(f"formats must be from {list(FORMATS)}; got {bad}", "bad_input")
    final = truthy(final)
    store = Store(data_root())
    try:
        out_dir = store.data_root / "exports" / run_id
        store.get_run(run_id)
        d = collect(store, run_id, out_dir)
        ctx, pngs = prepare(store, d, final, retest_of)
        if d["integrity_warnings"]:
            for name in FILE_NAMES.values():
                _quarantine(store, out_dir / name)
        ctx["tools"] = _tools(store, run_id)
        ok_status = ("confirmed",) if final else None
        doc = d if ok_status is None else {**d, "findings": [e for e in d["findings"] if e["review_status"] in ok_status]}
        doc = {**doc, "report_mode": "final" if final else "draft"}
        files = {}
        # A report of an earlier build that is still in the folder would be read as current: it is written again.
        refreshed = [f for f in FORMATS if f not in wanted and (out_dir / FILE_NAMES[f]).is_file()]
        for fmt in dict.fromkeys(wanted + refreshed):
            path = out_dir / FILE_NAMES[fmt]
            if fmt == "html":
                path.write_text(build_html(d, ctx, pngs), encoding="utf-8")
            elif fmt == "pdf":
                build_pdf(build_html(d, ctx, pngs), path)
            elif fmt == "docx":
                build_docx(d, ctx, pngs, path)
            elif fmt == "md":
                path.write_text(render_md(d, ctx), encoding="utf-8")
            elif fmt == "json":
                path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            else:
                path.write_text(json.dumps(render_sarif(doc), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if fmt in wanted:
                files[fmt] = str(path)
        store.emit(run_id, "report.built", {"formats": list(files), "findings": len(d["findings"]),
                                            "mode": "final" if final else "draft",
                                            "reported": len(ctx["details"]),
                                            "fixture_warning": d["fixture_warning"]})
        other = report_engagement.brief(d["engagement_runs"])
        return {"run_id": run_id, "mode": "final" if final else "draft", "files": files, "refreshed": refreshed,
                **({"other_runs": other, "other_runs_note": report_engagement.lead(d["engagement_runs"]) + " Tell "
                    "the analyst which report is which."} if other else {}),
                "findings": len(d["findings"]), "findings_reported": len(ctx["details"]),
                "figures": sum(len(x["figures"]) for x in ctx["details"]), "coverage": d["coverage"],
                "row_counts": d["row_counts"], "coverage_complete": d["coverage_matrix"]["complete"],
                "fixture_warning": d["fixture_warning"], "verify_log_ok": d["audit"]["verify_log_ok"],
                "integrity_warnings": d["integrity_warnings"]}
    finally:
        store.close()
