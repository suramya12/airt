"""`build_report`: the engagement record as Markdown, a self-contained HTML page, JSON and SARIF.

Written to <data_root>/exports/<run_id>/. Every string that came from the model, the target or a
scanner is escaped for the format it lands in. The coverage numbers must add up to the checklist
total or the report is refused.
"""
from __future__ import annotations

import hashlib
import html
import json
import re

from . import __version__, auditlog, findings
from .common import OpError, data_root, now_iso
from .ops import op
from .review import cvss_score, cvss_severity, latest_annotations
from .scope import load_manifest
from .store import Store

FORMATS = ("md", "html", "json", "sarif")
SEV_ORDER = ("critical", "high", "medium", "low", "info", "unrated")
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
             "unrated": "Unrated"}
STATUS_RANK = {"confirmed": 0, "validated": 1, "proposed": 2}
REJECTED = ("model_false_positive", "false_positive")
SCANNER_EVENTS = ("zap.spider", "zap.passive_read", "zap.active_scan", "zap.import_report", "burp.scan",
                  "burp.import_issues", "newman.run")
SCHEMA = "airt.findings/1"
SCHEMA_DOC = {
    "schema": "airt.findings/1: this file. findings[] lists every finding of the run, duplicates included.",
    "findings[].finding_id": "AIRT finding id (F-...).",
    "findings[].severity": "critical|high|medium|low|info as given by the source; unrated when empty.",
    "findings[].source_kind": "tool (scanner import), model (propose_finding) or analyst.",
    "findings[].review_status": "proposed|validated|model_false_positive|confirmed|false_positive|duplicate. "
                                "Only confirmed and false_positive are the analyst's decision.",
    "findings[].evidence": "[{id, path}] evidence cited by the finding; path is the file in the data folder.",
    "findings[].validation_evidence": "[{id, path}] replays made by validate_finding.",
    "findings[].likely_false_positive": "reason text from recheck_scanner_findings, or null.",
    "findings[].duplicate_of": "id of the finding this one repeats, or null.",
    "findings[].cvss_score": "CVSS 3.1 base score computed from cvss_vector, or null.",
    "coverage": "Checklist rows by outcome; the parts add up to total.",
    "fixture_warning": "true when any finding or scanner result came from recorded sample data.",
}


# ------------------------------------------------------------------ escaping
def _md(value) -> str:
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    return re.sub(r"([\\`*_{}\[\]<>()#+!|~])", r"\\\1", text)


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


# ------------------------------------------------------------------ data
def _sev(value) -> str:
    v = str(value or "").strip().lower()
    v = "info" if v in ("informational", "information") else v
    return v if v in SEV_ORDER else "unrated"


def _evidence_refs(store: Store, ids) -> list[dict]:
    out = []
    for i in ids:
        r = store.conn.execute("SELECT path FROM evidence WHERE id=?", (i,)).fetchone()
        out.append({"id": i, "path": str(store.data_root / r["path"]) if r else None})
    return out


def coverage(rows: list[dict], annotations: dict) -> dict:
    parts = dict(airt_verdict=0, model_proposed_only=0, not_applicable=0, blocked_by_scope=0, needs_evidence=0,
                 unfinished=0)
    for r in rows:
        if r["verdict"] in ("pass", "fail"):
            parts["airt_verdict"] += 1
        elif r["row_id"] in annotations:
            parts["model_proposed_only"] += 1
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
        f"SELECT type,ts_utc,payload_json FROM events WHERE run_id=? AND type IN ({marks}) ORDER BY id",
        (run_id, *types))]


def _count(store: Store, run_id: str, type_: str) -> int:
    return store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type=?", (run_id, type_)).fetchone()[0]


def _finding_entry(store: Store, f: dict) -> dict:
    v = findings.finding_view(f)
    score = None
    if v["cvss_vector"]:
        try:
            score = cvss_score(v["cvss_vector"])
        except OpError:
            score = None
    return {**v, "severity": _sev(v["severity"]), "severity_as_given": f["severity"], "confidence": f["confidence"],
            "description": f.get("description") or "", "reproduction": f.get("reproduction") or "",
            "evidence": _evidence_refs(store, v["evidence_ids"]),
            "validation_evidence": _evidence_refs(store, v["validation_evidence"]),
            "cvss_score": score, "cvss_severity": cvss_severity(score) if score is not None else None,
            "created_at": f["created_at"]}


def collect(store: Store, run_id: str) -> dict:
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    scope = load_manifest(eng["manifest_path"])
    rows = store.list_rows(run_id)
    notes = latest_annotations(store, run_id)
    entries = [_finding_entry(store, f) for f in findings.list_findings(store, run_id)]
    scanner = _events(store, run_id, SCANNER_EVENTS)
    fixture_why = []
    if any(e["live_or_fixture"] == "fixture" for e in entries):
        fixture_why.append("findings recorded from recorded sample data (fixture mode)")
    if any(s.get("mode") == "fixture" for s in scanner):
        fixture_why.append("scanner operations answered from recorded sample data")
    ended = run["status"] in ("finished", "stopped")
    verify = auditlog.verify(store.conn)
    probes = _events(store, run_id, ("probe.sent",))
    limits = ["Rows without an AIRT verdict are not passed: see the coverage section.",
              "Model-proposed findings and row verdicts are claims until the analyst confirms them "
              "(review_finding); only 'confirmed' and 'false_positive' are the analyst's decision."]
    if probes or _count(store, run_id, "shell.run") or any(e["source_kind"] == "model" for e in entries):
        limits.append("Requests from send_request and run_shell go out without the account's session: they "
                      "test unauthenticated surfaces only.")
    if any(s.get("mode") == "live" for s in scanner):
        limits.append("ZAP and Burp traffic does not pass AIRT's scope proxy or request budget; AIRT re-checks "
                      "every URL it imports.")
    if fixture_why:
        limits.append("Some results are sample data, not observations of the target.")
    return {
        "schema": SCHEMA, "schema_doc": SCHEMA_DOC, "generated_at": now_iso(),
        "header": {
            "engagement": scope.engagement_id, "authorization_ref": scope.authorization_ref,
            "environment": scope.environment, "origins": scope.origins, "path_allow": scope.path_allow,
            "path_deny": scope.path_deny,
            "window": {"start": scope.window[0].isoformat(), "end": scope.window[1].isoformat()} if scope.window else None,
            "run_id": run_id, "airt_version": __version__, "run_status": run["status"], "started_at": run["created_at"],
            "ended_at": run["updated_at"] if ended else None, "build_seen": run["build"] or "not observed",
            "account": run["account_alias"] or "none (open target)", "scope_digest": scope.digest,
            "checklist": store.conn.execute("SELECT name,sha256 FROM inputs WHERE id=?", (run["input_id"],)).fetchone()
            and dict(store.conn.execute("SELECT name,sha256 FROM inputs WHERE id=?", (run["input_id"],)).fetchone())},
        "fixture_warning": bool(fixture_why), "fixture_reasons": fixture_why,
        "coverage": coverage(rows, notes),
        "model_verdicts": [{"row_id": r["row_id"], "title": r["title"], "airt_verdict": r["verdict"],
                            **notes[r["row_id"]]} for r in rows if r["row_id"] in notes],
        "findings": entries, "scanner_imports": scanner,
        "autonomous_activity": {"send_request_requests": len(probes), "run_shell_commands": _count(store, run_id, "shell.run"),
                                "blocked_connections": _count(store, run_id, "scope.blocked") + _count(store, run_id, "probe.blocked"),
                                "model_findings": sum(1 for e in entries if e["source_kind"] == "model")},
        "audit": {"verify_log_ok": verify.get("ok"), "events": verify.get("events"), "head_hash": verify.get("head"),
                  "detail": None if verify.get("ok") else verify.get("reason")},
        "limitations": limits,
    }


def _groups(entries: list[dict]) -> dict:
    """Findings by severity (active), the duplicates under their original, and the rejected ones."""
    dups: dict = {}
    for e in entries:
        if e["review_status"] == "duplicate":
            dups.setdefault(e["duplicate_of"], []).append(e)
    ids = {e["finding_id"] for e in entries}
    active, rejected = [], []
    for e in entries:
        if e["review_status"] == "duplicate" and e["duplicate_of"] in ids:
            continue
        (rejected if e["review_status"] in REJECTED else active).append(e)
    key = lambda e: (SEV_ORDER.index(e["severity"]), STATUS_RANK.get(e["review_status"], 3), e["title"].lower())  # noqa: E731
    by_sev = {s: sorted([e for e in active if e["severity"] == s], key=key) for s in SEV_ORDER}
    return {"by_severity": {s: v for s, v in by_sev.items() if v}, "duplicates": dups,
            "rejected": sorted(rejected, key=key)}


# ------------------------------------------------------------------ Markdown
def _md_finding(e: dict, dups: dict) -> list[str]:
    out = [f"#### {_md(e['title'])} ({e['finding_id']})", ""]
    meta = [f"status: **{e['review_status']}**", f"source: {e['source_kind']}"]
    for label, key in (("CWE", "cwe"), ("OWASP", "owasp"), ("param", "param")):
        if e[key]:
            meta.append(f"{label}: {_md(e[key])}")
    if e["cvss_vector"]:
        meta.append(f"CVSS: {_md(e['cvss_vector'])}" + (f" ({e['cvss_score']})" if e["cvss_score"] is not None else ""))
    out.append("- " + "; ".join(meta))
    if e["url"]:
        out.append(f"- URL: {_md(e['url'])}")
    if e["likely_false_positive"]:
        out.append(f"- **Likely false positive:** {_md(e['likely_false_positive'])}")
    if e["description"]:
        out.append(f"- Description: {_md(e['description'])}")
    if e["reproduction"]:
        out.append(f"- Reproduction: {_md(e['reproduction'])}")
    if e["triage_note"]:
        out.append(f"- Triage note: {_md(e['triage_note'])}")
    if e["reviewer"]:
        out.append(f"- Reviewed by {_md(e['reviewer'])} at {_md(e['reviewed_at'])}")
    for label, refs in (("Evidence", e["evidence"]), ("Validation evidence", e["validation_evidence"])):
        if refs:
            out.append(f"- {label}: " + "; ".join(f"{r['id']} ({_md(r['path'])})" for r in refs))
    for d in dups.get(e["finding_id"], []):
        out.append(f"- Duplicate: {d['finding_id']} {_md(d['title'])} ({_md(d['url'])})")
    return out + [""]


def render_md(d: dict) -> str:
    h, c, g = d["header"], d["coverage"], _groups(d["findings"])
    out = [f"# AIRT report: {_md(h['engagement'])}", ""]
    if d["fixture_warning"]:
        out += ["> **WARNING: this report contains sample data.** " + _md("; ".join(d["fixture_reasons"])) +
                " Fixture results are not observations of the target.", ""]
    out += ["## Engagement", ""]
    for label, val in (("Authorization reference", h["authorization_ref"]), ("Environment", h["environment"]),
                       ("Origins", ", ".join(h["origins"])), ("Paths allowed", ", ".join(h["path_allow"])),
                       ("Paths denied", ", ".join(h["path_deny"]) or "none"),
                       ("Window", f"{h['window']['start']} to {h['window']['end']}" if h["window"] else "none"),
                       ("Run", h["run_id"]), ("Run status", h["run_status"]), ("AIRT version", h["airt_version"]),
                       ("Started", h["started_at"]), ("Ended", h["ended_at"] or "not ended"),
                       ("Build seen", h["build_seen"]), ("Account", h["account"])):
        out.append(f"- {label}: {_md(val)}")
    out += ["", "## Coverage", "", f"Checklist rows: **{c['total']}**", ""]
    for label, key in (("Rows with an AIRT verdict (pass or fail)", "airt_verdict"),
                       ("Rows with a model-proposed verdict only", "model_proposed_only"),
                       ("Rows needing other evidence or specialist work", "needs_evidence"),
                       ("Rows blocked by scope", "blocked_by_scope"), ("Not applicable", "not_applicable"),
                       ("Unfinished", "unfinished")):
        out.append(f"- {label}: {c[key]}")
    out += ["", "## Findings", ""]
    if not g["by_severity"]:
        out += ["No active findings.", ""]
    for sev, items in g["by_severity"].items():
        out += [f"### {SEV_LABEL[sev]} ({len(items)})", ""]
        for e in items:
            out += _md_finding(e, g["duplicates"])
    if g["rejected"]:
        out += ["## Rejected findings (false positives)", ""]
        for e in g["rejected"]:
            out += _md_finding(e, g["duplicates"])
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
    a = d["autonomous_activity"]
    out += ["", "## Autonomous activity", "", f"- send_request requests: {a['send_request_requests']}",
            f"- run_shell commands: {a['run_shell_commands']}", f"- blocked connections: {a['blocked_connections']}",
            "", "## Audit log", "", f"- verify_log: {'ok' if d['audit']['verify_log_ok'] else 'FAILED'}",
            f"- events: {d['audit']['events']}", f"- head hash: {d['audit']['head_hash']}", "",
            "## Known limitations", ""] + [f"- {_md(x)}" for x in d["limitations"]]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ HTML
CSS = ("body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1f23}"
       "h1,h2,h3{line-height:1.2}code{background:#f3f4f6;padding:0 .25em}"
       ".warn{border:3px solid #b45309;background:#fffbeb;padding:.8rem 1rem;font-weight:700}"
       ".f{border:1px solid #d0d7de;border-radius:6px;padding:.5rem 1rem;margin:.8rem 0}"
       ".f.rej{opacity:.7}.tag{display:inline-block;border:1px solid #888;border-radius:3px;padding:0 .4em;"
       "margin-right:.3em;font-size:.85em}.fp{color:#b45309;font-weight:700}table{border-collapse:collapse}"
       "td,th{border:1px solid #d0d7de;padding:.2rem .6rem;text-align:left}")


def _h_finding(e: dict, dups: dict, rejected=False) -> str:
    tags = f'<span class="tag">{_e(e["review_status"])}</span><span class="tag">{_e(e["source_kind"])}</span>'
    rows = []
    for label, key in (("CWE", "cwe"), ("OWASP", "owasp"), ("URL", "url"), ("Parameter", "param"),
                       ("Description", "description"), ("Reproduction", "reproduction"),
                       ("Triage note", "triage_note")):
        if e[key]:
            rows.append(f"<li>{label}: {_e(e[key])}</li>")
    if e["cvss_vector"]:
        rows.append(f"<li>CVSS: {_e(e['cvss_vector'])}" + (f" ({_e(e['cvss_score'])})" if e["cvss_score"] is not None else "") + "</li>")
    if e["likely_false_positive"]:
        rows.append(f'<li class="fp">Likely false positive: {_e(e["likely_false_positive"])}</li>')
    if e["reviewer"]:
        rows.append(f"<li>Reviewed by {_e(e['reviewer'])} at {_e(e['reviewed_at'])}</li>")
    for label, refs in (("Evidence", e["evidence"]), ("Validation evidence", e["validation_evidence"])):
        if refs:
            rows.append(f"<li>{label}: " + "; ".join(f"{_e(r['id'])} (<code>{_e(r['path'])}</code>)" for r in refs) + "</li>")
    for dup in dups.get(e["finding_id"], []):
        rows.append(f"<li>Duplicate: {_e(dup['finding_id'])} {_e(dup['title'])} ({_e(dup['url'])})</li>")
    return (f'<div class="f{" rej" if rejected else ""}"><h4>{_e(e["title"])} <small>{_e(e["finding_id"])}</small></h4>'
            f"<p>{tags}</p><ul>{''.join(rows)}</ul></div>")


def render_html(d: dict) -> str:
    h, c, g, a = d["header"], d["coverage"], _groups(d["findings"]), d["autonomous_activity"]
    body = [f"<h1>AIRT report: {_e(h['engagement'])}</h1>"]
    if d["fixture_warning"]:
        body.append('<p class="warn">WARNING: this report contains sample data. ' + _e("; ".join(d["fixture_reasons"])) +
                    " Fixture results are not observations of the target.</p>")
    body.append("<h2>Engagement</h2><table>" + "".join(
        f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in (
            ("Authorization reference", h["authorization_ref"]), ("Environment", h["environment"]),
            ("Origins", ", ".join(h["origins"])), ("Paths allowed", ", ".join(h["path_allow"])),
            ("Paths denied", ", ".join(h["path_deny"]) or "none"),
            ("Window", f"{h['window']['start']} to {h['window']['end']}" if h["window"] else "none"),
            ("Run", h["run_id"]), ("Run status", h["run_status"]), ("AIRT version", h["airt_version"]),
            ("Started", h["started_at"]), ("Ended", h["ended_at"] or "not ended"),
            ("Build seen", h["build_seen"]), ("Account", h["account"]))) + "</table>")
    body.append(f"<h2>Coverage</h2><p>Checklist rows: <b>{c['total']}</b></p><table>" + "".join(
        f"<tr><th>{_e(label)}</th><td>{c[key]}</td></tr>" for label, key in (
            ("Rows with an AIRT verdict (pass or fail)", "airt_verdict"),
            ("Rows with a model-proposed verdict only", "model_proposed_only"),
            ("Rows needing other evidence or specialist work", "needs_evidence"),
            ("Rows blocked by scope", "blocked_by_scope"), ("Not applicable", "not_applicable"),
            ("Unfinished", "unfinished"))) + "</table>")
    body.append("<h2>Findings</h2>")
    if not g["by_severity"]:
        body.append("<p>No active findings.</p>")
    for sev, items in g["by_severity"].items():
        body.append(f"<h3>{SEV_LABEL[sev]} ({len(items)})</h3>" + "".join(_h_finding(e, g["duplicates"]) for e in items))
    if g["rejected"]:
        body.append("<h2>Rejected findings (false positives)</h2>" + "".join(
            _h_finding(e, g["duplicates"], True) for e in g["rejected"]))
    if d["model_verdicts"]:
        body.append("<h2>Model-proposed row verdicts</h2><ul>" + "".join(
            f"<li>{_e(m['row_id'])} {_e(m['title'])}: model proposes <b>{_e(m['proposed_verdict'])}</b>, AIRT verdict "
            f"{_e(m['airt_verdict'])}. {_e(m['note'])} {_e(', '.join(m['evidence_ids']))}</li>" for m in d["model_verdicts"]) + "</ul>")
    body.append("<h2>Scanner imports</h2><ul>" + ("".join(
        f"<li>{_e(s['type'])} ({_e(s.get('mode', ''))}): {_e(s.get('source_alerts', '-'))} source alerts, "
        f"{_e(s.get('findings', '-'))} findings, {_e(s.get('duplicates_merged', '-'))} duplicates merged, "
        f"{_e(s.get('out_of_scope_dropped', '-'))} out of scope dropped</li>" for s in d["scanner_imports"])
        or "<li>none</li>") + "</ul>")
    body.append(f"<h2>Autonomous activity</h2><ul><li>send_request requests: {a['send_request_requests']}</li>"
                f"<li>run_shell commands: {a['run_shell_commands']}</li>"
                f"<li>blocked connections: {a['blocked_connections']}</li></ul>")
    body.append(f"<h2>Audit log</h2><ul><li>verify_log: {'ok' if d['audit']['verify_log_ok'] else 'FAILED'}</li>"
                f"<li>events: {_e(d['audit']['events'])}</li><li>head hash: <code>{_e(d['audit']['head_hash'])}</code></li></ul>")
    body.append("<h2>Known limitations</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in d["limitations"]) + "</ul>")
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width,initial-scale=1"><title>AIRT report {_e(h["run_id"])}</title>'
            f"<style>{CSS}</style></head><body>{''.join(body)}</body></html>\n")


# ------------------------------------------------------------------ SARIF
def _rule_id(e: dict) -> str:
    return f"CWE-{e['cwe']}" if e["cwe"] else "AIRT-" + hashlib.sha1(e["title"].lower().encode("utf-8")).hexdigest()[:8]


def render_sarif(d: dict) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning"}
    rules, results = {}, []
    for e in d["findings"]:
        if e["review_status"] == "duplicate":
            continue
        rid = _rule_id(e)
        rules.setdefault(rid, {"id": rid, "name": e["title"][:120], "shortDescription": {"text": e["title"][:200]},
                               "properties": {"cwe": e["cwe"] or None}})
        res = {"ruleId": rid, "level": level.get(e["severity"], "note"),
               "message": {"text": (e["title"] + (": " + e["description"] if e["description"] else ""))[:2000]},
               "properties": {"findingId": e["finding_id"], "reviewStatus": e["review_status"],
                              "severity": e["severity"], "sourceKind": e["source_kind"],
                              "evidenceIds": [r["id"] for r in e["evidence"]],
                              "likelyFalsePositive": e["likely_false_positive"]}}
        if e["url"]:
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": e["url"]}}}]
        if e["review_status"] in REJECTED:
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": e["triage_note"] or e["review_status"]}]
        results.append(res)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "AIRT", "version": d["header"]["airt_version"],
                                          "rules": list(rules.values())}},
                      "automationDetails": {"id": d["header"]["run_id"]}, "results": results}]}


# ------------------------------------------------------------------ op
@op(("run_id",), ("formats",),
    "Write the engagement report to <data_root>/exports/<run_id>/: report.md, report.html (one file), "
    "findings.json (schema airt.findings/1) and findings.sarif (SARIF 2.1.0). formats is a comma list "
    "(default md,html,json,sarif). Includes coverage, findings by severity and status, evidence, scanner "
    "import numbers, autonomous activity, the audit log check and known limitations.")
def build_report(run_id, formats="md,html,json,sarif"):
    wanted = [x.strip().lower() for x in re.split(r"[,;\s]+", str(formats or "")) if x.strip()] or list(FORMATS)
    bad = [x for x in wanted if x not in FORMATS]
    if bad:
        raise OpError(f"formats must be from {list(FORMATS)}; got {bad}", "bad_input")
    store = Store(data_root())
    try:
        d = collect(store, run_id)
        out_dir = store.data_root / "exports" / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        files = {}
        for fmt in dict.fromkeys(wanted):
            name = {"md": "report.md", "html": "report.html", "json": "findings.json", "sarif": "findings.sarif"}[fmt]
            text = {"md": lambda: render_md(d), "html": lambda: render_html(d),
                    "json": lambda: json.dumps(d, indent=2, ensure_ascii=False) + "\n",
                    "sarif": lambda: json.dumps(render_sarif(d), indent=2, ensure_ascii=False) + "\n"}[fmt]()
            (out_dir / name).write_text(text, encoding="utf-8")
            files[fmt] = str(out_dir / name)
        store.emit(run_id, "report.built", {"formats": list(files), "findings": len(d["findings"]),
                                            "fixture_warning": d["fixture_warning"]})
        return {"run_id": run_id, "files": files, "findings": len(d["findings"]), "coverage": d["coverage"],
                "fixture_warning": d["fixture_warning"], "verify_log_ok": d["audit"]["verify_log_ok"]}
    finally:
        store.close()
