"""Report v2 renderers: self-contained HTML, DOCX (python-docx) and PDF (Playwright Chromium print of the HTML).

Inputs are plain data built by airt/report.py: `d` (the collected document) and `ctx` (what the document shows:
details, figures, leads, counts) plus `pngs` (evidence id -> PNG bytes). Everything that came from the model, the
target or a tool is HTML-escaped (HTML) or placed as plain text runs (DOCX). No file path of this machine appears.
"""
from __future__ import annotations

import base64
import html
import io
import re

from . import report_approvals, report_cells, report_engagement, report_components, report_drift, report_hypotheses, report_leads, report_markers, report_paths, report_reach, report_scorecard, report_silence, report_surface
from .common import OpError, local_stamp, time_display

BLUE, DARK, BORDER, INK = "1F4E79", "1F4E79", "2E75B6", "1A1A1A"
SEV_COLOR = {"critical": "7B1FA2", "high": "C62828", "medium": "EF6C00", "low": "2E7D32", "info": "1565C0",
             "unrated": "616161"}
SEV_NAME = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
            "unrated": "Unrated"}
NP = "Not provided"


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _or_np(v) -> str:
    return str(v).strip() if v not in (None, "") and str(v).strip() else NP


def _marked_title(finding: dict) -> str:
    ids = finding.get("integrity_warnings") or []
    return finding["title"] + (" (Integrity warning: " + ", ".join(ids) + ")" if ids else "")


def _lead_severity(finding: dict) -> str:
    return finding["override_text"] or finding["severity"]


def _scanner_rows(ctx: dict) -> list[tuple]:
    return [(f"{e['finding_id']} {e['title']}", e["adapter"],
             sum(bool(url) for url in e["alerts_by_url"]), sum(e["alerts_by_url"].values()))
            for e in ctx["scanner_issues"]]


def _safe_link(url: str) -> str | None:
    return url if re.match(r"https?://[^\s]+$", str(url or "")) else None


CSS = """
@page{size:A4;margin:15mm}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{font:10.5pt/1.45 'Segoe UI',Arial,sans-serif;color:#1A1A1A;margin:0}
h1{font-size:24pt;color:#1F4E79;margin:0 0 6px}
h2{font-size:15pt;color:#1F4E79;border-bottom:2px solid #2E75B6;padding-bottom:3px;margin:26px 0 8px;break-after:avoid}
h3{font-size:12pt;color:#1F4E79;margin:14px 0 4px;break-after:avoid}
p{margin:4px 0}
table.plain{border-collapse:collapse;width:100%;margin:6px 0}
table.plain td,table.plain th{border:1px solid #2E75B6;padding:3px 7px;text-align:left;vertical-align:top;word-wrap:break-word}
table.plain th{background:#1F4E79;color:#fff}
table.finding{border-collapse:collapse;width:100%;table-layout:fixed;margin:14px 0 24px;border:1px solid #2E75B6;break-inside:auto}
table.finding tr{break-inside:auto}
table.finding td{border:1px solid #2E75B6;padding:4px 8px;vertical-align:top;background:#fff;color:#1A1A1A;text-align:left;
  overflow-wrap:anywhere}
table.finding tr.meta td{background:#1F4E79;color:#fff;font-weight:bold}
table.finding td.title{text-align:center;color:#fff;font-size:12pt}
table.finding .lab{display:block;font-weight:bold;margin-bottom:3px}
.checks{border:1px solid #2E75B6;border-top:0;padding:4px 8px;margin:0 0 10px;font-size:9pt;background:#F4F8FC;color:#1A1A1A}
.checks .lab{display:block;font-weight:bold;margin-bottom:3px}
.checks ul{margin:2px 0 4px 18px;padding:0}
table.finding .figure{break-inside:avoid;text-align:center;margin:8px 0}
table.finding .figure img{max-width:100%;height:auto;border:1px solid #2E75B6}
table.finding .cap{font-style:italic;margin:3px 0 0}
table.finding ul{margin:2px 0 2px 18px;padding:0}
table.finding .url{font-family:Consolas,'Courier New',monospace;font-size:9pt;margin:1px 0}
.title-page{padding-top:12mm;break-after:page}
@media print{.title-page{min-height:230mm;padding-top:40mm}}
.badge{display:inline-block;padding:3px 14px;font-weight:bold;color:#fff;font-size:13pt}
.draft{background:#EF6C00}.final{background:#2E7D32}
.banner{border:3px solid #EF6C00;background:#FFF3E0;padding:8px 12px;font-weight:bold;margin:8px 0}
.warn{border:3px solid #b45309;background:#fffbeb;padding:8px 12px;font-weight:bold;margin:8px 0}
.gap{border:2px solid #C62828;background:#FFEBEE;padding:8px 12px;margin:8px 0}
.sevcell{color:#fff;font-weight:bold;text-align:center}
.small{font-size:9pt;color:#444}
code{font-family:Consolas,'Courier New',monospace;font-size:9pt}
"""


def _kv_table(pairs) -> str:
    return "<table class='plain'>" + "".join(f"<tr><th style='width:30%'>{_e(k)}</th><td>{_e(v)}</td></tr>"
                                             for k, v in pairs) + "</table>"


def _list(items, empty=NP) -> str:
    items = [i for i in (items or []) if str(i).strip()]
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>" if items else _e(empty)


def _chain_lines(x: dict) -> list[str]:
    return ([f"Builds on {c['finding_id']}: {c['title']}" for c in x.get("chain_from") or []]
            + [f"Leads to {c['finding_id']}: {c['title']}" for c in x.get("chain_to") or []])


def _impact_lines(x: dict) -> list[str]:
    return [str(x["impact_step"])] if x.get("impact_step") else []


def _check_lines(x: dict) -> list[str]:
    out = []
    for g in x.get("reviewer_checks") or []:
        out.append(f"{g['gate']} {g['result']}: {g['name']}" + (f" ({g['reason']})" if g["result"] == "FAIL" else ""))
    out += [f"Reviewer note ({n.get('author')}): {n.get('text')}" for n in x.get("review_notes") or []]
    return out


def _finding_table(x: dict, pngs: dict, final: bool) -> str:
    sev = x["severity"]
    rows = [
        f"<tr class='meta'><td>Vulnerability Name</td><td class='title' colspan='2' "
        f"style='background:#{SEV_COLOR.get(sev, SEV_COLOR['unrated'])}'>{_e(x['title'])}</td></tr>",
        f"<tr class='meta'><td>CWE ID: {_e(x['cwe_text'])}</td><td>OWASP Top 10: {_e(x['owasp_text'])}</td>"
        f"<td>Severity: {_e(SEV_NAME.get(sev, sev))}</td></tr>",
        f"<tr class='meta'><td>CVSS Score: {_e(x['cvss_text'])}</td><td colspan='2'>CVSS Vector String: "
        f"{_e(x['vector_text'])}</td></tr>"]
    obs = (f"<span class='lab'>Observation</span>{_e(_or_np(x['observation']))}"
           f"<span class='lab' style='margin-top:6px'>Potential impact</span>{_e(_or_np(x['impact']))}")
    if x["override_text"]:
        obs = f"<p>{_e(x['override_text'])}</p>" + obs
    if x["evidence_ids"]:
        obs += f"<p class='small'>Evidence: {_e(', '.join(x['evidence_ids']))}</p>"
    if x["integrity_warnings"]:
        obs += f"<p class='warn'>Integrity warning: {_e(', '.join(x['integrity_warnings']))}</p>"
    figs = "".join(
        f"<div class='figure'><img alt='Figure {f['n']}' src='data:image/png;base64,"
        f"{base64.b64encode(pngs[f['evidence_id']]).decode()}'><p class='cap'>Figure {f['n']}: "
        f"{_e(f['caption'] or f['evidence_id'])}</p></div>" for f in x["figures"] if f["evidence_id"] in pngs)
    urls = "".join(
        f"<div class='url'>{_e(i['method'])} {_e(i['endpoint'])}" + (f" (parameter: {_e(i['param'])})" if i["param"] else "")
        + ("" if final or i["validated"] else " (not validated)") + "</div>" for i in x["instances"])
    refs = "".join(
        "<li>" + (f"<a href='{_e(r['url'])}'>{_e(r['title'])}</a>" if _safe_link(r["url"]) else _e(r["title"])) + "</li>"
        for r in x["references"])
    body = [("Observation", obs, True),
            ("Exploitation Scenario", _list(x["scenario"]), False),
            ("Evidence/Screenshots", figs or _e(NP), False),
            ("Affected URLs", urls or _e(NP), False),
            ("Remediation", _list(x["remediation"]), False),
            ("References", f"<ul>{refs}</ul>" if refs else _e(NP), False)]
    if x["retest"]:
        body.append(("Retest", _e(x["retest"] + (" — " + x["retest_note"] if x["retest_note"] else "")), False))
    for label, content, own_label in body:
        inner = content if own_label else f"<span class='lab'>{_e(label)}</span>{content}"
        rows.append(f"<tr><td colspan='3'>{inner}</td></tr>")
    box = "".join(f"<div class='checks'><span class='lab'>{_e(label)}</span>{_list(lines)}</div>"
                  for label, lines in (("Chain", _chain_lines(x)), ("Impact", _impact_lines(x)),
                                       ("Reviewer checks", _check_lines(x))) if lines)
    return (f"<table class='finding' id='{_e(x['finding_id'])}'><colgroup><col style='width:33.3%'>"
            f"<col style='width:33.3%'><col style='width:33.4%'></colgroup>{''.join(rows)}</table>{box}")


def _sev_table(counts: dict) -> str:
    cells = "".join(f"<td class='sevcell' style='background:#{SEV_COLOR[s]}'>{SEV_NAME[s]}<br>{counts.get(s, 0)}</td>"
                    for s in ("critical", "high", "medium", "low", "info"))
    return f"<table class='plain'><tr>{cells}</tr></table>"


CELL_STATUSES = ("open", "tested_clean", "vulnerable", "not_applicable", "blocked")
CELL_HEAD = ("open", "tested clean", "vulnerable", "not applicable", "not tested")


def _coverage_html(d: dict) -> str:
    cov = d["coverage_matrix"]
    out = [f"<p>Surface entries (method and path template): <b>{cov['surfaces']}</b>. Test cells: "
           f"<b>{cov['cells']['total']}</b> (surface x parameter x vulnerability class). Frontier: "
           f"{cov['frontier']['visited']} pages visited, {cov['frontier']['queued']} queued, "
           f"{cov['frontier']['skipped']} skipped.</p>"]
    out.append("<p>Provenance: " + _e(", ".join(f"{k}: {v}" for k, v in cov["provenance_counts"].items()))
               + ". Seen in source, not yet observed: " + _e(", ".join(cov["source_only"]) or "none") + ".</p>")
    out.append(f"<p>{_e(report_cells.cells_sentence(cov['cells']))}</p>")
    rows = "".join(f"<tr><td>{_e(c)}</td>" + "".join(f"<td>{n.get(s, 0)}</td>" for s in CELL_STATUSES) + "</tr>"
                   for c, n in sorted(cov["cells"]["by_class"].items()))
    out.append("<table class='plain'><tr><th>Class</th>" + "".join(f"<th>{_e(h)}</th>" for h in CELL_HEAD)
               + f"</tr>{rows or '<tr><td colspan=6>No test cells</td></tr>'}</table>")
    rc = d["row_counts"]
    out.append(f"<p>Checklist rows: <b>{rc['total']}</b>: " + ", ".join(
        f"{_e(k.replace('_', ' '))} {v}" for k, v in sorted(rc["by_state"].items())) + ".</p>")
    if not cov["complete"]:
        gaps = "".join(f"<li>{_e(r)}</li>" for r in cov["incomplete_because"])
        nxt = "".join(f"<li>{_e(g['method'])} {_e(g['example_url'] or g['path_template'])}: "
                      + _e(", ".join(f"{c['param']}/{c['vuln_class']}" for c in g["cells"][:6])) + "</li>"
                      for g in cov["next"][:8])
        stop = f"<p>Hard stop: {_e(cov['hard_stop'])}</p>" if cov["hard_stop"] else ""
        out.append("<div class='gap'><b>Coverage is not complete. Gaps:</b><ul>" + gaps + "</ul>" + stop
                   + (f"<p>Still open (first cells):</p><ul>{nxt}</ul>" if nxt else "") + "</div>")
    else:
        left = cov["cells"]["summary"]["not_tested"]
        out.append("<p>The work list is finished: no open test cells, no pages left to crawl, no checklist rows "
                   "waiting for the model." + (f" <b>{left} cell(s) were not tested</b>; the list follows." if left
                                               else "") + "</p>")
    if d.get("not_tested"):
        body = "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>"
                       for r in report_cells.not_tested_rows(d["not_tested"]))
        more = report_cells.not_tested_more(d["not_tested"])
        out.append(f"<h3>{_e(report_cells.NOT_TESTED_TITLE)}</h3><p>{_e(report_cells.NOT_TESTED_NOTE)}</p>"
                   "<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in report_cells.NOT_TESTED_HEAD)
                   + f"</tr>{body}</table>" + (f"<p>{_e(more)}</p>" if more else ""))
    return "".join(out)


def _retests_html(section, pngs: dict) -> str:
    if not section:
        return ""
    intro = (f"<p>Retest of run {_e(section['original_run'])}: every analyst-confirmed finding of that run and its "
             "retest state in this run.</p>" if section["mode"] == "retest" else "")
    if not section["rows"]:
        return "<h2>Retest results</h2>" + intro + "<p>No confirmed findings in the original run.</p>"
    rows = []
    for r in section["rows"]:
        prop = _e(r["proposed_outcome"] or "")
        if prop and r["reason"]:
            prop += f" <span class='small'>({_e(r['reason'])})</span>"
        notes = "".join(f"<div>{_e(lab)}: {_e(r[k])}</div>" for lab, k in (("Note", "note"), ("Analyst note", "decision_note"))
                        if r[k])
        figs = "".join(f"<div class='figure'><img alt='Retest evidence {_e(f['evidence_id'])}' src='data:image/png;base64,"
                       f"{base64.b64encode(pngs[f['evidence_id']]).decode()}'><p class='cap'>{_e(f['evidence_id'])}</p></div>"
                       for f in r["figures"] if f["evidence_id"] in pngs)
        rows.append(
            f"<tr><td>{_e(r['title'])}<br><span class='small'>{_e(r['finding_id'])}: {_e(r['affected'])}</span></td>"
            f"<td>{_e(', '.join(r['original_evidence']) or 'none')}</td>"
            f"<td>{_e(r['retest_run'] or '-')}<br><span class='small'>build {_e(r['build'] or 'not observed')}, "
            f"{_e(r['date'] or '')}</span></td><td>{_e(r['state'])}</td><td>{prop}</td>"
            f"<td><b>{_e(r['outcome_text'])}</b></td>"
            f"<td>{notes}{_e(', '.join(r['retest_evidence']))}{figs}</td></tr>")
    return ("<h2>Retest results</h2>" + intro + "<table class='plain'><tr><th>Finding</th><th>Original evidence</th>"
            "<th>Retest run</th><th>State</th><th>Proposed (model)</th><th>Analyst outcome</th>"
            "<th>Notes and retest evidence</th></tr>" + "".join(rows) + "</table>")


def build_html(d: dict, ctx: dict, pngs: dict) -> str:
    h, final = d["header"], ctx["final"]
    mode = "FINAL" if final else "DRAFT"
    b = [f"<div class='title-page'><h1>Security assessment report</h1><p style='font-size:14pt'>{_e(h['engagement'])}</p>"
         f"<p><span class='badge {'final' if final else 'draft'}'>{mode}</span></p>"
         + _kv_table((("Authorization reference", h["authorization_ref"]), ("Environment", h["environment"]),
                      *((("Assessor", h["assessor"]),) if h.get("assessor") else ()),
                      ("Origins", ", ".join(h["origins"])), ("Run", h["run_id"]), ("Started", local_stamp(h["started_at"])),
                      ("Report generated", local_stamp(d["generated_at"])), ("AIRT version", h["airt_version"])))
         + f"<p>Times are in {_e(time_display()[1])}.</p></div>"]
    if d["fixture_warning"]:
        b.append("<p class='warn'>WARNING: this report contains sample data. " + _e("; ".join(d["fixture_reasons"]))
                 + " Fixture results are not observations of the target.</p>")
    if not final:
        b.append("<p class='banner'>DRAFT: includes findings validated by AIRT that the analyst has not confirmed yet.</p>")
    if d["integrity_warnings"]:
        b.append("<h2>Integrity warnings</h2><p class='warn'>" + _e(", ".join(d["integrity_warnings"])) + "</p>")
    if report_engagement.has_section(d.get("engagement_runs")):
        b.append(report_engagement.render_html(d["engagement_runs"]))
    b.append("<h2>Executive summary</h2>")
    n = len(ctx["details"])
    b.append(f"<p>{n} finding{'s' if n != 1 else ''} {'are' if n != 1 else 'is'} reported"
             f"{' (analyst-confirmed only)' if final else ' (validated or confirmed)'}. "
             f"{len(ctx['leads'])} unvalidated lead(s) and {len(ctx['rejected'])} rejected finding(s) are in the "
             "appendices.</p>" + _sev_table(ctx["sev_counts"]))
    b.append("<h2>Findings summary</h2>")
    if ctx["details"]:
        b.append("<table class='plain'><tr><th>ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Status</th>"
                 "<th>Claim</th><th>Affected URLs</th></tr>" + "".join(
                     f"<tr><td>{_e(x['finding_id'])}</td><td><a href='#{_e(x['finding_id'])}'>{_e(x['title'])}</a></td>"
                     f"<td class='sevcell' style='background:#{SEV_COLOR.get(x['severity'], SEV_COLOR['unrated'])}'>"
                     f"{_e(SEV_NAME.get(x['severity'], x['severity']))}</td><td>{_e(x['cvss_text'])}</td>"
                     f"<td>{_e(x['status'])}</td><td>{_e(x['claim'])}</td><td>{len(x['instances'])}</td></tr>" for x in ctx["details"])
                 + "</table>")
    else:
        b.append("<p>No findings to report.</p>")
    a = d["autonomous_activity"]
    b.append("<h2>Scope and methodology</h2>" + _kv_table((
        ("Origins", ", ".join(h["origins"])), ("Paths allowed", ", ".join(h["path_allow"])),
        ("Paths denied", ", ".join(h["path_deny"]) or "none"),
        ("Window", f"{local_stamp(h['window']['start'])} to {local_stamp(h['window']['end'])}" if h["window"] else "none"),
        ("Run status", h["run_status"]), ("Worker ended", local_stamp(h["worker_ended_at"]) if h["worker_ended_at"] else "not ended"),
        ("Last activity", local_stamp(h["last_activity"]) if h["last_activity"] else "none"), ("Build seen", h["build_seen"]), ("Account", h["account"]),
        ("Tools used", ", ".join(ctx["tools"]) or "none"),
        ("Shell isolation", a["shell_isolation"]),
        ("Autonomous activity", f"{a['send_request_requests']} send_request requests, {a['run_shell_commands']} shell "
                                f"commands, {a['blocked_connections']} blocked connections, {a['model_findings']} "
                                "model-raised findings"))))
    if d.get("attack_surface"):
        b.append(report_surface.render_html(d["attack_surface"], ctx["details"], d["findings"]))
    if report_paths.has_section(d.get("attack_paths"), d.get("controls")):
        b.append(report_paths.render_html(d["attack_paths"], d["controls"]))
    if report_reach.has_section(d.get("reach_map")):
        b.append(report_reach.render_html(d["reach_map"]))
    if report_scorecard.has_section(d.get("detection_scorecard")):
        b.append(report_scorecard.render_html(d["detection_scorecard"]))
    if report_markers.has_section(d.get("proof_markers")):
        b.append(report_markers.render_html(d["proof_markers"]))
    if report_approvals.has_section(d.get("approved_up_front")):
        b.append(report_approvals.render_html(d["approved_up_front"]))
    if report_silence.has_section(d.get("silence")):
        b.append(report_silence.render_html(d["silence"]))
    if report_drift.has_section(d.get("drift")):
        b.append(report_drift.render_html(d["drift"]))
    if report_hypotheses.has_section(d.get("hypotheses")):
        b.append(report_hypotheses.render_html(d["hypotheses"]))
    if d.get("components"):
        b.append(report_components.render_html(d["components"]))
    if d.get("secret_leads"):
        b.append(report_paths.render_secrets_html(d["secret_leads"]))
    b.append("<h2>Coverage summary</h2>" + _coverage_html(d))
    b.append("<h2>Vulnerability Details</h2>")
    if ctx["details"]:
        b.append("".join(_finding_table(x, pngs, final) for x in ctx["details"]))
    else:
        b.append("<p>No findings to report.</p>")
    b.append(_retests_html(ctx.get("retests"), pngs))
    b.append("<h2>Appendices</h2><h3>A. Unvalidated leads</h3>")
    b.append(("<table class='plain'><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>URL</th></tr>"
              + "".join(f"<tr><td>{_e(x['finding_id'])}</td><td>{_e(_marked_title(x))}</td><td>{_e(_lead_severity(x))}</td>"
                        f"<td>{_e(x['review_status'])}</td><td>{_e(x['url'])}</td></tr>" for x in ctx["leads"])
              + "</table>") if ctx["leads"] else "<p>None.</p>")
    if report_leads.has_section(d.get("related_leads")):
        b.append(report_leads.render_html(d["related_leads"]))
    b.append("<h3>B. False positives and rejected findings</h3>")
    b.append(("<table class='plain'><tr><th>ID</th><th>Title</th><th>Status</th><th>Note</th></tr>"
              + "".join(f"<tr><td>{_e(x['finding_id'])}</td><td>{_e(_marked_title(x))}</td><td>{_e(x['review_status'])}</td>"
                        f"<td>{_e(x['triage_note'] or x['likely_false_positive'] or '')}</td></tr>" for x in ctx["rejected"])
              + "</table>") if ctx["rejected"] else "<p>None.</p>")
    if ctx["scanner_issues"]:
        b.append("<h3>Scanner issues</h3><table class='plain'><tr><th>Issue</th><th>Tool</th>"
                 "<th>Affected URLs</th><th>Alerts</th></tr>" + "".join(
                     "<tr>" + "".join(f"<td>{_e(value)}</td>" for value in row) + "</tr>"
                     for row in _scanner_rows(ctx)) + "</table>")
    c = d["coverage"]
    b.append("<h3>C. Checklist coverage</h3><table class='plain'>" + "".join(
        f"<tr><th style='width:60%'>{_e(label)}</th><td>{c[key]}</td></tr>" for label, key in (
            ("Rows with an AIRT verdict (pass or fail)", "airt_verdict"),
            ("Rows AIRT finished as inconclusive", "airt_inconclusive"),
            ("Rows with a model-proposed verdict only", "model_proposed_only"),
            ("Rows still waiting for the model (model_testing)", "model_testing"),
            ("Rows needing other evidence or specialist work", "needs_evidence"),
            ("Rows blocked by scope", "blocked_by_scope"), ("Not applicable", "not_applicable"),
            ("Unfinished", "unfinished"))) + "</table>")
    if d["model_verdicts"]:
        b.append("<table class='plain'><tr><th>Row</th><th>Title</th><th>Model proposes</th><th>AIRT verdict</th>"
                 "<th>Note</th></tr>" + "".join(
                     f"<tr><td>{_e(m['row_id'])}</td><td>{_e(m['title'])}</td><td>{_e(m['proposed_verdict'])}</td>"
                     f"<td>{_e(m['airt_verdict'])}</td><td>{_e(m['note'])}</td></tr>" for m in d["model_verdicts"])
                 + "</table>")
    b.append(f"<h3>D. Audit log</h3><p>verify_log: <b>{'ok' if d['audit']['verify_log_ok'] else 'FAILED'}</b>; events: "
             f"{_e(d['audit']['events'])}; head hash: <code>{_e(d['audit']['head_hash'])}</code></p>"
             "<h3>Known limitations</h3><ul>" + "".join(f"<li>{_e(x)}</li>" for x in d["limitations"]) + "</ul>")
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content="
            "'width=device-width,initial-scale=1'><title>AIRT report " + _e(h["run_id"]) + "</title><style>" + CSS
            + "</style></head><body>" + "".join(b) + "</body></html>\n")


# ------------------------------------------------------------------ PDF
def build_pdf(html_text: str, path) -> None:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            try:
                ctx = browser.new_context(java_script_enabled=False)
                ctx.route("**/*", lambda route, request: route.abort())      # the page is self-contained
                page = ctx.new_page()
                page.set_content(html_text, wait_until="load")
                page.pdf(path=str(path), format="A4", print_background=True,
                         margin={"top": "15mm", "bottom": "15mm", "left": "15mm", "right": "15mm"})
            finally:
                browser.close()
    except OpError:
        raise
    except Exception as e:
        raise OpError(f"the PDF could not be made ({type(e).__name__}); run doctor to check the browser", "report_failed")


# ------------------------------------------------------------------ DOCX
def _shade(cell, hex_fill: str) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    tcpr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcpr.append(shd)


def _borders(table, color: str = BORDER, size: int = 6) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    tblpr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(size))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        b.append(el)
    tblpr.append(b)


def _set_text(cell, text: str, *, bold=False, color=None, italic=False, align=None, size=None) -> None:
    from docx.shared import Pt, RGBColor
    p = cell.paragraphs[0]
    for r in list(p.runs):
        r._r.getparent().remove(r._r)
    run = p.add_run(str(text))
    run.bold, run.italic = bold, italic
    if size:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    if align is not None:
        p.alignment = align


def _para(cell, text: str = "", *, bold=False, italic=False, align=None, first=False, size=None, color=None):
    from docx.shared import Pt, RGBColor
    p = cell.paragraphs[0] if first else cell.add_paragraph()
    if text != "":
        r = p.add_run(str(text))
        r.bold, r.italic = bold, italic
        if size:
            r.font.size = Pt(size)
        if color:
            r.font.color.rgb = RGBColor.from_string(color)
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_after = Pt(2)
    return p


def _bullets(cell, items, first_label: str) -> None:
    _para(cell, first_label, bold=True, first=True)
    items = [i for i in (items or []) if str(i).strip()]
    if not items:
        _para(cell, NP)
    for i in items:
        _para(cell, "• " + str(i))


def _docx_finding(doc, x: dict, pngs: dict, final: bool) -> None:
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.image.image import Image
    from docx.shared import Inches, Pt
    t = doc.add_table(rows=9, cols=3)
    _borders(t)
    t.autofit = False
    for r in t.rows:
        for c, w in zip(r.cells, (Inches(2.1), Inches(2.1), Inches(2.1))):
            c.width = w
    sev = x["severity"]
    cells = [t.rows[i].cells for i in range(9)]
    _set_text(cells[0][0], "Vulnerability Name", bold=True, color="FFFFFF")
    _shade(cells[0][0], BLUE)
    title = cells[0][1].merge(cells[0][2])
    _set_text(title, x["title"], bold=True, color="FFFFFF", align=WD_ALIGN_PARAGRAPH.CENTER, size=12)
    _shade(title, SEV_COLOR.get(sev, SEV_COLOR["unrated"]))
    for cell, text in zip(cells[1], (f"CWE ID: {x['cwe_text']}", f"OWASP Top 10: {x['owasp_text']}",
                                     f"Severity: {SEV_NAME.get(sev, sev)}")):
        _set_text(cell, text, bold=True, color="FFFFFF")
        _shade(cell, BLUE)
    _set_text(cells[2][0], f"CVSS Score: {x['cvss_text']}", bold=True, color="FFFFFF")
    _shade(cells[2][0], BLUE)
    vec = cells[2][1].merge(cells[2][2])
    _set_text(vec, f"CVSS Vector String: {x['vector_text']}", bold=True, color="FFFFFF")
    _shade(vec, BLUE)
    full = [cells[i][0].merge(cells[i][2]) for i in range(3, 9)]
    c = full[0]
    _para(c, "Observation", bold=True, first=True)
    _para(c, _or_np(x["observation"]))
    _para(c, "Potential impact", bold=True)
    _para(c, _or_np(x["impact"]))
    if x["override_text"]:
        _para(c, x["override_text"])
    if x["evidence_ids"]:
        _para(c, "Evidence: " + ", ".join(x["evidence_ids"]), size=8.5)
    if x["integrity_warnings"]:
        _para(c, "Integrity warning: " + ", ".join(x["integrity_warnings"]), bold=True)
    _bullets(full[1], x["scenario"], "Exploitation Scenario")
    c = full[2]
    _para(c, "Evidence/Screenshots", bold=True, first=True)
    shown = [f for f in x["figures"] if f["evidence_id"] in pngs]
    if not shown:
        _para(c, NP)
    for f in shown:
        raw = pngs[f["evidence_id"]]
        img = Image.from_blob(raw)
        native = img.px_width / float(img.horz_dpi or 96)
        pic = _para(c, align=WD_ALIGN_PARAGRAPH.CENTER)
        pic.add_run().add_picture(io.BytesIO(raw), width=Inches(min(native, 6.0)))
        pic.paragraph_format.keep_with_next = True
        _para(c, f"Figure {f['n']}: {f['caption'] or f['evidence_id']}", italic=True, align=WD_ALIGN_PARAGRAPH.CENTER)
    c = full[3]
    _para(c, "Affected URLs", bold=True, first=True)
    if not x["instances"]:
        _para(c, NP)
    for i in x["instances"]:
        _para(c, f"{i['method']} {i['endpoint']}" + (f" (parameter: {i['param']})" if i["param"] else "")
              + ("" if final or i["validated"] else " (not validated)"), size=9)
    _bullets(full[4], x["remediation"], "Remediation")
    c = full[5]
    _para(c, "References", bold=True, first=True)
    if not x["references"]:
        _para(c, NP)
    for r in x["references"]:
        _para(c, f"• {r['title']}: {r['url']}" if _safe_link(r["url"]) else f"• {r['title']}")
    if x["retest"]:
        cells = t.add_row().cells
        c = cells[0].merge(cells[2])
        _para(c, "Retest", bold=True, first=True)
        _para(c, x["retest"] + (" — " + x["retest_note"] if x["retest_note"] else ""))
    for row in t.rows:                    # rows may break across pages; nothing is kept together except figure+caption
        for cell in row.cells:
            for p in cell.paragraphs:
                p.paragraph_format.keep_together = False
    for label, lines in (("Chain", _chain_lines(x)), ("Impact", _impact_lines(x)), ("Reviewer checks", _check_lines(x))):
        if lines:                         # a box under the nine-row table, not a tenth row
            p = doc.add_paragraph()
            p.add_run(label).bold = True
            for ln in lines:
                q = doc.add_paragraph("• " + ln)
                for r in q.runs:
                    r.font.size = Pt(9)
    doc.add_paragraph()


def _docx_table(doc, header, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(header))
    _borders(t)
    for cell, text in zip(t.rows[0].cells, header):
        _set_text(cell, text, bold=True, color="FFFFFF")
        _shade(cell, BLUE)
    for r in rows:
        cells = t.add_row().cells
        for cell, text in zip(cells, r):
            _set_text(cell, text)
    return t


def _retests_docx(doc, section, pngs: dict) -> None:
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.image.image import Image
    from docx.shared import Inches
    if not section:
        return
    doc.add_heading("Retest results", 1)
    if section["mode"] == "retest":
        doc.add_paragraph(f"Retest of run {section['original_run']}: every analyst-confirmed finding of that run and "
                          "its retest state in this run.")
    if not section["rows"]:
        doc.add_paragraph("No confirmed findings in the original run.")
        return
    _docx_table(doc, ("Finding", "Original evidence", "Retest run", "State", "Proposed (model)", "Analyst outcome",
                      "Notes and retest evidence"),
                [(f"{r['title']} ({r['finding_id']}: {r['affected']})", ", ".join(r["original_evidence"]) or "none",
                  f"{r['retest_run'] or '-'} build {r['build'] or 'not observed'} {r['date'] or ''}".strip(),
                  r["state"], (r["proposed_outcome"] or "") + (f" ({r['reason']})" if r["reason"] else ""),
                  r["outcome_text"],
                  " ".join(x for x in (r["note"], r["decision_note"], ", ".join(r["retest_evidence"])) if x))
                 for r in section["rows"]])
    for r in section["rows"]:
        for f in r["figures"]:
            raw = pngs.get(f["evidence_id"])
            if not raw:
                continue
            native = Image.from_blob(raw).px_width / float(Image.from_blob(raw).horz_dpi or 96)
            doc.add_paragraph().add_run().add_picture(io.BytesIO(raw), width=Inches(min(native, 6.0)))
            cap = doc.add_paragraph(f"Retest evidence {f['evidence_id']}")
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER


def build_docx(d: dict, ctx: dict, pngs: dict, path) -> None:
    try:
        from docx import Document
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.shared import Mm, Pt, RGBColor
    except ImportError:
        raise OpError("the DOCX report needs python-docx (pip install -r requirements.lock)", "report_failed")
    h, final = d["header"], ctx["final"]
    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Mm(210), Mm(297)
    sec.left_margin = sec.right_margin = sec.top_margin = sec.bottom_margin = Mm(15)
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(10.5)
    title = doc.add_heading("Security assessment report", 0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    doc.add_paragraph(str(h["engagement"])).runs[0].font.size = Pt(14)
    badge = doc.add_paragraph()
    run = badge.add_run("FINAL" if final else "DRAFT")
    run.bold = True
    run.font.size = Pt(14)
    run.font.color.rgb = RGBColor.from_string("2E7D32" if final else "EF6C00")
    _docx_table(doc, ("Field", "Value"), [
        ("Authorization reference", h["authorization_ref"]), ("Environment", h["environment"]),
        *((("Assessor", h["assessor"]),) if h.get("assessor") else ()),
        ("Origins", ", ".join(h["origins"])), ("Run", h["run_id"]), ("Started", local_stamp(h["started_at"])),
        ("Report generated", local_stamp(d["generated_at"])), ("AIRT version", h["airt_version"])])
    doc.add_paragraph(f"Times are in {time_display()[1]}.")
    if d["fixture_warning"]:
        doc.add_paragraph("WARNING: this report contains sample data. " + "; ".join(d["fixture_reasons"])).runs[0].bold = True
    if not final:
        doc.add_paragraph("DRAFT: includes findings validated by AIRT that the analyst has not confirmed yet.").runs[0].bold = True
    if d["integrity_warnings"]:
        doc.add_heading("Integrity warnings", 1)
        doc.add_paragraph(", ".join(d["integrity_warnings"]))
    if report_engagement.has_section(d.get("engagement_runs")):
        report_engagement.render_docx(doc, _docx_table, d["engagement_runs"])
    doc.add_heading("Executive summary", 1)
    n = len(ctx["details"])
    doc.add_paragraph(f"{n} finding{'s' if n != 1 else ''} reported; {len(ctx['leads'])} unvalidated lead(s) and "
                      f"{len(ctx['rejected'])} rejected finding(s) are in the appendices.")
    st = doc.add_table(rows=1, cols=5)
    _borders(st)
    for cell, s in zip(st.rows[0].cells, ("critical", "high", "medium", "low", "info")):
        _set_text(cell, f"{SEV_NAME[s]}: {ctx['sev_counts'].get(s, 0)}", bold=True, color="FFFFFF",
                  align=WD_ALIGN_PARAGRAPH.CENTER)
        _shade(cell, SEV_COLOR[s])
    doc.add_heading("Findings summary", 1)
    _docx_table(doc, ("ID", "Title", "Severity", "CVSS", "Status", "Claim", "Affected URLs"),
                [(x["finding_id"], x["title"], SEV_NAME.get(x["severity"], x["severity"]), x["cvss_text"], x["status"],
                  x["claim"], str(len(x["instances"]))) for x in ctx["details"]]
                or [("-", "No findings to report", "", "", "", "", "")])
    doc.add_heading("Scope and methodology", 1)
    a = d["autonomous_activity"]
    _docx_table(doc, ("Field", "Value"), [
        ("Origins", ", ".join(h["origins"])), ("Paths allowed", ", ".join(h["path_allow"])),
        ("Paths denied", ", ".join(h["path_deny"]) or "none"),
        ("Window", f"{local_stamp(h['window']['start'])} to {local_stamp(h['window']['end'])}" if h["window"] else "none"),
        ("Run status", h["run_status"]), ("Worker ended", local_stamp(h["worker_ended_at"]) if h["worker_ended_at"] else "not ended"),
        ("Last activity", local_stamp(h["last_activity"]) if h["last_activity"] else "none"), ("Tools used", ", ".join(ctx["tools"]) or "none"),
        ("Shell isolation", a["shell_isolation"]),
        ("Autonomous activity", f"{a['send_request_requests']} send_request requests, {a['run_shell_commands']} shell "
                                f"commands, {a['blocked_connections']} blocked connections")])
    if d.get("attack_surface"):
        report_surface.render_docx(doc, _docx_table, d["attack_surface"], ctx["details"], d["findings"])
    if report_paths.has_section(d.get("attack_paths"), d.get("controls")):
        report_paths.render_docx(doc, _docx_table, d["attack_paths"], d["controls"])
    if report_reach.has_section(d.get("reach_map")):
        report_reach.render_docx(doc, _docx_table, d["reach_map"])
    if report_scorecard.has_section(d.get("detection_scorecard")):
        report_scorecard.render_docx(doc, _docx_table, d["detection_scorecard"])
    if report_markers.has_section(d.get("proof_markers")):
        report_markers.render_docx(doc, _docx_table, d["proof_markers"])
    if report_approvals.has_section(d.get("approved_up_front")):
        report_approvals.render_docx(doc, _docx_table, d["approved_up_front"])
    if report_silence.has_section(d.get("silence")):
        report_silence.render_docx(doc, _docx_table, d["silence"])
    if report_drift.has_section(d.get("drift")):
        report_drift.render_docx(doc, _docx_table, d["drift"])
    if report_hypotheses.has_section(d.get("hypotheses")):
        report_hypotheses.render_docx(doc, _docx_table, d["hypotheses"])
    if d.get("components"):
        report_components.render_docx(doc, _docx_table, d["components"])
    if d.get("secret_leads"):
        report_paths.render_secrets_docx(doc, _docx_table, d["secret_leads"])
    doc.add_heading("Coverage summary", 1)
    cov = d["coverage_matrix"]
    doc.add_paragraph(f"Surface entries: {cov['surfaces']}. Test cells: {cov['cells']['total']}. Frontier: "
                      f"{cov['frontier']['visited']} visited, {cov['frontier']['queued']} queued.")
    doc.add_paragraph("Provenance: " + ", ".join(f"{k}: {v}" for k, v in cov["provenance_counts"].items())
                      + ". Seen in source, not yet observed: " + (", ".join(cov["source_only"]) or "none"))
    doc.add_paragraph(report_cells.cells_sentence(cov["cells"]))
    _docx_table(doc, ("Class",) + CELL_HEAD,
                [(c, *[str(v.get(s, 0)) for s in CELL_STATUSES]) for c, v in sorted(cov["cells"]["by_class"].items())]
                or [("No test cells", "", "", "", "", "")])
    if not cov["complete"]:
        gap = doc.add_paragraph("Coverage is not complete. Gaps: " + "; ".join(cov["incomplete_because"])
                                + (f". Hard stop: {cov['hard_stop']}" if cov["hard_stop"] else ""))
        gap.runs[0].bold = True
    if d.get("not_tested"):
        doc.add_heading(report_cells.NOT_TESTED_TITLE, 2)
        doc.add_paragraph(report_cells.NOT_TESTED_NOTE)
        _docx_table(doc, report_cells.NOT_TESTED_HEAD,
                    [tuple(str(v) for v in r) for r in report_cells.not_tested_rows(d["not_tested"])])
        if report_cells.not_tested_more(d["not_tested"]):
            doc.add_paragraph(report_cells.not_tested_more(d["not_tested"]))
    doc.add_heading("Vulnerability Details", 1)
    for x in ctx["details"]:
        _docx_finding(doc, x, pngs, final)
    if not ctx["details"]:
        doc.add_paragraph("No findings to report.")
    _retests_docx(doc, ctx.get("retests"), pngs)
    doc.add_heading("Appendices", 1)
    doc.add_heading("A. Unvalidated leads", 2)
    _docx_table(doc, ("ID", "Title", "Severity", "Status", "URL"),
                [(x["finding_id"], _marked_title(x), _lead_severity(x), x["review_status"], x["url"]) for x in ctx["leads"]]
                or [("None", "", "", "", "")])
    if report_leads.has_section(d.get("related_leads")):
        report_leads.render_docx(doc, _docx_table, d["related_leads"])
    doc.add_heading("B. False positives and rejected findings", 2)
    _docx_table(doc, ("ID", "Title", "Status", "Note"),
                [(x["finding_id"], _marked_title(x), x["review_status"], x["triage_note"] or x["likely_false_positive"] or "")
                 for x in ctx["rejected"]] or [("None", "", "", "")])
    if ctx["scanner_issues"]:
        doc.add_heading("Scanner issues", 2)
        _docx_table(doc, ("Issue", "Tool", "Affected URLs", "Alerts"), _scanner_rows(ctx))
    c = d["coverage"]
    doc.add_heading("C. Checklist coverage", 2)
    _docx_table(doc, ("Rows", "Count"), [(label, str(c[key])) for label, key in (
        ("AIRT verdict (pass or fail)", "airt_verdict"), ("AIRT inconclusive", "airt_inconclusive"),
        ("Model-proposed verdict only", "model_proposed_only"), ("Waiting for the model", "model_testing"),
        ("Needing other evidence or specialist work", "needs_evidence"), ("Blocked by scope", "blocked_by_scope"),
        ("Not applicable", "not_applicable"), ("Unfinished", "unfinished"))])
    doc.add_heading("D. Audit log", 2)
    doc.add_paragraph(f"verify_log: {'ok' if d['audit']['verify_log_ok'] else 'FAILED'}; events: {d['audit']['events']}; "
                      f"head hash: {d['audit']['head_hash']}")
    doc.save(str(path))
