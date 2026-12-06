"""The engagement summary: every run in the data folder that tested the same target, side by side. One engagement
is often two runs (hosts and services in one, the web application in another), and each run has its own report. A
reader who opens one of them is told here what the others found and where their reports are, so a run that only
mapped hosts is never read as the whole result. Counts come from each run's own records; nothing is merged or
de-duplicated across runs."""
from __future__ import annotations

from urllib.parse import urlsplit

from . import coverage
from .common import local_stamp
from .report_cells import _cell, _e
from .scope import load_manifest
from .store import Store

TITLE = "Engagement summary: every run on this target"
HEAD = ("Run", "Started", "State", "What it tested", "Findings validated or confirmed", "Web cells", "Report")
SEVERITIES = ("critical", "high", "medium", "low", "info")
REPORTED = ("validated", "confirmed")
MAX_RUNS = 20
NO_WEB = "Hosts and services only. This run did not test the web application."
WEB_UNTESTED = "It mapped the web application and tested none of its cells."


def _hosts(store: Store, run: dict) -> set[str]:
    """The host names a run's scope covers: its origins and the hosts of its network section. A manifest that can
    no longer be read leaves the engagement's target URL."""
    eng = store.get_engagement(run["engagement_id"])
    out: set[str] = set()
    try:
        scope = load_manifest(eng["manifest_path"])
        out |= {urlsplit(o).hostname or "" for o in scope.origins}
        out |= {h.name for h in scope.net.hosts}
    except Exception:                                   # noqa: BLE001  (a moved or edited manifest of another run)
        pass
    if eng and eng["target_url"]:
        out.add(urlsplit(str(eng["target_url"])).hostname or "")
    return {h.lower() for h in out if h}


def _facts(store: Store, run: dict, this: bool) -> dict:
    run_id = run["run_id"]
    sev = dict.fromkeys(SEVERITIES, 0)
    proposed = 0
    for f in store.conn.execute("SELECT severity, COALESCE(review_status,'proposed') rs FROM findings WHERE run_id=?",
                                (run_id,)):
        if f["rs"] in REPORTED:
            key = str(f["severity"] or "").lower()
            sev[key if key in sev else "info"] += 1
        elif f["rs"] == "proposed":
            proposed += 1
    web: dict[str, int] = {}
    infra = 0
    for r in store.conn.execute(
            "SELECT c.status, (s.path_template LIKE 'host:%' OR s.path_template LIKE 'svc:%') AS infra, COUNT(*) n "
            "FROM coverage c JOIN surface s ON s.run_id=c.run_id AND s.id=c.surface_id WHERE c.run_id=? "
            "GROUP BY c.status, infra", (run_id,)):
        if r["infra"]:
            infra += r["n"]
        else:
            web[r["status"]] = web.get(r["status"], 0) + r["n"]
    cells = coverage.honest_counts(web)
    total = sum(web.values())
    tested = ("web application and infrastructure" if total and infra else "web application" if total
              else "infrastructure" if infra else "nothing recorded")
    note = "" if cells["tested"] else (WEB_UNTESTED if total else NO_WEB)
    report = store.data_root / "exports" / run_id / "report.html"
    return {"run_id": run_id, "this_run": this, "started": run["created_at"], "run_status": run["status"],
            "tested": tested, "note": note, "validated": sev, "validated_total": sum(sev.values()),
            "proposed": proposed, "web_cells": {"total": total, **cells}, "infrastructure_cells": infra,
            "report": str(report) if report.is_file() else None}


def data(store: Store, run_id: str) -> dict:
    """`runs`: this run and every other run in the data folder whose scope shares a host with it, oldest first.
    `others` is how many of them are not this run; the section is shown only when there is one."""
    this = dict(store.get_run(run_id))
    mine = _hosts(store, this)
    rows = [_facts(store, this, True)]
    for r in store.conn.execute("SELECT * FROM runs WHERE run_id!=? ORDER BY created_at", (run_id,)):
        other = dict(r)
        if mine & _hosts(store, other):
            rows.append(_facts(store, other, False))
    rows.sort(key=lambda x: x["started"] or "")
    total = dict.fromkeys(SEVERITIES, 0)
    for x in rows:
        for k in SEVERITIES:
            total[k] += x["validated"][k]
    best = max(rows, key=lambda x: (x["validated_total"], x["web_cells"]["tested"]))
    return {"runs": rows[-MAX_RUNS:], "runs_total": len(rows), "others": len(rows) - 1, "validated": total,
            "validated_total": sum(total.values()),
            "most_findings": None if best["this_run"] or not best["validated_total"] else best["run_id"]}


def has_section(d: dict | None) -> bool:
    return bool(d and d.get("others"))


def brief(d: dict) -> list[dict]:
    """The other runs, for `status` and the result of `build_report`."""
    return [{"run_id": x["run_id"], "run_status": x["run_status"], "tested": x["tested"],
             "validated_findings": x["validated_total"], "web_cells_tested": x["web_cells"]["tested"],
             "web_cells_not_tested": x["web_cells"]["not_tested"], "note": x["note"], "report": x["report"]}
            for x in d["runs"] if not x["this_run"]]


def _sev_text(sev: dict) -> str:
    parts = [f"{n} {k}" for k, n in sev.items() if n]
    return f"{sum(sev.values())} ({', '.join(parts)})" if parts else "0"


def lead(d: dict) -> str:
    """What a reader must know before reading on: this report is one of several, and which one holds the most."""
    out = (f"This report covers one of {d['runs_total']} runs on this target. Together they validated or confirmed "
           f"{_sev_text(d['validated'])} finding(s); the same weakness found by two runs is counted in each.")
    if d["most_findings"]:
        out += f" Most of them are in run {d['most_findings']}: read its report as well."
    return out


def rows(d: dict) -> list[tuple]:
    out = []
    for x in d["runs"]:
        c = x["web_cells"]
        cells = (f"{c['tested']} tested, {c['not_tested']} not tested, {c['open']} open, {c['not_applicable']} not "
                 "applicable") if c["total"] else "none"
        out.append((x["run_id"] + (" (this report)" if x["this_run"] else ""),
                    local_stamp(x["started"]) if x["started"] else "", x["run_status"],
                    x["tested"] + (". " + x["note"] if x["note"] else ""),
                    _sev_text(x["validated"]) + (f"; {x['proposed']} more proposed" if x["proposed"] else ""),
                    cells, "this report" if x["this_run"] else (x["report"] or "not built yet")))
    return out


def render_md(d: dict) -> list[str]:
    out = [f"## {TITLE}", "", lead(d), "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    return out + ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows(d)] + [""]


def render_html(d: dict) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows(d)) + "</table>")
    return f"<h2>{_e(TITLE)}</h2><p><b>{_e(lead(d))}</b></p>{table}"


def render_docx(doc, table_fn, d: dict) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(lead(d)).runs[0].bold = True
    table_fn(doc, HEAD, rows(d))
