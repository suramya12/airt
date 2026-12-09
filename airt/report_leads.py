"""The report's "Related leads (not tested)" appendix, placed after the unvalidated leads: what AIRT saw beside the
run's work list (airt/leads.py), kept so that a lead nobody followed is not lost when the run ends. It lists the pairs
of this run's findings that may combine and the work a sibling run of the same engagement left open. A lead that
points at another engagement on the data folder is counted and never listed: one engagement's hosts do not belong in
another one's report. Omitted when there is no lead to list."""
from __future__ import annotations

from .report_cells import _e, _lines, _td

TITLE = "Related leads (not tested)"
NOTE = ("Questions AIRT raised beside this run's work list: findings that may combine into one path, and work "
        "another run of this engagement left open. Nothing here was tested, so nothing here is a finding. Every "
        "lead listed is in scope of this engagement.")
HEAD = ("Lead", "Came from", "Rests on")
KINDS = ("chain", "same_engagement")
MAX_ROWS = 50


def _view(x: dict) -> dict:
    ids = [f if isinstance(f, str) else f["finding_id"] for f in x.get("findings") or []]
    out = {"lead_id": x["lead_id"], "kind": x["kind"], "from_run": x["from_run"], "scope": x["scope"],
           "lead": x["lead"][:1].upper() + x["lead"][1:], "findings": ids}
    if x["kind"] == "same_engagement":
        out.update(surfaces=x["surfaces"], surfaces_total=x["surfaces_total"])
    return out


def report_data(store, run_id: str) -> dict:
    """{total, leads: [the leads of this engagement], left_out: how many point at another engagement}."""
    from . import leads
    found = leads.related(store, run_id, limit=10 ** 6, plain=True)["related_leads"]
    kept = [_view(x) for x in found if x["kind"] in KINDS]
    return {"total": len(kept), "leads": kept, "left_out": len(found) - len(kept)}


def has_section(data: dict | None) -> bool:
    return bool(data and data.get("leads"))


def _source(x: dict) -> str:
    return "this run's findings" if x["kind"] == "chain" else f"run {x['from_run']} of this engagement"


def _rests_on(x: dict) -> str:
    if x["kind"] == "chain":
        return ", ".join(x["findings"])
    parts = [", ".join(x["surfaces"]) + (f" and {x['surfaces_total'] - len(x['surfaces'])} more"
                                         if x["surfaces_total"] > len(x["surfaces"]) else "")] if x["surfaces"] else []
    return "\n".join(parts + ([", ".join(x["findings"])] if x["findings"] else [])) or "its open test cells"


def rows(data: dict) -> list[tuple]:
    return [(x["lead"], _source(x), _rests_on(x)) for x in (data.get("leads") or [])[:MAX_ROWS]]


def _more(data: dict) -> str:
    return f"Showing {MAX_ROWS} of {data['total']} leads." if data["total"] > MAX_ROWS else ""


def render_md(data: dict) -> list[str]:
    out = [f"## {TITLE}", "", NOTE, ""] + ([_more(data), ""] if _more(data) else [])
    out += ["| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    out += ["| " + " | ".join(_lines(v) for v in r) + " |" for r in rows(data)]
    return out + [""]


def render_html(data: dict) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(_td(v) for v in r) + "</tr>" for r in rows(data)) + "</table>")
    more = f"<p>{_e(_more(data))}</p>" if _more(data) else ""
    return f"<h3>{_e(TITLE)}</h3><p>{_e(NOTE)}</p>{more}{table}"


def render_docx(doc, table_fn, data: dict) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 2)
    doc.add_paragraph(NOTE)
    if _more(data):
        doc.add_paragraph(_more(data))
    table_fn(doc, HEAD, [tuple(str(v) for v in r) for r in rows(data)])
