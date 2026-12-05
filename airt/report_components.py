"""The report's components section: every library and product AIRT could name from the target's traffic and from a
dependency list the client handed over, with how each was seen and the known-vulnerable ranges its version falls in.
A lead is a version match, never a finding. Rows come from airt/components.py report_data (findings.json
`components`); nothing is recomputed here."""
from __future__ import annotations

import html as _html

HEAD = ("Component", "Version", "How it was seen", "Leads")
NOTE = ("Components AIRT could name from responses it received and from dependency lists. A lead is a version that "
        "falls in a known-vulnerable range of AIRT's list: it is a question to confirm, not a finding. A version AIRT "
        "did not read is not matched.")
NONE_KNOWN = "none known to AIRT"
MAX_ROWS = 300


def _version(r: dict) -> str:
    v = r.get("version") or ""
    return (v + (" (declared)" if r.get("confidence") == "declared" else "")) if v else "present, version not read"


def _leads(r: dict) -> str:
    return "; ".join(f"{x['cve']} ({x['severity']})" for x in r.get("leads") or []) or NONE_KNOWN


def rows(items: list[dict]) -> list[tuple]:
    return [(r["component"], _version(r), ", ".join(r.get("how") or []), _leads(r)) for r in items[:MAX_ROWS]]


def _more(items: list[dict]) -> str:
    return f"Showing {MAX_ROWS} of {len(items)} components." if len(items) > MAX_ROWS else ""


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def render_md(items: list[dict]) -> list[str]:
    out = ["## Components", "", NOTE, "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    out += ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows(items)]
    return out + ([""] + [_more(items)] if _more(items) else []) + [""]


def _e(v) -> str:
    return _html.escape(str(v), quote=True)


def render_html(items: list[dict]) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows(items)) + "</table>")
    return f"<h2>Components</h2><p>{_e(NOTE)}</p>{table}" + (f"<p>{_e(_more(items))}</p>" if _more(items) else "")


def render_docx(doc, table, items: list[dict]) -> None:
    """`table(doc, header, rows)` is the report's own table helper."""
    doc.add_heading("Components", 1)
    doc.add_paragraph(NOTE)
    table(doc, HEAD, rows(items))
    if _more(items):
        doc.add_paragraph(_more(items))
