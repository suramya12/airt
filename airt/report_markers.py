"""The report's proof-marker section: the synthetic records AIRT wrote into destinations the client approved, each with
its status and the evidence that it was removed. Rows come from airt/markers.py (`report_data`); nothing is recomputed
here. A marker proves that a write was possible and nothing more."""
from __future__ import annotations

import html as _html

from .common import local_stamp

TITLE = "Proof markers"
NOTE = ("Synthetic records AIRT wrote into destinations the client approved, to show that a write was possible. A marker "
        "proves that and nothing more. Each placed marker is tracked until it is removed or the client agrees to leave it.")
HEAD = ("Marker", "Finding", "Destination", "Placed", "Expires", "Status", "Cleanup evidence")
MAX_ROWS = 200


def has_section(data: list | None) -> bool:
    return bool(data)


def rows(data: list[dict]) -> list[tuple]:
    out = []
    for m in (data or [])[:MAX_ROWS]:
        c = m.get("cleanup") or {}
        out.append((m.get("marker_id") or "", m.get("finding_id") or "", m.get("destination") or "",
                    local_stamp(m["placed_at"]) if m.get("placed_at") else "not placed",
                    local_stamp(m["expires_at"]) if m.get("expires_at") else "", m.get("status") or "",
                    c.get("evidence_id") or ""))
    return out


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def _e(v) -> str:
    return _html.escape(str(v), quote=True)


def _more(data: list[dict]) -> str:
    return f"Showing {MAX_ROWS} of {len(data)} markers." if len(data) > MAX_ROWS else ""


def render_md(data: list[dict]) -> list[str]:
    out = [f"## {TITLE}", "", NOTE, "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    out += ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows(data)]
    return out + ([_more(data), ""] if _more(data) else [""])


def render_html(data: list[dict]) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows(data)) + "</table>")
    more = _more(data)
    return f"<h2>{_e(TITLE)}</h2><p>{_e(NOTE)}</p>{table}" + (f"<p>{_e(more)}</p>" if more else "")


def render_docx(doc, table_fn, data: list[dict]) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(NOTE)
    table_fn(doc, HEAD, rows(data))
    if _more(data):
        doc.add_paragraph(_more(data))
