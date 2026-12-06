"""The report's list of steps approved up front: every decision the run took under the analyst's master approval or
under a standing approval with a number, instead of asking in its own popup. Rows come from airt/standing.py
(`report_data`); nothing is recomputed here. The list is the audit trail of those approvals: what was approved, under
which authorization, and what became of the undo."""
from __future__ import annotations

from .common import local_stamp
from .report_cells import _cell, _e

TITLE = "Steps approved up front"
NOTE = ("Steps that would each have asked the analyst and were approved at the start of the run instead: under master "
        "approval (one switch in the authorization popup, for the whole run) or under a standing approval with a "
        "number. Each one is a decision on record with the authorization it was approved under.")
HEAD = ("When", "Kind of step", "Approved under", "Decision", "What", "Undo")
MAX_ROWS = 200
KINDS = {"state_changes": "state-changing proof", "proof_markers": "proof marker",
         "consequential_actions": "consequential checklist step", "identity_checks": "identity check of a credential"}


def has_section(data: list | None) -> bool:
    return bool(data)


def rows(data: list[dict]) -> list[tuple]:
    out = []
    for r in (data or [])[:MAX_ROWS]:
        under = ("master approval" if r.get("mode") == "master"
                 else f"standing approval ({r.get('used')} of {r.get('limit')})")
        out.append((local_stamp(r["at"]) if r.get("at") else "", KINDS.get(str(r.get("category") or ""), str(r.get("category") or "")),
                    f"{under}, {r.get('auth_id') or ''}", r.get("decision_id") or "", r.get("what") or "",
                    r.get("undo") or ""))
    return out


def _more(data: list[dict]) -> str:
    return f"Showing {MAX_ROWS} of {len(data)} steps." if len(data) > MAX_ROWS else ""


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
