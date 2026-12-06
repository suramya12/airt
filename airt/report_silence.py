"""The report's record of what ran just before the target stopped answering. Rows come from airt/silence.py
(`streaks`); nothing is recomputed here. Only the path of each request is shown: no query string, body, header or
cookie."""
from __future__ import annotations

from .common import local_stamp
from .report_cells import _cell, _e

TITLE = "Before the target stopped answering"
NOTE = ("The target stopped answering at the times below. Each table shows what AIRT sent just before it. AIRT cannot "
        "tell an outage from a block from where it runs, so check the target from another network. AIRT did not try "
        "to get around it.")
HEAD = ("When", "Request", "Status", "Class", "Family", "Session", "Evidence")


def has_section(data: list | None) -> bool:
    return bool(data)


def rows(streak: dict) -> list[tuple]:
    return [(local_stamp(r["at"]) if r.get("at") else "", f"{r.get('method') or ''} {r.get('path') or ''}".strip(),
             r.get("status") if r.get("status") is not None else "", r.get("test_class") or "",
             r.get("test_family") or "", r.get("session") or "", r.get("evidence_id") or "")
            for r in streak.get("before") or []]


def heading(streak: dict) -> str:
    began = local_stamp(streak["began"]) if streak.get("began") else ""
    ended = (f"answered again at {local_stamp(streak['ended'])}" if streak.get("ended")
             else "no answer since")
    return f"Stopped answering at {began} ({streak.get('unanswered')} requests unanswered; {ended})"


def summary(streak: dict) -> str:
    def counts(d: dict | None) -> str:
        return ", ".join(f"{k}: {v}" for k, v in (d or {}).items()) or "none"
    return (f"Classes in the last {len(streak.get('before') or [])} requests: {counts(streak.get('classes_before'))}. "
            f"Other activity in the 5 minutes before: {counts(streak.get('other_activity'))}.")


def render_md(data: list[dict]) -> list[str]:
    out = [f"## {TITLE}", "", NOTE, ""]
    for s in data:
        out += [f"**{heading(s)}**", "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
        out += ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows(s)]
        out += ["", summary(s), ""]
    return out


def render_html(data: list[dict]) -> str:
    parts = [f"<h2>{_e(TITLE)}</h2><p>{_e(NOTE)}</p>"]
    for s in data:
        table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
                 + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows(s)) + "</table>")
        parts.append(f"<h3>{_e(heading(s))}</h3>{table}<p>{_e(summary(s))}</p>")
    return "".join(parts)


def render_docx(doc, table_fn, data: list[dict]) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(NOTE)
    for s in data:
        doc.add_heading(heading(s), 2)
        table_fn(doc, HEAD, rows(s))
        doc.add_paragraph(summary(s))
