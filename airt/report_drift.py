"""The report's "Changes seen during the test" section: findings that reproduced earlier in the run and no longer did when
AIRT checked again. Rows come from airt/drift.py (`report_data`), one for each finding and replayed request; nothing is
recomputed here. Times print in the configured zone (common.local_stamp); the data stays UTC."""
from __future__ import annotations

import html as _html

from .common import local_stamp

TITLE = "Changes seen during the test"
NOTE = ("Findings that reproduced earlier in the run and no longer did when AIRT checked again. A change can be a fix, a "
        "block or an outage, and AIRT did not try to get around it.")
HEAD = ("Finding", "Severity", "Proven at", "Stopped reproducing at", "Checks", "Latest answer")
MAX_ROWS = 200


def has_section(data: list | None) -> bool:
    return bool(data)


def _answer(x: dict) -> str:
    status = x.get("http_status")
    text = f"HTTP {status}" if status not in (None, "", 0) else "no answer"
    return text + (", blocked by a firewall" if x.get("blocked") else "") + (
        ", status only" if x.get("basis") == "status" else "")


def _first(x: dict) -> str:
    """The finding and, under it, the replayed address (no query)."""
    title = f"{x.get('finding_id') or ''} {x.get('title') or ''}".strip()
    return title + (f"\n{x['target']}" if x.get("target") else "")


def rows(data: list[dict]) -> list[tuple]:
    out = []
    for x in (data or [])[:MAX_ROWS]:
        gone = local_stamp(x["changed_at"]) if x.get("state") == "changed" and x.get("changed_at") else "still reproduced"
        out.append((_first(x), x.get("severity") or "",
                    local_stamp(x["validated_at"]) if x.get("validated_at") else "", gone, x.get("checks") or 0,
                    _answer(x)))
    return out


def _cell(v) -> str:
    return "<br>".join(str(p).replace("|", "\\|") for p in str(v).split("\n"))


def _e(v) -> str:
    return _html.escape(str(v), quote=True)


def _td(v) -> str:
    return "<td>" + "<br>".join(_e(p) for p in str(v).split("\n")) + "</td>"


def _more(data: list[dict]) -> str:
    return f"Showing {MAX_ROWS} of {len(data)} rows." if len(data) > MAX_ROWS else ""


def render_md(data: list[dict]) -> list[str]:
    out = [f"## {TITLE}", "", NOTE, "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    out += ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows(data)]
    return out + ([_more(data), ""] if _more(data) else [""])


def render_html(data: list[dict]) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(_td(v) for v in r) + "</tr>" for r in rows(data)) + "</table>")
    more = _more(data)
    return f"<h2>{_e(TITLE)}</h2><p>{_e(NOTE)}</p>{table}" + (f"<p>{_e(more)}</p>" if more else "")


def render_docx(doc, table_fn, data: list[dict]) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(NOTE)
    table_fn(doc, HEAD, [tuple(str(v) for v in r) for r in rows(data)])
    if _more(data):
        doc.add_paragraph(_more(data))
