"""The report's "Considered and ruled out" section: the ideas the model wrote down in the hypothesis ledger
(airt/hypothesis.py) and then killed or deferred, with what would have disproved them and what did. Confirmed ideas are
counted only: a confirmed idea becomes a finding through `propose_finding`, not here. Omitted when the run has none."""
from __future__ import annotations

from .report_cells import _e, _lines, _td

TITLE = "Considered and ruled out"
NOTE = ("Ideas the tester wrote down before testing, with what would disprove each. Killed ideas were refuted by the "
        "evidence listed; deferred ideas were not tested and name what must change first.")
HEAD = ("Idea", "Would be disproved if", "Outcome", "Evidence")
MAX_ROWS = 200


def report_data(store, run_id: str) -> dict:
    """{total, counts{status: n}, ruled_out: [killed and deferred rows, newest first]}."""
    from . import hypothesis
    cnt = hypothesis.counts(store, run_id)
    rows = store.conn.execute("SELECT * FROM hypotheses WHERE run_id=? AND status IN ('killed','deferred') "
                              "ORDER BY created_at DESC, rowid DESC", (run_id,)).fetchall()
    return {"total": sum(cnt.values()), "counts": cnt, "ruled_out": [hypothesis.row_view(r) for r in rows]}


def has_section(data: dict | None) -> bool:
    return bool(data and data.get("total"))


def _outcome(x: dict) -> str:
    if x["status"] == "killed":
        return f"Killed: {x['verdict_note']}"
    return "Deferred: " + (x["revisit_when"] or x["verdict_note"])


def rows(data: dict) -> list[tuple]:
    return [(x["statement"], x["disprove_if"], _outcome(x), ", ".join(x["evidence_ids"]))
            for x in (data.get("ruled_out") or [])[:MAX_ROWS]]


def _summary(data: dict) -> str:
    c = data["counts"]
    text = f"{c.get('confirmed', 0)} confirmed (reported as findings), {c.get('active', 0)} still open."
    return text + (f" Showing {MAX_ROWS} of {len(data['ruled_out'])} rows." if len(data["ruled_out"]) > MAX_ROWS else "")


def render_md(data: dict) -> list[str]:
    out = [f"## {TITLE}", "", NOTE, "", _summary(data), ""]
    if data.get("ruled_out"):
        out += ["| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
        out += ["| " + " | ".join(_lines(v) for v in r) + " |" for r in rows(data)]
    return out + [""]


def render_html(data: dict) -> str:
    table = ""
    if data.get("ruled_out"):
        table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
                 + "".join("<tr>" + "".join(_td(v) for v in r) + "</tr>" for r in rows(data)) + "</table>")
    return f"<h2>{_e(TITLE)}</h2><p>{_e(NOTE)}</p><p>{_e(_summary(data))}</p>{table}"


def render_docx(doc, table_fn, data: dict) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(NOTE)
    doc.add_paragraph(_summary(data))
    if data.get("ruled_out"):
        table_fn(doc, HEAD, [tuple(str(v) for v in r) for r in rows(data)])
