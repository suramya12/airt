"""The report's detection scorecard section: for each technique AIRT used, how many actions a control blocked and how
many the defenders say they detected, detected late, did not detect, could not see for lack of telemetry, or never
reviewed. Rows come from airt/scorecard.py (findings.json `detection_scorecard`); nothing is recomputed here. The section
appears only when the run has at least one verdict the defenders gave or at least one control block."""
from __future__ import annotations

import html as _html

TITLE = "Detection scorecard"
HEAD = ("Technique", "ATT&CK id", "Actions", "Blocked by a control", "Detected", "Late", "Not detected", "No telemetry",
        "Not reviewed")
EXPLAIN = ("Not detected means the defenders looked and found nothing. No telemetry means they had no log source that "
           "could show the action. Not reviewed means nobody looked; AIRT never infers a verdict.")
MAX_ROWS = 100


def has_section(data: dict | None) -> bool:
    if not data:
        return False
    return bool(data.get("reviewed")) or bool((data.get("response_observations") or {}).get("blocked_by_control"))


def summary(data: dict) -> str:
    v, blocked = data["by_verdict"], data["response_observations"]["blocked_by_control"]
    return (f"AIRT took {data['actions']} action(s) a defender could see. The defenders gave a verdict for "
            f"{data['reviewed']}: {v['detected']} detected, {v['detected_late']} detected late, {v['not_detected']} not "
            f"detected, {v['telemetry_unavailable']} with no telemetry. {blocked} were blocked by a control.")


def rows(data: dict) -> list[tuple]:
    out = []
    for t in (data.get("by_technique") or [])[:MAX_ROWS]:
        v = t["verdicts"]
        out.append((t["technique"], t["attack_id"], t["actions"], t["blocked_by_control"], v["detected"],
                    v["detected_late"], v["not_detected"], v["telemetry_unavailable"], v["not_reviewed"]))
    return out


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def render_md(data: dict) -> list[str]:
    out = [f"## {TITLE}", "", summary(data), "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    out += ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows(data)]
    return out + ["", EXPLAIN, ""]


def _e(v) -> str:
    return _html.escape(str(v), quote=True)


def render_html(data: dict) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows(data)) + "</table>")
    return f"<h2>{_e(TITLE)}</h2><p>{_e(summary(data))}</p>{table}<p>{_e(EXPLAIN)}</p>"


def render_docx(doc, table, data: dict) -> None:
    """`table(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(summary(data))
    table(doc, HEAD, [tuple(str(v) for v in r) for r in rows(data)])
    doc.add_paragraph(EXPLAIN)
