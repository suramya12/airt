"""Cell formatters shared by the report sections: Markdown table cells and escaped HTML."""
from __future__ import annotations

import html


def _cell(v) -> str:
    return str(v).replace("|", "\\|").replace("\n", " ")


def _lines(v) -> str:
    """A Markdown table cell that keeps its line breaks."""
    return "<br>".join(str(p).replace("|", "\\|") for p in str(v).split("\n"))


def _e(v) -> str:
    return html.escape(str(v), quote=True)


def _td(v) -> str:
    return "<td>" + "<br>".join(_e(p) for p in str(v).split("\n")) + "</td>"


# ----------------------------------------------------------------------------- the four cell states
NOT_TESTED_TITLE = "Cells that were not tested"
NOT_TESTED_NOTE = ("A cell listed here left the work list with no test: the run could not test it, for the reason "
                   "given. It says nothing about whether the weakness is there.")
NOT_TESTED_HEAD = ("Reason", "Page or function", "Cells", "Classes")
NOT_TESTED_MAX = 60
REASON_TEXT = {
    "needs_session": "needs a signed-in session the run did not have",
    "target_unavailable": "the target stopped answering",
    "preceded_outage": "an earlier request of the same kind on this page got no answer and the target went silent",
    "waf_blocked": "a firewall stopped the requests",
    "credential_change": "the test would have changed an account's password",
    "recon_not_requested": "the manifest did not ask for port scanning",
    "out_of_scope": "outside the scope",
    "out_of_window": "outside the engagement window",
    "budget": "the request budget ran out",
    "method_blocked": "the manifest does not allow the method",
    "active_not_authorized": "active testing was not approved",
    "run_not_active": "the run was paused or stopped",
    "other": "refused; the reason is in the cell's evidence",
}


def reason_text(code: str) -> str:
    return f"{REASON_TEXT[code]} ({code})" if code in REASON_TEXT and code != "other" else REASON_TEXT.get(code, code)


def cells_sentence(cells: dict) -> str:
    """One sentence for the web matrix: how many cells, and how many of the ones that apply were tested."""
    s, by = cells["summary"], cells["by_status"]
    reasons = ", ".join(f"{k} {v}" for k, v in cells["not_tested_by_reason"].items())
    share = (f" Tested {s['tested']} of the {s['applies']} cells that apply ({s['tested_percent']}%)."
             if s["applies"] else "")
    how = cells.get("not_applicable_by") or {}
    split = ", ".join(f"{label} {how[k]}" for k, label in (
        ("automatic", "closed by AIRT"), ("shown", "after a request of the class"),
        ("stated", "stated with no request")) if how.get(k))
    return (f"Test cells: {cells['total']}. Tested: {s['tested']} (clean {by.get('tested_clean', 0)}, vulnerable "
            f"{by.get('vulnerable', 0)}). Not applicable: {s['not_applicable']}" + (f" ({split})" if split else "")
            + f". Not tested: {s['not_tested']}"
            + (f" ({reasons})" if reasons else "") + f". Open: {s['open']}." + share)


def not_tested_rows(groups: list[dict]) -> list[tuple]:
    return [(reason_text(g["reason"]), f"{g['method']} {g['path_template']}", g["cells"], ", ".join(g["classes"]))
            for g in groups[:NOT_TESTED_MAX]]


def not_tested_more(groups: list[dict]) -> str:
    return (f"Showing {NOT_TESTED_MAX} of {len(groups)} pages; report.json lists them all."
            if len(groups) > NOT_TESTED_MAX else "")
