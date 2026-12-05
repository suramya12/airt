"""The report's "Reach map" section: for each in-scope asset, what the evidence shows about reach, access and permission.
Rows come from airt/reach.py (`report_data`, the same data as the reach_map operation and reach-map.json in the session
pack); nothing is recomputed here."""
from __future__ import annotations


from .report_cells import _e, _lines, _td

TITLE = "Reach map"
NOTE = ("Reach means the asset answered AIRT. Access means it accepted a sign-in or a session. Permission means it "
        "allowed a named operation. Each claim needs its own evidence, and AIRT did not go further than the listed "
        "evidence. Only a measured probe says an asset answered; Proof is what the client can look up in their own "
        "records.")
HEAD = ("Asset", "Reach", "Access", "Permission", "Findings", "Proof")
MAX_ROWS = 200
MAX_NAMES = 20
MAX_IDS = 3


def has_section(data: dict | None) -> bool:
    return bool(data and (data.get("assets") or data.get("onward")))


def _shown(block: dict) -> str:
    return f"shown ({len(block.get('evidence_ids') or [])} evidence)" if block.get("shown") else "not shown"


def _access(x: dict) -> str:
    block = x["access"]
    return _shown(block) + (f", account {block['account']}" if block.get("shown") and block.get("account") else "")


def _permission(x: dict) -> str:
    block = x["permission"]
    ops = "; ".join(block.get("operations") or [])
    return _shown(block) + (f": {ops}" if block.get("shown") and ops else "")


def _proof(x: dict) -> str:
    """What the client can look up themselves: the probe correlation ids, and each marker with its removal."""
    block = x.get("proof") or {}
    out = []
    ids = block.get("actions") or []
    if ids:
        out.append("probes " + ", ".join(ids[:MAX_IDS]) + (f" +{len(ids) - MAX_IDS}" if len(ids) > MAX_IDS else ""))
    for mk in (block.get("markers") or [])[:MAX_IDS]:
        when = mk.get("removed_at")
        out.append(f"marker {mk.get('marker_id')} "
                   + (f"removed {when}" if when else str(mk.get("status") or "").replace("_", " ")))
    return "\n".join(out) or "none"


def _findings(x: dict) -> str:
    f = x["findings"]
    if not f["total"]:
        return "none"
    return f"{f['total']} ({f['discovered']} discovered, {f['verified']} verified, {f['demonstrated']} demonstrated)"


def _first(x: dict) -> str:
    return x["asset"] + (f"\nverdict: {str(x['verdict']).replace('_', ' ')}" if x.get("verdict") else "")


def rows(data: dict) -> list[tuple]:
    return [(_first(x), _shown(x["reach"]), _access(x), _permission(x), _findings(x), _proof(x))
            for x in (data.get("assets") or [])[:MAX_ROWS]]


def _names(items: list[str]) -> str:
    shown = ", ".join(items[:MAX_NAMES])
    return shown + (f" and {len(items) - MAX_NAMES} more" if len(items) > MAX_NAMES else "")


def _sweeps(data: dict) -> list[str]:
    """The measured sweeps, and what a sweep without a sound control pair does not establish."""
    listed = data.get("sweeps") or []
    if not listed:
        return []
    probes = sum(int(s.get("probes_sent") or 0) for s in listed)
    places = len({str(s.get("vantage") or "") for s in listed})
    out = [f"Measured sweeps: {len(listed)} from {places} position(s), {probes} probe(s) sent."]
    none = [s for s in listed if s.get("baseline") == "none"]
    failed = [s for s in listed if s.get("baseline") == "failed"]
    if none:
        out.append(f"{len(none)} of them ran without a control pair ({none[0].get('baseline_reason')}). A pair "
                   "that answered or was refused is still measured; silence in those sweeps establishes "
                   "nothing, about either the position or the network.")
    if failed:
        out.append(f"{len(failed)} of them did not get their control pair answered and published no edge, so "
                   "the position could not be shown to work.")
    return out


def lines(data: dict) -> list[str]:
    """The sentences after the table: the sweeps, assets that did not answer, untaken steps, likely decoys."""
    out = _sweeps(data)
    if data.get("not_reached"):
        out.append(f"In scope and no answer shown: {_names(data['not_reached'])}.")
    counts = data.get("counts") or {}
    if counts.get("onward"):
        out.append(f"AIRT recorded {counts['onward']} step(s) and did not take them"
                   + (f" ({counts['onward_out_of_scope']} outside the scope)" if counts.get("onward_out_of_scope") else "")
                   + ". The Attack paths section lists them.")
    if data.get("decoys"):
        out.append(f"Likely decoys: {_names([d['asset'] for d in data['decoys']])}. They stay in the map and "
                   "out of the counts, and none of them is reported as a finding.")
    if counts.get("proved"):
        marks = [m for a in data.get("assets") or [] for m in (a.get("proof") or {}).get("markers") or []]
        left = sum(1 for m in marks if not m.get("removed_at"))
        out.append(f"{counts['proved']} asset(s) carry proof a defender can match in their own records: the "
                   "correlation id of each probe that reached them, and any proof marker with the time AIRT "
                   "removed it. " + ("Nothing was left behind." if not left else
                                     f"{left} marker(s) are still in place; the Proof column says which."))
    return out


def _more(data: dict) -> str:
    total = (data.get("counts") or {}).get("assets") or len(data.get("assets") or [])
    return f"Showing {MAX_ROWS} of {total} assets." if total > MAX_ROWS else ""


def render_md(data: dict) -> list[str]:
    out = [f"## {TITLE}", "", NOTE, "", "| " + " | ".join(HEAD) + " |", "|" + " --- |" * len(HEAD)]
    out += ["| " + " | ".join(_lines(v) for v in r) + " |" for r in rows(data)]
    out += [""]
    for text in [_more(data), *lines(data)]:
        if text:
            out += [text, ""]
    return out


def render_html(data: dict) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in HEAD) + "</tr>"
             + "".join("<tr>" + "".join(_td(v) for v in r) + "</tr>" for r in rows(data)) + "</table>")
    extra = "".join(f"<p>{_e(t)}</p>" for t in [_more(data), *lines(data)] if t)
    return f"<h2>{_e(TITLE)}</h2><p>{_e(NOTE)}</p>{table}{extra}"


def render_docx(doc, table_fn, data: dict) -> None:
    """`table_fn(doc, header, rows)` is the report's own table helper."""
    doc.add_heading(TITLE, 1)
    doc.add_paragraph(NOTE)
    table_fn(doc, HEAD, [tuple(str(v) for v in r) for r in rows(data)])
    for text in [_more(data), *lines(data)]:
        if text:
            doc.add_paragraph(text)
