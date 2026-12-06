"""The attack-surface section of the report: the asset inventory, what was scanned and what was not, assets that
were found but never approved, and how far the infrastructure cells of the coverage matrix got, with the reason
for every cell that is still open. Built from the same inventory and matrix the run used; nothing is recomputed
from tool output here."""
from __future__ import annotations


from .report_cells import _cell, _e
import json

from . import assets, authz, coverage, evidence
from .netscope import IN_SCOPE, OUT_OF_SCOPE, UNAPPROVED
from .store import Store

MAX_ROWS = 200          # per table; the total is always stated
STATE_LABEL = {IN_SCOPE: "in scope", UNAPPROVED: "found, not approved", OUT_OF_SCOPE: "out of scope"}
# Classes that one recon power fills. An open cell of such a class says so when the analyst left the power unticked.
CLASS_POWER = {"default_credentials": "default_credentials", "cloud_storage_exposure": "cloud_checks",
               "exposed_files": "content_discovery"}
UNTESTED = ("not_applicable", "blocked")      # cells that left the work list with no test


def _port_text(p: dict) -> str:
    name = p.get("service") or p.get("service_guess") or "unidentified"
    version = " ".join(str(p[k]) for k in ("product", "version") if p.get(k))
    marks = []
    if p.get("tls"):
        marks.append("TLS audited" if p.get("tls_audited") else "TLS, not audited")
    if not p.get("service_identified"):
        marks.append("service not identified")
    return f"{p['port']}/{p.get('protocol', 'tcp')} {name}" + (f" {version}" if version else "") + \
        (f" ({'; '.join(marks)})" if marks else "")


def _recon_ops() -> set[str]:
    from .ops import OPS
    return {name for name, o in OPS.items() if o.fn.__module__ == "airt.recon"}


def _covers(store: Store, evidence_id: str, recon_ops: set[str]) -> list[str] | None:
    """Surfaces a recon evidence record covers, or None when the record is not recon evidence."""
    row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row or row["adapter"] not in recon_ops:
        return None
    try:
        data, status = evidence.checked_bytes(store.data_root, row)
        record = json.loads(data.decode("utf-8")) if status == "ok" and data is not None else {}
    except (OSError, ValueError):
        record = {}
    return [str(c) for c in (record.get("covers") or [])]


def finding_layer(store: Store, entry: dict) -> tuple[str, list[str]]:
    """('infrastructure' | 'application', the assets its recon evidence covers). A finding belongs to the
    infrastructure layer when evidence of a recon operation supports it."""
    recon_ops = _recon_ops()

    def covers(refs) -> list[list[str]]:
        found = [_covers(store, r["id"], recon_ops) for r in refs or []]
        return [c for c in found if c is not None]

    cited, rechecked = covers(entry.get("evidence")), covers(entry.get("validation_evidence"))
    if not cited and not rechecked:
        return "application", []
    # the re-check is aimed at the one asset the finding is about; the first evidence may cover a whole scan
    narrow = [s for c in rechecked for s in c] or [s for c in cited for s in c]
    return "infrastructure", list(dict.fromkeys(narrow))


def _why_open(store: Store, run_id: str, scope, row, gaps_of: dict, not_granted: list[str]) -> str:
    target = assets.surface_target(row["path_template"]) or {}
    host = target.get("host") or target.get("address") or ""
    if host not in gaps_of:
        gaps_of[host] = assets.recon_gaps(store, run_id, scope, host) if assets.recon_expected(scope) else []
    if gaps_of[host]:
        return "recon is not complete for this asset: " + gaps_of[host][0]
    power = CLASS_POWER.get(row["vuln_class"])
    if power in not_granted:
        return f"the analyst did not grant the power {power}"
    depth = coverage.depth_state(store, run_id, row["surface_id"], row["param"], row["vuln_class"])
    if not depth["met"]:
        return (f"{len(depth['tried'])} of {depth['min']} required check families ran; not run: "
                + ", ".join(depth["missing"][:6]))
    return "the checks ran, and the cell was never closed with a result"


def collect(store: Store, run_id: str, scope, run, entries: list[dict]) -> dict:
    """The section as data (it goes into the JSON report as `attack_surface`)."""
    net = scope.net
    inv = assets.build(store, run_id, scope)
    for e in entries:
        e["layer"], e["assets"] = finding_layer(store, e)
    if not net.explicit and not inv["hosts"]:
        return {"in_scope": False, "note": "The manifest has no network block, so hosts, ports, TLS, DNS and cloud "
                                           "storage were not assessed. This report covers the web application only."}
    desc = net.describe()
    requested = net.requested_powers()
    granted = authz.granted_powers(store, run, scope)
    not_granted = [p for p in requested if p not in granted]

    rows, not_scanned, unapproved = [], [], []
    for h in inv["hosts"]:
        label = h["host"] or (h["addresses"][0]["address"] if h["addresses"] else "?")
        found = {"source": h["source"] or "manifest", "evidence": list(h["evidence"])[:3]}
        if h["state"] == UNAPPROVED:
            unapproved.append({"asset": label, "addresses": [a["address"] for a in h["addresses"]], **found,
                               "why": h["reason"]})
        if not h["addresses"]:
            rows.append({"host": h["host"], "address": None, "state": h["state"], "scanned": False, "ports": [], **found})
            if h["state"] == IN_SCOPE and h.get("virtual_host_at"):
                not_scanned.append({"asset": label, "why": "it has no DNS record: it answers as a virtual host on "
                                                           f"{h['virtual_host_at']}, which is listed by address"})
            elif h["state"] == IN_SCOPE:
                not_scanned.append({"asset": label, "why": "no address is known for it (resolve_dns has not run or "
                                                           "the name does not resolve)"})
        for a in h["addresses"]:              # an address row names the evidence of the address, then of its host
            mine = {"source": a.get("source") or found["source"],
                    "evidence": list(dict.fromkeys([*(a.get("evidence") or []), *found["evidence"]]))[:3]}
            rows.append({"host": h["host"], "address": a["address"], "state": h["state"], "scanned": a["scanned"],
                         "profile": a.get("scan_profile"), "third_party": a.get("third_party"),
                         "ports": [_port_text(p) for p in a["ports"]], **mine})
            if a["scanned"]:
                continue
            asset = f"{label} ({a['address']})" if h["host"] else a["address"]
            if h["state"] == OUT_OF_SCOPE:
                why = "out of scope: " + str(h["reason"])
            elif h["state"] == UNAPPROVED:
                why = "found during the run and not approved for testing"
            elif a.get("excluded"):
                why = "the address is excluded by the manifest"
            elif a.get("third_party") and not a.get("listed"):
                why = f"the address belongs to {a['third_party']} and is not listed in the manifest"
            elif "port_scan" not in requested:
                why = "the manifest does not ask for port scanning"
            elif "port_scan" in not_granted:
                why = "the analyst did not grant the power port_scan"
            else:
                why = "not scanned before the run ended"
            not_scanned.append({"asset": asset, "why": why})
    summary = assets.recon_summary(store, run_id, scope)
    listed = {x["asset"].split(" (")[0] for x in not_scanned}
    for line in summary["open"]:                 # listed hosts never looked at, ranges with addresses nobody scanned
        head, _, rest = line.partition(": ")
        if head not in listed and ("not scanned" in rest or "has not been resolved" in rest):
            not_scanned.append({"asset": head, "why": rest.replace(f"{head} has not", "it has not")})

    cells = [dict(r) for r in store.conn.execute(
        "SELECT c.surface_id, c.param, c.vuln_class, c.status, c.note, s.path_template FROM coverage c JOIN surface s "
        "ON s.run_id=c.run_id AND s.id=c.surface_id WHERE c.run_id=? AND (s.path_template LIKE 'host:%' OR "
        "s.path_template LIKE 'svc:%') ORDER BY s.path_template, c.vuln_class", (run_id,))]
    by_class: dict[str, dict[str, int]] = {}
    for c in cells:
        by_class.setdefault(c["vuln_class"], {})[c["status"]] = by_class.setdefault(c["vuln_class"], {}).get(c["status"], 0) + 1
    gaps_of: dict[str, list[str]] = {}
    open_cells = [{"asset": c["path_template"], "vuln_class": c["vuln_class"],
                   "why": _why_open(store, run_id, scope, c, gaps_of, not_granted)}
                  for c in cells if c["status"] == "open"]
    untested = [{"asset": c["path_template"], "vuln_class": c["vuln_class"], "status": c["status"],
                 "why": c["note"] or "no reason recorded"} for c in cells if c["status"] in UNTESTED]
    scanned = [r for r in rows if r["scanned"]]
    mapped = assets.recon_expected(scope)
    # without recon nothing on a host counts as tested: only a proved finding does
    tested = sum(1 for c in cells if c["status"] == "vulnerable" or (mapped and c["status"] == "tested_clean"))
    not_applicable = sum(1 for c in cells if c["status"] == "not_applicable")
    return {
        "in_scope": True, "recon_requested": mapped,
        "network_scope": {"hosts": desc["hosts"], "addresses": desc["addresses"], "address_count": desc["address_count"],
                          "ports": desc["ports"], "excluded": desc["excluded"], "port_scan": desc["port_scan"]},
        "powers": {"requested": requested, "granted": granted, "not_granted": not_granted},
        "counts": {**inv["counts"], "assets": len(rows), "addresses_scanned": len({r["address"] for r in scanned}),
                   "not_scanned": len(not_scanned)},
        "assets": rows[:MAX_ROWS], "assets_total": len(rows),
        "web_applications": inv["web_applications"][:MAX_ROWS],
        "not_scanned": not_scanned[:MAX_ROWS], "not_scanned_total": len(not_scanned),
        "unapproved": unapproved[:MAX_ROWS], "unapproved_total": len(unapproved),
        "recon_complete": bool(inv["recon_complete"]) and not summary["open"], "recon_open": summary["open"],
        "cells": {"total": len(cells), "tested": tested, "not_applicable": not_applicable,
                  "not_tested": len(cells) - tested - not_applicable - len(open_cells),
                  "open": len(open_cells), "by_class": by_class},
        "open_cells": open_cells[:MAX_ROWS], "untested": untested[:MAX_ROWS], "untested_total": len(untested),
    }


# ----------------------------------------------------------------------------- shared text
def scope_lines(s: dict) -> list[tuple[str, str]]:
    n, p, ex = s["network_scope"], s["powers"], s["network_scope"]["excluded"]
    excluded = ", ".join(ex["hosts"] + ex["addresses"] + [f"port {x}" for x in ex["ports"]]) or "none"
    return [("Hosts in the manifest", ", ".join(n["hosts"]) or "none"),
            ("Address ranges", (", ".join(n["addresses"]) + f" ({n['address_count']} addresses)") if n["addresses"] else "none"),
            ("Ports", ", ".join(n["ports"]) or "none"), ("Excluded, never touched", excluded),
            ("Recon powers granted", ", ".join(p["granted"]) or "none"),
            ("Recon powers asked for and not granted", ", ".join(p["not_granted"]) or "none")]


UNTESTED_TITLE = "Not applicable or not tested, with the recorded reason"


def cells_text(c: dict) -> str:
    return (f"Cells: {c['total']}. Tested: {c['tested']}. Not applicable: {c['not_applicable']}. Not tested: "
            f"{c['not_tested']}. Open: {c['open']}.")


def summary_text(s: dict) -> str:
    c, cells = s["counts"], s["cells"]
    return (f"Assets in the inventory: {c['assets']} ({c[IN_SCOPE]} in scope, {c[UNAPPROVED]} found and not "
            f"approved, {c[OUT_OF_SCOPE]} out of scope). Addresses port scanned: {c['addresses_scanned']}. Open ports "
            f"found: {c['open_ports']}, web services among them: {c['web_services']}. Infrastructure test cells: "
            f"{cells['total']} ({cells['tested']} tested, {cells['not_applicable']} not applicable, "
            f"{cells['not_tested']} not tested, {cells['open']} open).")


NOT_TESTED = ("Infrastructure was NOT tested. The manifest does not ask for port scanning, so no host was mapped: "
              "open ports, services, TLS and versions are unknown, and no infrastructure cell counts as tested. "
              "What is listed below is what other operations happened to see.")


def recon_text(s: dict) -> str:
    if not s.get("recon_requested", True):
        return NOT_TESTED
    if s["recon_complete"]:
        return "Recon is complete for every in-scope asset: ports scanned, services identified, TLS ports audited."
    return ("Recon is NOT complete: in-scope hosts or ranges still miss a port scan, a service identification or a "
            "TLS audit. They are named under Not scanned and Open cells below.")


def open_groups(s: dict) -> list[tuple[str, str, str]]:
    """Open cells as (asset, classes, why): cells of one asset that are open for the same reason share a line."""
    groups: dict[tuple[str, str], list[str]] = {}
    for x in s["open_cells"]:
        groups.setdefault((x["asset"], x["why"]), []).append(x["vuln_class"])
    return [(asset, ", ".join(classes), why) for (asset, why), classes in groups.items()]


def asset_rows(s: dict) -> list[tuple]:
    return [(r["host"] or "-", r["address"] or "-", STATE_LABEL.get(r["state"], r["state"]),
             (f"yes ({r['profile']})" if r.get("profile") else "yes") if r["scanned"] else "no",
             "; ".join(r["ports"]) or "-", r["source"] + (f" ({', '.join(r['evidence'])})" if r["evidence"] else ""))
            for r in s["assets"]]


def finding_rows(details: list[dict], entries: list[dict]) -> list[tuple]:
    """Both layers in one table, highest score first."""
    by_id = {e["finding_id"]: e for e in entries}
    rows = []
    for x in details:
        e = by_id.get(x["finding_id"], {})
        where = ", ".join(e.get("assets") or []) or str(x.get("url") or e.get("url") or "")
        score = e.get("cvss_score")
        rows.append((score if score is not None else -1.0, (x["finding_id"], x["title"], e.get("layer", "application"),
                                                             where[:160], str(x["severity"]),
                                                             "-" if score is None else f"{score:.1f}",
                                                             str(x.get("status") or e.get("status") or ""))))
    return [r for _, r in sorted(rows, key=lambda t: -t[0])]


ASSET_HEAD = ("Host", "Address", "Scope state", "Port scanned", "Open ports and services", "Found by")
APP_HEAD = ("Web application", "State", "Runs on", "Found by", "Application cells")


def app_rows(s: dict) -> list[tuple]:
    def cells(a):
        c = a["cells"]
        if a["state"] != IN_SCOPE:
            return "not tested: it needs a scope amendment"
        return (f"{c['total']} ({c['tested']} tested, {c['not_applicable']} not applicable, {c['not_tested']} not "
                f"tested, {c['open']} open) on {a['surfaces']} page(s)")
    return [(a["origin"], "in scope" if a["state"] == IN_SCOPE else "found, needs approval",
             ", ".join(a["services"]) or "-",
             a["source"] + (f" ({', '.join(a['evidence'][:3])})" if a["evidence"] else ""), cells(a))
            for a in s.get("web_applications") or []]
FINDING_HEAD = ("ID", "Title", "Layer", "Asset or URL", "Severity", "CVSS", "Status")
CELL_HEAD = ("Class", "open", "tested clean", "vulnerable", "not applicable", "not tested")
STATUSES = ("open", "tested_clean", "vulnerable", "not_applicable", "blocked")


def cell_rows(s: dict) -> list[tuple]:
    return [(cls, *[str(n.get(st, 0)) for st in STATUSES]) for cls, n in sorted(s["cells"]["by_class"].items())]


def _more(shown: int, total: int) -> str:
    return f" The first {shown} of {total} are listed; the JSON report has the same limit." if total > shown else ""


# ----------------------------------------------------------------------------- Markdown
def _table(head, rows) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head)] + \
        ["| " + " | ".join(_cell(v) for v in r) + " |" for r in rows]


def render_md(s: dict, details: list[dict], entries: list[dict]) -> list[str]:
    out = ["## Attack surface", ""]
    if not s["in_scope"]:
        return out + [s["note"], ""]
    out += [summary_text(s), "", recon_text(s), ""] + [f"- {k}: {_cell(v)}" for k, v in scope_lines(s)]
    out += ["", "### Asset inventory", ""] + (_table(ASSET_HEAD, asset_rows(s)) if s["assets"] else ["No assets recorded."])
    out += ["", "### Web applications", ""] + (_table(APP_HEAD, app_rows(s)) if app_rows(s) else ["None recorded."])
    out += ["", "### Not scanned", ""]
    out += ([f"- {_cell(x['asset'])}: {_cell(x['why'])}" for x in s["not_scanned"]]
            or ["- Every asset in the inventory was port scanned."])
    out += ["", "### Found, not approved (untested)", ""]
    out += ([f"- {_cell(x['asset'])}" + (f" ({', '.join(x['addresses'])})" if x["addresses"] else "")
             + f": found by {_cell(x['source'])}" + (f", evidence {', '.join(x['evidence'])}" if x["evidence"] else "")
             + ". Not tested: it needs a scope amendment." for x in s["unapproved"]] or ["- none"])
    out += ["", "### Findings in both layers", ""]
    rows = finding_rows(details, entries)
    out += _table(FINDING_HEAD, rows) if rows else ["No findings to report."]
    c = s["cells"]
    out += ["", "### Infrastructure coverage", "",
            cells_text(c), ""]
    out += _table(CELL_HEAD, cell_rows(s)) if c["total"] else ["No infrastructure cells: recon found no asset to test."]
    if s["open_cells"]:
        out += ["", "Open cells and why:" + _more(len(s["open_cells"]), c["open"]), ""]
        out += [f"- {_cell(asset)} / {classes}: {_cell(why)}" for asset, classes, why in open_groups(s)]
    if s["untested"]:
        out += ["", UNTESTED_TITLE + ":" + _more(len(s["untested"]), s["untested_total"]), ""]
        out += [f"- {_cell(x['asset'])} / {x['vuln_class']} ({x['status'].replace('_', ' ')}): {_cell(x['why'])}"
                for x in s["untested"]]
    return out + [""]


# ----------------------------------------------------------------------------- HTML
def _html_table(head, rows) -> str:
    return ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in head) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in rows) + "</table>")


def _html_list(items) -> str:
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>"


def render_html(s: dict, details: list[dict], entries: list[dict]) -> str:
    if not s["in_scope"]:
        return f"<h2>Attack surface</h2><p>{_e(s['note'])}</p>"
    c = s["cells"]
    mark = "" if s["recon_complete"] else " class='gap'"
    b = ["<h2>Attack surface</h2>", f"<p>{_e(summary_text(s))}</p>", f"<p{mark}>{_e(recon_text(s))}</p>",
         _html_table(("Network scope", "Value"), scope_lines(s)),
         "<h3>Asset inventory</h3>",
         _html_table(ASSET_HEAD, asset_rows(s)) if s["assets"] else "<p>No assets recorded.</p>",
         "<h3>Web applications</h3>",
         _html_table(APP_HEAD, app_rows(s)) if app_rows(s) else "<p>None recorded.</p>",
         "<h3>Not scanned</h3>",
         _html_list(f"{x['asset']}: {x['why']}" for x in s["not_scanned"]) if s["not_scanned"]
         else "<p>Every asset in the inventory was port scanned.</p>",
         "<h3>Found, not approved (untested)</h3>",
         _html_list(f"{x['asset']}" + (f" ({', '.join(x['addresses'])})" if x["addresses"] else "")
                    + f": found by {x['source']}" + (f", evidence {', '.join(x['evidence'])}" if x["evidence"] else "")
                    + ". Not tested: it needs a scope amendment." for x in s["unapproved"]) if s["unapproved"]
         else "<p>None.</p>",
         "<h3>Findings in both layers</h3>"]
    rows = finding_rows(details, entries)
    b.append(_html_table(FINDING_HEAD, rows) if rows else "<p>No findings to report.</p>")
    b.append(f"<h3>Infrastructure coverage</h3><p>{_e(cells_text(c))}</p>")
    b.append(_html_table(CELL_HEAD, cell_rows(s)) if c["total"]
             else "<p>No infrastructure cells: recon found no asset to test.</p>")
    if s["open_cells"]:
        b.append("<div class='gap'><b>Open cells and why.</b>" + _e(_more(len(s["open_cells"]), c["open"]))
                 + _html_list(f"{asset} / {classes}: {why}" for asset, classes, why in open_groups(s)) + "</div>")
    if s["untested"]:
        b.append(f"<p><b>{UNTESTED_TITLE}.</b>" + _e(_more(len(s["untested"]), s["untested_total"]))
                 + "</p>" + _html_list(f"{x['asset']} / {x['vuln_class']} ({x['status'].replace('_', ' ')}): {x['why']}"
                                       for x in s["untested"]))
    return "".join(b)


# ----------------------------------------------------------------------------- Word
def render_docx(doc, table, s: dict, details: list[dict], entries: list[dict]) -> None:
    """`table(doc, header, rows)` is the report's own table helper."""
    doc.add_heading("Attack surface", 1)
    if not s["in_scope"]:
        doc.add_paragraph(s["note"])
        return
    c = s["cells"]
    doc.add_paragraph(summary_text(s))
    line = doc.add_paragraph(recon_text(s))
    line.runs[0].bold = not s["recon_complete"]
    table(doc, ("Network scope", "Value"), scope_lines(s))
    doc.add_heading("Asset inventory", 2)
    table(doc, ASSET_HEAD, asset_rows(s) or [("No assets recorded", "", "", "", "", "")])
    doc.add_heading("Web applications", 2)
    table(doc, APP_HEAD, app_rows(s) or [("None recorded", "", "", "", "")])
    doc.add_heading("Not scanned", 2)
    table(doc, ("Asset", "Why"), [(x["asset"], x["why"]) for x in s["not_scanned"]]
          or [("None", "Every asset in the inventory was port scanned")])
    doc.add_heading("Found, not approved (untested)", 2)
    table(doc, ("Asset", "Addresses", "Found by", "Evidence"),
          [(x["asset"], ", ".join(x["addresses"]), x["source"], ", ".join(x["evidence"])) for x in s["unapproved"]]
          or [("None", "", "", "")])
    doc.add_heading("Findings in both layers", 2)
    table(doc, FINDING_HEAD, finding_rows(details, entries) or [("-", "No findings to report", "", "", "", "", "")])
    doc.add_heading("Infrastructure coverage", 2)
    doc.add_paragraph(cells_text(c))
    table(doc, CELL_HEAD, cell_rows(s) or [("No infrastructure cells", "", "", "", "", "")])
    if s["open_cells"]:
        doc.add_paragraph("Open cells and why." + _more(len(s["open_cells"]), c["open"])).runs[0].bold = True
        table(doc, ("Asset", "Classes", "Why they are open"), open_groups(s))
    if s["untested"]:
        doc.add_paragraph(UNTESTED_TITLE + "." + _more(len(s["untested"]), s["untested_total"])).runs[0].bold = True
        table(doc, ("Asset", "Class", "Status", "Reason"),
              [(x["asset"], x["vuln_class"], x["status"].replace("_", " "), x["why"]) for x in s["untested"]])
