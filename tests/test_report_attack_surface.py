"""The report's attack-surface section: the asset inventory, what was scanned and what was not, assets found and
never approved, infrastructure findings beside application findings, and every open cell with its reason."""
import json

import pytest

from airt import ops, recon

from . import netlab
from .conftest import start_args
from .test_recon_inventory import ADDRESS, HOST, close, propose, recon_done

HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"          # 7.5
CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"          # 9.8
REDIS = f"svc:{ADDRESS}:6379"


def open_redis_finding(run_id, ids):
    """An infrastructure finding, proved by a re-check with a closed-port control."""
    fid = propose(run_id, "Redis is reachable from the internet", ids["service"])
    ops.call("update_finding", {"finding_id": fid, "cvss_vector": HIGH})
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ids["service"],
                                        "target": f"{ADDRESS}:6379",
                                        "expect_regex": r"port 203\.0\.113\.10 6379/tcp open redis"})
    assert out["passed"] is True
    return fid


def report(run_id, formats="md,json,html"):
    res = ops.call("build_report", {"run_id": run_id, "formats": formats})
    text = {f: open(res["files"][f], encoding="utf-8").read() for f in formats.split(",") if f in ("md", "json", "html")}
    return res, text


def scenario(workspace, monkeypatch, **kw):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch, untick=("default_credentials",), **kw)
    monkeypatch.setattr(recon, "FETCH", lambda url, *a: (200, netlab.fixture("crtsh.json")))
    ops.call("discover_hosts", {"run_id": run_id, "domain": "example.test"})    # finds names nobody approved
    fid = open_redis_finding(run_id, ids)
    close(run_id, f"svc:{ADDRESS}:443", "tls_weakness", "tested_clean", [ids["tls"]])
    close(run_id, f"svc:{ADDRESS}:22", "exposed_admin", "not_applicable",
          note="SSH is the agreed administration path and accepts keys only")
    return ws, run_id, ids, fid


def test_the_report_states_the_inventory_and_what_was_not_tested(workspace, monkeypatch):
    ws, run_id, ids, fid = scenario(workspace, monkeypatch)
    res, text = report(run_id)
    d = json.loads(text["json"])
    s = d["attack_surface"]
    assert s["in_scope"] is True and s["powers"]["not_granted"] == ["default_credentials"]
    assert s["network_scope"]["address_count"] == 16 and "203.0.113.5/32" in s["network_scope"]["excluded"]["addresses"]
    # the inventory: the scanned host with its open ports and services
    (mine,) = [a for a in s["assets"] if a["host"] == HOST and a["address"] == ADDRESS]
    assert mine["state"] == "in_scope" and mine["scanned"] is True and mine["profile"] == "top100"
    assert any(p.startswith("6379/tcp redis") for p in mine["ports"])
    assert any(p.startswith("443/tcp") and "TLS audited" in p for p in mine["ports"])
    assert s["counts"]["addresses_scanned"] == 1 and s["counts"]["open_ports"] == len(mine["ports"])
    # found and never approved: listed, and stated as untested
    names = {u["asset"] for u in s["unapproved"]}
    assert {"www.example.test", "staging.example.test"} <= names and s["unapproved_total"] == len(s["unapproved"])
    assert all(u["source"] in ("certificate_transparency", "certificate") and u["evidence"] for u in s["unapproved"])
    # what was not scanned, each with a reason
    why = {x["asset"]: x["why"] for x in s["not_scanned"]}
    assert "203.0.113.0/28" in why and "addresses not scanned" in why["203.0.113.0/28"]
    assert "it has not been resolved or scanned" in why["localhost"]    # a manifest host nobody looked at
    assert s["recon_complete"] is False and s["counts"]["not_scanned"] == len(s["not_scanned"])
    assert all(x["why"] for x in s["not_scanned"])
    # coverage, stated honestly: tested, not applicable, not tested, open, and why
    c = s["cells"]
    assert c["total"] == c["tested"] + c["not_applicable"] + c["not_tested"] + c["open"]
    assert c["tested"] >= 1 and c["not_applicable"] == 1 and c["not_tested"] == 0 and c["open"] >= 5
    assert c["by_class"]["tls_weakness"] == {"tested_clean": 1}
    assert len(s["open_cells"]) == c["open"] and all(len(x["why"]) > 15 for x in s["open_cells"])
    reasons = " | ".join(x["why"] for x in s["open_cells"])
    assert "required check families ran" in reasons
    (skipped,) = s["untested"]
    assert skipped["asset"] == f"svc:{ADDRESS}:22" and skipped["status"] == "not_applicable"
    assert "keys only" in skipped["why"]
    # the finding carries its layer and the asset its evidence covers
    (f,) = [x for x in d["findings"] if x["finding_id"] == fid]
    assert f["layer"] == "infrastructure" and f["assets"] == [REDIS] and f["cvss_score"] == 7.5
    limits = " ".join(d["limitations"])
    assert "Infrastructure coverage is not complete" in limits and "never approved" in limits
    assert "attack_surface" in d["schema_doc"] and "findings[].layer" in d["schema_doc"]

    md = text["md"]
    assert md.index("## Engagement") < md.index("## Attack surface") < md.index("## Coverage")
    for heading in ("### Asset inventory", "### Not scanned", "### Found, not approved (untested)",
                    "### Findings in both layers", "### Infrastructure coverage", "Open cells and why:"):
        assert heading in md, heading
    assert "Recon is NOT complete" in md and "www.example.test" in md and "needs a scope amendment" in md
    row = [line for line in md.splitlines() if line.startswith(f"| {fid} ")][0]
    assert "| infrastructure |" in row and REDIS in row and "| 7.5 |" in row and "| high |" in row.lower()
    assert "Recon powers asked for and not granted: default_credentials" in md

    html = text["html"]
    assert html.index("<h2>Scope and methodology</h2>") < html.index("<h2>Attack surface</h2>") \
        < html.index("<h2>Coverage summary</h2>")
    assert "<h3>Found, not approved (untested)</h3>" in html and "staging.example.test" in html
    assert "<td>infrastructure</td>" in html and "Open cells and why." in html


def test_the_word_report_carries_the_same_section(workspace, monkeypatch):
    docx = pytest.importorskip("docx")
    ws, run_id, ids, fid = scenario(workspace, monkeypatch)
    res = ops.call("build_report", {"run_id": run_id, "formats": "docx"})
    doc = docx.Document(res["files"]["docx"])
    headings = [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]
    assert headings.index("Scope and methodology") < headings.index("Attack surface") < headings.index("Coverage summary")
    for name in ("Asset inventory", "Not scanned", "Found, not approved (untested)", "Findings in both layers",
                 "Infrastructure coverage"):
        assert name in headings
    cells = [c.text for t in doc.tables for row in t.rows for c in row.cells]
    assert "www.example.test" in cells and "infrastructure" in cells and REDIS in cells
    assert any(c.startswith("6379/tcp redis") or "6379/tcp redis" in c for c in cells)


def test_text_from_the_target_is_escaped_in_the_section(workspace, monkeypatch):
    from airt import assets
    from airt.store import Store
    ws, run_id, ids, fid = scenario(workspace, monkeypatch)
    store = Store()
    try:
        assets.record(store, run_id, "port", "8080/tcp", ADDRESS, "identify_service", ids["service"],
                      {"state": "open", "service": "http", "product": "<script>alert(1)</script>", "version": "1|2",
                       "service_identified": True})
        store.conn.commit()
    finally:
        store.close()
    res, text = report(run_id, "md,html")
    assert "<script>alert(1)</script>" not in text["html"] and "&lt;script&gt;alert(1)&lt;/script&gt;" in text["html"]
    line = [x for x in text["md"].splitlines() if "8080/tcp http" in x][0]
    assert "1\\|2" in line and line.count(" | ") == 5                   # a pipe in a banner does not add a column


def test_a_web_only_run_says_the_infrastructure_was_not_assessed(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    res, text = report(run_id)
    d = json.loads(text["json"])
    assert d["attack_surface"]["in_scope"] is False and "no network block" in d["attack_surface"]["note"]
    assert "## Attack surface" in text["md"] and "were not assessed" in text["md"]
    assert "### Asset inventory" not in text["md"] and "<h2>Attack surface</h2>" in text["html"]
    assert not any("Infrastructure coverage" in x for x in d["limitations"])


@pytest.mark.live
def test_both_layers_in_one_report(workspace, monkeypatch):
    """The demo app gives the application finding, the recorded recon output the infrastructure finding."""
    ws, run_id, ids, fid = scenario(lambda: workspace(build="b1", demo_idle=300), monkeypatch,
                                    extra="model_requests: {enabled: true, max_requests: 50}\n")
    url = ws.target + "/search?q=%27"
    ops.call("scan_ports", {"run_id": run_id, "target": "localhost"})       # the recon gate: map the web host first
    ev = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url})["evidence_id"]
    app = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed from search", "severity": "high",
                                       "evidence_ids": [ev], "cwe": "CWE-89", "url": url, "param": "q",
                                       "cvss_vector": CRIT})["finding_id"]
    assert ops.call("validate_finding", {"run_id": run_id, "finding_id": app, "evidence_id": ev,
                                         "expect_regex": "SQL syntax"})["passed"] is True
    res, text = report(run_id)
    d = json.loads(text["json"])
    layers = {x["finding_id"]: x["layer"] for x in d["findings"]}
    assert layers == {fid: "infrastructure", app: "application"}
    md = text["md"]
    table = md[md.index("### Findings in both layers"):md.index("### Infrastructure coverage")]
    rows = [line for line in table.splitlines() if line.startswith("| F-")]
    assert len(rows) == 2 and rows[0].startswith(f"| {app} ") and "| application |" in rows[0] and "| 9.8 |" in rows[0]
    assert rows[1].startswith(f"| {fid} ") and "| infrastructure |" in rows[1] and "| 7.5 |" in rows[1]
    assert "/search" in rows[0] and REDIS in rows[1]
    assert d["attack_surface"]["unapproved"] and res["findings_reported"] == 2


# ----------------------------------------------------------------------------- the finish gates and infra findings
def test_an_infrastructure_finding_is_classed_by_its_cell_not_by_the_application_table(workspace, monkeypatch):
    """CWE-284 is `idor` in the application table. A finding that rests on recon evidence is not an IDOR."""
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    fid = open_redis_finding(run_id, ids)

    def gate_class():
        return ops.call("critique_findings", {"run_id": run_id})["findings"][0]["vuln_class"]
    assert gate_class() is None                 # two infrastructure classes list CWE-284: no guess
    close(run_id, REDIS, "exposed_data_service", "vulnerable", [ids["service"]], finding_id=fid)
    assert gate_class() == "exposed_data_service"
    status = ops.call("coverage_status", {"run_id": run_id})
    assert not any(o["vuln_class"] == "idor" for o in status.get("findings_with_open_class") or [])
    assert "idor" not in json.dumps(status)
    # no "sweep the other pages for IDOR" hint for a cache without a password, and an escalation pass by its own playbook
    from airt import hints
    from airt.store import Store
    store = Store()
    try:
        assert "idor" not in json.dumps(hints.open_hints(store, run_id, limit=50))
        assert not store.conn.execute("SELECT COUNT(*) FROM hints WHERE run_id=? AND hint_id LIKE '%sweep%'",
                                      (run_id,)).fetchone()[0]
    finally:
        store.close()
    brief = ops.call("plan_escalation", {"finding_id": fid})
    assert brief["vuln_class"] == "exposed_data_service" and brief["skill"] == "airt-pb-exposed-data-service"
    assert "recon operations" in brief["prompt"] and "test accounts" not in brief["prompt"]


def test_recon_evidence_can_be_drawn_as_the_figure_of_a_finding(workspace, monkeypatch):
    """Without a figure a finding stays incomplete, and a recon result has no request to screenshot: the figure is
    the operation, the tool command and the fact lines."""
    from airt import evidence, evidence_shot, findings
    from airt.store import Store
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    fid = open_redis_finding(run_id, ids)
    store = Store()
    try:
        row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (ids["service"],)).fetchone()
        doc = json.loads(evidence.checked_bytes(store.data_root, row)[0].decode("utf-8"))
        before = findings.missing_report_fields(dict(store.conn.execute(
            "SELECT * FROM findings WHERE id=?", (fid,)).fetchone()))
    finally:
        store.close()
    assert "screenshots" in before
    page = evidence_shot.build_page(doc, __import__("re").compile("redis"))
    assert "identify_service" in page and ">Operation<" in page and ">Facts<" in page
    assert "nmap" in page and "6379/tcp open <mark>redis</mark>" in page
    monkeypatch.setattr(evidence_shot, "render_png", lambda html: (b"\x89PNG\r\n\x1a\n" + html.encode("utf-8"), 0))
    out = ops.call("capture_evidence_screenshot", {"evidence_id": ids["service"], "highlight": "redis",
                                                   "caption": "Redis answers on 6379", "finding_id": fid})
    assert out["attached_to"] == fid
    store = Store()
    try:
        after = findings.missing_report_fields(dict(store.conn.execute(
            "SELECT * FROM findings WHERE id=?", (fid,)).fetchone()))
    finally:
        store.close()
    assert "screenshots" not in after
