"""The recon gate: in a run that asks for port scanning, nothing but recon goes to a host before the host is
mapped; in a run that does not ask for it, nothing on a host counts as tested, and the report says so."""
import json

import pytest

from airt import assets, coverage, ops, recon
from airt.common import OpError
from airt.store import Store

from . import netlab
from .conftest import start_args
from .netlab import ADDRESS, HOST
from .test_recon_inventory import cells, close, refused
from .test_report_attack_surface import report

pytestmark = pytest.mark.unit
RUNNER_PROBLEM = recon.runner_problem          # the real one: netlab.start swaps in a stand-in


def active_ops() -> set[str]:
    return {name for name, o in ops.OPS.items() if o.exposure == "active"}


def inputs(name: str, run_id: str, target: str) -> dict:
    """Inputs that pass the dispatcher's own checks, so the call reaches the gate."""
    args = {k: "x" for k in ops.OPS[name].required}
    args["run_id"] = run_id
    if name == "send_request":
        args.update(method="GET", url=target + "/search?q=1")           # no test_class: a plain request is gated too
    if name == "send_requests":
        args["items"] = [{"method": "GET", "url": target + "/search?q=1"}]
    return args


# ----------------------------------------------------------------------------- every operation is decided
def test_every_operation_that_sends_traffic_is_gated_or_on_the_exemption_list():
    gated, exempt = set(assets.RECON_GATED), set(assets.RECON_EXEMPT)
    assert gated | exempt == active_ops(), "an active operation is in neither table, or a table names an unknown one"
    assert not gated & exempt
    assert all(len(reason) >= 20 for reason in assets.RECON_EXEMPT.values())        # each exemption says why
    # the exemptions are the recon operations themselves and the one that sends nothing to a target
    assert exempt == {"resolve_dns", "scan_ports", "identify_service", "audit_tls", "probe_web", "discover_content",
                      "scan_templates", "guess_hosts",
                      "check_default_credentials", "check_cloud_exposure", "runner_selftest", "measure_reach"}


def test_an_operation_nobody_decided_about_is_refused(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    monkeypatch.setattr(assets, "RECON_GATED", {k: v for k, v in assets.RECON_GATED.items() if k != "run_shell"})
    e = refused(lambda: ops.call("run_shell", inputs("run_shell", run_id, ws.target)))
    assert e.code == "internal_error" and "RECON_GATED" in str(e)


# ----------------------------------------------------------------------------- the gate
@pytest.mark.parametrize("name", sorted(assets.RECON_GATED))
def test_a_gated_operation_waits_for_the_recon_of_its_host(workspace, monkeypatch, name):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra="model_requests: {enabled: true, max_requests: 50}\n")
    netlab.gate(monkeypatch)
    args = inputs(name, run_id, ws.target)
    if name == "send_requests":                               # each item is a send_request of its own
        line, = ops.call(name, args)["results"]
        assert line["ok"] is False and line["code"] == "recon_incomplete"
    else:
        e = refused(lambda: ops.call(name, args))
        assert e.code == "recon_incomplete" and "scan_ports" in str(e) and name in str(e)
    assert netlab.events(run_id, "probe.sent") == [] and netlab.events(run_id, "shell.run") == []

    ops.call("scan_ports", {"run_id": run_id, "target": "localhost"})       # an exempt operation; nothing open
    try:
        out = ops.call(name, args)
        code = (out["results"][0].get("code") if name == "send_requests" else None)
    except OpError as later:
        code = later.code
    assert code != "recon_incomplete"                         # whatever it does now, the gate is behind it


def test_a_workstation_without_the_runner_says_so_at_the_start_and_as_the_hard_stop(workspace, monkeypatch):
    """The manifest asks for a port scan and nothing here can run one: the run says so when it starts, the gate's
    refusal says it will not clear, and coverage_status names it as the hard stop so the model stops and reports."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra="model_requests: {enabled: true, max_requests: 50}\n")
    assert ops.call("coverage_status", {"run_id": run_id})["hard_stop"] is None
    monkeypatch.setattr(recon, "runner_problem", RUNNER_PROBLEM)                # as on a workstation: mode host
    stop = ops.call("coverage_status", {"run_id": run_id})["hard_stop"]
    assert "recon cannot run" in stop and "runner.mode: docker" in stop and "port_scan" in stop
    e = refused(lambda: ops.call("send_request", inputs("send_request", run_id, ws.target)))
    assert e.code == "recon_incomplete" and "will not clear by itself" in str(e) and "analyst" in str(e)
    started = ops.call("start_engagement", start_args(ws))
    assert "recon_unavailable" in started["warnings"][0] and "setup.ps1 -Runner" in started["warnings"][0]
    monkeypatch.setenv("AIRT_RUNNER_MODE", "docker")                            # set up: nothing to report
    assert ops.call("coverage_status", {"run_id": run_id})["hard_stop"] is None
    assert "warnings" not in ops.call("start_engagement", start_args(ws))


def test_a_manifest_without_network_recon_has_no_such_stop(workspace):
    ws = workspace()
    started = ops.call("start_engagement", start_args(ws))
    assert "warnings" not in started and recon.runner_problem() is not None     # a plain workstation
    assert assets.recon_blocker(Store(ws.data), started["run_id"], coverage._run_scope(Store(ws.data), started["run_id"])[1]) is None


def test_the_recon_operations_run_before_the_host_is_mapped(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch)
    for name in ("resolve_dns", "scan_ports", "identify_service", "audit_tls"):
        args = {"run_id": run_id, **({"name": "example.test"} if name == "resolve_dns" else {"target": HOST})}
        assert ops.call(name, args)["evidence_id"]


def test_an_infrastructure_finding_is_validated_while_other_hosts_are_unmapped(workspace, monkeypatch):
    """validate_finding on recon evidence is recon work: the gate of the web origins does not hold it."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch)
    ops.call("scan_ports", {"run_id": run_id, "target": HOST})
    ev = ops.call("identify_service", {"run_id": run_id, "target": HOST})["evidence_id"]
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "Redis answers anyone", "evidence_ids": [ev],
                                       "cwe": "CWE-306", "severity": "high"})["finding_id"]
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
                                        "target": f"{ADDRESS}:6379",
                                        "expect_regex": r"port 203\.0\.113\.10 6379/tcp open redis"})
    assert out["passed"] is True


def test_a_host_outside_the_scope_gets_the_scope_refusal_not_the_gate(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra="model_requests: {enabled: true, max_requests: 50}\n")
    e = refused(lambda: ops.call("send_request", {"run_id": run_id, "method": "GET",
                                                  "url": "https://elsewhere.example.org/"}))
    assert e.code == "out_of_scope"


# ----------------------------------------------------------------------------- recon not requested
def no_port_scan(monkeypatch):
    line = "    port_scan: {{profile: top100, rate: 20}}\n"
    assert line in netlab.NETWORK
    monkeypatch.setattr(netlab, "NETWORK", netlab.NETWORK.replace(line, ""))


def test_without_port_scanning_no_infrastructure_cell_counts_as_closed_and_the_report_says_so(workspace, monkeypatch):
    no_port_scan(monkeypatch)
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch)
    ev = ops.call("resolve_dns", {"run_id": run_id, "name": "example.test"})["evidence_id"]
    host = "host:example.test"
    mine = cells(run_id, host)
    assert "dns_misconfiguration" in mine                     # DNS alone gives the host its cells
    for status, more in (("tested_clean", {"evidence": [ev]}),
                         ("not_applicable", {"note": "the zone holds no record that points anywhere else"})):
        e = refused(lambda: close(run_id, host, "dns_misconfiguration", status, **more))
        assert e.code == "recon_not_requested" and "port scanning" in str(e), status
    assert cells(run_id, host)["dns_misconfiguration"] == "open"
    # the one honest way to close it: blocked, with the code
    close(run_id, host, "dns_misconfiguration", "blocked", note="recon_not_requested: the manifest has no port scan")

    res, text = report(run_id)
    d = json.loads(text["json"])
    surface = d["attack_surface"]
    assert surface["in_scope"] is True and surface["recon_requested"] is False
    assert surface["cells"]["total"] >= 1 and surface["cells"]["tested"] == 0      # blocked is not tested
    assert any(x["vuln_class"] == "dns_misconfiguration" and x["status"] == "blocked"
               for x in surface["untested"])
    assert any(x.startswith("Infrastructure was not tested") for x in d["limitations"])
    for body in (text["md"], text["html"]):
        assert "Infrastructure was NOT tested" in body and "Recon is complete" not in body


def test_with_port_scanning_the_report_does_not_say_untested(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    res, text = report(run_id, "md,json")
    d = json.loads(text["json"])
    assert d["attack_surface"]["recon_requested"] is True and "Infrastructure was NOT tested" not in text["md"]
    assert not any(x.startswith("Infrastructure was not tested") for x in d["limitations"])


# ----------------------------------------------------------------------------- the inventory
def test_address_records_carry_their_evidence_and_the_web_application_is_an_asset(workspace, monkeypatch):
    from .test_recon_inventory import recon_done
    from .test_recon_ops import Web, web_answers
    ws, run_id, g, ids = recon_done(workspace, monkeypatch, extra="model_requests: {enabled: true, max_requests: 50}\n")
    Web(monkeypatch, web_answers)
    probe = ops.call("probe_web", {"run_id": run_id, "target": HOST})["evidence_id"]
    inv = ops.call("inventory", {"run_id": run_id})
    host = next(h for h in inv["hosts"] if h["host"] == HOST)
    address, = [a for a in host["addresses"] if a["address"] == ADDRESS]
    assert address["source"] == "scan_ports" and ids["scan"] in address["evidence"]          # who found it, and where
    assert {ids["scan"], ids["tls"], probe} <= set(address["evidence"])                       # and every look since
    for rec in address["evidence"]:
        ops.call("get_evidence", {"evidence_id": rec})                                        # each id is a real record

    apps = {a["origin"]: a for a in inv["web_applications"]}
    assert inv["counts"]["web_applications"] == len(apps) >= 2
    mine = apps[ws.target]                                              # the origin of the manifest
    assert mine["state"] == "in_scope" and mine["source"] == "manifest"
    assert mine["cells"] == {"total": 0, "tested": 0, "not_applicable": 0, "not_tested": 0, "open": 0}
    assert mine["surfaces"] == 0
    found = next(a for o, a in apps.items() if o != ws.target and a["services"] == [f"svc:{ADDRESS}:443"])
    assert found["state"] == "needs_approval" and found["source"] == "probe_web" and probe in found["evidence"]
    assert found["cells"]["total"] == 0                                 # no application test before an amendment

    # the application-layer cells of a page belong to its web application
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/search", "params": ["q"]})
    status = ops.call("coverage_status", {"run_id": run_id})
    mine = {a["origin"]: a for a in ops.call("inventory", {"run_id": run_id})["web_applications"]}[ws.target]
    assert mine["surfaces"] == 1 and mine["cells"]["total"] == mine["cells"]["open"] > 0
    assert set(mine["classes"]) <= set(status["cells"]["by_class"]) and "xss_reflected" in mine["classes"]

    res, text = report(run_id)
    d = json.loads(text["json"])
    assert [a["origin"] for a in d["attack_surface"]["web_applications"]][0] == ws.target
    row = next(r for r in d["attack_surface"]["assets"] if r["address"] == ADDRESS)
    assert ids["scan"] in row["evidence"]
    line = next(x for x in text["md"].splitlines() if x.startswith(f"| {ws.target} "))
    assert "### Web applications" in text["md"] and "in scope" in line and "open) on 1 page(s)" in line
    assert "needs a scope amendment" in text["md"] and "<h3>Web applications</h3>" in text["html"]
