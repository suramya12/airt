"""The asset inventory drives coverage: infrastructure cells wait for recon, depth floors are met by the operations
that ran, evidence keeps the raw tool output under its hash, and an infrastructure finding is validated by a narrow
re-check with a control."""
import json
from pathlib import Path

import pytest

from airt import assets, coverage, netgate, ops, recon
from airt.common import OpError
from airt.scope import load_manifest
from airt.store import Store

from . import netlab
from .test_recon_ops import Web, cloud_answers, content_site, login_site, basic, web_answers

HOST, ADDRESS = netlab.HOST, netlab.ADDRESS


def refused(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


def surface(run_id, template):
    store = Store()
    try:
        row = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template=?", (run_id, template)).fetchone()
        return row["id"] if row else None
    finally:
        store.close()


def cells(run_id, template):
    store = Store()
    try:
        return {r["vuln_class"]: r["status"] for r in store.conn.execute(
            "SELECT c.vuln_class, c.status FROM coverage c JOIN surface s ON s.run_id=c.run_id AND s.id=c.surface_id "
            "WHERE c.run_id=? AND s.path_template=?", (run_id, template))}
    finally:
        store.close()


def depth(run_id, template, vuln_class):
    store = Store()
    try:
        return coverage.depth_state(store, run_id, surface(run_id, template), "*", vuln_class)
    finally:
        store.close()


def recon_done(workspace, monkeypatch, **kw):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, **kw)
    g = netlab.gate(monkeypatch)
    ids = {"scan": ops.call("scan_ports", {"run_id": run_id, "target": HOST})["evidence_id"],
           "service": ops.call("identify_service", {"run_id": run_id, "target": HOST})["evidence_id"],
           "tls": ops.call("audit_tls", {"run_id": run_id, "target": HOST})["evidence_id"]}
    return ws, run_id, g, ids


def close(run_id, template, vuln_class, status, evidence=(), note="", **more):
    return ops.call("record_coverage", {"run_id": run_id, "cells": [{
        "surface_id": surface(run_id, template), "vuln_class": vuln_class, "status": status,
        "evidence_ids": list(evidence), "note": note, **more}]})


# ----------------------------------------------------------------------------- cells and gating
def test_each_open_port_becomes_a_surface_with_the_classes_that_apply(workspace, monkeypatch):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    assert set(cells(run_id, f"host:{HOST}")) == {"dns_misconfiguration", "subdomain_takeover", "forgotten_hosts",
                                                  "cloud_storage_exposure", "origin_exposure"}
    assert set(cells(run_id, f"svc:{ADDRESS}:22")) == {"known_vulnerable_version", "exposed_admin"}
    assert set(cells(run_id, f"svc:{ADDRESS}:6379")) == {"known_vulnerable_version", "exposed_data_service"}
    assert set(cells(run_id, f"svc:{ADDRESS}:443")) == {"known_vulnerable_version", "tls_weakness"}
    assert set(cells(run_id, f"svc:{ADDRESS}:80")) == {"known_vulnerable_version"}
    assert surface(run_id, f"svc:{ADDRESS}:8080") is None                              # a closed port is no surface
    Web(monkeypatch, web_answers)
    ops.call("probe_web", {"run_id": run_id, "target": HOST})
    assert {"hardening", "exposed_files", "exposed_admin"} <= set(cells(run_id, f"svc:{ADDRESS}:80"))
    status = ops.call("coverage_status", {"run_id": run_id})
    assert status["cells"]["by_class"]["tls_weakness"]["open"] == 1


def test_a_cell_cannot_be_closed_before_recon_of_its_host_is_complete(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch)
    scan = ops.call("scan_ports", {"run_id": run_id, "target": HOST})["evidence_id"]
    svc = f"svc:{ADDRESS}:6379"
    e = refused(lambda: close(run_id, svc, "known_vulnerable_version", "not_applicable",
                              note="the banner shows no version to compare"))
    assert e.code == "recon_incomplete" and "identify_service" in str(e) and f"{ADDRESS}:6379" in str(e)
    e = refused(lambda: close(run_id, svc, "known_vulnerable_version", "tested_clean", [scan]))
    assert e.code == "recon_incomplete"
    service = ops.call("identify_service", {"run_id": run_id, "target": HOST})["evidence_id"]
    e = refused(lambda: close(run_id, svc, "known_vulnerable_version", "tested_clean", [service]))
    assert e.code == "recon_incomplete" and "audit_tls" in str(e)                      # the TLS port is still owed
    ops.call("audit_tls", {"run_id": run_id, "target": HOST})
    e = refused(lambda: close(run_id, svc, "known_vulnerable_version", "tested_clean", [service]))
    assert e.code == "depth_not_met" and "known_cve_lookup" in str(e)                  # recon done; the depth floor is next
    lookup = ops.call("match_known_vulns", {"run_id": run_id})["evidence_id"]
    out = close(run_id, svc, "known_vulnerable_version", "tested_clean", [service, lookup])
    assert cells(run_id, svc)["known_vulnerable_version"] == "tested_clean" and out


def test_evidence_must_come_from_an_operation_that_covered_the_surface(workspace, monkeypatch):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    dns = ops.call("resolve_dns", {"run_id": run_id, "name": HOST})["evidence_id"]
    e = refused(lambda: close(run_id, f"svc:{ADDRESS}:22", "exposed_admin", "tested_clean", [dns]))
    assert e.code == "bad_coverage" and "recon operation that covered" in str(e)
    e = refused(lambda: close(run_id, f"svc:{ADDRESS}:22", "exposed_admin", "tested_clean", []))
    assert e.code == "bad_coverage"
    close(run_id, f"svc:{ADDRESS}:22", "exposed_admin", "tested_clean", [ids["service"]])
    close(run_id, f"host:{HOST}", "dns_misconfiguration", "tested_clean", [dns])
    assert cells(run_id, f"host:{HOST}")["dns_misconfiguration"] == "tested_clean"


def test_depth_floors_are_reached_by_the_operations(workspace, monkeypatch):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    Web(monkeypatch, web_answers)
    assert depth(run_id, f"svc:{ADDRESS}:443", "tls_weakness")["met"]
    assert depth(run_id, f"svc:{ADDRESS}:22", "exposed_admin")["met"]
    assert depth(run_id, f"svc:{ADDRESS}:6379", "exposed_data_service")["met"]
    assert not depth(run_id, f"svc:{ADDRESS}:443", "known_vulnerable_version")["met"]
    assert not depth(run_id, f"host:{HOST}", "dns_misconfiguration")["met"]
    ops.call("match_known_vulns", {"run_id": run_id})
    ops.call("resolve_dns", {"run_id": run_id, "name": HOST})
    ops.call("probe_web", {"run_id": run_id, "target": HOST, "vhosts": ["dev.corp.example.test"]})
    monkeypatch.setattr(recon, "FETCH", cloud_answers([]))
    ops.call("check_cloud_exposure", {"run_id": run_id, "host": HOST})
    for template, cls in ((f"svc:{ADDRESS}:443", "known_vulnerable_version"), (f"svc:{ADDRESS}:443", "hardening"),
                          (f"svc:{ADDRESS}:80", "hardening"), (f"host:{HOST}", "dns_misconfiguration"),
                          (f"host:{HOST}", "subdomain_takeover"), (f"host:{HOST}", "forgotten_hosts"),
                          (f"host:{HOST}", "origin_exposure"), (f"host:{HOST}", "cloud_storage_exposure")):
        d = depth(run_id, template, cls)
        assert d["met"], (template, cls, d)
    d = depth(run_id, f"svc:{ADDRESS}:443", "exposed_files")           # its origin is not approved: no content run yet
    assert not d["met"] and d["tried"] == []
    assert depth(run_id, f"svc:{ADDRESS}:443", "exposed_admin")["tried"] == ["interface_reachability"]


def test_content_and_sign_in_checks_fill_their_cells(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    svc = f"svc:127.0.0.1:{ws.port}"
    Web(monkeypatch, content_site())
    ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})
    assert depth(run_id, svc, "exposed_files")["met"] and "default_credentials" not in cells(run_id, svc)
    Web(monkeypatch, login_site())
    ops.call("check_default_credentials", {"run_id": run_id, "url": ws.target + "/console/"})
    assert depth(run_id, svc, "default_credentials")["met"]
    assert cells(run_id, svc)["default_credentials"] == "open"


def test_the_run_is_not_complete_while_recon_is_open(workspace, monkeypatch):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    status = ops.call("coverage_status", {"run_id": run_id})
    assert status["complete"] is False and status["recon"]["expected"] is True
    assert any("recon incomplete" in r for r in status["incomplete_because"])
    open_ = " | ".join(status["recon"]["open"])
    assert "example.test: example.test has not been resolved or scanned yet" in open_
    assert "203.0.113.0/28" in open_ and "addresses not scanned" in open_
    assert not any(line.startswith(HOST + ":") for line in status["recon"]["open"])    # this host is done
    e = refused(lambda: ops.call("complete_run", {"run_id": run_id}))
    assert "recon incomplete" in str(e)
    inv = ops.call("inventory", {"run_id": run_id})
    host = next(h for h in inv["hosts"] if h["host"] == HOST)
    assert host["recon_gaps"] == [] and inv["recon_complete"] is False                 # old.corp.example.test is new
    assert refused(lambda: ops.call("inventory", {"run_id": run_id, "state": "mine"})).code == "bad_input"


def test_application_testing_waits_for_recon_of_its_host(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra="model_requests: {enabled: true, max_requests: 50}\n")
    netlab.gate(monkeypatch)
    args = {"run_id": run_id, "method": "GET", "url": ws.target + "/search?q=1", "test_class": "xss_reflected",
            "test_param": "q"}
    e = refused(lambda: ops.call("send_request", args))
    assert e.code == "recon_incomplete" and "scan_ports" in str(e)
    ops.call("scan_ports", {"run_id": run_id, "target": "localhost"})                  # nothing open in the answer
    assert refused(lambda: ops.call("send_request", args)).code != "recon_incomplete"


def test_recon_is_optional_when_the_manifest_does_not_ask_for_port_scanning(workspace):
    ws = workspace()
    scope = load_manifest(ws.manifest)
    assert assets.recon_expected(scope) is False
    store = Store()
    try:
        assert assets.recon_summary(store, "RUN-x", scope) == {"expected": False, "open": [], "open_total": 0}
        assets.require_recon_complete(store, "RUN-x", scope, "localhost", "anything")   # no refusal
    finally:
        store.close()


# ----------------------------------------------------------------------------- evidence
def test_tool_evidence_keeps_the_raw_output_under_its_hash(workspace, monkeypatch):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    rec = netlab.record(ids["scan"])
    tool, raw = rec["tool"], rec["raw"]
    assert tool["command"] == ["nmap", *g.calls[0]["args"]] and tool["version"] == "nmap fixture 1.0"
    assert tool["source_address"] == "192.0.2.77" and tool["ts_utc"] and tool["allowed"] and tool["rate"] == 20
    assert tool["firewall"] == {"dropped": 0, "accepted": 12, "exit": 0}
    stored = ops.call("get_evidence", {"evidence_id": raw["id"]})
    assert stored["kind"] == "text" and stored["sha256"] == raw["sha256"]
    text = Path(stored["path"]).read_text(encoding="utf-8")
    assert text == netlab.fixture("nmap_scan.xml") and raw["bytes"] == len(text.encode("utf-8"))
    assert rec["observation"]["output_chars"] == len(text)
    verified = ops.call("verify_evidence", {"run_id": run_id})
    assert verified["counts"]["mismatch"] == 0 and raw["id"] in verified["ids"]["ok"]
    with open(stored["path"], "a", encoding="utf-8") as f:                             # someone edits the tool output
        f.write("<!-- edited -->")
    verified = ops.call("verify_evidence", {"run_id": run_id})
    assert verified["ids"]["mismatch"] == [raw["id"]]
    assert refused(lambda: ops.call("get_evidence", {"evidence_id": ids["scan"]})).code == "evidence_tampered"
    assert refused(lambda: ops.call("get_evidence", {"evidence_id": raw["id"]})).code == "evidence_tampered"
    assert netlab.record(ids["service"])["raw"]["id"] != raw["id"]                     # other records are untouched


def test_the_gate_records_what_ran(workspace, monkeypatch):
    """The facts that go into the record come from AIRT's side of the gate, not from the tool's own account."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    seen = {}

    def run_gated(store, rid, egress, command, timeout, rt=None):
        seen.update(command=command, timeout=timeout, allowed=egress.summary())
        return {"stdout": "", "stderr": "", "exit_code": 0, "timed_out": False, "allowed": egress.summary(),
                "rate": egress.rate, "firewall": {"dropped": 3, "accepted": 40, "exit": 0},
                "container": {"image": "airt-runner:1", "image_id": "sha256:abc", "network": "bridge"}}

    rt = type("RT", (), {"image_id": "sha256:abc", "image": "airt-runner:1", "binary": "docker"})()
    monkeypatch.setattr(netgate, "runtime", lambda: rt)
    monkeypatch.setattr(netgate, "run_gated", run_gated)
    monkeypatch.setattr(recon, "tool_version", lambda store, rt_, tool: "Nmap version 7.94")
    eg = netgate.Egress(rate=7)
    eg.allow(ADDRESS, 443)
    with recon.Ctx(run_id) as ctx:
        result, facts = recon.gated(ctx, "nmap", ["-sT", ADDRESS], eg, 60)
        with pytest.raises(OpError):
            recon.gated(ctx, "masscan", ["-p1-65535", ADDRESS], eg, 60)                # not in the catalog: no door
    assert seen["command"] == ["/usr/bin/nmap", "-sT", ADDRESS] and facts["command"] == seen["command"]
    assert facts["version"] == "Nmap version 7.94" and facts["firewall"]["dropped"] == 3
    assert facts["allowed"] == seen["allowed"] and facts["source_address"] and facts["ts_utc"].endswith("Z")
    assert netlab.events(run_id, "recon.tool")[0]["tool"] == "nmap"
    assert netlab.events(run_id, "tool.version")[0] == {"image_id": "sha256:abc", "tool": "nmap",
                                                        "version": "Nmap version 7.94"}


# ----------------------------------------------------------------------------- validation of infrastructure findings
def propose(run_id, title, evidence_id, cwe="CWE-284"):
    return ops.call("propose_finding", {"run_id": run_id, "title": title, "severity": "medium", "cwe": cwe,
                                        "evidence_ids": [evidence_id]})["finding_id"]


def finding(finding_id):
    store = Store()
    try:
        return dict(store.conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone())
    finally:
        store.close()


def test_a_false_port_claim_is_rejected_and_a_true_one_is_validated_with_a_closed_port_control(workspace, monkeypatch):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    fid = propose(run_id, "Redis is reachable from the internet", ids["service"])
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": ids["service"], "target": f"{ADDRESS}:6379"}
    assert refused(lambda: ops.call("validate_finding", args)).code == "bad_input"     # no expectation, no verdict
    before = len(g.calls)
    false = ops.call("validate_finding", {**args, "expect_regex": r"6379/tcp open mysql"})
    assert false["passed"] is False and false["method"] == "recheck" and "does not show it" in false["note"]
    assert len(g.calls) == before + 1 and "control" not in false["checks"]             # one narrow re-check ran
    recheck = g.calls[-1]["args"]
    assert "-sV" in recheck and recheck[recheck.index("-p") + 1] == "6379" and recheck[-1] == ADDRESS
    row = finding(fid)
    assert row["review_status"] == "proposed" and row["triage_note"].startswith("validation failed")
    sloppy = ops.call("validate_finding", {**args, "expect_regex": r"port 203\.0\.113\.10 \d+/tcp"})
    assert sloppy["passed"] is False and "control also matched" in sloppy["note"]
    assert finding(fid)["review_status"] == "proposed"
    true = ops.call("validate_finding", {**args, "expect_regex": r"port 203\.0\.113\.10 6379/tcp open redis"})
    assert true["passed"] is True and true["review_status"] == "validated"
    assert true["checks"]["control"]["kind"] == "port 8080 of the same address, which is not open"
    assert true["checks"]["control"]["all"] is False and any("8080/tcp closed" in line for line in
                                                             true["checks"]["control"]["facts"])
    assert len(true["replay_evidence_ids"]) == 2
    control = g.calls[-1]["args"]
    assert control[control.index("-p") + 1] == "8080" and "-sV" not in control
    row = finding(fid)
    assert row["review_status"] == "validated" and row["triage_note"] is None
    assert set(true["replay_evidence_ids"]) <= set(json.loads(row["validation_evidence"]))
    kinds = [e["method"] for e in netlab.events(run_id, "finding.validation_failed")]
    assert kinds == ["recheck", "recheck"] and netlab.events(run_id, "finding.validated")[0]["method"] == "recheck"
    assert ops.call("list_findings", {"run_id": run_id})["findings"][0]["review_status"] == "validated"


def test_a_content_finding_is_checked_again_against_the_baseline(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    Web(monkeypatch, content_site())
    ev = ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})["evidence_id"]
    fid = propose(run_id, "Git metadata is served", ev, "CWE-538")
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": ev}
    assert ops.call("validate_finding", {**args, "expect_regex": r"content hit /backup\.sql"})["passed"] is False
    assert ops.call("validate_finding", {**args, "expect_regex": r"status \d+"})["passed"] is False    # matches the baseline
    out = ops.call("validate_finding", {**args, "expect_regex": r"content hit /\.git/HEAD exposed_files status 200"})
    assert out["passed"] is True and out["checks"]["recheck"]["operation"] == "discover_content"
    Web(monkeypatch, content_site(soft_404="<html>gone</html>"))                        # the owner fixed it
    fid2 = propose(run_id, "Robots file lists private paths", ev, "CWE-200")
    gone = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid2, "evidence_id": ev,
                                         "expect_regex": r"content hit /robots\.txt"})
    assert gone["passed"] is False and finding(fid2)["review_status"] == "proposed"


def test_a_default_sign_in_finding_needs_the_random_password_control(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    pairs = assets.recon_catalog()["default_credentials"]["http_basic"]
    url = ws.target + "/console/"
    Web(monkeypatch, login_site(accept=basic(*pairs[0])))
    ev = ops.call("check_default_credentials", {"run_id": run_id, "url": url})["evidence_id"]
    fid = propose(run_id, "The console accepts a default sign-in", ev, "CWE-1392")
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
            "expect_regex": r"default_credentials accepted user \S+ at "}
    Web(monkeypatch, login_site(open_access=True))                    # anything is accepted: not a default sign-in
    again = ops.call("validate_finding", args)
    assert again["passed"] is False and finding(fid)["review_status"] == "proposed"
    Web(monkeypatch, login_site(accept=basic(*pairs[0])))
    ok = ops.call("validate_finding", args)
    assert ok["passed"] is True and "refused" in " ".join(ok["checks"]["control"]["facts"])
    assert finding(fid)["review_status"] == "validated"


def test_the_re_check_goes_through_the_same_door(workspace, monkeypatch):
    """A validation re-check is an ordinary operation call: a revoked power or a paused run stops it."""
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    fid = propose(run_id, "SSH is reachable", ids["service"])
    ops.call("pause", {"run_id": run_id})
    before = len(g.calls)
    e = refused(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ids["service"],
                                                      "target": f"{ADDRESS}:22", "expect_regex": "22/tcp open ssh"}))
    assert e.code == "run_not_active" and len(g.calls) == before
    e = refused(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ids["service"],
                                                      "target": "not-a-target", "expect_regex": "22/tcp open ssh"}))
    assert e.code == "bad_input"


# ----------------------------------------------------------------------------- one depth floor per class
def infra_classes():
    rules = assets.infra_rules()
    out = [c for key in ("host_cells", "service_cells", "tls_cells", "web_cells", "login_cells") for c in rules[key]]
    return sorted(set(out) | set(assets.recon_catalog()["service_classes"]))


def test_there_are_thirteen_infrastructure_classes_each_with_a_floor_and_a_playbook():
    names = infra_classes()
    assert len(names) == 13
    kit = Path(__file__).resolve().parent.parent
    for name in names:
        families, floor = coverage.class_families(name), coverage.min_families(name)
        assert floor >= 1 and len(families) >= floor and len(families) >= 2, name
        assert len({f["id"] for f in families}) == len(families), name
        skill = kit / ".agents" / "skills" / f"airt-pb-{name.replace('_', '-')}" / "SKILL.md"
        assert skill.is_file(), f"no playbook for {name}"


@pytest.mark.parametrize("vuln_class", infra_classes())
def test_the_depth_floor_of_each_class_holds_until_enough_families_ran(workspace, monkeypatch, vuln_class):
    ws, run_id, g, ids = recon_done(workspace, monkeypatch)
    families = [f["id"] for f in coverage.class_families(vuln_class)]
    floor = coverage.min_families(vuln_class)
    template = f"host:{HOST}"
    sid = surface(run_id, template)

    def note(some):
        store = Store()
        try:
            assets._cells(store, run_id, sid, [vuln_class])
            assets.note_families(store, run_id, sid, vuln_class, some, ids["scan"])
            store.conn.commit()
        finally:
            store.close()

    note(families[:floor - 1] + ["not_a_family"])                      # one family short of the floor
    short = depth(run_id, template, vuln_class)
    assert short["met"] is False and short["tried"] == families[:floor - 1] and short["min"] == floor
    with pytest.raises(OpError) as e:
        close(run_id, template, vuln_class, "tested_clean", [ids["scan"]])
    assert e.value.code == "depth_not_met" and short["missing"][0] in str(e.value)
    assert cells(run_id, template)[vuln_class] != "tested_clean"
    note(families[:floor])
    assert depth(run_id, template, vuln_class)["met"] is True
    close(run_id, template, vuln_class, "tested_clean", [ids["scan"]])
    assert cells(run_id, template)[vuln_class] == "tested_clean"


def test_a_host_scanned_as_part_of_a_range_owes_no_second_scan(workspace, monkeypatch):
    """A name nobody used as a target: what resolve_dns recorded says which addresses it has. When a range scan
    covered them the host is done, and a name with no address at all (a dangling record) owes nothing."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    store = Store()
    try:
        scope = load_manifest(str(ws.manifest))
        name, address = "dev.corp.example.test", "203.0.113.12"

        def gaps(host=name):
            return assets.recon_gaps(store, run_id, scope, host)
        assert gaps() == [f"{name} has not been resolved or scanned yet (scan_ports)"]
        assets.record(store, run_id, "address", address, name, "dns", None)             # resolve_dns saw the record
        assert gaps() == [f"{address}: ports not scanned (scan_ports)"]
        assets.record(store, run_id, "address", address, "", "scan_ports", None, {"scanned": True})   # a range scan
        assert gaps() == []
        assets.record(store, run_id, "port", "8443/tcp", address, "scan_ports", None, {"state": "open"})
        assert gaps() == [f"{address}:8443: open port with no identified service (identify_service)"]
        gone = "gone.corp.example.test"
        assert gaps(gone) == [f"{gone} has not been resolved or scanned yet (scan_ports)"]
        assets.record(store, run_id, "host", gone, "", "dns", None)                     # only seen in another record
        assert gaps(gone)
        assets.record(store, run_id, "host", gone, "", "dns", None, {"resolved": True})  # asked about: no address
        assert gaps(gone) == []
        store.conn.commit()
    finally:
        store.close()
