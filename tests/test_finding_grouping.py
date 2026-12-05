"""Offline regression tests for P12a finding intake, grouping and reporting."""
import json
from pathlib import Path

from airt import evidence
from airt.coverage import wstg_id
from airt.store import Store

from .conftest import KIT, start_args
from .test_evidence_redaction import call


def saved_observation(ws, run_id, path):
    store = Store(ws.data)
    try:
        doc = {"request": {"method": "GET", "url": ws.target + path}, "response": {"status": 200}}
        rec = evidence.store_json(ws.data, doc, adapter="send_request", run_id=run_id, row_id="",
                                  environment="test", build=None, account_alias="anonymous")
        store.insert("evidence", rec)
        return rec["id"]
    finally:
        store.close()


def zap_report(tmp_path, ws, alerts):
    file = tmp_path / "scanner.json"
    file.write_text(json.dumps({"site": [{"@name": ws.target, "alerts": alerts}]}), encoding="utf-8")
    return str(file)


def zap_alert(ws, rule, cwe, *paths, param=""):
    return {"pluginid": rule, "cweid": cwe, "alert": f"Scanner issue {rule}", "riskdesc": "Low",
            "instances": [{"uri": ws.target + path, "param": param} for path in paths]}


def test_scanner_import_groups_issues_and_counts_urls(workspace, tmp_path):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    alerts = [zap_alert(ws, "10020", 1021, "/a?x=1", "/a?x=2", "/b", "/admin"),
              zap_alert(ws, "10021", 1021, "/a"), zap_alert(ws, "10020", 16, "/a")]
    file = zap_report(tmp_path, ws, alerts)
    first = call("zap_import_report", run_id=run_id, report_path=file)
    assert (first["source_alerts"], first["findings"], first["out_of_scope_dropped"]) == (6, 3, 1)
    second = call("zap_import_report", run_id=run_id, report_path=file)
    assert second["findings"] == 0 and second["duplicates_merged"] == 5
    entries = call("list_findings", run_id=run_id, view="full")["findings"]
    grouped = next(f for f in entries if f["tool_ref"] == "10020" and f["cwe"] == "1021")
    assert len(grouped["instances"]) == 2
    assert grouped["alerts_by_url"] == {ws.target + "/a?x=": 2, ws.target + "/b": 1}
    burp = tmp_path / "issues.xml"
    burp.write_text("<issues>" + "".join(
        f"<issue><type>5247137</type><name>HSTS</name><host>{ws.target}</host><path>{path}</path></issue>"
        for path in ("/a", "/b")) + "</issues>", encoding="utf-8")
    out = call("burp_import_issues", run_id=run_id, issues_path=str(burp))
    assert out["findings"] == out["duplicates_merged"] == 1
    files = call("build_report", run_id=run_id, formats="html,md,json")["files"]
    html = Path(files["html"]).read_text(encoding="utf-8")
    assert "<td>zap</td><td>2</td><td>3</td>" in html
    assert "<td>burp</td><td>2</td><td>2</td>" in html
    assert f"{grouped['finding_id']} Scanner issue 10020 | zap | 2 | 3 |" in Path(files["md"]).read_text(encoding="utf-8")


def test_common_passive_zap_alerts_map_to_bundled_wstg_rows(workspace, tmp_path):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws, KIT / "examples" / "checklist-wstg-blackbox.csv"))["run_id"]
    expected = {"10010": "SESS-02", "10011": "SESS-02", "10015": "ATHN-06", "10017": "CLNT-13",
                "10020": "CLNT-09", "10021": "CONF-02", "10027": "INFO-05", "10035": "CONF-07",
                "10036": "INFO-02", "10037": "INFO-08", "10038": "CLNT-02", "10049": "ATHN-06",
                "10054": "SESS-02", "10055": "CLNT-02", "10202": "SESS-05"}
    file = zap_report(tmp_path, ws, [zap_alert(ws, rule, 0, "/") for rule in expected])
    assert call("zap_import_report", run_id=run_id, report_path=file)["mapped_to_rows"] == len(expected)
    store = Store(ws.data)
    try:
        for f in call("list_findings", run_id=run_id, view="full")["findings"]:
            row = store.get_row(run_id, f["row_id"])
            assert wstg_id(row) == "WSTG-" + expected[f["tool_ref"]]
    finally:
        store.close()


def test_model_finding_supersedes_lead_then_attaches_matching_instances(workspace, tmp_path):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    first = zap_report(tmp_path, ws, [zap_alert(ws, "10020", 1021, "/app/1", "/app/2", param="frame")])
    call("zap_import_report", run_id=run_id, report_path=first)

    def propose(path, param="frame"):
        return call("propose_finding", run_id=run_id, title="Framing observation", severity="low", cwe="1021",
                    url=ws.target + path, param=param, evidence_ids=[saved_observation(ws, run_id, path)])

    model = propose("/app/1")
    assert model["review_status"] == "proposed" and model["duplicate_of"] is None and model["instance_id"]
    fid = model["finding_id"]
    next_lead = zap_report(tmp_path, ws, [zap_alert(ws, "10021", 1021, "/app/3", param="frame")])
    call("zap_import_report", run_id=run_id, report_path=next_lead)
    attached = propose("/app/3")
    assert attached["attached_to"] == fid and attached["merge_reason"] == "same_path_template_and_parameter"
    prefix = propose("/app/details")
    assert prefix["attached_to"] == fid and prefix["merge_reason"] == "same_path_prefix_and_parameter"
    for separate in (propose("/other/1"), propose("/app/5", "other")):
        assert separate["attached_to"] is None and fid in separate["related"]
    entries = call("list_findings", run_id=run_id, view="full")["findings"]
    assert all(f["superseded_by"] == fid for f in entries if f["source_kind"] == "tool")
    split = call("split_instance", finding_id=fid, instance_id=attached["instance_id"])
    entries = {f["finding_id"]: f for f in call("list_findings", run_id=run_id, view="full")["findings"]}
    moved = entries[split["finding_id"]]
    assert [i["instance_id"] for i in moved["instances"]] == [attached["instance_id"]]
    assert len(entries[fid]["instances"]) == 3 and moved["related"] == [fid] and moved["evidence_ids"]
    assert call("verify_log")["ok"]


def test_severity_override_requires_reason_and_displays_cvss_band(workspace):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    ev = saved_observation(ws, run_id, "/info")
    f = call("propose_finding", run_id=run_id, title="Header observation", severity="medium", evidence_ids=[ev],
             cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N")
    from airt.bridge import invoke

    ok, response = invoke("update_finding", {"finding_id": f["finding_id"], "severity_override": "high"})
    assert not ok and response["code"] == "bad_input"
    call("update_finding", finding_id=f["finding_id"], severity_override="high", override_reason="Customer impact")
    files = call("build_report", run_id=run_id, formats="md,html,json")["files"]
    record = json.loads(Path(files["json"]).read_text(encoding="utf-8"))["findings"][0]
    assert record["severity"] == "high" and record["cvss_severity"] == f["cvss_severity"] == "medium"
    for fmt in ("md", "html"):
        assert "Severity override high (CVSS band medium). Customer impact" in Path(files[fmt]).read_text(encoding="utf-8")
