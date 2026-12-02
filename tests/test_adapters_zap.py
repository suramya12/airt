"""ZAP adapter in fixture mode: findings are scope-checked, mapped to rows, and active scan is
gated by the run authorization. No ZAP daemon and no network are involved."""
import json

import pytest

from airt import ops
from airt.common import OpError

from .test_authz import authorize, make_run


def write_fixtures(tmp_path, target, monkeypatch):
    zdir = tmp_path / "fx" / "zap"
    zdir.mkdir(parents=True)
    (zdir / "alerts.json").write_text(json.dumps({"alerts": [
        {"pluginId": "10035", "alert": "Strict-Transport-Security Header Not Set",
         "riskdesc": "Medium (High)", "cweid": "319", "url": f"{target}/"},
        {"pluginId": "10011", "alert": "Cookie Without Secure Flag",
         "riskdesc": "Low (Medium)", "cweid": "614", "url": f"{target}/account"},
        {"pluginId": "99999", "alert": "Some Unmapped Informational",
         "riskdesc": "Informational (Low)", "cweid": "200", "url": f"{target}/"},
        {"pluginId": "40012", "alert": "XSS on another host",
         "riskdesc": "High (Medium)", "cweid": "79", "url": "https://evil.example/x"}]}),
        encoding="utf-8")
    (zdir / "active-alerts.json").write_text(json.dumps({"alerts": [
        {"pluginId": "40012", "alert": "Cross Site Scripting (Reflected)",
         "riskdesc": "High (Medium)", "cweid": "79", "url": f"{target}/search"}]}), encoding="utf-8")
    monkeypatch.setenv("AIRT_ADAPTER_FIXTURES", str(tmp_path / "fx"))
    return zdir


def test_passive_read_maps_and_scopes(workspace, tmp_path, monkeypatch):
    ws = workspace()
    write_fixtures(tmp_path, ws.target, monkeypatch)
    run_id, store, _ = make_run(ws)
    out = ops.call("zap_passive_read", {"run_id": run_id})
    assert out["mode"] == "fixture"
    assert out["out_of_scope_dropped"] == 1          # evil.example dropped
    assert out["findings"] == 3                       # three in-scope
    assert out["mapped_to_rows"] == 2                 # HSTS + cookie-secure mapped; unmapped kept
    fs = ops.call("list_findings", {"run_id": run_id})["findings"]
    hsts = next(f for f in fs if f["tool_ref"] == "10035")
    hsts_row = store.get_row(run_id, hsts["row_id"])
    assert hsts_row["check_id"] == "hsts"
    assert not any(f["url"].startswith("https://evil") for f in fs)


def test_active_scan_requires_authorization(workspace, tmp_path, monkeypatch):
    ws = workspace()
    write_fixtures(tmp_path, ws.target, monkeypatch)
    run_id, store, _ = make_run(ws)
    with pytest.raises(OpError) as e:
        ops.call("zap_active_scan", {"run_id": run_id})     # blocked: no authorization
    assert e.value.code == "active_not_authorized"
    authorize(run_id, "approved")
    out = ops.call("zap_active_scan", {"run_id": run_id})   # now allowed
    assert out["mode"] == "fixture" and out["findings"] >= 1


def test_import_report_offline(workspace, tmp_path, monkeypatch):
    ws = workspace()
    write_fixtures(tmp_path, ws.target, monkeypatch)
    run_id, store, _ = make_run(ws)
    report = tmp_path / "zap-report.json"
    report.write_text(json.dumps({"site": [{"@name": ws.target, "alerts": [
        {"pluginid": "10035", "alert": "HSTS", "riskdesc": "Medium", "cweid": "319",
         "instances": [{"uri": f"{ws.target}/"}]}]}]}), encoding="utf-8")
    out = ops.call("zap_import_report", {"run_id": run_id, "report_path": str(report)})
    assert out["findings"] == 1 and out["mapped_to_rows"] == 1
