"""Burp adapter offline: issue-XML import and fixture-mode scan are scope-checked, mapped to rows,
and the scan is gated by the run authorization. No Burp and no network are involved."""
import json

import pytest

from airt import ops
from airt.adapters.burp import BurpAdapter
from airt.common import OpError

from .test_authz import authorize, make_run


def issue_xml(host, typ, name, path, sev, cwe=""):
    cls = (f"<vulnerabilityClassifications><![CDATA[<a>CWE-{cwe}: x</a>]]></vulnerabilityClassifications>"
           if cwe else "")
    return (f"<issue><serialNumber>1</serialNumber><type>{typ}</type><name>{name}</name>"
            f"<host ip=\"127.0.0.1\">{host}</host><path>{path}</path><severity>{sev}</severity>"
            f"<confidence>Certain</confidence>{cls}</issue>")


def write_issues(tmp_path, target):
    x = ("<?xml version=\"1.0\"?><issues>"
         + issue_xml(target, "5247137", "Strict transport security not enforced", "/", "Low", "319")
         + issue_xml(target, "5243392", "TLS cookie without secure flag set", "/account", "Medium", "614")
         + issue_xml(target, "16777472", "Unmapped info", "/about", "Information")
         + issue_xml("https://evil.example", "2097920", "XSS elsewhere", "/x", "High", "79")
         + "</issues>")
    p = tmp_path / "issues.xml"
    p.write_text(x, encoding="utf-8")
    return p


def write_fixtures(tmp_path, target, monkeypatch):
    bdir = tmp_path / "fx" / "burp"
    bdir.mkdir(parents=True)
    (bdir / "scan.json").write_text(json.dumps({"issues": [
        {"tool_ref": "burp-5247137", "title": "HSTS", "severity": "Low", "cwe": "319",
         "url": f"{target}/", "confidence": "Certain"},
        {"tool_ref": "burp-2097920", "title": "XSS", "severity": "High", "cwe": "79",
         "url": f"{target}/search", "confidence": "Certain"}]}), encoding="utf-8")
    monkeypatch.setenv("AIRT_ADAPTER_FIXTURES", str(tmp_path / "fx"))


def test_parse_issues_xml_tolerant():
    out = BurpAdapter.parse_issues_xml("<issues><issue><type>1</type></issue></issues>")
    assert out == [{"tool_ref": "burp-1", "title": "Burp issue", "severity": "", "cwe": "",
                    "url": "", "confidence": ""}]
    with pytest.raises(OpError) as e:
        BurpAdapter.parse_issues_xml("not xml")
    assert e.value.code == "bad_report"


def test_import_issues_maps_and_scopes(workspace, tmp_path, monkeypatch):
    ws = workspace()
    write_fixtures(tmp_path, ws.target, monkeypatch)
    run_id, store, _ = make_run(ws)
    p = write_issues(tmp_path, ws.target)
    out = ops.call("burp_import_issues", {"run_id": run_id, "issues_path": str(p)})
    assert out["mode"] == "import"
    assert out["out_of_scope_dropped"] == 1
    assert out["findings"] == 3
    assert out["mapped_to_rows"] == 2                 # HSTS + cookie-secure; unmapped kept as candidate
    fs = ops.call("list_findings", {"run_id": run_id})["findings"]
    assert all(f["adapter"] == "burp" and f["source"] == "imported" for f in fs)
    hsts = next(f for f in fs if f["tool_ref"] == "burp-5247137")
    assert hsts["cwe"] == "319"
    assert store.get_row(run_id, hsts["row_id"])["check_id"] == "hsts"
    assert not any(f["url"].startswith("https://evil") for f in fs)


def test_burp_scan_requires_authorization(workspace, tmp_path, monkeypatch):
    ws = workspace()
    write_fixtures(tmp_path, ws.target, monkeypatch)
    run_id, store, _ = make_run(ws)
    with pytest.raises(OpError) as e:
        ops.call("burp_scan", {"run_id": run_id})
    assert e.value.code == "active_not_authorized"
    authorize(run_id, "approved")
    out = ops.call("burp_scan", {"run_id": run_id})
    assert out["mode"] == "fixture" and out["findings"] == 2 and out["mapped_to_rows"] >= 1
    fs = ops.call("list_findings", {"run_id": run_id})["findings"]
    assert all(f["source"] == "tool" for f in fs)
