"""Postman/Newman adapter offline: failed assertions become candidate findings; the run is gated
by the run authorization. No newman and no network are involved."""
import json

import pytest

from airt import ops
from airt.adapters.postman import PostmanAdapter
from airt.common import OpError

from .test_authz import authorize, make_run


def report(target):
    return {"run": {"executions": [
        {"request": {"url": {"raw": f"{target}/api/profile"}},
         "assertions": [{"assertion": "Status code is 200"},
                        {"assertion": "Response has no stack trace", "error": {"message": "boom"}}]},
        {"request": {"url": {"raw": "https://evil.example/api"}},
         "assertions": [{"assertion": "Other host check", "error": {"message": "x"}}]}]}}


def write_fixtures(tmp_path, target, monkeypatch):
    pdir = tmp_path / "fx" / "postman"
    pdir.mkdir(parents=True)
    (pdir / "newman-report.json").write_text(json.dumps(report(target)), encoding="utf-8")
    monkeypatch.setenv("AIRT_ADAPTER_FIXTURES", str(tmp_path / "fx"))


def test_parse_report_failed_assertions_only():
    out = PostmanAdapter.parse_report(report("http://t"))
    assert [o["tool_ref"] for o in out] == ["newman-response-has-no-stack-trace", "newman-other-host-check"]
    assert out[0]["url"] == "http://t/api/profile" and out[0]["title"] == "Response has no stack trace"


def test_available_fixture_mode(monkeypatch, tmp_path):
    monkeypatch.setenv("AIRT_ADAPTER_FIXTURES", str(tmp_path))
    ok, detail = PostmanAdapter().available()
    assert ok is False and "fixture" in detail


def test_newman_run_requires_authorization(workspace, tmp_path, monkeypatch):
    ws = workspace()
    write_fixtures(tmp_path, ws.target, monkeypatch)
    run_id, store, _ = make_run(ws)
    coll = tmp_path / "collection.json"
    coll.write_text("{}", encoding="utf-8")
    args = {"run_id": run_id, "collection_path": str(coll)}
    with pytest.raises(OpError) as e:
        ops.call("newman_run", args)
    assert e.value.code == "active_not_authorized"
    authorize(run_id, "approved")
    out = ops.call("newman_run", args)
    assert out["mode"] == "fixture" and out["adapter"] == "postman"
    assert out["findings"] == 1 and out["out_of_scope_dropped"] == 1 and out["mapped_to_rows"] == 0
    fs = ops.call("list_findings", {"run_id": run_id})["findings"]
    assert fs[0]["tool_ref"] == "newman-response-has-no-stack-trace" and fs[0]["row_id"] is None
