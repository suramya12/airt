"""Findings the model can record and prove, the analyst's review, row annotations, the report and the
WSTG black-box checklist. Demo app via workspace(build="b1")."""
import csv
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import bridge, ops, review
from airt.common import OpError
from airt.store import Store

from .conftest import KIT, start_args
from .test_authz import authorize
from .test_decisions import FakeProvider

WSTG = KIT / "examples" / "checklist-wstg-blackbox.csv"
LOGIN_FORM = r"name=username"


def enable(ws, extra="", max_requests=40):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + f"\nmodel_requests: {{enabled: true, max_requests: {max_requests}}}\n" + extra,
                           encoding="utf-8")


def new_run(ws, authorized=True, **kw):
    run_id = ops.call("start_engagement", dict(start_args(ws), **kw))["run_id"]
    if authorized:
        authorize(run_id)
    return run_id


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def propose(run_id, ev, **kw):
    args = {"run_id": run_id, "title": "Reflected XSS in login", "severity": "high", "evidence_ids": [ev],
            "cwe": "CWE-79", "url": None, "param": "q", **kw}
    return ops.call("propose_finding", {k: v for k, v in args.items() if v is not None})


@pytest.fixture
def demo(workspace):
    ws = workspace(build="b1")
    enable(ws)
    run_id = new_run(ws)
    ev = send(run_id, ws.target + "/login?q=%3Cb%3E")["evidence_id"]
    return ws, run_id, ev


# ---- propose_finding
def test_propose_records_and_detects_duplicates(demo):
    ws, run_id, ev = demo
    url = ws.target + "/login?q=1"
    a = propose(run_id, ev, url=url, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                description="d", reproduction="r", owasp="A03:2021")
    assert a["review_status"] == "proposed" and a["duplicate_of"] is None
    assert a["cvss_score"] == 6.1 and a["cvss_severity"] == "medium"
    b = propose(run_id, ev, url=ws.target + "/login?q=other", title="REFLECTED XSS IN LOGIN", cwe=None)
    assert b["review_status"] == "proposed"                 # no CWE: title key differs from CWE key
    c = propose(run_id, ev, url=ws.target + "/login?x=2", cwe="79")      # same CWE, path and param
    assert c["review_status"] == "duplicate" and c["duplicate_of"] == a["finding_id"] and "duplicate" in c["note"]
    d = propose(run_id, ev, url=ws.target + "/login", title="reflected xss IN login", cwe=None)
    assert d["duplicate_of"] == b["finding_id"]                          # lowercased title key
    other_param = propose(run_id, ev, url=ws.target + "/login?q=1", param="name")
    assert other_param["attached_to"] == a["finding_id"] and other_param["instance_id"]   # same CWE: another affected URL
    listing = ops.call("list_findings", {"run_id": run_id})
    assert listing["counts_by_status"] == {"proposed": 2, "duplicate": 2}
    first = next(f for f in listing["findings"] if f["finding_id"] == a["finding_id"])
    assert [x["finding_id"] for x in first["duplicates"]] == [c["finding_id"]]
    assert first["source_kind"] == "model" and first["evidence_ids"] == [ev] and first["cvss_vector"]
    assert ops.call("verify_log", {})["ok"] is True


def test_propose_rejects_bad_input(workspace):
    ws = workspace(build="b1")
    enable(ws)
    run_id = new_run(ws)
    other = new_run(ws)
    ev = send(run_id, ws.target + "/login")["evidence_id"]
    foreign = send(other, ws.target + "/login")["evidence_id"]
    assert code(lambda: propose(run_id, "EV-000000000000")) == "evidence_not_found"
    assert code(lambda: propose(run_id, foreign)) == "evidence_wrong_run"
    assert code(lambda: ops.call("propose_finding", {"run_id": run_id, "title": "t", "severity": "high",
                                                     "evidence_ids": []})) == "bad_input"
    assert code(lambda: propose(run_id, ev, url="https://example.com/x")) == "out_of_scope"
    assert code(lambda: propose(run_id, ev, url=ws.target + "/admin/x")) == "out_of_scope"
    assert code(lambda: propose(run_id, ev, severity="urgent")) == "bad_input"
    assert code(lambda: propose(run_id, ev, cwe="seventy")) == "bad_input"
    assert code(lambda: propose(run_id, ev, cvss_vector="CVSS:3.1/AV:N/AC:L")) == "bad_input"
    assert code(lambda: propose(run_id, ev, cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")) == "bad_input"
    assert code(lambda: propose(run_id, ev, row_id="R999")) in ("bad_input", "row_not_found", "unknown_row")
    assert ops.call("list_findings", {"run_id": run_id})["count"] == 0
    assert review.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert review.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


# ---- validate_finding, triage_finding, review_finding
def test_validate_passes_with_matching_replay_and_clean_control(demo):
    ws, run_id, ev = demo
    f = propose(run_id, ev, url=ws.target + "/login")["finding_id"]
    ctl = send(run_id, ws.target + "/")["evidence_id"]
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                        "expect_regex": LOGIN_FORM, "expect_status": 200,
                                        "control_evidence_id": ctl})
    assert out["passed"] is True and out["review_status"] == "validated" and len(out["replay_evidence_ids"]) == 2
    got = ops.call("list_findings", {"run_id": run_id, "status": "validated"})["findings"]
    assert [x["finding_id"] for x in got] == [f] and got[0]["validation_evidence"] == out["replay_evidence_ids"]
    store = Store(ws.data)
    try:
        used = store.get_run(run_id)["requests_used"]
        assert used == 2 + 2                                          # 2 sends + 2 replays, all budgeted
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE type='probe.sent'").fetchone()[0] == 4
    finally:
        store.close()


def test_validate_fails_when_control_also_matches_or_expectation_misses(demo):
    ws, run_id, ev = demo
    f = propose(run_id, ev, url=ws.target + "/login")["finding_id"]
    same = send(run_id, ws.target + "/login")["evidence_id"]
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                        "expect_regex": LOGIN_FORM, "control_evidence_id": same})
    assert out["passed"] is False and "control" in out["note"]
    miss = ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                         "expect_regex": "never-in-the-page"})
    assert miss["passed"] is False
    wrong_status = ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                                 "expect_status": 500})
    assert wrong_status["passed"] is False
    got = ops.call("list_findings", {"run_id": run_id})["findings"][0]
    assert got["review_status"] == "proposed" and "validation failed" in got["triage_note"]
    assert code(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev})) == "bad_input"
    assert code(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                                      "expect_regex": "("})) == "bad_input"


def test_validate_uses_the_send_request_guards(demo):
    ws, run_id, ev = demo
    f = propose(run_id, ev, url=ws.target + "/login")["finding_id"]
    args = {"run_id": run_id, "finding_id": f, "evidence_id": ev, "expect_status": 200}
    ops.call("pause", {"run_id": run_id})
    assert code(lambda: ops.call("validate_finding", args)) == "run_not_active"
    ops.call("resume", {"run_id": run_id})
    assert ops.call("validate_finding", args)["passed"] is True
    # a new run with a small model request budget: replays count against it
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace("max_requests: 40", "max_requests: 3"),
                           encoding="utf-8")
    run2 = new_run(ws)
    e2 = send(run2, ws.target + "/login")["evidence_id"]
    f2 = propose(run2, e2, url=ws.target + "/login")["finding_id"]
    ok = ops.call("validate_finding", {"run_id": run2, "finding_id": f2, "evidence_id": e2, "expect_status": 200})
    assert ok["passed"] is True
    send(run2, ws.target + "/")                                           # 3 of 3 used
    assert code(lambda: ops.call("validate_finding", {"run_id": run2, "finding_id": f2, "evidence_id": e2,
                                                      "expect_status": 200})) == "budget_exhausted"
    assert code(lambda: ops.call("validate_finding", {"run_id": run2, "finding_id": f, "evidence_id": e2,
                                                      "expect_status": 200})) == "finding_wrong_run"


def test_validate_needs_authorization_and_a_send_request_evidence(workspace):
    ws = workspace(build="b1")
    enable(ws)
    run_id = new_run(ws, authorized=False)
    assert code(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": "F-x", "evidence_id": "EV-x",
                                                      "expect_status": 200})) == "active_not_authorized"
    authorize(run_id)
    ev = send(run_id, ws.target + "/login")["evidence_id"]
    f = propose(run_id, ev, url=ws.target + "/login")["finding_id"]
    store = Store(ws.data)
    try:
        store.conn.execute("INSERT INTO evidence(id,sha256,path,kind,adapter,run_id,row_id,ts_utc) VALUES "
                           "('EV-notsend','x','evidence/x.png','png','browser',?, '', 't')", (run_id,))
    finally:
        store.close()
    assert code(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": "EV-notsend",
                                                      "expect_status": 200})) == "bad_input"


def test_triage_and_review_flow(demo):
    ws, run_id, ev = demo
    f = propose(run_id, ev, url=ws.target + "/login")["finding_id"]
    t = ops.call("triage_finding", {"finding_id": f, "verdict": "confirmed", "evidence_ids": [ev], "note": "looks real"})
    assert t["review_status"] == "proposed" and t["validated"] is False and "not validated" in t["note"]
    v = ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev, "expect_status": 200})
    t2 = ops.call("triage_finding", {"finding_id": f, "verdict": "confirmed", "evidence_ids": v["replay_evidence_ids"]})
    assert t2["review_status"] == "validated" and t2["validated"] is True
    fp = ops.call("triage_finding", {"finding_id": f, "verdict": "false_positive", "note": "second thoughts"})
    assert fp["review_status"] == "model_false_positive"
    assert code(lambda: ops.call("triage_finding", {"finding_id": f, "verdict": "maybe"})) == "bad_input"
    assert code(lambda: ops.call("triage_finding", {"finding_id": f, "verdict": "confirmed",
                                                    "evidence_ids": ["EV-000000000000"]})) == "evidence_not_found"
    # analyst's final word goes through the popup; the model's verdicts cannot override it
    assert review.review_finding_with_provider(FakeProvider("declined"), f, "confirmed")["status"] == "declined"
    assert review.review_finding_with_provider(FakeProvider("no_answer"), f, "confirmed")["status"] == "pending"
    done = review.review_finding_with_provider(FakeProvider("approved"), f, "confirmed", "reviewed on screen")
    assert done["review_status"] == "confirmed" and done["reviewer"]
    assert code(lambda: ops.call("triage_finding", {"finding_id": f, "verdict": "false_positive"})) == "already_reviewed"
    assert code(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                                      "expect_status": 200})) == "already_reviewed"
    row = ops.call("list_findings", {"run_id": run_id})["findings"][0]
    assert row["review_status"] == "confirmed" and row["reviewer"] == done["reviewer"] and row["reviewed_at"]
    reopened = review.review_finding_with_provider(FakeProvider("approved"), f, "reopen")
    assert reopened["review_status"] == "proposed"
    assert code(lambda: review.review_finding_with_provider(FakeProvider(), f, "maybe")) == "bad_input"
    assert ops.call("verify_log", {})["ok"] is True


def test_review_finding_is_not_model_callable():
    names = {s["name"] for s in bridge.tool_specs()}
    assert "review_finding" not in names and ops.OPS["review_finding"].human_only is True
    assert {"propose_finding", "validate_finding", "triage_finding", "annotate_row", "build_report",
            "recheck_scanner_findings"} <= names
    ok, payload = bridge.invoke("review_finding", {"finding_id": "F-1", "decision": "confirmed"})
    assert ok is False and payload["code"] == "not_model_callable"


# ---- scanner findings: dedupe and recheck
def zap_report(tmp_path, target, alerts):
    p = tmp_path / "zap.json"
    p.write_text(json.dumps({"site": [{"@name": target, "alerts": alerts}]}), encoding="utf-8")
    return p


def test_scanner_import_merges_duplicates(workspace, tmp_path):
    ws = workspace(build="b1")
    run_id = new_run(ws, authorized=False)
    alert = {"pluginid": "40018", "alert": "SQL Injection", "riskdesc": "High (Medium)", "cweid": "89",
             "instances": [{"uri": ws.target + "/search?a=1", "param": "q"}, {"uri": ws.target + "/search?a=2", "param": "q"},
                           {"uri": ws.target + "/search?a=3", "param": "id"}]}
    out = ops.call("zap_import_report", {"run_id": run_id, "report_path": str(zap_report(tmp_path, ws.target, [alert]))})
    assert (out["source_alerts"], out["findings"], out["duplicates_merged"]) == (3, 2, 1)
    again = ops.call("zap_import_report", {"run_id": run_id, "report_path": str(zap_report(tmp_path, ws.target, [alert]))})
    assert (again["findings"], again["duplicates_merged"]) == (0, 3)
    imported = ops.call("list_findings", {"run_id": run_id, "source_kind": "tool", "severity": "high"})
    assert imported["count"] == 2 and all(f["review_status"] == "proposed" for f in imported["findings"])
    assert ops.call("list_findings", {"run_id": run_id, "source_kind": "model"})["count"] == 0


def test_recheck_flags_404_urls(workspace, tmp_path):
    ws = workspace(build="b1")
    enable(ws)
    run_id = new_run(ws)
    alerts = [{"pluginid": "40018", "alert": "SQL Injection", "riskdesc": "High (Medium)", "cweid": "89",
               "instances": [{"uri": ws.target + "/Privacypolicy.jsp?sec=1", "param": "sec"}]},
              {"pluginid": "40012", "alert": "XSS", "riskdesc": "High (Medium)", "cweid": "79",
               "instances": [{"uri": ws.target + "/login?q=1", "param": "q"}]},
              {"pluginid": "10020", "alert": "Missing header", "riskdesc": "Low (Medium)", "cweid": "1021",
               "instances": [{"uri": ws.target + "/nothing-here"}]}]
    ops.call("zap_import_report", {"run_id": run_id, "report_path": str(zap_report(tmp_path, ws.target, alerts))})
    out = ops.call("recheck_scanner_findings", {"run_id": run_id})
    assert out["candidates"] == 2 and out["rechecked"] == 2 and out["flagged"] == 1 and out["stopped_reason"] is None
    flagged = next(f for f in out["findings"] if f["likely_false_positive"])
    assert "404" in flagged["likely_false_positive"] and "Privacypolicy" in flagged["url"]
    shown = {f["title"]: f for f in ops.call("list_findings", {"run_id": run_id})["findings"]}
    assert shown["SQL Injection"]["likely_false_positive"] and not shown["XSS"]["likely_false_positive"]
    assert not shown["Missing header"]["likely_false_positive"]               # low severity: not rechecked


class SoftSite(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"real page content" if self.path.startswith("/real") else b"<html>SPA shell</html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_recheck_flags_pages_identical_to_the_not_found_page(workspace, tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), SoftSite)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    site = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        ws = workspace()
        text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
        ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 20}\n", encoding="utf-8")
        run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
        authorize(run_id)
        alerts = [{"pluginid": "1", "alert": "Ghost page", "riskdesc": "High (Low)", "cweid": "1",
                   "instances": [{"uri": site + "/ghost?x=1"}]},
                  {"pluginid": "2", "alert": "Real page", "riskdesc": "Critical (High)", "cweid": "2",
                   "instances": [{"uri": site + "/real?x=1"}]}]
        ops.call("zap_import_report", {"run_id": run_id, "report_path": str(zap_report(tmp_path, site, alerts))})
        out = ops.call("recheck_scanner_findings", {"run_id": run_id})
        by_title = {f["url"]: f for f in out["findings"]}
        assert "byte-identical" in by_title[site + "/ghost?x=1"]["likely_false_positive"]
        assert by_title[site + "/real?x=1"]["likely_false_positive"] is None
    finally:
        srv.shutdown()
        srv.server_close()


def test_recheck_needs_authorization(workspace):
    ws = workspace(build="b1")
    enable(ws)
    run_id = new_run(ws, authorized=False)
    assert code(lambda: ops.call("recheck_scanner_findings", {"run_id": run_id})) == "active_not_authorized"


# ---- annotate_row and export_csv
def test_annotate_row_shows_in_export_and_get_row(demo):
    ws, run_id, ev = demo
    out = ops.call("annotate_row", {"run_id": run_id, "row_id": "R008", "proposed_verdict": "fail",
                                    "evidence_ids": [ev], "note": "first look"})
    assert out["model_proposed"] == "fail" and out["airt_verdict"] == "not_assessed"
    ops.call("annotate_row", {"run_id": run_id, "row_id": "8", "proposed_verdict": "inconclusive", "note": "latest wins"})
    f = propose(run_id, ev, url=ws.target + "/login", row_id="R008")["finding_id"]
    row = ops.call("get_row", {"run_id": run_id, "row": "R008"})
    assert row["verdict"] == "not_assessed" and row["model_proposed"]["proposed_verdict"] == "inconclusive"
    path = ops.call("export_csv", {"run_id": run_id})["path"]
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    r8 = next(r for r in rows if r["AIRT Row ID"] == "R008")
    assert r8["AIRT Model Verdict"] == "inconclusive" and r8["AIRT Model Note"] == "latest wins"
    assert r8["AIRT Findings"] == f and r8["AIRT Verdict"] == "not_assessed"
    r2 = next(r for r in rows if r["AIRT Row ID"] == "R002")
    assert r2["AIRT Model Verdict"] == "" and r2["AIRT Findings"] == ""
    assert code(lambda: ops.call("annotate_row", {"run_id": run_id, "row_id": "R008", "proposed_verdict": "great"})) == "bad_input"
    assert code(lambda: ops.call("annotate_row", {"run_id": run_id, "row_id": "R008", "proposed_verdict": "pass",
                                                  "evidence_ids": ["EV-000000000000"]})) == "evidence_not_found"
    store = Store(ws.data)
    try:
        with pytest.raises(Exception):                                   # annotations are append-only
            store.conn.execute("UPDATE row_annotations SET note='x'")
        with pytest.raises(Exception):
            store.conn.execute("DELETE FROM row_annotations")
    finally:
        store.close()


# ---- build_report
def fixture_alerts(tmp_path, target, monkeypatch):
    d = tmp_path / "fx" / "zap"
    d.mkdir(parents=True)
    (d / "alerts.json").write_text(json.dumps({"alerts": [
        {"pluginId": "10035", "alert": "HSTS Not Set", "riskdesc": "Medium (High)", "cweid": "319",
         "url": f"{target}/"}]}), encoding="utf-8")
    monkeypatch.setenv("AIRT_ADAPTER_FIXTURES", str(tmp_path / "fx"))


def test_build_report_writes_all_formats(demo, tmp_path, monkeypatch):
    ws, run_id, ev = demo
    title = '<script>alert("x")</script> & <img src=x onerror=1>'
    f = propose(run_id, ev, url=ws.target + "/login", title=title, description="<b>bold</b> *md* [x](http://e.x)",
                reproduction="GET /login?q=<svg>", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["finding_id"]
    dup = propose(run_id, ev, url=ws.target + "/login?z=1", title=title)["finding_id"]
    ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev, "expect_status": 200})
    fp = propose(run_id, ev, url=ws.target + "/", title="Rejected thing", cwe="200")["finding_id"]
    ops.call("triage_finding", {"finding_id": fp, "verdict": "false_positive", "note": "benign"})
    ops.call("annotate_row", {"run_id": run_id, "row_id": "R008", "proposed_verdict": "fail", "evidence_ids": [ev]})
    out = ops.call("build_report", {"run_id": run_id, "formats": "md,html,json,sarif"})
    assert set(out["files"]) == {"md", "html", "json", "sarif"} and out["fixture_warning"] is False
    files = {k: open(v, encoding="utf-8").read() for k, v in out["files"].items()}
    assert out["files"]["md"].endswith("report.md") and "exports" in out["files"]["html"]
    # coverage adds up to the checklist total
    cov = out["coverage"]
    parts = sum(v for k, v in cov.items() if k != "total")
    assert parts == cov["total"] == 24 and cov["model_proposed_only"] == 1
    # HTML: self-contained, every target/model string escaped
    page = files["html"]
    assert "<script>" not in page and "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page
    assert "<img" not in page and "<svg" not in page and "<b>bold" not in page and "<link" not in page
    assert "<style>" in page and "<script" not in page
    # Markdown escapes markup, lists the duplicate under its original, rejected in its own section
    md = files["md"]
    assert "<script>" not in md and "\\<script\\>" in md and f"Duplicate: {dup}" in md
    assert "Rejected findings" in md and "Rejected thing" in md and "WARNING" not in md
    assert md.index("### Critical") < md.index("Rejected findings")     # High + CVSS 9.8 is stored as Critical
    assert "status: **validated**" in md and "CVSS" in md and "(9.8)" in md and "R008" in md
    # JSON
    doc = json.loads(files["json"])
    assert doc["schema"] == "airt.findings/1" and doc["schema_doc"] and doc["header"]["run_id"] == run_id
    assert doc["header"]["authorization_ref"] and doc["header"]["origins"] == [ws.target.replace("localhost", "localhost")]
    assert doc["audit"]["verify_log_ok"] is True and len(doc["audit"]["head_hash"]) == 64
    by_id = {x["finding_id"]: x for x in doc["findings"]}
    assert by_id[f]["review_status"] == "validated" and by_id[f]["cvss_score"] == 9.8
    assert by_id[f]["evidence"][0]["id"] == ev and by_id[f]["evidence"][0]["path"].endswith(".json")
    assert len(by_id[f]["validation_evidence"]) == 1 and by_id[dup]["duplicate_of"] == f
    assert doc["autonomous_activity"]["send_request_requests"] >= 2
    # SARIF
    sarif = json.loads(files["sarif"])
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["tool"]["driver"]["name"] == "AIRT"
    res = sarif["runs"][0]["results"]
    assert {r["properties"]["findingId"] for r in res} == {f, fp}                # duplicate not repeated
    top = next(r for r in res if r["properties"]["findingId"] == f)
    assert top["level"] == "error" and top["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("/login")
    assert next(r for r in res if r["properties"]["findingId"] == fp)["suppressions"]
    ids = [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]]
    assert "CWE-79" in ids and len(ids) == len(set(ids))
    # only some formats
    only = ops.call("build_report", {"run_id": run_id, "formats": "json"})
    assert list(only["files"]) == ["json"]
    assert code(lambda: ops.call("build_report", {"run_id": run_id, "formats": "xlsx"})) == "bad_input"
    assert ops.call("verify_log", {})["ok"] is True


def test_build_report_warns_about_fixtures(workspace, tmp_path, monkeypatch):
    ws = workspace(build="b1")
    run_id = new_run(ws, authorized=False)
    clean = ops.call("build_report", {"run_id": run_id, "formats": "md"})
    assert clean["fixture_warning"] is False
    fixture_alerts(tmp_path, ws.target, monkeypatch)
    assert ops.call("zap_passive_read", {"run_id": run_id})["mode"] == "fixture"
    out = ops.call("build_report", {"run_id": run_id, "formats": "md,html,json"})
    assert out["fixture_warning"] is True
    md = open(out["files"]["md"], encoding="utf-8").read()
    assert md.index("WARNING") < md.index("## Engagement")
    assert "sample data" in open(out["files"]["html"], encoding="utf-8").read()
    doc = json.loads(open(out["files"]["json"], encoding="utf-8").read())
    assert doc["fixture_warning"] is True and doc["findings"][0]["live_or_fixture"] == "fixture"
    assert any("sample data" in x for x in doc["limitations"])
    assert doc["scanner_imports"][0]["type"] == "zap.passive_read"


# ---- WSTG black-box checklist
def test_wstg_checklist_imports_and_maps(workspace):
    ws = workspace()
    out = ops.call("start_engagement", dict(start_args(ws, WSTG)))
    rows = out["rows"]
    assert 70 <= rows["total"] <= 95 and rows["executable"] >= 6 and rows["unmapped"] > 60
    store = Store(ws.data)
    try:
        mapped = {r["title"]: r["check_id"] for r in store.list_rows(out["run_id"]) if r["check_id"]}
        assert mapped["Test HTTP Strict Transport Security"] == "hsts"
        assert mapped["Testing for Cookies Attributes: Secure flag"] == "cookie-secure"
        assert mapped["Testing for Cookies Attributes: HttpOnly flag"] == "cookie-httponly"
        assert mapped["Testing for Browser Cache Weaknesses"] == "cache-control"
        assert mapped["Testing Session Timeout"] == "session-timeout" and mapped["Testing for Logout Functionality"] == "logout"
        rows_by_title = {r["title"]: r for r in store.list_rows(out["run_id"])}
        unmapped = rows_by_title["Fingerprint Web Server"]
        assert unmapped["route"] == "unmapped" and unmapped["needs"] == "analyst triage"
        assert unmapped["fields"]["ID"] == "WSTG-INFO-02" and unmapped["taxonomy"]["label"] == "Information Gathering"
        assert rows_by_title["Testing for SQL Injection"]["route"] == "specialist"
    finally:
        store.close()


def test_autonomous_manifest_changes_what_unmapped_rows_need(workspace):
    ws = workspace()
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n", encoding="utf-8")
    out = ops.call("start_engagement", dict(start_args(ws, WSTG)))
    store = Store(ws.data)
    try:
        rows = store.list_rows(out["run_id"])
        role = next(r for r in rows if r["title"] == "Fingerprint Web Server")
        assert role["needs"] == "autonomous model testing: test with send_request/run_shell, then annotate_row"
        assert role["route"] == "unmapped"
        hsts = next(r for r in rows if r["check_id"] == "hsts")
        assert hsts["needs"] is None
    finally:
        store.close()


# ---- Burp scans use the default-port-stripped origin
def test_burp_scan_sends_the_origin_without_a_default_port(workspace, monkeypatch):
    posted = []

    class FakeBurp(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body=b"{}", headers=()):
            self.send_response(code)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/v0.1/scan/"):
                self._send(200, json.dumps({"scan_status": "succeeded", "issue_events": []}).encode())
            else:
                self._send(200)

        def do_POST(self):
            posted.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self._send(201, b"", [("Location", "/v0.1/scan/7")])

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeBurp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ws = workspace()
        ws.manifest.write_text(re.sub(r'origins: \["https://localhost:\d+"\]', 'origins: ["http://demo.test:80"]',
                                      ws.manifest.read_text(encoding="utf-8")), encoding="utf-8")
        monkeypatch.setenv("AIRT_BURP_ADDR", f"http://127.0.0.1:{srv.server_address[1]}")
        monkeypatch.delenv("AIRT_ADAPTER_FIXTURES", raising=False)
        run_id = new_run(ws, target_url="http://demo.test")
        out = ops.call("burp_scan", {"run_id": run_id})
        assert out["mode"] == "live" and posted == [{"urls": ["http://demo.test"]}]
    finally:
        srv.shutdown()
        srv.server_close()


# ---- data model migration
def test_old_findings_table_is_migrated_with_defaults(tmp_path):
    import sqlite3
    old = tmp_path / "old"
    old.mkdir()
    conn = sqlite3.connect(str(old / "airt.db"))
    conn.executescript(
        "CREATE TABLE findings(id TEXT PRIMARY KEY, run_id TEXT, source TEXT, adapter TEXT, live_or_fixture TEXT,"
        " tool_ref TEXT, title TEXT, severity TEXT, cwe TEXT, url TEXT, evidence_id TEXT, row_id TEXT,"
        " confidence TEXT, created_at TEXT);"
        "INSERT INTO findings(id,run_id,title,severity,url) VALUES ('F-old','R1','Old scanner finding','High','http://x/');")
    conn.commit()
    conn.close()
    for _ in range(2):                                                    # idempotent
        store = Store(old)
        try:
            cols = {r[1] for r in store.conn.execute("PRAGMA table_info(findings)")}
            assert {"source_kind", "review_status", "cvss_vector", "owasp", "param", "description", "reproduction",
                    "evidence_ids", "validation_evidence", "duplicate_of", "triage_note", "reviewer", "reviewed_at",
                    "likely_false_positive"} <= cols
            r = store.conn.execute("SELECT source_kind,review_status FROM findings WHERE id='F-old'").fetchone()
            assert (r[0], r[1]) == ("tool", "proposed")
            assert {r[1] for r in store.conn.execute("PRAGMA table_info(row_annotations)")} >= {
                "run_id", "row_id", "proposed_verdict", "evidence_ids", "note", "author", "created_at"}
        finally:
            store.close()
