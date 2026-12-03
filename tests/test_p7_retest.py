"""P7 (0.9.0): remediation retests with history, the analyst-only decision, retest reports, run comparison."""
import json
import re
import zipfile

import pytest

from airt import bridge, coverage, ops, retest
from airt.common import OpError
from airt.store import Store
from airt.trust.provider import TrustProvider

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.live
VULN = "SQL syntax"


class FakeProvider(TrustProvider):
    """Answers the approval popup with a scripted string: "approved", "declined" or "no_answer"."""
    name = "fake"

    def __init__(self, answer="approved"):
        self.answer = answer
        self.proposals = []

    def available(self):
        return True

    def confirm(self, proposal):
        self.proposals.append(proposal)
        return self.answer


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def enable(ws):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nmodel_requests: {enabled: true, max_requests: 60}\n", encoding="utf-8")


def new_run(ws, scope_id=None, authorized=True):
    args = start_args(ws)
    if scope_id:
        args["scope_id"] = scope_id
    run_id = ops.call("start_engagement", args)["run_id"]
    if authorized:
        authorize(run_id)
    return run_id


def extra_manifest(ws, name, **edits):
    """A second manifest next to the demo one: same origin, changed fields."""
    text = ws.manifest.read_text(encoding="utf-8")
    text = text.replace("engagement_id: demo-local", f"engagement_id: {edits.pop('engagement_id', name)}")
    for old, new in edits.items():
        key = old.replace("__", " ")
        text = re.sub(rf"(?m)^{re.escape(key)}:.*$", f"{key}: {new}", text)
    (ws.manifest.parent / f"{name}.yaml").write_text(text, encoding="utf-8")
    return name


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


def confirmed_finding(ws, run_id, url_path="/search?q=%27", param="q", title="SQL error echoed", confirm=True):
    ev = send(run_id, ws.target + url_path)["evidence_id"]
    f = ops.call("propose_finding", {"run_id": run_id, "title": title, "severity": "high", "evidence_ids": [ev],
                                     "cwe": "CWE-89", "url": ws.target + url_path, "param": param,
                                     "separate": True, "note": "a separate issue"})["finding_id"]
    assert ops.call("validate_finding", {"run_id": run_id, "finding_id": f, "evidence_id": ev,
                                         "expect_regex": VULN})["passed"] is True
    if confirm:
        from airt import review
        assert review.review_finding_with_provider(FakeProvider(), f, "confirmed")["status"] == "recorded"
    return f, ev


def row(ws, sql, *args):
    s = Store(ws.data)
    try:
        return [dict(r) for r in s.conn.execute(sql, args)]
    finally:
        s.close()


@pytest.fixture
def two(workspace):
    """The demo app, a confirmed finding in run 1 and a second, authorized run 2 for the retest."""
    ws = workspace(build="b1", demo_idle=300)
    enable(ws)
    run1 = new_run(ws)
    f, ev = confirmed_finding(ws, run1)
    run2 = new_run(ws)
    return ws, run1, run2, f, ev


# ------------------------------------------------------------------ 1 planning and recording
def test_plan_retest_refuses_out_of_scope_same_run_and_unvalidated(two):
    ws, run1, run2, f, ev = two
    narrow = extra_manifest(ws, "demo-narrow", path_allow='["/only"]', path_deny="[]")
    run3 = new_run(ws, narrow, authorized=False)
    assert code(lambda: ops.call("plan_retest", {"finding_id": f, "retest_run_id": run3})) == "out_of_scope"
    assert code(lambda: ops.call("plan_retest", {"finding_id": f, "retest_run_id": run1})) == "same_run"
    assert code(lambda: ops.call("plan_retest", {"finding_id": f, "retest_run_id": "RUN-nope"})) == "run_not_found"
    lead = ops.call("propose_finding", {"run_id": run1, "title": "A lead", "severity": "low", "evidence_ids": [ev],
                                        "cwe": "CWE-79", "url": ws.target + "/page?content=a", "param": "content"})
    assert code(lambda: ops.call("plan_retest", {"finding_id": lead["finding_id"],
                                                 "retest_run_id": run2})) == "finding_not_retestable"
    planned = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})
    assert planned["status"] == "planned" and planned["outcome"] is None and planned["original_run_id"] == run1
    assert planned["retest_run_id"] == run2 and "own approval" in planned["note"]
    assert code(lambda: ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})) == "retest_exists"
    fresh = new_run(ws, authorized=False)                       # a new run starts with no permissions of its own
    p2 = ops.call("plan_retest", {"finding_id": f, "retest_run_id": fresh})
    assert code(lambda: ops.call("retest_replay", {"run_id": fresh, "retest_id": p2["id"],
                                                   "expect_regex": VULN})) == "active_not_authorized"
    assert ops.call("list_retests", {"finding_id": f})["count"] == 2
    assert ops.call("list_retests", {"run_id": run2})["count"] == 1


def test_record_retest_needs_evidence_from_the_retest_run_and_cannot_set_the_outcome(two):
    ws, run1, run2, f, ev = two
    rt = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})["id"]
    mine = send(run2, ws.target + "/search?q=%27")["evidence_id"]
    assert code(lambda: ops.call("record_retest", {"retest_id": rt, "evidence_ids": [ev],
                                                   "proposed_outcome": "reproduced"})) == "evidence_wrong_run"
    assert code(lambda: ops.call("record_retest", {"retest_id": rt, "evidence_ids": ["EV-000000000000"],
                                                   "proposed_outcome": "reproduced"})) == "evidence_not_found"
    assert code(lambda: ops.call("record_retest", {"retest_id": rt, "evidence_ids": [mine],
                                                   "proposed_outcome": "maybe"})) == "bad_input"
    assert code(lambda: ops.call("record_retest", {"retest_id": rt, "evidence_ids": [mine],
                                                   "proposed_outcome": "fixed", "outcome": "fixed"})) == "bad_input"
    out = ops.call("record_retest", {"retest_id": rt, "evidence_ids": [mine], "proposed_outcome": "reproduced",
                                     "note": "the error is still echoed"})
    assert out["status"] == "observed" and out["proposed_outcome"] == "reproduced" and out["outcome"] is None
    assert out["evidence_ids"] == [mine] and out["decided_by"] is None
    none = ops.call("plan_retest", {"finding_id": f, "retest_run_id": new_run(ws)})["id"]
    out = ops.call("record_retest", {"retest_id": none, "evidence_ids": [], "proposed_outcome": "fixed"})
    assert out["proposed_outcome"] == "inconclusive" and "no retest evidence" in out["reason"]


def test_state_dependent_findings_and_sign_in_pages_are_inconclusive(two):
    ws, run1, run2, f, ev = two
    clean = send(run2, ws.target + "/search?q=hello")["evidence_id"]
    rt = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})["id"]
    ok = ops.call("record_retest", {"retest_id": rt, "evidence_ids": [clean], "proposed_outcome": "fixed"})
    assert ok["proposed_outcome"] == "fixed" and ok["reason"] is None
    # a sign-in redirect or 401/403 instead of the tested page
    blocked = send(run2, ws.target + "/account")
    assert blocked["status"] in (301, 302, 303, 401, 403)
    again = ops.call("record_retest", {"retest_id": rt, "evidence_ids": [blocked["evidence_id"]],
                                       "proposed_outcome": "fixed"})
    assert again["proposed_outcome"] == "inconclusive" and ("sign-in" in again["reason"] or "answered" in again["reason"])
    # the model's retest field
    ops.call("update_finding", {"finding_id": f, "retest": "needs_state", "retest_note": "needs a fresh reset token"})
    state = ops.call("record_retest", {"retest_id": rt, "evidence_ids": [clean], "proposed_outcome": "fixed"})
    assert state["proposed_outcome"] == "inconclusive" and "needs_state" in state["reason"] and "fresh reset" in state["reason"]
    kept = ops.call("record_retest", {"retest_id": rt, "evidence_ids": [clean], "proposed_outcome": "reproduced"})
    assert kept["proposed_outcome"] == "reproduced" and kept["reason"] is None


def test_retest_replay_reuses_the_validation_replay(two):
    ws, run1, run2, f, ev = two
    rt = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})["id"]
    other = ops.call("plan_retest", {"finding_id": f, "retest_run_id": new_run(ws)})["id"]
    assert code(lambda: ops.call("retest_replay", {"run_id": run2, "retest_id": other,
                                                   "expect_regex": VULN})) == "retest_wrong_run"
    hit = ops.call("retest_replay", {"run_id": run2, "retest_id": rt, "expect_regex": VULN})
    assert hit["proposed_outcome"] == "reproduced" and hit["status"] == "observed" and hit["outcome"] is None
    assert hit["replay_evidence_id"] in hit["evidence_ids"]
    miss = ops.call("retest_replay", {"run_id": run2, "retest_id": rt, "expect_regex": "no such text anywhere"})
    assert miss["proposed_outcome"] == "fixed"
    none = ops.call("retest_replay", {"run_id": run2, "retest_id": rt})
    assert none["proposed_outcome"] == "inconclusive"
    assert row(ws, "SELECT run_id FROM evidence WHERE id=?", hit["replay_evidence_id"])[0]["run_id"] == run2


# ------------------------------------------------------------------ 2 the analyst decides
def test_decide_retest_is_human_only_and_hidden_from_the_model():
    assert ops.OPS["decide_retest"].human_only is True
    assert "decide_retest" not in ops.model_callable_ops()
    assert "decide_retest" not in {s["name"] for s in bridge.tool_specs()}
    ok, out = bridge.invoke("decide_retest", {"retest_id": "RT-x", "outcome": "fixed"})
    assert ok is False and out["code"] == "not_model_callable"
    names = {s["name"] for s in bridge.tool_specs()}
    assert {"plan_retest", "record_retest", "retest_replay", "list_retests", "compare_runs"} <= names
    spec = next(s for s in bridge.tool_specs() if s["name"] == "record_retest")
    assert "outcome" not in spec["input_schema"]["properties"] and "proposed_outcome" in spec["input_schema"]["properties"]


def test_decide_retest_uses_the_popup_and_leaves_the_finding_alone(two):
    ws, run1, run2, f, ev = two
    rt = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})["id"]
    assert code(lambda: retest.decide_retest_with_provider(FakeProvider(), rt, "fixed")) == "retest_not_observed"
    clean = send(run2, ws.target + "/search?q=hello")["evidence_id"]
    ops.call("record_retest", {"retest_id": rt, "evidence_ids": [clean], "proposed_outcome": "fixed",
                               "note": "no error any more"})
    before = (row(ws, "SELECT * FROM findings WHERE id=?", f), row(ws, "SELECT * FROM finding_instances WHERE finding_id=?", f),
              row(ws, "SELECT * FROM evidence WHERE run_id=?", run1))
    assert code(lambda: retest.decide_retest_with_provider(FakeProvider(), rt, "closed")) == "bad_input"
    declined = retest.decide_retest_with_provider(FakeProvider("declined"), rt, "fixed")
    assert declined["status"] == "declined"
    assert retest.decide_retest_with_provider(FakeProvider("no_answer"), rt, "fixed")["status"] == "pending"
    st = ops.call("list_retests", {"finding_id": f})["retests"][0]
    assert st["status"] == "observed" and st["outcome"] is None and st["proposed_outcome"] == "fixed"
    popup = FakeProvider("approved")
    done = retest.decide_retest_with_provider(popup, rt, "fixed", "verified on screen")
    assert done["status"] == "recorded" and done["outcome"] == "fixed" and done["decided_by"]
    assert len(popup.proposals) == 1 and rt in popup.proposals[0]["action"] and "fixed" in popup.proposals[0]["action"]
    st = ops.call("list_retests", {"finding_id": f})["retests"][0]
    assert st["status"] == "decided" and st["outcome"] == "fixed" and st["decided_by"] and st["decided"]
    assert code(lambda: retest.decide_retest_with_provider(FakeProvider(), rt, "reproduced")) == "retest_decided"
    after = (row(ws, "SELECT * FROM findings WHERE id=?", f), row(ws, "SELECT * FROM finding_instances WHERE finding_id=?", f),
             row(ws, "SELECT * FROM evidence WHERE run_id=?", run1))
    assert after == before                                          # the original finding and its proof did not change
    got = ops.call("list_findings", {"run_id": run1})["findings"][0]
    assert got["review_status"] == "confirmed" and got["remediation_status"]["status"] == "fixed"
    assert got["remediation_status"]["retest_id"] == rt and got["remediation_status"]["date"]
    assert ops.call("verify_log", {})["ok"] is True
    # a new decision is possible only through a new retest; "reproduced" maps to an open remediation
    run3 = new_run(ws)
    rt2 = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run3})["id"]
    ev3 = send(run3, ws.target + "/search?q=%27")["evidence_id"]
    ops.call("record_retest", {"retest_id": rt2, "evidence_ids": [ev3], "proposed_outcome": "reproduced"})
    retest.decide_retest_with_provider(FakeProvider(), rt2, "reproduced")
    assert ops.call("list_findings", {"run_id": run1})["findings"][0]["remediation_status"]["status"] == "open"


# ------------------------------------------------------------------ 3 reports
def docx_text(path) -> str:
    with zipfile.ZipFile(path) as z:
        return re.sub(r"<[^>]+>", "", z.read("word/document.xml").decode("utf-8"))


def test_reports_show_retest_history_and_the_retest_report(two):
    ws, run1, run2, f, ev = two
    g, _ = confirmed_finding(ws, run1, "/item?id=%27", "id", "SQL error echoed from item")
    clean = send(run2, ws.target + "/search?q=hello")["evidence_id"]
    rt = ops.call("plan_retest", {"finding_id": f, "retest_run_id": run2})["id"]
    plain = ops.call("build_report", {"run_id": run1, "formats": "md,html,json"})
    assert "Retest results" in open(plain["files"]["md"], encoding="utf-8").read()
    ops.call("record_retest", {"retest_id": rt, "evidence_ids": [clean], "proposed_outcome": "fixed", "note": "clean now"})
    res = ops.call("build_report", {"run_id": run1, "formats": "md,html,json,docx"})
    md = open(res["files"]["md"], encoding="utf-8").read()
    html = open(res["files"]["html"], encoding="utf-8").read()
    doc = json.loads(open(res["files"]["json"], encoding="utf-8").read())
    for text in (md, html, docx_text(res["files"]["docx"])):
        assert "Retest results" in text and "awaiting analyst decision" in text and run2 in text
        assert ev in text
    assert "Proposed outcome (model, not decided): fixed" in md and "clean now" in md
    assert doc["retests"]["mode"] == "original" and len(doc["retests"]["rows"]) == 1
    r = doc["retests"]["rows"][0]
    assert r["state"] == "observed" and r["proposed_outcome"] == "fixed" and r["outcome"] is None
    assert r["original_evidence"] and r["retest_evidence"] == [clean]
    # final: only analyst-decided outcomes
    final = ops.call("build_report", {"run_id": run1, "formats": "md,json", "final": True})
    fmd = open(final["files"]["md"], encoding="utf-8").read()
    assert "Proposed outcome" not in fmd and "awaiting analyst decision" in fmd
    retest.decide_retest_with_provider(FakeProvider(), rt, "fixed", "checked by hand")
    final = ops.call("build_report", {"run_id": run1, "formats": "md,json", "final": True})
    fmd = open(final["files"]["md"], encoding="utf-8").read()
    assert "analyst outcome: **fixed**" in fmd and "checked by hand" in fmd
    # the original report is still the original: findings are unchanged and still confirmed
    assert json.loads(open(final["files"]["json"], encoding="utf-8").read())["findings"][0]["review_status"] == "confirmed"
    # the retest report: every confirmed finding of run 1 with its state in run 2
    rep = ops.call("build_report", {"run_id": run2, "retest_of": run1, "formats": "md,html,json,docx"})
    rmd = open(rep["files"]["md"], encoding="utf-8").read()
    rdoc = json.loads(open(rep["files"]["json"], encoding="utf-8").read())
    states = {x["finding_id"]: x["state"] for x in rdoc["retests"]["rows"]}
    assert rdoc["retests"]["mode"] == "retest" and states == {f: "decided", g: "not retested"}
    assert "Retest of run " + run1 in rmd and "not retested" in rmd and "analyst outcome: **fixed**" in rmd
    assert "not retested" in open(rep["files"]["html"], encoding="utf-8").read()
    assert "not retested" in docx_text(rep["files"]["docx"])
    rt3 = ops.call("plan_retest", {"finding_id": g, "retest_run_id": run2})["id"]
    rdoc = json.loads(open(ops.call("build_report", {"run_id": run2, "retest_of": run1, "formats": "json"})["files"]["json"],
                           encoding="utf-8").read())
    assert {x["finding_id"]: x["state"] for x in rdoc["retests"]["rows"]} == {f: "decided", g: "planned"}
    assert rt3
    assert code(lambda: ops.call("build_report", {"run_id": run2, "retest_of": run2})) == "bad_input"
    assert code(lambda: ops.call("build_report", {"run_id": run2, "retest_of": "RUN-nope"})) == "run_not_found"


# ------------------------------------------------------------------ 4 comparing runs
def test_compare_runs_matches_templated_paths_and_refuses_other_clients(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws)
    run_a = new_run(ws)
    for method, path in (("GET", "/profile/12"), ("GET", "/gone"), ("GET", "/both"),
                         ("GET", "/user/3f2b8c1e-1111-4222-8333-444455556666")):
        ops.call("add_surface", {"run_id": run_a, "method": method, "path": path})
    for fam in [f["id"] for f in coverage.class_families("sqli")][:coverage.min_families("sqli")]:     # depth floor
        tested = send(run_a, ws.target + "/search?q=hello", test_class="sqli", test_param="q", test_family=fam)
    sid = row(ws, "SELECT id FROM surface WHERE run_id=? AND path_template='/search'", run_a)[0]["id"]
    ops.call("record_coverage", {"run_id": run_a, "cells": [
        {"surface_id": sid, "param": "q", "vuln_class": "sqli", "status": "tested_clean",
         "evidence_ids": [tested["evidence_id"]]}]})
    f, _ = confirmed_finding(ws, run_a)
    run_b = new_run(ws)
    for method, path in (("GET", "/profile/9876"), ("GET", "/both"), ("GET", "/brand-new"),
                         ("GET", "/user/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")):
        ops.call("add_surface", {"run_id": run_b, "method": method, "path": path})
    send(run_b, ws.target + "/search?q=other")                              # the surface exists, the class was not tested
    before = row(ws, "SELECT run_id,surface_id,param,vuln_class,status FROM coverage WHERE run_id=? ORDER BY 1,2,3,4", run_b)
    auth_before = row(ws, "SELECT COUNT(*) AS n FROM authorizations WHERE run_id=?", run_b)
    res = ops.call("compare_runs", {"run_a": run_a, "run_b": run_b, "write_markdown": True})
    s = res["surfaces"]
    assert "GET /profile/{id}" in s["in_both"] and "GET /user/{id}" in s["in_both"] and "GET /both" in s["in_both"]
    assert s["new_in_b"] == ["GET /brand-new"] and s["gone_in_b"] == ["GET /gone"]
    assert "GET /search" in s["in_both"]
    assert {"surface": "GET /search", "vuln_class": "sqli", "in_b": "not tested"} in res["coverage_differences"]
    assert [x["finding_id"] for x in res["findings_without_retest"]] == [f]
    md = open(res["markdown"], encoding="utf-8").read()
    assert "GET /brand-new" in md and "GET /gone" in md and res["markdown"].startswith(str(ws.data / "exports" / run_b))
    # read-only: nothing was copied into run B
    assert row(ws, "SELECT run_id,surface_id,param,vuln_class,status FROM coverage WHERE run_id=? ORDER BY 1,2,3,4", run_b) == before
    assert row(ws, "SELECT COUNT(*) AS n FROM authorizations WHERE run_id=?", run_b) == auth_before
    # once the finding is planned for retest in run B it is no longer listed
    ops.call("plan_retest", {"finding_id": f, "retest_run_id": run_b})
    assert ops.call("compare_runs", {"run_a": run_a, "run_b": run_b})["findings_without_retest"] == []
    assert code(lambda: ops.call("compare_runs", {"run_a": run_a, "run_b": run_a})) == "bad_input"
    # other clients and unknown clients are refused
    extra_manifest(ws, "other-corp-web")
    other = new_run(ws, "other-corp-web", authorized=False)
    assert code(lambda: ops.call("compare_runs", {"run_a": run_a, "run_b": other})) == "different_client"
    extra_manifest(ws, "solo")
    solo = new_run(ws, "solo", authorized=False)
    assert code(lambda: ops.call("compare_runs", {"run_a": run_a, "run_b": solo})) == "client_unknown"
    # an explicit manifest client wins over the name prefix
    ws.manifest.parent.joinpath("other-corp-web.yaml").write_text(
        ws.manifest.parent.joinpath("other-corp-web.yaml").read_text(encoding="utf-8") + "\nclient: demo\n", encoding="utf-8")
    again = new_run(ws, "other-corp-web", authorized=False)
    assert ops.call("compare_runs", {"run_a": run_a, "run_b": again})["client"] == "demo"


def test_retests_table_is_created_on_an_old_database(tmp_path):
    s = Store(tmp_path)
    try:
        s.conn.execute("DROP TABLE retests")
        s.conn.commit()
    finally:
        s.close()
    s = Store(tmp_path)
    try:
        assert {r[1] for r in s.conn.execute("PRAGMA table_info(retests)")} >= {
            "id", "finding_id", "instance_id", "original_run_id", "retest_run_id", "build", "status", "outcome",
            "evidence_ids", "note", "proposed_by", "decided_by", "created", "decided"}
    finally:
        s.close()
