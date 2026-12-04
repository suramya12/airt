from types import SimpleNamespace

import pytest

from airt import evidence, ops, retest
from airt.store import Store

from .netlab import events
from .test_retest import FakeProvider, code, extra_manifest, new_run, row


def stored_finding(store, run_id, url, *, finding_id="F-policy", status="confirmed"):
    store.insert("findings", {"id": finding_id, "run_id": run_id, "title": "Header | policy", "severity": "low",
                              "url": url, "review_status": status, "retest": "repeatable"})
    store.insert("finding_instances", {"id": "I-" + finding_id, "finding_id": finding_id, "method": "GET", "url": url,
                                       "status": "validated" if status == "confirmed" else status})
    return finding_id


@pytest.fixture
def runs(workspace):
    ws = workspace()
    original = new_run(ws, authorized=False)
    rerun = new_run(ws, authorized=False)
    store = Store(ws.data)
    try:
        yield SimpleNamespace(ws=ws, original=original, rerun=rerun, store=store)
    finally:
        store.close()


@pytest.fixture
def finding(runs):
    return stored_finding(runs.store, runs.original, runs.ws.target + "/account")


def response_evidence(runs, response, *, run_id=None):
    record = evidence.store_json(runs.ws.data, {"response": response}, adapter="send_request",
                                 run_id=run_id or runs.rerun, row_id="", environment="local-demo",
                                 build="fixed-build", account_alias="user-a")
    runs.store.insert("evidence", record)
    return record


def test_retest_plans_one_entry_per_instance_and_run(runs, finding):
    planned = retest.plan_retest(finding, runs.rerun)
    focused = retest.plan_retest(finding, runs.rerun, "I-" + finding)

    assert planned["status"] == focused["status"] == "planned"
    assert (planned["original_run_id"], planned["retest_run_id"]) == (runs.original, runs.rerun)
    assert planned["instance_id"] is None and focused["instance_id"] == "I-" + finding
    assert code(lambda: retest.plan_retest(finding, runs.rerun)) == "retest_exists"
    assert [e["retest_id"] for e in events(runs.rerun, "retest.planned")] == [planned["id"], focused["id"]]
    assert retest.list_retests(run_id=runs.original, finding_id=finding)["count"] == 2
    assert row(runs.ws, "SELECT id FROM authorizations WHERE run_id=?", runs.rerun) == []


@pytest.mark.parametrize(("case", "expected"), [
    ("same", "same_run"), ("proposed", "finding_not_retestable"), ("missing_instance", "instance_not_found"),
    ("no_url", "bad_input"), ("outside", "out_of_scope"),
])
def test_retest_refuses_invalid_plans(runs, finding, case, expected):
    target, instance = runs.rerun, None
    if case == "same":
        target = runs.original
    elif case == "proposed":
        finding = stored_finding(runs.store, runs.original, runs.ws.target + "/", finding_id="F-proposed", status="proposed")
    elif case == "missing_instance":
        instance = "I-missing"
    elif case == "no_url":
        finding = stored_finding(runs.store, runs.original, "", finding_id="F-empty")
    else:
        extra_manifest(runs.ws, "demo-narrow", path_allow='["/login"]')
        target = new_run(runs.ws, "demo-narrow", authorized=False)

    assert code(lambda: retest.plan_retest(finding, target, instance)) == expected
    assert retest.list_retests(finding_id=finding)["count"] == 0


@pytest.mark.parametrize(("response", "reason"), [
    ({"status": 401}, "answered 401"),
    ({"status": 302, "redirect": {"location": "/auth?reason=expired"}}, "sign-in page"),
    ({"status": 200, "final_url": "https://app.example.test/sign-in"}, "sign-in page"),
])
def test_retest_cannot_infer_a_fix_when_evidence_shows_no_access(runs, finding, response, reason):
    planned = retest.plan_retest(finding, runs.rerun)
    ev = response_evidence(runs, response)

    out = retest.record_retest(planned["id"], [ev["id"]], " FIXED ", "Review the response")

    assert (out["status"], out["proposed_outcome"], out["outcome"]) == ("observed", "inconclusive", None)
    assert reason in out["reason"]
    assert events(runs.rerun, "retest.observed")[-1]["evidence"] == [ev["id"]]


def test_retest_cannot_infer_a_fix_without_evidence_or_required_state(runs, finding):
    planned = retest.plan_retest(finding, runs.rerun)
    no_evidence = retest.record_retest(planned["id"], [], "fixed")
    assert no_evidence["proposed_outcome"] == "inconclusive"
    assert "no retest evidence" in no_evidence["reason"]

    runs.store.conn.execute("UPDATE findings SET retest='needs_state', retest_note='fresh account' WHERE id=?", (finding,))
    ev = response_evidence(runs, {"status": 200})
    out = retest.record_retest(planned["id"], [ev["id"]], "fixed")

    assert out["proposed_outcome"] == "inconclusive"
    assert "fresh account" in out["reason"]


def test_retest_refuses_foreign_and_modified_evidence(runs, finding):
    planned = retest.plan_retest(finding, runs.rerun)
    foreign = response_evidence(runs, {"status": 200}, run_id=runs.original)
    edited = response_evidence(runs, {"status": 200})
    (runs.ws.data / edited["path"]).write_text("{}", encoding="utf-8")

    assert code(lambda: retest.record_retest(planned["id"], [foreign["id"]], "fixed")) == "evidence_wrong_run"
    assert code(lambda: retest.record_retest(planned["id"], [edited["id"]], "fixed")) == "evidence_tampered"
    assert retest.list_retests(finding_id=finding)["retests"][0]["status"] == "planned"


def test_retest_refuses_replay_when_run_or_source_is_missing(runs, finding):
    retest_id = retest.plan_retest(finding, runs.rerun)["id"]

    assert code(lambda: retest.retest_replay(runs.original, retest_id)) == "retest_wrong_run"
    assert code(lambda: retest.retest_replay(runs.rerun, retest_id, expect_status=200)) == "bad_input"
    assert retest.list_retests(finding_id=finding)["retests"][0]["status"] == "planned"


@pytest.mark.parametrize(("answer", "status"), [("declined", "declined"), ("no_answer", "pending")])
def test_retest_popup_without_approval_leaves_the_observation_undecided(runs, finding, answer, status):
    retest_id = retest.plan_retest(finding, runs.rerun)["id"]
    popup = FakeProvider(answer)
    assert code(lambda: retest.decide_retest_with_provider(popup, retest_id, "fixed")) == "retest_not_observed"
    assert popup.proposals == []
    retest.record_retest(retest_id, [], "inconclusive")

    out = retest.decide_retest_with_provider(popup, retest_id, "fixed")

    assert out["status"] == status
    assert popup.proposals[0]["id"] == retest_id
    assert retest.remediation_status(runs.store, finding) is None
    assert events(runs.rerun, "retest.decided") == []


def test_retest_decision_keeps_the_original_finding_and_rejects_edits(runs, finding):
    retest_id = retest.plan_retest(finding, runs.rerun)["id"]
    ev = response_evidence(runs, {"status": 200})
    retest.record_retest(retest_id, [ev["id"]], "fixed", note="header now present")
    retest.record_retest(retest_id, [ev["id"]], "fixed")

    out = retest.decide_retest_with_provider(FakeProvider(), retest_id, "fixed", "Reviewed offline evidence")

    assert out["remediation_status"]["status"] == "fixed"
    assert out["finding_review_status"] == "confirmed"
    saved = retest.list_retests(finding_id=finding)["retests"][0]
    assert saved["evidence_ids"] == [ev["id"]] and saved["note"] == "header now present"
    assert code(lambda: retest.record_retest(retest_id, [], "inconclusive")) == "retest_decided"
    assert code(lambda: retest.decide_retest_with_provider(FakeProvider(), retest_id, "fixed")) == "retest_decided"


def test_retest_report_excludes_undecided_evidence_from_final_report(runs, finding):
    planned = retest.plan_retest(finding, runs.rerun, "I-" + finding)
    png = evidence.store_png(runs.ws.data, b"fixture png", adapter="browser", run_id=runs.rerun, row_id="")
    runs.store.insert("evidence", png)
    retest.record_retest(planned["id"], [png["id"]], "fixed", "draft observation")
    report = {"header": {"run_id": runs.rerun}, "integrity_warnings": []}
    pngs = {}

    draft = retest.report_section(runs.store, report, False, pngs, retest_of=runs.original)["rows"][0]
    final = retest.report_section(runs.store, report, True, {}, retest_of=runs.original)["rows"][0]

    assert draft["figures"] == [{"evidence_id": png["id"]}]
    assert pngs == {png["id"]: b"fixture png"}
    assert final["retest_evidence"] == [] and final["note"] is None
    assert final["outcome_text"] == "awaiting analyst decision"
    (runs.ws.data / png["path"]).write_bytes(b"changed bytes")
    assert retest.report_section(runs.store, report, False, {}, retest_of=runs.original)["rows"][0]["figures"] == []
    assert report["integrity_warnings"] == [png["id"]]


def test_retest_list_requires_a_known_finding_and_run(runs):
    assert retest.list_retests(run_id=runs.original) == {"count": 0, "retests": []}
    assert code(lambda: ops.call("list_retests", {"finding_id": "F-missing"})) == "finding_not_found"
    assert code(lambda: retest.list_retests(run_id="RUN-missing")) == "run_not_found"
