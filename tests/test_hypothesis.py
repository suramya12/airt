"""Hypothesis ledger (airt/hypothesis.py): the model writes down an idea and what would disprove it before testing,
then closes it with evidence. Offline: nothing here sends traffic."""
import json

import pytest

from airt import ops, progress
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_finding_grouping import saved_observation

pytestmark = pytest.mark.unit

IDEA = "the order page shows another account's order when the number changes"
ORACLE = "the page answers 403 or an empty order for a number that is not ours"
NOTE = "the other number answered 403 and no order data came back"
LATER = "a second account exists so the order can be read as someone else"


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def make(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    return ws, run_id


def record(run_id, **kw):
    args = {"run_id": run_id, "statement": IDEA, "disprove_if": ORACLE, **kw}
    return ops.call("hypothesis", args)


def verdict(run_id, hid, status, **kw):
    return ops.call("hypothesis_verdict", {"run_id": run_id, "hypothesis_id": hid, "status": status, **kw})


def test_record_needs_an_oracle_and_known_references(workspace):
    ws, run_id = make(workspace)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/orders/view", "params": "n"})
    sid = Store(ws.data).conn.execute("SELECT id FROM surface WHERE run_id=?", (run_id,)).fetchone()["id"]
    assert code(lambda: ops.call("hypothesis", {"run_id": run_id, "statement": IDEA, "disprove_if": ""})) == "bad_input"
    assert code(lambda: record(run_id, disprove_if="too short")) == "bad_input"
    assert code(lambda: record(run_id, statement="x" * 301)) == "bad_input"
    assert code(lambda: record(run_id, origin="dream")) == "bad_input"
    assert code(lambda: record(run_id, vuln_class="no_such_class")) == "bad_input"
    assert code(lambda: record(run_id, surface_id="S-nowhere")) == "bad_input"
    assert code(lambda: record(run_id, evidence_ids=["EV-000000000000"])) == "bad_input"
    out = record(run_id, vuln_class="idor", surface_id=sid, signal="the length changed with the number")
    assert out["hypothesis_id"].startswith("HY-") and len(out["hypothesis_id"]) == 11
    assert out["status"] == "active" and out["counts"] == {"active": 1, "confirmed": 0, "killed": 0, "deferred": 0}
    store = Store(ws.data)
    try:
        assert [p["hypothesis_id"] for _, p in store.events(run_id, "hypothesis.recorded")] == [out["hypothesis_id"]]
    finally:
        store.close()


def test_each_verdict_enforces_its_requirement(workspace):
    ws, run_id = make(workspace)
    ev = saved_observation(ws, run_id, "/x")
    hid = record(run_id)["hypothesis_id"]
    assert code(lambda: verdict(run_id, hid, "confirmed")) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "killed", note=NOTE)) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "killed", evidence_ids=[ev], note="too short")) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "deferred")) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "deferred", revisit_when="later")) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "deferred", revisit_when=LATER, evidence_ids=[ev])) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "maybe")) == "bad_input"
    assert code(lambda: verdict(run_id, "HY-00000000", "active")) == "not_found"
    assert ops.call("list_hypotheses", {"run_id": run_id})["counts"]["active"] == 1      # nothing changed
    done = verdict(run_id, hid, "confirmed", evidence_ids=[ev])
    assert done["status"] == "confirmed" and "propose_finding" in done["next"] and done["counts"]["confirmed"] == 1
    assert verdict(run_id, hid, "killed", evidence_ids=[ev], note=NOTE)["counts"]["killed"] == 1
    assert verdict(run_id, hid, "deferred", revisit_when=LATER)["counts"]["deferred"] == 1
    assert verdict(run_id, hid, "active")["counts"]["active"] == 1


def test_evidence_of_another_run_is_refused(workspace):
    ws, run_id = make(workspace)
    other = ops.call("start_engagement", start_args(ws))["run_id"]
    foreign = saved_observation(ws, other, "/y")
    hid = record(run_id)["hypothesis_id"]
    assert code(lambda: verdict(run_id, hid, "confirmed", evidence_ids=[foreign])) == "bad_input"
    assert code(lambda: verdict(run_id, hid, "killed", evidence_ids=[foreign], note=NOTE)) == "bad_input"
    assert code(lambda: record(run_id, evidence_ids=[foreign])) == "bad_input"


def test_list_filters_by_status_newest_first(workspace):
    ws, run_id = make(workspace)
    ev = saved_observation(ws, run_id, "/x")
    first = record(run_id)["hypothesis_id"]
    second = record(run_id, statement="the export link works without a session cookie")["hypothesis_id"]
    verdict(run_id, first, "killed", evidence_ids=[ev], note=NOTE)
    every = ops.call("list_hypotheses", {"run_id": run_id})
    assert [h["id"] for h in every["hypotheses"]] == [second, first]
    assert [h["id"] for h in ops.call("list_hypotheses", {"run_id": run_id, "status": "killed"})["hypotheses"]] == [first]
    assert [h["id"] for h in ops.call("list_hypotheses", {"run_id": run_id, "status": "active"})["hypotheses"]] == [second]
    assert ops.call("list_hypotheses", {"run_id": run_id, "status": "confirmed"})["hypotheses"] == []
    assert code(lambda: ops.call("list_hypotheses", {"run_id": run_id, "status": "nope"})) == "bad_input"


def test_progress_line_shows_the_open_count(workspace):
    ws, run_id = make(workspace)
    assert "ideas open" not in ops.call("progress", {"run_id": run_id})["say"][1]
    ev = saved_observation(ws, run_id, "/x")
    a = record(run_id)["hypothesis_id"]
    record(run_id, statement="the export link works without a session cookie")
    done = ops.call("progress", {"run_id": run_id})["say"][1]
    assert "; 2 ideas open" in done and len(done) <= progress.LINE_MAX
    verdict(run_id, a, "killed", evidence_ids=[ev], note=NOTE)
    assert "; 1 ideas open" in ops.call("progress", {"run_id": run_id})["say"][1]


def test_report_section_appears_with_a_killed_idea_and_is_absent_without(workspace):
    ws, run_id = make(workspace)
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,html,json"})
    assert "Considered and ruled out" not in open(res["files"]["md"], encoding="utf-8").read()
    ev = saved_observation(ws, run_id, "/x")
    killed = record(run_id)["hypothesis_id"]
    verdict(run_id, killed, "killed", evidence_ids=[ev], note=NOTE)
    later = record(run_id, statement="the export link works without a session cookie")["hypothesis_id"]
    verdict(run_id, later, "deferred", revisit_when=LATER)
    won = record(run_id, statement="the search box reflects the term inside a script block")["hypothesis_id"]
    verdict(run_id, won, "confirmed", evidence_ids=[ev])
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,html,json"})
    md = open(res["files"]["md"], encoding="utf-8").read()
    html = open(res["files"]["html"], encoding="utf-8").read()
    for text in (md, html):
        assert "Considered and ruled out" in text and ORACLE in text and NOTE in text and LATER in text and ev in text
        assert "1 confirmed" in text
    data = json.loads(open(res["files"]["json"], encoding="utf-8").read())
    assert data["hypotheses"]["counts"]["killed"] == 1 and len(data["hypotheses"]["ruled_out"]) == 2
