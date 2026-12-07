"""Recovery after an outage (airt/recovery.py, airt/silence.py, airt/probe.py): once `target_health` sees the target
answer again, a GET that asks no work of the server may go out once more and the cells it blocked re-open;
`target_health` waits out a hold itself; and during a hold it says what the run can do without the target. The rig
and its clock are those of tests/test_outage_containment.py. No application names."""
from datetime import timedelta

import pytest

from airt import coverage, leads, ops, probe, recovery
from airt.common import OpError
from airt.store import Store

from .test_evidence_redaction import call
from .test_outage_containment import Rig

pytestmark = pytest.mark.unit

TEN_MINUTES = probe.TARGET_DOWN_SECONDS
SQLI = [f["id"] for f in coverage.class_families("sqli")]
PLAIN = [f for f in SQLI if "time" not in f]              # families that ask no work of the server


def rec(rig, *cells):
    return ops.call("record_coverage", {"run_id": rig.run_id, "cells": list(cells)})


def cell(rig, sid, cls, param="q"):
    store = Store(rig.ws.data)
    try:
        return store.conn.execute("SELECT status FROM coverage WHERE run_id=? AND surface_id=? AND param=? AND "
                                  "vuln_class=?", (rig.run_id, sid, param, cls)).fetchone()["status"]
    finally:
        store.close()


def outage(rig, first, first_kw, seconds=0):
    """The target stops answering at `first`, stays silent for `seconds`, then answers again."""
    rig.down = True
    rig.stretch(first=first, first_kw=first_kw)
    rig.clock += timedelta(seconds=seconds)
    rig.down = False


def blocked(sid, cls, param="q"):
    return {"surface_id": sid, "param": param, "vuln_class": cls, "status": "blocked",
            "note": "preceded_outage: the request got no answer and the target went silent"}


def test_after_a_ten_minute_outage_the_cells_blocked_by_preceded_outage_close(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    meta = {"test_class": "sqli", "test_param": "q"}
    ok, first = rig.send("/item?q=1", test_family=PLAIN[0], **meta)
    assert ok
    sid = first["coverage"]["surface_id"]
    outage(rig, "/item?q=1%27", {"test_family": PLAIN[1], **meta}, seconds=TEN_MINUTES)
    store = Store(rig.ws.data)
    try:
        assert probe.target_down(store, rig.run_id)        # ten minutes without an answer: the run's hard stop
    finally:
        store.close()
    rec(rig, blocked(sid, "sqli"))
    assert cell(rig, sid, "sqli") == "blocked" and len(rig.suspects()) == 1

    health = call("target_health", run_id=rig.run_id, probe=True)      # the canaries find the target answering
    assert health["state"] == "response_received" and health["reopened_cells"] == 1
    lifted = health["lifted"]
    assert lifted["count"] == 1 and lifted["requests"][0]["url"].endswith("/item") and "once" in lifted["note"]
    assert "suspects" not in health and rig.suspects() == []
    assert cell(rig, sid, "sqli") == "open"

    sent = len(rig.calls)
    ok, again = rig.send("/item?q=1%27", test_family=PLAIN[1], **meta)  # the very request that was refused
    assert ok and len(rig.calls) == sent + 1
    ids = [first["evidence_id"], again["evidence_id"]]
    for family in SQLI:
        if family not in PLAIN[:2]:
            ids.append(rig.send(f"/item?q={family}", test_family=family, **meta)[1]["evidence_id"])
    rec(rig, {"surface_id": sid, "param": "q", "vuln_class": "sqli", "status": "tested_clean", "evidence_ids": ids,
              "note": "no database error and no length difference"})
    assert cell(rig, sid, "sqli") == "tested_clean"                    # the cell closes as tested


def test_a_request_stays_refused_until_target_health_has_seen_the_target_answer(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    outage(rig, "/item?q=1%27", {"test_class": "sqli", "test_param": "q", "test_family": PLAIN[0]})
    assert "lifted" not in call("target_health", run_id=rig.run_id)    # still silent: nothing is lifted
    rig.recover()                                                       # another request was answered ...
    sent = len(rig.calls)
    ok, out = rig.send("/item?q=1%27")
    assert not ok and out["code"] == "preceded_outage" and len(rig.calls) == sent   # ... which lifts nothing by itself
    assert call("target_health", run_id=rig.run_id)["lifted"]["count"] == 1
    assert rig.send("/item?q=1%27")[0]


def test_requests_that_make_the_server_work_and_requests_that_are_no_get_stay_closed(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    fetch = coverage.class_families("ssrf")[0]["id"]
    timing = next(f for f in SQLI if "time" in f)
    kept = [("/fetch?u=1", {"test_class": "ssrf", "test_param": "u", "test_family": fetch}),
            ("/slow?q=1", {"test_class": "sqli", "test_param": "q", "test_family": timing}),
            ("/form?q=1", {"test_class": "sqli", "test_param": "q", "test_family": PLAIN[0], "method": "POST"})]
    sids = []
    for path, kw in kept:
        ok, out = rig.send(path, **kw)
        assert ok, out
        sids.append(out["coverage"]["surface_id"])
        outage(rig, path, kw)
        rig.recover()
        rec(rig, blocked(sids[-1], kw["test_class"], kw["test_param"]))
    health = call("target_health", run_id=rig.run_id)
    assert health["state"] == "response_received"
    assert "lifted" not in health and health["reopened_cells"] == 0 and health["suspects"]["count"] == 3
    sent = len(rig.calls)
    for (path, kw), sid in zip(kept, sids):
        ok, out = rig.send(path, **kw)
        assert not ok and out["code"] == "preceded_outage"
        assert cell(rig, sid, kw["test_class"], kw["test_param"]) == "blocked"
    assert len(rig.calls) == sent                                       # nothing went out


def test_a_request_is_lifted_once_and_a_second_silence_closes_it_for_the_run(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    kw = {"test_class": "sqli", "test_param": "q", "test_family": PLAIN[0]}
    outage(rig, "/item?q=1%27", kw)
    rig.recover()
    assert call("target_health", run_id=rig.run_id)["lifted"]["count"] == 1
    outage(rig, "/item?q=1%27", kw)                                     # sent again, and the target goes silent again
    rig.recover()
    health = call("target_health", run_id=rig.run_id)
    assert "lifted" not in health and health["suspects"]["count"] == 2
    sent = len(rig.calls)
    ok, out = rig.send("/item?q=1%27", **kw)
    assert not ok and out["code"] == "preceded_outage" and len(rig.calls) == sent


def test_a_cell_stays_blocked_while_another_request_of_its_class_on_that_page_is_still_closed(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    timing = next(f for f in SQLI if "time" in f)
    ok, first = rig.send("/item?q=1", test_class="sqli", test_param="q", test_family=PLAIN[0])
    sid = first["coverage"]["surface_id"]
    for family in (PLAIN[1], timing):
        outage(rig, f"/item?q={family}", {"test_class": "sqli", "test_param": "q", "test_family": family})
        rig.recover()
    rec(rig, blocked(sid, "sqli"))
    health = call("target_health", run_id=rig.run_id)
    assert health["lifted"]["count"] == 1 and health["reopened_cells"] == 0
    assert health["suspects"]["count"] == 1 and cell(rig, sid, "sqli") == "blocked"


def test_target_health_waits_out_the_hold_itself_and_then_probes(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        rig.clock += timedelta(seconds=seconds)
    monkeypatch.setattr(recovery, "_sleep", sleep)

    assert call("target_health", run_id=rig.run_id, wait_seconds=30)["waited_seconds"] == 0     # no hold: no wait
    outage(rig, "/page", {})                                            # five unanswered requests: a 30 second hold
    hold = call("target_health", run_id=rig.run_id)["retry_after_seconds"]
    assert 0 < hold <= probe.HEALTH_INITIAL_SECONDS and not slept
    sent = len(rig.calls)
    health = call("target_health", run_id=rig.run_id, wait_seconds=500)
    assert health["waited_seconds"] == hold and slept == [hold]         # no longer than the hold has left
    assert health["state"] == "response_received" and len(rig.calls) == sent + 2       # then the two canaries
    assert all(c.get("status") == 200 for c in health["canary"].values())

    rig.down = True
    rig.stretch(first="/page")
    for seconds in (30, 60):                                            # still silent after each hold: it doubles
        rig.clock += timedelta(seconds=seconds)
        rig.send("/page")
    rig.down = False
    hold = call("target_health", run_id=rig.run_id)["retry_after_seconds"]
    assert hold > recovery.MAX_WAIT_SECONDS
    sent = len(rig.calls)
    health = call("target_health", run_id=rig.run_id, wait_seconds=500)
    assert health["waited_seconds"] == recovery.MAX_WAIT_SECONDS        # one call never waits longer than this
    assert health["retry_after_seconds"] == hold - recovery.MAX_WAIT_SECONDS and len(rig.calls) == sent
    assert all("skipped" in c for c in health["canary"].values())       # the hold still runs: nothing was sent
    for bad in ("soon", -5):
        with pytest.raises(OpError) as err:
            ops.call("target_health", {"run_id": rig.run_id, "wait_seconds": bad})
        assert err.value.code == "bad_input"


def test_a_hold_says_what_the_run_can_do_without_the_target(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    ok, first = rig.send("/page")
    assert "meanwhile" not in call("target_health", run_id=rig.run_id)  # a target that answers: nothing to say
    call("propose_finding", run_id=rig.run_id, title="Observation", severity="low",
         evidence_ids=[first["evidence_id"]], cwe="CWE-200", url=rig.url("/page"))
    call("hypothesis", run_id=rig.run_id, statement="The page lists more than the signed-in user may see",
         disprove_if="The list holds only the records of the user who asked for it")
    outage(rig, "/page", {})
    sent = len(rig.calls)
    health = call("target_health", run_id=rig.run_id)
    assert health["state"] == "target_unavailable" and len(rig.calls) == sent
    todo = health["meanwhile"]
    text = " | ".join(todo["do"])
    assert "report drafting: 1 finding" in text and "update_finding" in text
    assert "passive analysis:" in text and "1 open hypothesis" in text and "get_evidence" in text
    assert "related leads" not in text                                  # the run has none: nothing to suggest
    assert "wait_seconds" in todo["then"] and "run_shell" in todo["then"]
    assert "nothing to the target" in todo["note"]

    monkeypatch.setattr(leads, "related", lambda store, run_id, limit=0, plain=False: {
        "related_leads": [], "related_leads_total": 2})
    text = " | ".join(call("target_health", run_id=rig.run_id)["meanwhile"]["do"])
    assert "related leads: 2 leads" in text and "coverage_status" in text

    with pytest.raises(OpError) as err:                                 # the refusal of a request points there too
        ops.call("send_request", {"run_id": rig.run_id, "method": "GET", "url": rig.url("/page")})
    assert err.value.code == "target_unavailable" and "wait_seconds" in str(err.value)
