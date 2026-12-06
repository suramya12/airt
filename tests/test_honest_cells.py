"""2.6.4: a cell nobody tested is never counted as tested or as done. The matrix is reported in four states (tested,
not applicable, not tested with the reason, open), `needs_session` is refused once the run has ever had a session,
the report of one run names the other runs on the same target, and no report file in the folder is left older than
the others. Demo app via workspace(build="b1")."""
import json

import pytest

from airt import ops
from airt.store import Store

from .test_coverage_report import cov, surface_id
from .test_gained_session import FULL, sign_in_body
from .test_sessions_burp_handoff import FORM, enable, new_run, send

pytestmark = pytest.mark.unit
NOTE = "needs_session: the page only answers a signed-in user"


def search_cell(ws, run_id, **kw):
    page = send(run_id, ws.target + "/search?q=1", test_class="sqli", test_param="q")
    return {"surface_id": surface_id(ws, run_id, "/search"), "param": "q", "vuln_class": "sqli",
            "evidence_ids": [page["evidence_id"]], **kw}


def record(run_id, *cells):
    return ops.call("record_coverage", {"run_id": run_id, "cells": list(cells)})


def report(run_id, formats="md,json,html"):
    res = ops.call("build_report", {"run_id": run_id, "formats": formats})
    return res, {f: open(p, encoding="utf-8").read() for f, p in res["files"].items() if f in ("md", "json", "html")}


def test_a_cell_nobody_tested_is_counted_as_not_tested_with_its_reason(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    assert record(run_id, search_cell(ws, run_id, status="blocked", note=NOTE))["recorded"] == 1
    cells = cov(run_id)["cells"]
    s = cells["summary"]
    assert s["not_tested"] == 1 and cells["not_tested_by_reason"] == {"needs_session": 1}
    assert s["tested"] == cells["by_status"]["tested_clean"] + cells["by_status"]["vulnerable"]
    assert s["applies"] == cells["total"] - s["not_applicable"]
    assert s["tested"] + s["not_applicable"] + s["not_tested"] + s["open"] == cells["total"]

    res, text = report(run_id)
    d = json.loads(text["json"])
    (group,) = d["not_tested"]
    assert group["reason"] == "needs_session" and group["path_template"] == "/search" and group["cells"] == 1
    assert group["classes"] == ["sqli"]
    for body in (text["md"], text["html"]):
        assert "Cells that were not tested" in body
        assert "needs a signed-in session the run did not have (needs_session)" in body
        assert "Not tested: 1 (needs_session 1)" in body
        assert "It says nothing about whether the weakness is there." in body
        assert "closed" not in body.lower().replace("disclosed", "")


def test_needs_session_is_refused_after_the_run_lost_the_session_it_had(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    cell = search_cell(ws, run_id, status="blocked", note=NOTE)
    send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    ops.call("session_clear", {"run_id": run_id})
    assert ops.call("session_list", {"run_id": run_id})["sessions"] == []
    with pytest.raises(Exception) as refused:
        record(run_id, cell)
    said = str(refused.value)
    assert "this run has had gained:first" in said and "open it again first" in said
    assert "target_unavailable" in said


def test_cells_recorded_before_the_sign_in_keep_the_run_open_once_it_has_a_session(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    record(run_id, search_cell(ws, run_id, status="blocked", note=NOTE))
    assert not any("needs_session" in r for r in cov(run_id)["incomplete_because"])
    send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    (why,) = [r for r in cov(run_id)["incomplete_because"] if "needs_session" in r]
    assert why.startswith("1 cells are recorded needs_session") and "gained:first" in why


def test_a_report_built_earlier_is_written_again_with_the_new_one(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    first, text = report(run_id, "md")
    assert first["refreshed"] == [] and "Cells that were not tested" not in text["md"]
    record(run_id, search_cell(ws, run_id, status="blocked", note=NOTE))
    second = ops.call("build_report", {"run_id": run_id, "formats": "html"})
    assert second["refreshed"] == ["md"] and set(second["files"]) == {"html"}
    assert "Cells that were not tested" in open(first["files"]["md"], encoding="utf-8").read()


def test_the_report_of_one_run_names_the_other_runs_on_the_target(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    first = new_run(ws)
    alone, text = report(first)
    assert "other_runs" not in alone and "Engagement summary" not in text["html"]
    assert "other_runs" not in ops.call("status", {"run_id": first})

    second = new_run(ws)
    ev = send(second, ws.target + "/search?q=%27", test_class="sqli", test_param="q")["evidence_id"]
    f = ops.call("propose_finding", {"run_id": second, "title": "SQL error echoed from search", "severity": "high",
                                     "evidence_ids": [ev], "cwe": "CWE-89", "url": ws.target + "/search?q=%27",
                                     "param": "q"})
    store = Store(ws.data)
    try:                                         # stands in for validate_finding: the summary reads the stored state
        with store.tx():
            store.conn.execute("UPDATE findings SET review_status='validated' WHERE id=?", (f["finding_id"],))
    finally:
        store.close()
    ops.call("build_report", {"run_id": second, "formats": "html"})

    res, text = report(first)
    (other,) = res["other_runs"]
    assert other["run_id"] == second and other["validated_findings"] == 1 and other["report"].endswith("report.html")
    assert f"Most of them are in run {second}" in res["other_runs_note"]
    d = json.loads(text["json"])["engagement_runs"]
    assert d["runs_total"] == 2 and d["validated"]["high"] == 1 and d["most_findings"] == second
    mine = next(x for x in d["runs"] if x["this_run"])
    assert mine["run_id"] == first and mine["validated_total"] == 0
    for body in (text["md"], text["html"]):
        assert "Engagement summary: every run on this target" in body
        assert "This report covers one of 2 runs on this target." in body
        assert second in body and "1 (1 high)" in body and "(this report)" in body
    assert text["html"].index("Engagement summary") < text["html"].index("Executive summary")

    st = ops.call("status", {"run_id": first})
    assert [x["run_id"] for x in st["other_runs"]] == [second] and "2 runs" in st["other_runs_note"]
    theirs, _ = report(second)                          # the run that holds the findings is not sent elsewhere
    assert theirs["other_runs"][0]["run_id"] == first and "Most of them" not in theirs["other_runs_note"]
