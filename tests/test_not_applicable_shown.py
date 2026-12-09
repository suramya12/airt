"""A cell is called not applicable only after the run looked: `record_coverage` refuses `not_applicable` on a page's
cell with `not_shown` until one request of that class has reached the cell. A note alone, a plain request, a request
of another class and a tagged request with no family do not count. `coverage_status` and the report say how each not
applicable cell got there (closed by AIRT, after a request, or stated by an earlier build). Demo app via
workspace(build="b1")."""
import pytest

from airt import ops
from airt.store import Store

from .test_coverage_report import code, cov, surface_id
from .test_gained_session import FULL
from .test_sessions_burp_handoff import enable, new_run, send

pytestmark = pytest.mark.unit
WHY = "the value is never used in a query: the answer is the same static page"


def start(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    return ws, new_run(ws)


def cell(ws, run_id, vuln_class="sqli", **kw):
    return {"surface_id": surface_id(ws, run_id, "/search"), "param": "q", "vuln_class": vuln_class,
            "status": "not_applicable", "note": WHY, **kw}


def page_cell(ws, run_id, **kw):
    """A cell of the page as a whole: a class there may be not applicable once a request looked (on a parameter the
    page takes, an input class is tested instead; see test_senior_depth)."""
    return {"surface_id": surface_id(ws, run_id, "/search"), "param": "*", "vuln_class": "info_disclosure",
            "status": "not_applicable", "note": "the answer shows no stack trace, path, version or debug output", **kw}


def look_at_page(ws, run_id):
    send(run_id, ws.target + "/search?q=1")                      # a plain request maps the page and its parameter
    return send(run_id, ws.target + "/search?q=1", test_class="info_disclosure", test_param="*",
                test_family="error_trigger")


def record(run_id, *cells):
    return ops.call("record_coverage", {"run_id": run_id, "cells": list(cells)})


def how(run_id):
    return cov(run_id)["cells"]["not_applicable_by"]


def test_a_note_alone_does_not_make_a_cell_not_applicable(workspace):
    ws, run_id = start(workspace)
    send(run_id, ws.target + "/search?q=1")                                         # a plain request maps the page
    with pytest.raises(Exception) as refused:
        record(run_id, cell(ws, run_id))
    said = str(refused.value)
    assert refused.value.code == "not_shown"
    assert "no request of class sqli has reached this cell" in said
    assert "test_class=sqli, test_param=q" in said and "error_based" in said        # it names what to send
    assert how(run_id)["shown"] == 0 and how(run_id)["stated"] == 0


def test_a_request_without_a_family_or_of_another_class_does_not_count(workspace):
    ws, run_id = start(workspace)
    tagged = send(run_id, ws.target + "/search?q=1", test_class="sqli", test_param="q")       # no family
    send(run_id, ws.target + "/search?q=%3Cb%3E", test_class="xss_reflected", test_param="q",
         test_family="html_context")                                                         # another class
    assert code(lambda: record(run_id, cell(ws, run_id))) == "not_shown"
    assert code(lambda: record(run_id, cell(ws, run_id, evidence_ids=[tagged["evidence_id"]]))) == "not_shown"
    # that one was looked at: not_shown is past, and q is a parameter the page takes, so the class is tested instead
    assert code(lambda: record(run_id, cell(ws, run_id, "xss_reflected"))) == "applies_here"


def test_one_request_of_the_class_lets_the_cell_be_recorded(workspace):
    ws, run_id = start(workspace)
    look_at_page(ws, run_id)
    assert record(run_id, page_cell(ws, run_id))["recorded"] == 1
    cells = cov(run_id)["cells"]
    assert cells["not_applicable_by"]["shown"] == 1 and cells["not_applicable_by"]["stated"] == 0
    res = ops.call("build_report", {"run_id": run_id, "formats": "md"})
    text = open(res["files"]["md"], encoding="utf-8").read()
    assert "after a request of the class 1" in text and "stated with no request" not in text


def test_a_refused_cell_does_not_stop_the_valid_ones(workspace):
    ws, run_id = start(workspace)
    look_at_page(ws, run_id)
    res = record(run_id, page_cell(ws, run_id), cell(ws, run_id, "xss_reflected"))
    assert res["recorded"] == 1
    (rej,) = res["rejected"]
    assert rej["code"] == "not_shown" and rej["vuln_class"] == "xss_reflected"


def test_a_cell_an_earlier_build_closed_on_a_note_is_counted_as_stated(workspace):
    ws, run_id = start(workspace)
    send(run_id, ws.target + "/search?q=1")
    sid = surface_id(ws, run_id, "/search")
    store = Store(ws.data)
    try:
        with store.tx():
            store.conn.execute("UPDATE coverage SET status='not_applicable', note=? WHERE run_id=? AND surface_id=? "
                               "AND param='q' AND vuln_class='sqli'", (WHY, run_id, sid))
    finally:
        store.close()
    by = how(run_id)
    assert by["stated"] == 1 and by["shown"] == 0
    assert by["automatic"] == cov(run_id)["cells"]["auto_not_applicable"]
    res = ops.call("build_report", {"run_id": run_id, "formats": "md"})
    assert "stated with no request 1" in open(res["files"]["md"], encoding="utf-8").read()


def test_the_depth_refusal_does_not_offer_not_applicable_as_the_way_out(workspace):
    ws, run_id = start(workspace)
    one = send(run_id, ws.target + "/search?q=1%27", test_class="sqli", test_param="q", test_family="error_based")
    with pytest.raises(Exception) as refused:
        record(run_id, cell(ws, run_id, status="tested_clean", evidence_ids=[one["evidence_id"]]))
    said = str(refused.value)
    assert refused.value.code == "depth_not_met"
    assert "it is not a way past the floor" in said and "use not_applicable with a reason" not in said
