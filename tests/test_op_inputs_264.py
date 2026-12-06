"""2.6.4: operations that waste fewer calls (partial batches, id lists, excerpts, filters, class families)."""
import json

import pytest

from airt import coverage, lenses, ops
from airt.common import OpError
from airt.store import Store

from .test_coverage_report import code, go, send

pytestmark = pytest.mark.live


def make(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    sid = ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/search", "params": ["q"]})["surface_id"]
    return ws, run_id, sid


def proposed(ws, run_id, **kw):
    ev = send(run_id, ws.target + "/search?q=hello")["evidence_id"]
    out = ops.call("propose_finding", {"run_id": run_id, "title": "Echoed search text", "severity": "low",
                                       "evidence_ids": [ev], "url": ws.target + "/search?q=hello", "param": "q", **kw})
    return ev, out["finding_id"]


# 1 and 2: record_coverage keeps the valid cells of a batch; REFUSALS names more final refusals
def test_record_coverage_keeps_valid_cells_and_reports_refused_ones(workspace):
    ws, run_id, sid = make(workspace)

    def cell(cls, **kw):
        return {"surface_id": sid, "param": "q", "vuln_class": cls, **kw}

    def rec(*cells):
        return ops.call("record_coverage", {"run_id": run_id, "cells": list(cells)})

    good = cell("sqli", status="blocked", note="out_of_scope: the port is not declared")
    bad = cell("xss_reflected", status="not_applicable", note="no")
    out = rec(good, bad)
    assert out["recorded"] == 1
    (r,) = out["rejected"]
    assert (r["index"], r["surface"], r["param"], r["vuln_class"], r["code"]) == (1, sid, "q", "xss_reflected",
                                                                                    "bad_coverage")
    assert "cells[1]" in r["error"]
    assert "rejected" not in rec(good)
    assert code(lambda: rec(bad)) == "bad_coverage"                                  # a single refused cell raises
    with pytest.raises(OpError) as e:                                                # every cell refused: the first one
        rec(bad, cell("sqli", status="not_applicable", note="x"))
    assert "cells[0]" in str(e.value) and e.value.code == "bad_coverage"


def test_refusals_name_power_not_granted_and_the_other_final_refusals(workspace):
    for name in ("power_not_granted", "autonomy_off", "isolation_unavailable", "tool_flag_forbidden", "hop_limit"):
        assert name in coverage.REFUSALS
    ws, run_id, sid = make(workspace)
    out = ops.call("record_coverage", {"run_id": run_id, "cells": [{
        "surface_id": sid, "param": "q", "vuln_class": "sqli", "status": "blocked",
        "note": "power_not_granted: the manifest does not grant port_scan"}]})
    assert out["recorded"] == 1


# 3 and 12: update_finding run_id, references as plain URLs, the self_check wording
def test_update_finding_run_id_and_plain_url_references(workspace):
    ws, run_id, sid = make(workspace)
    ev, fid = proposed(ws, run_id)
    assert code(lambda: ops.call("update_finding", {"finding_id": fid, "run_id": "R-other", "impact": "x"})) \
        == "finding_wrong_run"
    out = ops.call("update_finding", {"finding_id": fid, "run_id": run_id, "impact": "Reflected text",
                                      "references": ["https://example.test/a",
                                                     {"title": "Guide", "url": "https://example.test/b"}]})
    assert "references_json" in out["updated"]
    view = ops.call("list_findings", {"run_id": run_id})["findings"][0]
    assert view["references"] == [{"title": "https://example.test/a", "url": "https://example.test/a"},
                                  {"title": "Guide", "url": "https://example.test/b"}]
    batch = ops.call("update_findings", {"items": [{"finding_id": fid, "references": ["https://example.test/c"]}]})
    assert batch["results"][0]["ok"] is True
    assert code(lambda: ops.call("update_finding", {"finding_id": fid, "references": ["not a link"]})) == "bad_input"
    again = ops.call("propose_finding", {"run_id": run_id, "title": "Another echo", "severity": "low",
                                         "evidence_ids": [ev], "url": ws.target + "/other?z=1", "param": "z",
                                         "separate": True, "note": "a different page"})
    assert not any("limits" in s for s in again["self_check"])


# 4: about_url
def test_propose_finding_about_url(workspace):
    ws, run_id, sid = make(workspace)
    ev = send(run_id, ws.target + "/search?q=hello")["evidence_id"]
    base = {"run_id": run_id, "title": "Service on an undeclared port", "severity": "low", "evidence_ids": [ev],
            "url": ws.target + "/search?q=hello", "param": "q"}
    assert code(lambda: ops.call("propose_finding", {**base, "about_url": "http://x.invalid/" + "a" * 500})) \
        == "bad_input"
    out = ops.call("propose_finding", {**base, "about_url": "http://other.invalid:8443/status"})
    listed = ops.call("list_findings", {"run_id": run_id})["findings"]
    assert [f["about_url"] for f in listed if f["finding_id"] == out["finding_id"]] == ["http://other.invalid:8443/status"]
    assert all(f["about_url"] == "" for f in listed if f["finding_id"] != out["finding_id"])


# 5: record_stop_line
def test_record_stop_line_id_forms_note_and_allowed_values(workspace):
    ws, run_id, sid = make(workspace)
    ev, fid = proposed(ws, run_id)
    ev2 = send(run_id, ws.target + "/search?q=again")["evidence_id"]
    base = {"run_id": run_id, "finding_id": fid, "next_step": "read the records service that the page links to",
            "tier": "observed", "why_stopped": "scope"}
    for form in ([ev, ev2], json.dumps([ev, ev2]), f"{ev}, {ev2}", ev):
        out = ops.call("record_stop_line", {**base, "evidence_ids": form})
        assert out["evidence_ids"] == ([ev, ev2] if ev2 in str(form) else [ev])
    assert "note" not in ops.call("record_stop_line", {**base, "evidence_ids": ev})
    assert ops.call("record_stop_line", {**base, "evidence_ids": ev, "note": "placeholder note"})["note"] \
        == "placeholder note"
    assert code(lambda: ops.call("record_stop_line", {**base, "note": "n" * 501})) == "bad_input"
    with pytest.raises(OpError) as e:
        ops.call("record_stop_line", {**base, "tier": "certain"})
    assert "observed, inferred, assumed" in str(e.value)
    with pytest.raises(OpError) as e:
        ops.call("record_stop_line", {**base, "why_stopped": "tired"})
    assert "stop_line, hop_limit, scope, budget" in str(e.value)
    doc = ops.OPS["record_stop_line"].doc
    assert "observed, inferred or assumed" in doc and "stop_line, hop_limit, scope or budget" in doc


# 6: record_lens
def test_record_lens_says_what_is_missing(workspace):
    ws, run_id, sid = make(workspace)
    store = Store(ws.data)
    try:
        st = lenses.state(store, run_id)
    finally:
        store.close()
    base = {"run_id": run_id, "group": list(st["groups"])[0], "lens": st["lenses"][0], "answer": "compared both channels"}
    with pytest.raises(OpError) as e:
        ops.call("record_lens", base)
    assert "neither evidence_ids nor" in str(e.value) and "no reason was given" in str(e.value)
    with pytest.raises(OpError) as e:
        ops.call("record_lens", {**base, "reason": "short"})
    assert "neither evidence_ids nor" in str(e.value) and "5 characters" in str(e.value)


# 7: get_evidence
def test_get_evidence_run_match_and_cap(workspace):
    ws, run_id, sid = make(workspace)
    ev = send(run_id, ws.target + "/search?q=hello")["evidence_id"]
    assert code(lambda: ops.call("get_evidence", {"evidence_id": ev, "run_id": "R-other"})) == "evidence_wrong_run"
    whole = ops.call("get_evidence", {"evidence_id": ev, "run_id": run_id})
    resp = whole["evidence"]["observation"]["response"]
    assert len(resp["body_full"]) > 50
    capped = ops.call("get_evidence", {"evidence_id": ev, "max_chars": 10})["evidence"]["observation"]["response"]
    assert len(capped["body_full"]) == 10 and "shown first 10" in capped["body_full_note"]
    hit = ops.call("get_evidence", {"evidence_id": ev, "match": "hello"})["evidence"]["observation"]["response"]
    assert "body_full" not in hit and hit["matches"] and len(hit["matches"]) <= 20
    assert all(len(m["before"]) <= 120 and len(m["after"]) <= 120 for m in hit["matches"])
    many = ops.call("get_evidence", {"evidence_id": ev, "match": "."})["evidence"]["observation"]["response"]
    assert len(many["matches"]) == 20 and many["matches_truncated"] is True
    assert code(lambda: ops.call("get_evidence", {"evidence_id": ev, "match": "("})) == "bad_input"
    assert code(lambda: ops.call("get_evidence", {"evidence_id": ev, "max_chars": "many"})) == "bad_input"


# 8: list_findings finding_ids
def test_list_findings_finding_ids(workspace):
    ws, run_id, sid = make(workspace)
    ev, first = proposed(ws, run_id)
    second = ops.call("propose_finding", {"run_id": run_id, "title": "Another echo", "severity": "low",
                                          "evidence_ids": [ev], "url": ws.target + "/other?z=1", "param": "z",
                                          "separate": True, "note": "a different page"})["finding_id"]
    ids = {f["finding_id"] for f in ops.call("list_findings", {"run_id": run_id})["findings"]}
    assert {first, second} <= ids
    for form in ([second], second, json.dumps([second])):
        only = ops.call("list_findings", {"run_id": run_id, "finding_ids": form})
        assert [f["finding_id"] for f in only["findings"]] == [second]
    both = ops.call("list_findings", {"run_id": run_id, "finding_ids": f"{first},{second}"})
    assert {f["finding_id"] for f in both["findings"]} == {first, second}


# 9 and 10: excerpts
def test_send_request_match_excerpt_and_excerpt_chars(workspace):
    ws, run_id, sid = make(workspace)
    url = ws.target + "/search?q=hello"
    plain = send(run_id, url)
    short = send(run_id, url, match="hello")
    assert short["matches"] and len(short["body_excerpt"]) <= 600
    assert short["excerpt_chars"] == len(short["body_excerpt"])
    assert len(plain["body_excerpt"]) >= len(short["body_excerpt"])
    assert send(run_id, url, excerpt_chars=7)["body_excerpt"] == plain["body_excerpt"][:7]
    assert send(run_id, url, excerpt_chars=0)["body_excerpt"] == ""
    assert len(send(run_id, url, match="hello", excerpt_chars=4000)["body_excerpt"]) == len(plain["body_excerpt"])
    for bad in (-1, 4001, "wide"):
        assert code(lambda: send(run_id, url, excerpt_chars=bad)) == "bad_input"


def test_send_requests_bodies(workspace):
    ws, run_id, sid = make(workspace)
    items = [{"method": "GET", "url": ws.target + "/search?q=hello"}]
    without = ops.call("send_requests", {"run_id": run_id, "items": items})
    assert "body_excerpt" not in without["results"][0]
    with_bodies = ops.call("send_requests", {"run_id": run_id, "items": items, "bodies": True})
    excerpt = with_bodies["results"][0]["body_excerpt"]
    assert 0 < len(excerpt) <= 600


# 11: class_families
def test_class_families_operation(workspace):
    one = ops.call("class_families", {"test_class": "sqli"})
    assert one["vuln_class"] == "sqli" and one["min_families"] == coverage.min_families("sqli")
    assert [f["id"] for f in one["families"]] == [f["id"] for f in coverage.class_families("sqli")]
    assert all(f["what"] for f in one["families"])
    every = ops.call("class_families", {})["classes"]
    assert [c["vuln_class"] for c in every] == coverage.class_order()
    assert code(lambda: ops.call("class_families", {"test_class": "nonsense"})) == "bad_input"
    assert "class_families" in ops.OPS["send_request"].doc
