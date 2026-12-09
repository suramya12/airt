"""P4: coverage engine, finding instances, evidence screenshots, the stop gate, report v2."""
import json
import re
import subprocess
import sys

import pytest

from airt import coverage, ops
from airt.common import OpError
from airt.store import Store

from .conftest import KIT, start_args
from .test_authz import authorize

WSTG = KIT / "examples" / "checklist-wstg-blackbox.csv"
pytestmark = pytest.mark.live


def auto(ws, extra="", extra_autonomy=""):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60"
                           + extra_autonomy + "}\n" + extra, encoding="utf-8")


def go(ws, checklist=WSTG, approve=True, extra="", extra_autonomy=""):
    auto(ws, extra, extra_autonomy)
    run_id = ops.call("start_engagement", start_args(ws, checklist))["run_id"]
    if approve:
        authorize(run_id)
    return run_id


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def crawl(run_id, **kw):
    return ops.call("browser_crawl", {"run_id": run_id, **kw})


def cov(run_id, **kw):
    return ops.call("coverage_status", {"run_id": run_id, **kw})


def surfaces(ws, run_id):
    s = Store(ws.data)
    try:
        return [dict(r) for r in s.conn.execute("SELECT * FROM surface WHERE run_id=?", (run_id,))]
    finally:
        s.close()


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


def mark_looked(ws, run_id, cells):
    """Stand in for one request of the class at each cell (a row in coverage_attempts), where a test closes cells
    as not applicable and is not about how they were looked at. record_coverage answers not_shown without it."""
    from airt import coverage
    s = Store(ws.data)
    try:
        with s.tx():
            for c in cells:
                s.conn.execute(
                    "INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,evidence_id,"
                    "session,source,ts) VALUES (?,?,?,?,?,?,NULL,'send_request','2026-01-01T00:00:00Z')",
                    (run_id, c["surface_id"], c.get("param") or "*", c["vuln_class"],
                     coverage.class_families(c["vuln_class"])[0]["id"], "EV-stand-in"))
    finally:
        s.close()
    return cells


def surface_id(ws, run_id, template):
    (s,) = [x for x in surfaces(ws, run_id) if x["path_template"] == template]
    return s["id"]


def prove_sqli(ws, run_id, legacy_instances=True):
    """Build report fixtures, including an optional pre-P12 finding with two distinct parameter roles."""
    e1 = send(run_id, ws.target + "/search?q=%27", test_class="sqli", test_param="q")["evidence_id"]
    e2 = send(run_id, ws.target + "/item?id=%27", test_class="sqli", test_param="id")["evidence_id"]
    f = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed from search", "severity": "high",
                                     "evidence_ids": [e1], "cwe": "CWE-89", "url": ws.target + "/search?q=%27",
                                     "param": "q"})
    if legacy_instances:
        from airt import findings
        store = Store(ws.data)
        try:
            with store.tx():
                iid, _ = findings.add_instance(store, f["finding_id"], url=ws.target + "/item?id=%27",
                                               param="id", evidence_ids=[e2])
            g = {"instance_id": iid}
        finally:
            store.close()
    else:
        g = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed from item", "severity": "high",
                                         "evidence_ids": [e2], "cwe": "CWE-89", "url": ws.target + "/item?id=%27",
                                         "param": "id"})
    return e1, e2, f, g


# --------------------------------------------------------------------------- registry
def test_new_ops_are_registered():
    for name in ("coverage_status", "record_coverage", "add_surface", "complete_run", "update_finding",
                 "capture_evidence_screenshot"):
        assert name in ops.OPS, name
    assert ops.OPS["coverage_status"].required == ("run_id",) and "complete_run" in ops.model_callable_ops()


# --------------------------------------------------------------------------- 1 coverage engine
def test_crawl_fills_surface_frontier_and_cells_and_resumes(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    first = crawl(run_id, url=ws.target + "/page?content=a", max_pages=2)
    assert first["pages_visited"] == 2 and first["stopped_by"] == "max_pages" and first["frontier_remaining"] >= 1
    assert first["evidence_id"].startswith("EV-")
    second = crawl(run_id, max_pages=20)                       # continues from the frontier, no start needed
    assert second["frontier_remaining"] == 0 and second["stopped_by"] == "frontier_empty"
    tmpl = {s["path_template"] for s in surfaces(ws, run_id)}
    assert {"/page", "/search", "/item"} <= tmpl
    st = cov(run_id)
    assert st["cells"]["total"] > 0 and st["cells"]["by_status"]["open"] > 0 and st["complete"] is False
    assert "sqli" in st["cells"]["by_class"] and st["next"] and st["next"][0]["cells"][0]["playbook"]
    # out-of-scope links never enter the frontier
    s = Store(ws.data)
    try:
        urls = [r[0] for r in s.conn.execute("SELECT url FROM frontier WHERE run_id=?", (run_id,))]
    finally:
        s.close()
    assert urls and all(u.startswith(ws.target) for u in urls)
    assert code(lambda: crawl(run_id, url="https://evil.example/x")) == "out_of_scope"


def test_frontier_variant_cap_and_skips(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    store = Store(ws.data)
    try:
        _, scope = coverage._run_scope(store, run_id)
        res = [coverage.frontier_add(store, scope, run_id, f"{ws.target}/list?page={i}") for i in range(30)]
        assert res[:25] == ["added"] * 25 and set(res[25:]) == {"variant_cap"}
        assert coverage.frontier_add(store, scope, run_id, f"{ws.target}/list?page=3") == "duplicate"
        assert coverage.frontier_add(store, scope, run_id, "https://evil.example/x") == "offsite"
        assert coverage.frontier_add(store, scope, run_id, f"{ws.target}/logout", unsafe=True) == "state_changing"
        assert coverage.frontier_counts(store, run_id)["queued"] == 25
    finally:
        store.close()


def test_add_surface_and_send_request_note_cells(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    out = ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/search",
                                   "params": ["q", {"name": "id", "type_hint": "numeric"}]})
    assert out["surface_id"] and out["new_cells"] > 0
    assert code(lambda: ops.call("add_surface", {"run_id": run_id, "method": "GET",
                                                 "path": "https://evil.example/x"})) == "out_of_scope"
    r = send(run_id, ws.target + "/search?q=hello", test_class="xss_reflected", test_param="q")
    assert r["coverage"]["surface_id"]
    assert code(lambda: send(run_id, ws.target + "/search?q=1", test_class="nonsense")) == "bad_input"


# --------------------------------------------------------------------------- record_coverage rules
def test_record_coverage_rules(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    crawl(run_id, url=ws.target + "/page?content=c")
    sid = surface_id(ws, run_id, "/search")
    fams = [f["id"] for f in coverage.class_families("sqli")][:coverage.min_families("sqli")]
    ev = send(run_id, ws.target + "/search?q=hello", test_class="sqli", test_param="q", test_family=fams[0])["evidence_id"]
    other = send(run_id, ws.target + "/item?id=1")["evidence_id"]

    def cell(**kw):
        return {"surface_id": sid, "param": "q", "vuln_class": "sqli", **kw}

    def rec(*cells):
        return ops.call("record_coverage", {"run_id": run_id, "cells": list(cells)})

    # no evidence named: the cell's own counted request is taken, and one family is short of the floor
    assert code(lambda: rec(cell(status="tested_clean"))) == "depth_not_met"
    assert code(lambda: rec(cell(status="tested_clean", evidence_ids=[other]))) == "bad_coverage"   # path mismatch
    assert code(lambda: rec(cell(status="vulnerable", evidence_ids=[ev]))) == "bad_coverage"        # no finding
    assert code(lambda: rec(cell(status="not_applicable", note="no"))) == "bad_coverage"             # short note
    assert code(lambda: rec(cell(status="blocked", note="it just failed somehow"))) == "bad_coverage"
    # a surface the run has no session for was not tested: blocked says so, with the sweep's own word
    assert rec(cell(status="blocked", note="needs_session: only answers 401 without a bearer token"))["recorded"] == 1
    if len(fams) > 1:                                          # one family is not enough (P10 depth floor)
        assert code(lambda: rec(cell(status="tested_clean", evidence_ids=[ev]))) == "depth_not_met"
    for fam in fams[1:]:
        ev = send(run_id, ws.target + "/search?q=hello", test_class="sqli", test_param="q", test_family=fam)["evidence_id"]
    with pytest.raises(OpError) as e:                                                    # every cell refused: raised
        rec(cell(status="tested_clean", evidence_ids=[other]), cell(status="tested_clean", evidence_ids=[other]))
    assert "cells[0]" in str(e.value) and e.value.code == "bad_coverage"
    assert cov(run_id)["cells"]["by_status"]["tested_clean"] == 0
    part = rec(cell(status="tested_clean", evidence_ids=[ev]), cell(status="tested_clean", evidence_ids=[other]))
    assert part["recorded"] == 1 and [r["index"] for r in part["rejected"]] == [1]   # the valid cell is kept
    assert part["rejected"][0]["code"] == "bad_coverage" and "cells[1]" in part["rejected"][0]["error"]
    assert part["rejected"][0]["surface"] == sid and part["rejected"][0]["vuln_class"] == "sqli"
    assert cov(run_id)["cells"]["by_status"]["tested_clean"] == 1
    encoded = {"surface_id": sid, "param": "q", "vuln_class": "xss_reflected", "status": "not_applicable",
               "note": "output is encoded by the framework here"}
    assert code(lambda: rec(encoded)) == "not_shown"              # nobody looked for the class at this cell
    mark_looked(ws, run_id, [encoded])
    out = rec(cell(status="tested_clean", evidence_ids=[ev], note="no SQL error echoed"),
              {"surface_id": sid, "param": "q", "vuln_class": "xss_reflected", "status": "not_applicable",
               "note": "output is encoded by the framework here"},
              {"surface_id": sid, "param": "*", "vuln_class": "info_disclosure", "status": "blocked",
               "note": "budget_exhausted before the disclosure probe"})
    # q is a parameter the surface takes: an input class on it is tested (encoded output is a clean result at the
    # depth floor), never closed as not applicable
    assert out["recorded"] == 2 and [r["code"] for r in out["rejected"]] == ["applies_here"]
    by = cov(run_id)["cells"]["by_status"]
    assert by["tested_clean"] == 1 and by["not_applicable"] == 0 and by["blocked"] == 1


def test_coverage_complete_and_hard_stop(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, start_checklist_simple(), extra_autonomy=", work_gate: false")   # cells and rows only here
    st = cov(run_id)
    assert st["complete"] is False and st["rows"]["model_testing"] == 17
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) == "coverage_incomplete"
    for rid in model_rows(ws, run_id):
        ops.call("annotate_row", {"run_id": run_id, "row_id": rid, "proposed_verdict": "not_applicable",
                                  "note": "nothing testable on this demo"})
    st = cov(run_id)
    assert st["complete"] is True and st["hard_stop"] is None, st["incomplete_because"]
    store = Store(ws.data)
    try:
        run, scope = coverage._run_scope(store, run_id)
        assert coverage.hard_stop(store, run, scope) is None
    finally:
        store.close()
    ops.call("pause", {"run_id": run_id})
    assert "paused" in (cov(run_id)["hard_stop"] or "")


def model_rows(ws, run_id):
    s = Store(ws.data)
    try:
        return [r["row_id"] for r in s.list_rows(run_id) if r["state"] == "model_testing"]
    finally:
        s.close()


def start_checklist_simple():
    from .conftest import SYNTHETIC
    return SYNTHETIC


def test_hard_stop_on_exhausted_model_request_budget(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, extra="model_requests: {enabled: true, max_requests: 1}\n")
    send(run_id, ws.target + "/")
    assert code(lambda: send(run_id, ws.target + "/")) == "budget_exhausted"
    assert "budget" in (cov(run_id)["hard_stop"] or "")


# --------------------------------------------------------------------------- 7 the unmapped-row bug
def counts_of(ws, run_id):
    st = ops.call("status", {"run_id": run_id})
    ex = ops.call("export_csv", {"run_id": run_id})["counts"]
    rp = ops.call("build_report", {"run_id": run_id, "formats": "json"})["row_counts"]
    return st, ex, rp


def test_unmapped_rows_are_open_work_and_counts_agree(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    mt = model_rows(ws, run_id)
    assert len(mt) > 10
    st, ex, rp = counts_of(ws, run_id)
    assert st["rows_model_testing"] == ex["model_testing"] == rp["model_testing"] == len(mt)
    assert st["rows_accounted"] == ex["accounted"] == rp["accounted"]
    assert st["rows_pending"] == ex["pending"] == rp["pending"]
    assert st["rows_tested"] == ex["tested"] == rp["tested"]
    row = ops.call("get_row", {"run_id": run_id, "row": mt[0]})
    assert "annotate_row" in json.dumps(row)
    ops.call("annotate_row", {"run_id": run_id, "row_id": mt[0], "proposed_verdict": "pass", "note": "checked"})
    st2, ex2, rp2 = counts_of(ws, run_id)
    assert st2["rows_model_testing"] == len(mt) - 1 == ex2["model_testing"] == rp2["model_testing"]
    assert st2["rows_accounted"] == st["rows_accounted"] + 1 == ex2["accounted"] == rp2["accounted"]
    assert st2["rows_tested"] == st["rows_tested"]                    # an annotation is not AIRT's own test
    assert ex2["annotated"] == 1


def test_non_autonomous_unmapped_rows_stay_not_applicable(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws, WSTG))["run_id"]
    assert model_rows(ws, run_id) == []
    assert ops.call("status", {"run_id": run_id})["rows_model_testing"] == 0


# --------------------------------------------------------------------------- 2 finding instances
def test_same_cwe_different_role_is_related_and_separate_needs_a_note(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    e1, e2, f, g = prove_sqli(ws, run_id, legacy_instances=False)
    assert g["attached_to"] is None and g["instance_id"] and g["related"] == [f["finding_id"]]
    listed = ops.call("list_findings", {"run_id": run_id})
    (one,) = [x for x in listed["findings"] if x["finding_id"] == f["finding_id"]]
    assert [i["param"] for i in one["instances"]] == ["q"]
    ev = send(run_id, ws.target + "/item?id=2%27", test_class="sqli", test_param="id")["evidence_id"]
    base = {"run_id": run_id, "title": "Second SQL issue", "severity": "high", "evidence_ids": [ev], "cwe": "CWE-89",
            "url": ws.target + "/item?id=2%27", "param": "id"}
    assert code(lambda: ops.call("propose_finding", {**base, "separate": True})) == "bad_input"
    h = ops.call("propose_finding", {**base, "separate": True, "note": "different component, own fix"})
    assert h["finding_id"] != f["finding_id"] and not h.get("attached_to")


def test_validate_finding_with_instance_id_marks_that_url(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    e1, e2, f, g = prove_sqli(ws, run_id)
    assert code(lambda: ops.call("validate_finding", {"run_id": run_id, "finding_id": f["finding_id"],
                                                      "evidence_id": e2, "expect_regex": "SQL syntax",
                                                      "instance_id": "I-nope"})) == "instance_not_found"
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": f["finding_id"], "evidence_id": e2,
                                        "expect_regex": "SQL syntax", "instance_id": g["instance_id"]})
    assert out["passed"] is True
    s = Store(ws.data)
    try:
        from airt import findings
        status = {i["instance_id"]: i["status"] for i in findings.list_instances(s, f["finding_id"])}
    finally:
        s.close()
    assert status[g["instance_id"]] == "validated" and list(status.values()).count("validated") == 1


def test_record_coverage_vulnerable_adds_an_instance(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    crawl(run_id, url=ws.target + "/page?content=c")
    e1, e2, f, g = prove_sqli(ws, run_id)
    sid = surface_id(ws, run_id, "/search")
    out = ops.call("record_coverage", {"run_id": run_id, "cells": [
        {"surface_id": sid, "param": "q", "vuln_class": "sqli", "status": "vulnerable", "evidence_ids": [e1],
         "finding_id": f["finding_id"], "note": "SQL error echoed"}]})
    assert out["recorded"] == 1
    s = Store(ws.data)
    try:
        from airt import findings
        urls = [i["url"] for i in findings.list_instances(s, f["finding_id"])]
    finally:
        s.close()
    assert any("/search" in u for u in urls)


# --------------------------------------------------------------------------- 3 screenshots
class Hits:
    """A tiny http server that records every request it receives."""

    def __init__(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        hits = self.hits = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def test_capture_evidence_screenshot_draws_text_and_fetches_nothing(workspace):
    from urllib.parse import quote
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    hits = Hits()
    try:
        payload = f"<script>alert(1)</script><img src=http://127.0.0.1:{hits.port}/pixel.png>"
        ev = send(run_id, ws.target + "/search?q=" + quote(payload), test_class="xss_reflected",
                  test_param="q")["evidence_id"]
        f = ops.call("propose_finding", {"run_id": run_id, "title": "Reflected input", "severity": "medium",
                                         "evidence_ids": [ev], "cwe": "CWE-79", "url": ws.target + "/search?q=x",
                                         "param": "q"})
        out = ops.call("capture_evidence_screenshot", {"evidence_id": ev, "highlight": "script",
                                                       "caption": "Payload reflected unescaped",
                                                       "finding_id": f["finding_id"]})
    finally:
        hits.close()
    png = open(out["png_path"], "rb").read()
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and out["evidence_id"].startswith("EV-")
    assert hits.hits == []                                            # nothing was fetched
    s = Store(ws.data)
    try:
        ev_row = s.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='evidence.screenshot'",
                                (run_id,)).fetchone()
        shots = s.conn.execute("SELECT screenshots FROM findings WHERE id=?", (f["finding_id"],)).fetchone()[0]
    finally:
        s.close()
    assert json.loads(ev_row[0])["network_attempts"] == 0
    assert out["evidence_id"] in shots and "Payload reflected" in shots
    assert code(lambda: ops.call("capture_evidence_screenshot", {"evidence_id": "EV-nope"})) == "evidence_not_found"
    assert code(lambda: ops.call("capture_evidence_screenshot", {"evidence_id": out["evidence_id"]})) == "bad_input"


def test_build_page_shows_script_as_text():
    from airt import evidence_shot
    doc = {"adapter": "send_request", "observation": {
        "request": {"method": "GET", "url": "https://x.test/a?q=1", "headers": {}, "body": ""},
        "response": {"status": 200, "headers": [["Content-Type", "text/html"]],
                     "body_full": "<html><script>alert(1)</script><img src=http://evil/x.png></html>"}}}
    page = evidence_shot.build_page(doc, re.compile("alert"))
    assert "<script>" not in page and "&lt;script&gt;" in page and "<img" not in page and "<mark>" in page


def test_browser_screenshot_session_dialog_and_finding(workspace):
    from urllib.parse import quote
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})
    plain = ops.call("browser_screenshot", {"run_id": run_id, "path": "/account"})
    assert plain["status"] == 200 and plain["url"].endswith("/login")        # no jar: bounced to sign-in
    out = ops.call("browser_screenshot", {"run_id": run_id, "path": "/account", "session": "account:user-a"})
    assert out["session_cookies_loaded"] >= 1 and out["url"].endswith("/account") and out["status"] == 200
    e1, _, f, _ = prove_sqli(ws, run_id)
    alert = ops.call("browser_screenshot", {"run_id": run_id, "finding_id": f["finding_id"], "caption": "Alert fires",
                                            "url": ws.target + "/search?q=" + quote("<script>alert(document.domain.length)</script>")})
    assert [d["type"] for d in alert["dialogs"]] == ["alert"] and alert["dialog_evidence_id"].startswith("EV-")
    assert alert["attached_to"] == f["finding_id"]
    assert open(alert["png_path"], "rb").read(8) == b"\x89PNG\r\n\x1a\n"


# --------------------------------------------------------------------------- 4 the stop gate
def hook(capsys, stdin="{}"):
    rc = coverage.hook_stop_main(stdin)
    out = capsys.readouterr().out
    return rc, out


def test_stop_hook_blocks_while_incomplete(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    rc, out = hook(capsys)
    assert rc == 0
    d = json.loads(out)                                     # exactly one JSON object
    assert d["decision"] == "block" and "AIRT coverage gate" in d["reason"] and "checklist rows untested" in d["reason"]
    assert run_id


def test_stop_hook_allows_in_every_release_case(workspace, capsys, monkeypatch):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, extra_autonomy=", work_gate: false")                              # tests/test_work_gate.py has the gate
    monkeypatch.setenv("AIRT_NO_STOP_GATE", "1")
    assert hook(capsys) == (0, "")
    monkeypatch.delenv("AIRT_NO_STOP_GATE")
    assert hook(capsys, "{not json")[1] == "" and hook(capsys, "")[1] == ""      # malformed input never traps
    assert json.loads(hook(capsys)[1])["decision"] == "block"
    ops.call("pause", {"run_id": run_id})                                         # a paused run is a hard stop
    assert hook(capsys) == (0, "")
    ops.call("resume", {"run_id": run_id})
    assert json.loads(hook(capsys)[1])["decision"] == "block"
    for rid in model_rows(ws, run_id):                                            # complete
        ops.call("annotate_row", {"run_id": run_id, "row_id": rid, "proposed_verdict": "pass", "note": "ok"})
    assert hook(capsys) == (0, "")


def test_stop_hook_manifest_switch_and_no_active_run(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    assert hook(capsys) == (0, "")                                                 # no run at all
    run_id = go(ws, extra_autonomy=", stop_gate: false")
    assert hook(capsys) == (0, "")
    s = Store(ws.data)
    try:
        ev = [e for e in s.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type="
                                        "'coverage.gate_released'", (run_id,))]
    finally:
        s.close()
    assert ev and "stop_gate" in ev[0][0]


def test_stop_hook_releases_after_three_blocks_without_progress(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    outs = [hook(capsys)[1] for _ in range(4)]
    assert all(json.loads(o)["decision"] == "block" for o in outs[:3]) and outs[3] == ""
    assert hook(capsys)[1] == ""                                                   # stays released
    s = Store(ws.data)
    try:
        rel = s.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='coverage.gate_released'",
                             (run_id,)).fetchall()
    finally:
        s.close()
    assert len(rel) == 1 and "no progress" in rel[0][0]


def test_stop_hook_progress_resets_the_counter(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    mt = model_rows(ws, run_id)
    assert [json.loads(hook(capsys)[1])["decision"] for _ in range(2)] == ["block", "block"]
    ops.call("annotate_row", {"run_id": run_id, "row_id": mt[0], "proposed_verdict": "pass", "note": "ok"})
    assert json.loads(hook(capsys)[1])["decision"] == "block"                      # new state, counter restarts


def test_stop_hook_allows_when_the_budget_is_exhausted(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, extra="model_requests: {enabled: true, max_requests: 1}\n")
    send(run_id, ws.target + "/")
    assert hook(capsys) == (0, "")                                                 # nothing more can be sent


def test_hook_stop_cli_subprocess(workspace):
    import os
    ws = workspace(build="b1", demo_idle=300)
    go(ws)
    p = subprocess.run([sys.executable, "-m", "airt", "hook-stop"], input="{}", capture_output=True, text=True,
                       cwd=str(KIT), env=dict(os.environ), timeout=120)
    assert p.returncode == 0 and json.loads(p.stdout)["decision"] == "block"
    p = subprocess.run([sys.executable, "-m", "airt", "hook-stop"], input="garbage", capture_output=True, text=True,
                       cwd=str(KIT), env=dict(os.environ), timeout=120)
    assert p.returncode == 0 and p.stdout == ""


def test_settings_json_and_launcher_fallback():
    cfg = json.loads((KIT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert cfg["enabledMcpjsonServers"] == ["airt"] and cfg["permissions"]["allow"] == ["mcp__airt"]
    (hk,) = cfg["hooks"]["Stop"][0]["hooks"]
    assert hk["type"] == "command" and "airt.sh" in hk["command"] and hk["command"].endswith("hook-stop")
    sh = (KIT / "airt.sh").read_text(encoding="utf-8")
    assert "hook-stop" in sh and ".venv/Scripts/python.exe" in sh


# --------------------------------------------------------------------------- 4 chat auto-continue
def test_chat_auto_continues_while_the_gate_blocks_then_stops_at_the_valve(workspace):
    from types import SimpleNamespace

    from airt import chat

    from .test_bridge_mcp_chat import FakeClient, _resp
    ws = workspace(build="b1", demo_idle=300)
    go(ws)
    text = lambda t: SimpleNamespace(type="text", text=t)               # noqa: E731
    fake = FakeClient([_resp("end_turn", text(f"done {i}")) for i in range(6)])
    lines = []
    s = chat.Session(fake, out=lines.append)
    s.send("start testing")
    gate = [ln for ln in lines if ln.startswith("[AIRT coverage gate]")]
    assert len(gate) == 3 and len(fake.calls) == 4                      # 1 turn + 3 auto-continues, then the valve opens
    users = [m["content"] for m in s.messages if m["role"] == "user"]
    assert users[0] == "start testing" and all("AIRT coverage gate" in u for u in users[1:])


def test_chat_auto_continue_respects_max_auto_continue(workspace):
    from types import SimpleNamespace

    from airt import chat

    from .test_bridge_mcp_chat import FakeClient, _resp
    ws = workspace(build="b1", demo_idle=300)
    go(ws, extra_autonomy=", max_auto_continue: 1")
    fake = FakeClient([_resp("end_turn", SimpleNamespace(type="text", text=f"t{i}")) for i in range(5)])
    lines = []
    chat.Session(fake, out=lines.append).send("go")
    assert len(fake.calls) == 2 and any("auto-continue limit reached" in ln for ln in lines)


def test_chat_without_a_gate_ends_normally(workspace):
    from types import SimpleNamespace

    from airt import chat

    from .test_bridge_mcp_chat import FakeClient, _resp
    workspace()
    fake = FakeClient([_resp("end_turn", SimpleNamespace(type="text", text="hi"))])
    chat.Session(fake, out=lambda t: None).send("hello")
    assert len(fake.calls) == 1


# --------------------------------------------------------------------------- 5 report v2
def report_run(ws, confirm=True, with_medium=True):
    """The sample-report scenario: a SQL-injection-like finding with two instances and two figures, plus a
    Medium finding with no report fields filled in."""
    from airt import review

    from .test_decisions import FakeProvider
    run_id = go(ws)
    e1, e2, f, g = prove_sqli(ws, run_id)
    fid = f["finding_id"]
    for ev, inst in ((e1, None), (e2, g["instance_id"])):
        args = {"run_id": run_id, "finding_id": fid, "evidence_id": ev, "expect_regex": "SQL syntax"}
        if inst:
            args["instance_id"] = inst
        assert ops.call("validate_finding", args)["passed"] is True
    ops.call("update_finding", {
        "finding_id": fid, "observation": "The search and item pages echo a database error for a quote.",
        "impact": "An attacker could read or change data held by the database.",
        "scenario": ["Send a single quote in q.", "Read the database error text."],
        "remediation": ["Use parameterized queries.", "Return a generic error page."],
        "references": [{"title": "OWASP SQL Injection Prevention Cheat Sheet",
                        "url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"}],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
    for ev, cap in ((e1, "Search page echoes the SQL error"), (e2, "Item page echoes the SQL error")):
        ops.call("capture_evidence_screenshot", {"evidence_id": ev, "highlight": "SQL syntax", "caption": cap,
                                                 "finding_id": fid})
    mid = None
    if with_medium:
        ev3 = send(run_id, ws.target + "/search?q=hello%3Cb%3E", test_class="xss_reflected",
                   test_param="q")["evidence_id"]
        mid = ops.call("propose_finding", {"run_id": run_id, "title": "Reflected input on search", "severity": "medium",
                                           "evidence_ids": [ev3], "cwe": "CWE-79", "url": ws.target + "/search?q=hello",
                                           "param": "q"})["finding_id"]
        assert ops.call("validate_finding", {"run_id": run_id, "finding_id": mid, "evidence_id": ev3,
                                             "expect_regex": "<b>"})["passed"] is True
    if confirm:
        assert review.review_finding_with_provider(FakeProvider("approved"), fid, "confirmed",
                                                   "reviewed on screen")["review_status"] == "confirmed"
    return run_id, fid, mid


def read_report(res, fmt):
    return open(res["files"][fmt], encoding="utf-8").read()


def test_report_html_one_table_per_finding_with_the_nine_rows(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id, fid, mid = report_run(ws)
    res = ops.call("build_report", {"run_id": run_id, "formats": "html,md,json,sarif"})
    assert res["mode"] == "draft" and res["findings_reported"] == 2 and res["figures"] == 2
    html = read_report(res, "html")
    tables = re.findall(r"<table class='finding'.*?</table>", html, re.S)
    assert len(tables) == 2
    t = tables[0]                                                             # sorted: Critical before Medium
    assert "SQL error echoed from search" in t and "background:#7B1FA2" in t              # Critical (CVSS 9.8) colour
    rows = re.findall(r"<tr.*?</tr>", t, re.S)
    assert len(rows) == 9
    labels = ["CWE", "Severity", "CVSS", "Observation", "Impact", "Exploitation", "Remediation", "References"]
    order = [t.index(x) for x in ("Observation", "Potential impact", "Exploitation", "Evidence/Screenshots", "Affected URLs", "Remediation", "References")]
    assert order == sorted(order)
    assert "colspan='2'" in rows[0] and "CWE" in rows[1] and "CVSS" in rows[2] and labels
    assert tables[1].count("Not provided") >= 7 and t.count("Not provided") == 0       # OWASP comes from the CWE
    assert [int(x) for x in re.findall(r"Figure (\d+):", html)] == [1, 2]            # numbered consecutively
    assert html.count("data:image/png;base64,") >= 2
    assert "DRAFT" in html


def test_report_figures_number_across_findings_and_final_excludes_unconfirmed(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id, fid, mid = report_run(ws)
    ev = send(run_id, ws.target + "/search?q=zz%3Cb%3E")["evidence_id"]
    ops.call("capture_evidence_screenshot", {"evidence_id": ev, "caption": "Medium finding figure", "finding_id": mid})
    draft = ops.call("build_report", {"run_id": run_id, "formats": "html,json"})
    html = read_report(draft, "html")
    assert [int(x) for x in re.findall(r"Figure (\d+):", html)] == [1, 2, 3]
    final = ops.call("build_report", {"run_id": run_id, "formats": "html,json,md", "final": True})
    assert final["mode"] == "final" and final["findings_reported"] == 1
    fh = read_report(final, "html")
    assert len(re.findall(r"<table class='finding'", fh)) == 1 and "SQL error echoed from search" in fh
    assert "Reflected input on search" not in "".join(re.findall(r"<table class='finding'.*?</table>", fh, re.S))
    assert "FINAL" in fh
    doc = json.loads(read_report(final, "json"))
    assert doc["report_mode"] == "final" and all(x["review_status"] == "confirmed" for x in doc["findings"])


def test_report_docx_opens_with_merged_cells_and_pdf_is_a_pdf(workspace):
    docx = pytest.importorskip("docx")
    ws = workspace(build="b1", demo_idle=300)
    run_id, fid, mid = report_run(ws)
    res = ops.call("build_report", {"run_id": run_id, "formats": "docx,pdf"})
    d = docx.Document(res["files"]["docx"])
    fin = [t for t in d.tables if any("SQL error echoed from search" in c.text for c in t.rows[0].cells)]
    assert fin and len(fin[0].rows) == 9
    first = fin[0].rows[0]._tr
    assert first.xpath(".//w:gridSpan") or len({c._tc for c in fin[0].rows[0].cells}) < len(fin[0].rows[0].cells)
    assert open(res["files"]["pdf"], "rb").read(5) == b"%PDF-"
    assert len(d.inline_shapes) >= 2


def test_report_markdown_escapes_and_json_sarif_are_valid(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id, fid, mid = report_run(ws)
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,json,sarif"})
    md = read_report(res, "md")
    assert "\\(" not in md and "<script>" not in md and "SQL error echoed from search" in md
    sar = json.loads(read_report(res, "sarif"))
    assert sar["version"] == "2.1.0"
    assert any(len(r["locations"]) == 2 for r in sar["runs"][0]["results"])    # two affected URLs, two locations
    doc = json.loads(read_report(res, "json"))
    first = [x for x in doc["findings"] if x["finding_id"] == fid][0]
    assert len(first["instances"]) == 2 and first["impact"] and first["scenario"] and first["remediation"]


def test_report_is_portable(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id, fid, mid = report_run(ws)
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,html,json,sarif"})
    root = str(ws.data)
    for fmt in ("md", "html", "json", "sarif"):
        text = read_report(res, fmt)
        assert root not in text and root.replace("\\", "/") not in text, fmt
        assert not re.search(r"[A-Za-z]:\\\\?[A-Za-z]", text), fmt
    ev_dir = ws.data / "exports" / run_id / "evidence"
    assert ev_dir.is_dir() and any(ev_dir.iterdir())
    assert "evidence/" in read_report(res, "md")


def test_shell_budget_exhaustion_is_a_warning_not_a_hard_stop(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, extra_autonomy=", max_shell_commands: 1")
    ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": [sys.executable, "-c", "print(1)"]})
    st = cov(run_id)
    assert st["hard_stop"] is None and any("shell command budget" in w for w in st["warnings"])
    capsys.readouterr()
    assert json.loads(hook(capsys)[1])["decision"] == "block"                   # the gate still holds
