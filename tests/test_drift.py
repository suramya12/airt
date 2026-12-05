"""Changes seen during the test: recheck_findings replays a validated finding once and records holds or changed;
list_drift reads that back; the report shows what stopped reproducing, in the configured time zone. A local HTTP site
whose answer the test changes; nothing leaves the machine."""
import json
import re
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import common, drift, guard, ops, probe, report_drift
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

STATE = {"mode": "up", "only": None}
HITS: list = []
TOKEN = "ok-token-page"


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        HITS.append(self.path)
        body, status, extra = b"nothing here", 200, {}
        path = self.path.split("?")[0]
        if path == "/missing":
            status = 404
        elif path.startswith("/p"):
            mode = STATE["mode"] if STATE["only"] is None or path in STATE["only"] else "up"
            body = TOKEN.encode() if mode == "up" else b"gone"
            if mode == "blocked":
                status, extra = 403, {"X-Amzn-Waf-Action": "block"}
        self.send_response(status)
        for k, v in extra.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
    STATE["mode"], STATE["only"] = "up", None
    HITS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def run(workspace, site):
    ws = workspace()
    text = ws.manifest.read_text(encoding="utf-8").replace('origins: ["https://localhost:%d"]' % ws.port,
                                                           f'origins: ["{site}"]')
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 400}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id, site


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def prove(site, run_id, n=0, validate=True, session=None):
    """A finding for /p<n>, validated by a replay that expects the token, with a control."""
    sess = {"session": session} if session else {}
    ev = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/p{n}", **sess})["evidence_id"]
    ctl = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/control"})["evidence_id"]
    fid = ops.call("propose_finding", {"run_id": run_id, "title": f"Page {n} shows the token", "severity": "medium",
                                       "cwe": str(100 + n), "evidence_ids": [ev], "url": f"{site}/p{n}"})["finding_id"]
    if validate:
        out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
                                            "expect_regex": TOKEN, "control_evidence_id": ctl, **sess})
        assert out["passed"]
    return fid, ev


def recheck(run_id, fid=None):
    return ops.call("recheck_findings", {"run_id": run_id, **({"finding_id": fid} if fid else {})})


def sql(ws, query, *args):
    store = Store(ws.data)
    try:
        return [dict(r) for r in store.conn.execute(query, args)]
    finally:
        store.close()


def events(ws, run_id, kind="finding.rechecked"):
    return [json.loads(r["payload_json"]) for r in
            sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", run_id, kind)]


def finding_row(ws, fid):
    return sql(ws, "SELECT review_status, severity, validation_evidence, triage_note FROM findings WHERE id=?", fid)[0]


@pytest.fixture
def no_wait(monkeypatch):
    monkeypatch.setattr(drift, "GAP", timedelta(0))


# ----------------------------------------------------------------------------- recheck_findings
def test_the_validation_stores_the_expectation_and_a_recheck_that_holds_is_recorded(run):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    (validated,) = events(ws, run_id, "finding.validated")
    assert validated["expect"] == {"regex": TOKEN, "status": None} and validated["evidence"][0] != ev
    before = finding_row(ws, fid)
    out = recheck(run_id, fid)
    (c,) = out["checked"]
    assert set(c) == {"finding_id", "outcome", "evidence_id", "http_status", "blocked", "session", "target", "basis",
                      "checked_at"}
    assert c["target"] == f"{site}/p0" and c["basis"] == "pattern" and out["failed"] == []
    assert out["note"] == "Every finding checked still reproduces."
    assert c["session"] is None and c["outcome"] == "holds" and c["http_status"] == 200 and c["blocked"] is False and out["changed"] == 0
    assert out["skipped"] == 0 and out["run_id"] == run_id and out["note"]
    (e,) = events(ws, run_id)
    assert set(e) == set(c) | {"baseline_evidence_id"} and e["baseline_evidence_id"] == validated["evidence"][0] and e["evidence_id"] != ev
    assert finding_row(ws, fid) == before and sql(ws, "SELECT id FROM evidence WHERE id=?", e["evidence_id"])


def test_a_changed_answer_is_recorded_and_changes_nothing_about_the_finding(run, no_wait):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    before = finding_row(ws, fid)
    assert before["review_status"] == "validated"
    STATE["mode"] = "gone"
    out = recheck(run_id, fid)
    (c,) = out["checked"]
    assert c["outcome"] == "changed" and c["blocked"] is False and out["changed"] == 1
    assert out["note"] == ("1 finding(s) reproduced earlier and do not now. The defenders may have fixed or blocked "
                           "them. Do not try to get around the change: it is recorded, move on to other work.")
    (e,) = events(ws, run_id)
    base = events(ws, run_id, "finding.validated")[0]["evidence"][0]          # the validation's own replay
    assert e["baseline_evidence_id"] == base and e["evidence_id"] == c["evidence_id"] != base
    assert finding_row(ws, fid) == before                                 # what was proven stays proven
    n = len(HITS)
    recheck(run_id, fid)
    assert len(HITS) == n + 1                                             # one identical replay per check, nothing else


def test_a_firewall_answer_is_a_change_labelled_blocked(run, no_wait):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    STATE["mode"] = "blocked"
    (c,) = recheck(run_id, fid)["checked"]
    assert c["outcome"] == "changed" and c["blocked"] is True and c["http_status"] == 403
    assert not sql(ws, "SELECT 1 FROM events WHERE run_id=? AND type='waf.block'", run_id)       # no coverage side effect


def test_a_second_check_inside_five_minutes_is_refused(run):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    recheck(run_id, fid)
    assert code(lambda: recheck(run_id, fid)) == "recheck_too_soon"
    assert len(events(ws, run_id)) == 1 and drift.GAP == timedelta(minutes=5)


def test_a_finding_without_a_usable_validation_is_refused(run):
    ws, run_id, site = run
    fid, ev = prove(site, run_id, 0, validate=False)
    assert code(lambda: recheck(run_id, fid)) == "not_validated"
    assert code(lambda: recheck(run_id, "F-nope")) == "finding_not_found"
    good, _ = prove(site, run_id, 1)
    store = Store(ws.data)
    try:                                                      # validated before the expectation was stored
        old, _ = prove(site, run_id, 2, validate=False)
        store.emit(run_id, "finding.validated", {"finding_id": old, "evidence": [ev], "checks": {}})
        scan, _ = prove(site, run_id, 3, validate=False)      # validated by a scan re-check
        store.emit(run_id, "finding.validated", {"finding_id": scan, "evidence": [ev], "checks": {},
                                                 "method": "recheck", "expect": {"regex": TOKEN, "status": None}})
        dead, _ = prove(site, run_id, 4)
        store.conn.execute("UPDATE findings SET review_status='false_positive' WHERE id=?", (dead,))
        store.conn.commit()
    finally:
        store.close()
    assert code(lambda: recheck(run_id, old)) == "no_expectation"
    assert code(lambda: recheck(run_id, scan)) == "not_validated"
    assert code(lambda: recheck(run_id, dead)) == "bad_input"
    out = recheck(run_id)                                      # the sweep skips all of them and checks the good one
    assert [c["finding_id"] for c in out["checked"]] == [good] and out["skipped"] == 2


def test_the_sweep_skips_what_is_not_due_and_checks_at_most_20(run):
    ws, run_id, site = run
    ids = [prove(site, run_id, i)[0] for i in range(22)]
    first = recheck(run_id)
    assert len(first["checked"]) == 20 and first["deferred"] == 2 and first["skipped"] == 0
    assert {c["finding_id"] for c in first["checked"]} <= set(ids) and first["changed"] == 0
    second = recheck(run_id)                                  # the two never checked come first; the rest are not due
    assert len(second["checked"]) == 2 and second["skipped"] == 20 and second["deferred"] == 0
    assert {c["finding_id"] for c in second["checked"]} == set(ids) - {c["finding_id"] for c in first["checked"]}
    third = recheck(run_id)
    assert third["checked"] == [] and third["skipped"] == 22 and "Nothing was due" in third["note"]
    assert len(events(ws, run_id)) == 22


def test_the_oldest_check_comes_first_in_a_sweep(run, monkeypatch):
    ws, run_id, site = run
    a, _ = prove(site, run_id, 0)
    b, _ = prove(site, run_id, 1)
    monkeypatch.setattr(drift, "GAP", timedelta(0))
    recheck(run_id, b)
    recheck(run_id, a)
    out = recheck(run_id)
    assert [c["finding_id"] for c in out["checked"]] == [b, a]


def test_a_replay_the_rules_refuse_is_an_error_and_records_nothing(run, monkeypatch):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)

    def refused(*a, **k):
        raise OpError("the request budget is used up", "budget_exhausted")

    monkeypatch.setattr(probe, "perform", refused)
    assert code(lambda: recheck(run_id, fid)) == "budget_exhausted"
    out = recheck(run_id)
    assert out["stopped_by"] == "budget_exhausted" and out["checked"] == [] and out["changed"] == 0
    assert events(ws, run_id) == [] and events(ws, run_id, "finding.recheck_failed") == [] and out["failed"] == []


# ----------------------------------------------------------------------------- list_drift
def test_list_drift_shows_holding_then_changed_since_the_first_changed_check(run, no_wait):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    other, _ = prove(site, run_id, 1)
    assert ops.call("list_drift", {"run_id": run_id}) == {
        "run_id": run_id, "findings": [], "counts": {"holding": 0, "changed": 0, "findings_changed": 0},
        "unchecked": 2, "failed": []}
    recheck(run_id, fid)
    got = ops.call("list_drift", {"run_id": run_id})
    (row,) = got["findings"]
    assert row["state"] == "holding" and row["changed_at"] is None and row["checks"] == 1 and got["unchecked"] == 1
    assert set(row) == {"finding_id", "target", "title", "severity", "validated_at", "checks", "last_checked_at",
                        "state", "changed_at", "blocked", "http_status", "basis", "evidence_id"}
    assert row["target"] == f"{site}/p0" and row["basis"] == "pattern"
    STATE["mode"] = "gone"
    recheck(run_id, fid)
    recheck(run_id, fid)
    first_changed = events(ws, run_id)[1]["checked_at"]
    row = ops.call("list_drift", {"run_id": run_id})["findings"][0]
    assert row["state"] == "changed" and row["changed_at"] == first_changed and row["checks"] == 3
    assert row["last_checked_at"] == events(ws, run_id)[2]["checked_at"] and row["evidence_id"] == events(ws, run_id)[2]["evidence_id"]
    assert row["validated_at"] and row["title"] == "Page 0 shows the token" and row["severity"] == "medium"
    STATE["mode"] = "up"                                       # it reproduces again: the streak ends
    recheck(run_id, fid)
    row = ops.call("list_drift", {"run_id": run_id})["findings"][0]
    assert row["state"] == "holding" and row["changed_at"] is None
    assert ops.call("list_drift", {"run_id": run_id})["counts"] == {"holding": 1, "changed": 0, "findings_changed": 0}


def test_the_operations_are_registered_as_briefed():
    r, d = ops.OPS["recheck_findings"], ops.OPS["list_drift"]
    assert r.exposure == "active" and not r.human_only and r.required == ("run_id",) and r.optional == ("finding_id",)
    assert d.exposure == "passive" and not d.human_only and d.required == ("run_id",)
    assert "recheck_findings" not in guard.HUMAN_ONLY and "list_drift" not in guard.HUMAN_ONLY
    assert "approve" not in (r.doc + d.doc).lower()


# ----------------------------------------------------------------------------- the report
def test_the_report_shows_what_stopped_reproducing_in_local_time(run, no_wait, monkeypatch, tmp_path):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    holding, _ = prove(site, run_id, 1)
    assert ops.call("build_report", {"run_id": run_id, "formats": "md,json"})["files"]
    assert "Changes seen" not in open(ops.call("build_report", {"run_id": run_id, "formats": "md"})["files"]["md"],
                                      encoding="utf-8").read()             # nothing rechecked: no section
    recheck(run_id, holding)
    STATE["mode"] = "gone"
    recheck(run_id, fid)
    kit = tmp_path / "kit"
    kit.mkdir()
    (kit / "config.yaml").write_text('time: {offset: "+05:30", label: IST}\n', encoding="utf-8")
    monkeypatch.setenv("AIRT_KIT_ROOT", str(kit))
    out = ops.call("build_report", {"run_id": run_id, "formats": "md,html,docx,json"})
    data = json.loads(open(out["files"]["json"], encoding="utf-8").read())
    rows = {x["finding_id"]: x for x in data["drift"]}
    assert set(rows) == {fid, holding} and rows[fid]["state"] == "changed" and rows[holding]["state"] == "holding"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT.*Z", rows[fid]["changed_at"])           # the data stays UTC
    assert "drift" in data["schema_doc"]
    stamp = common.local_stamp(rows[fid]["changed_at"])
    assert stamp.endswith(" IST") and stamp != rows[fid]["changed_at"][:16]
    md = open(out["files"]["md"], encoding="utf-8").read()
    html = open(out["files"]["html"], encoding="utf-8").read()
    import docx
    document = docx.Document(out["files"]["docx"])
    word = "\n".join([p.text for p in document.paragraphs] + [c.text for t in document.tables for r in t.rows
                                                              for c in r.cells])
    for text in (md, html, word):
        assert "Changes seen during the test" in text and stamp in text and "Times are in IST." in text
        assert "reproduced earlier in the run and no longer did" in text and "still reproduced" in text
        assert rows[fid]["changed_at"] not in text and "HTTP 200" in text
    assert md.index("Times are in IST.") < md.index("## Engagement")
    assert f"| {fid} Page 0 shows the token<br>{site}/p0 | medium |" in md


def test_the_renderers_escape_and_say_blocked_by_a_firewall():
    data = [{"finding_id": "F-1", "title": "A <b>page</b>", "severity": "high", "validated_at": "2026-12-08T08:00:00.000Z",
             "checks": 2, "last_checked_at": "2026-12-08T08:35:00.000Z", "state": "changed",
             "changed_at": "2026-12-08T08:35:00.000Z", "blocked": True, "http_status": 403, "evidence_id": "EV-1"}]
    assert report_drift.has_section(data) and not report_drift.has_section([]) and not report_drift.has_section(None)
    data[0]["target"], data[0]["basis"] = "http://h.test/p0", "status"
    row = report_drift.rows(data)[0]
    assert row[0] == "F-1 A <b>page</b>\nhttp://h.test/p0" and row[4] == 2
    assert row[5] == "HTTP 403, blocked by a firewall, status only"
    assert "A &lt;b&gt;page&lt;/b&gt;<br>http://h.test/p0" in report_drift.render_html(data)
    assert "| F-1 A <b>page</b><br>http://h.test/p0 |" in "\n".join(report_drift.render_md(data))
    assert report_drift.HEAD == ("Finding", "Severity", "Proven at", "Stopped reproducing at", "Checks", "Latest answer")
    assert "&lt;b&gt;" in report_drift.render_html(data) and "<b>" not in report_drift.render_html(data)
    assert report_drift.render_md(data)[0] == "## Changes seen during the test"
    tables = []

    class Doc:
        def add_heading(self, *a):
            pass

        def add_paragraph(self, *a):
            pass

    report_drift.render_docx(Doc(), lambda d, head, rows: tables.append(rows), data)
    assert tables[0][0][5] == "HTTP 403, blocked by a firewall, status only"


def test_a_pattern_the_scrubber_would_alter_is_not_kept_and_the_finding_is_not_rechecked():
    from airt import redact, review
    assert review._stored_expectation(None, 200) == {"regex": None, "status": 200}
    assert review._stored_expectation("balance: [0-9]+", None) == {"regex": "balance: [0-9]+", "status": None}
    redact.register("Sup3r-known-value-123")
    try:
        kept = review._stored_expectation("hello Sup3r-known-value-123", None)
    finally:
        redact._secrets.discard("Sup3r-known-value-123")
    assert kept == {"regex": None, "status": None, "withheld": True}


# ----------------------------------------------------------------------------- a sweep is not starved by one request
def test_a_dropped_session_fails_one_request_and_the_sweep_goes_on(run, monkeypatch):
    ws, run_id, site = run
    a, _ = prove(site, run_id, 0)
    real = probe.perform

    def session_gone(store, run_id, method, url, *args, **kw):      # as a replay whose signed-in session was dropped
        if url.endswith("/p0"):
            raise OpError("no token jar 'token:tester' in this run", "not_found")
        return real(store, run_id, method, url, *args, **kw)

    monkeypatch.setattr(probe, "perform", session_gone)
    b, _ = prove(site, run_id, 1)
    c, _ = prove(site, run_id, 2)
    out = recheck(run_id)
    assert [x["finding_id"] for x in out["checked"]] == [b, c] and "stopped_by" not in out
    assert out["failed"] == [{"finding_id": a, "code": "not_found"}] and "could not be sent" in out["note"]
    (fail,) = events(ws, run_id, "finding.recheck_failed")
    assert set(fail) == {"finding_id", "code", "target", "baseline_evidence_id", "checked_at"}
    assert fail["target"] == f"{site}/p0" and fail["baseline_evidence_id"] == events(ws, run_id, "finding.validated")[0]["evidence"][0]
    assert len(events(ws, run_id)) == 2 and a not in {e["finding_id"] for e in events(ws, run_id)}
    again = recheck(run_id)                                   # the failed attempt counts for the wait, like an answer
    assert again["checked"] == [] and again["failed"] == [] and again["skipped"] == 3
    monkeypatch.setattr(drift, "GAP", timedelta(0))
    third = recheck(run_id)                                   # due again: A fails again and does not hold up B and C
    assert {x["finding_id"] for x in third["checked"]} == {b, c} and third["failed"] == [{"finding_id": a, "code": "not_found"}]
    got = ops.call("list_drift", {"run_id": run_id})
    assert got["failed"] == [{"finding_id": a, "code": "not_found", "at": events(ws, run_id, "finding.recheck_failed")[-1]["checked_at"]}]
    assert {x["finding_id"] for x in got["findings"]} == {b, c}
    assert code(lambda: recheck(run_id, a)) == "not_found"    # a named finding still raises, and records nothing
    assert len(events(ws, run_id, "finding.recheck_failed")) == 2


@pytest.mark.parametrize("stop", list(drift.RUN_STOP_CODES))
def test_a_refusal_about_the_whole_run_still_stops_the_sweep(run, monkeypatch, stop):
    ws, run_id, site = run
    prove(site, run_id, 0)
    prove(site, run_id, 1)
    calls = []

    def refused(*a, **k):
        calls.append(1)
        raise OpError("refused", stop)

    monkeypatch.setattr(probe, "perform", refused)
    out = recheck(run_id)
    assert out["stopped_by"] == stop and out["checked"] == [] and out["failed"] == [] and len(calls) == 1
    assert events(ws, run_id) == [] and events(ws, run_id, "finding.recheck_failed") == []


# ----------------------------------------------------------------------------- one finding, several proved URLs
def test_every_url_a_finding_was_proved_at_is_replayed_and_reported_on_its_own(run, no_wait):
    ws, run_id, site = run
    fid, ev0 = prove(site, run_id, 0)
    ev9 = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/p9"})["evidence_id"]
    ctl = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/control"})["evidence_id"]
    assert ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev9, "expect_regex": TOKEN,
                                         "control_evidence_id": ctl})["passed"]
    assert ops.call("list_drift", {"run_id": run_id})["unchecked"] == 1
    STATE["only"], STATE["mode"] = {"/p9"}, "gone"
    out = recheck(run_id, fid)
    assert sorted((c["target"], c["outcome"]) for c in out["checked"]) == [(f"{site}/p0", "holds"), (f"{site}/p9", "changed")]
    assert out["changed"] == 1 and out["note"].startswith("1 finding(s) reproduced earlier")
    assert len(events(ws, run_id)) == 2 and {e["target"] for e in events(ws, run_id)} == {f"{site}/p0", f"{site}/p9"}
    got = ops.call("list_drift", {"run_id": run_id})
    rows = {r["target"]: r for r in got["findings"]}
    assert rows[f"{site}/p0"]["state"] == "holding" and rows[f"{site}/p9"]["state"] == "changed"
    assert rows[f"{site}/p9"]["changed_at"] == [e for e in events(ws, run_id) if e["outcome"] == "changed"][0]["checked_at"]
    assert rows[f"{site}/p0"]["changed_at"] is None and got["unchecked"] == 0
    assert got["counts"] == {"holding": 1, "changed": 1, "findings_changed": 1}
    STATE["only"], STATE["mode"] = None, "up"
    again = recheck(run_id, fid)                              # each request has its own history
    assert len(again["checked"]) == 2 and ops.call("list_drift", {"run_id": run_id})["counts"]["holding"] == 2
    assert [r["checks"] for r in ops.call("list_drift", {"run_id": run_id})["findings"]] == [2, 2]


def test_the_wait_and_the_cap_apply_per_replay(run):
    ws, run_id, site = run
    fid, ev0 = prove(site, run_id, 0)
    ev9 = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/p9"})["evidence_id"]
    ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev9, "expect_regex": TOKEN})
    assert len(recheck(run_id, fid)["checked"]) == 2
    assert code(lambda: recheck(run_id, fid)) == "recheck_too_soon"
    out = recheck(run_id)
    assert out["checked"] == [] and out["skipped"] == 2


def test_a_scan_validation_after_a_request_validation_does_not_hide_the_request(run, no_wait):
    ws, run_id, site = run
    fid, ev = prove(site, run_id)
    store = Store(ws.data)
    try:
        store.emit(run_id, "finding.validated", {"finding_id": fid, "evidence": [ev], "checks": {}, "method": "recheck",
                                                 "expect": {"regex": "open", "status": None}})
    finally:
        store.close()
    STATE["mode"] = "gone"
    (c,) = recheck(run_id, fid)["checked"]
    assert c["outcome"] == "changed" and c["target"] == f"{site}/p0"
    only_scan, _ = prove(site, run_id, 1, validate=False)
    store = Store(ws.data)
    try:
        store.emit(run_id, "finding.validated", {"finding_id": only_scan, "evidence": [ev], "checks": {}, "method": "recheck"})
    finally:
        store.close()
    assert code(lambda: recheck(run_id, only_scan)) == "not_validated"


# ----------------------------------------------------------------------------- a status-only expectation claims less
def test_a_status_only_answer_that_holds_says_so_and_claims_only_the_status(run, no_wait):
    ws, run_id, site = run
    ev = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/p0"})["evidence_id"]
    ctl = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site}/missing"})["evidence_id"]
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "Page answers", "severity": "low", "cwe": "200",
                                       "evidence_ids": [ev], "url": f"{site}/p0"})["finding_id"]
    assert ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev, "expect_status": 200,
                                         "control_evidence_id": ctl})["passed"]
    assert events(ws, run_id, "finding.validated")[0]["expect"] == {"regex": None, "status": 200}
    STATE["mode"] = "gone"                                    # another 200 page, without the proof
    out = recheck(run_id, fid)
    (c,) = out["checked"]
    assert c["outcome"] == "holds" and c["basis"] == "status" and events(ws, run_id)[0]["basis"] == "status"
    assert out["note"].startswith("Every request checked got the expected answer.")
    assert out["note"].endswith("1 answer(s) had no stored pattern: the same status came back, which does not show the "
                                "proof is still there. Validate such a finding again with a pattern to recheck it properly.")
    assert "still reproduces" not in out["note"]
    assert ops.call("list_drift", {"run_id": run_id})["findings"][0]["basis"] == "status"
