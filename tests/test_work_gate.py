"""An autonomous run is complete when the work a reviewer checks is done, not only when its cells are closed:
every hint answered, enough hypotheses recorded and none left active, every class with cells tested once, the
pages behind a sign-in mapped signed in, and the grid replayed once two identities are held. Hints that ask for
follow-through are dismissed only with evidence. Offline, on the demo app. No application names."""
import json

import pytest

from airt import coverage, hints, ops
from airt.scope import load_manifest
from airt.store import Store

from .test_access_replay import make_jar
from .test_coverage_report import auto, code, cov, go, model_rows, send, start_checklist_simple, surface_id

pytestmark = pytest.mark.unit

REQUIRED = ("H-sweep-lead", "H-token-captured", "H-session-gained", "H-verb-drift", "H-reflect-context",
            "H-api-docs", "H-id-seq", "H-upload", "H-redirect", "H-error", "H-roles")


def test_follow_through_hints_are_in_the_catalog_and_required():
    for hid in REQUIRED:
        h = hints.hint_by_id(hid)
        assert h and h.get("required") is True, hid
    assert hints.hint_by_id("H-token-captured")["when"]["observation"] == "token_captured"
    assert hints.hint_by_id("H-method").get("required") is not True              # a plain nudge stays one


def test_an_api_resource_is_named_by_its_collection():
    for t in ("/api/things", "/api/things/{id}", "/api/v2/things/", "/rest/things/{id}", "/v1/things"):
        assert coverage.api_resource(t) == t.replace("/{id}", "").rstrip("/"), t
    for t in ("/things/{id}", "/api", "/api/things/{id}/notes", "/about", ""):
        assert coverage.api_resource(t) is None, t


def closed(ws, run_id, extra_autonomy=""):
    for rid in model_rows(ws, run_id):
        ops.call("annotate_row", {"run_id": run_id, "row_id": rid, "proposed_verdict": "not_applicable",
                                  "note": "nothing testable on this demo"})
    return cov(run_id)


def test_the_gate_is_on_unless_the_manifest_turns_it_off(workspace):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws, "", "")
    au = load_manifest(ws.manifest).autonomy
    assert au["work_gate"] is True and au["min_hypotheses"] == 3
    auto(ws, "", ", work_gate: false")
    assert load_manifest(ws.manifest).autonomy["work_gate"] is False


def test_the_gate_keeps_an_autonomous_run_open_until_its_ideas_are_closed(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, start_checklist_simple(), extra_autonomy=", min_hypotheses: 1")          # on by default
    st = closed(ws, run_id)
    assert st["complete"] is False and st["work_open"] == {"hypotheses_missing": 1}
    assert any("hypotheses recorded" in r for r in st["incomplete_because"])
    hid = ops.call("hypothesis", {"run_id": run_id, "statement": "the search page builds SQL from the query",
                                  "disprove_if": "quotes in q change nothing in the answer"})["hypothesis_id"]
    st = cov(run_id)
    assert st["complete"] is False and st["work_open"] == {"hypotheses_active": 1}
    ops.call("hypothesis_verdict", {"run_id": run_id, "hypothesis_id": hid, "status": "deferred",
                                    "revisit_when": "a signed-in session reaches the search page"})
    st = cov(run_id)
    assert st["complete"] is True and st["work_open"] == {}, st["incomplete_because"]


def test_the_gate_is_off_when_the_manifest_says_so(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, start_checklist_simple(), extra_autonomy=", work_gate: false, min_hypotheses: 5")
    st = closed(ws, run_id)
    assert st["complete"] is True and st["work_open"] == {}


def raised(s, run_id, hint_id, target):
    hints._raise(s, run_id, hints.hint_by_id(hint_id), target)                   # None when a request raised it
    return s.conn.execute("SELECT id FROM hints WHERE run_id=? AND hint_id=? AND target=?",
                          (run_id, hint_id, target)).fetchone()[0]


def test_a_required_hint_is_dismissed_only_with_evidence(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    ev = send(run_id, ws.target + "/search?q=1")["evidence_id"]
    s = Store(ws.data)
    try:
        need = raised(s, run_id, "H-id-seq", "GET /search :: q")
        plain = raised(s, run_id, "H-method", "GET /search")
    finally:
        s.close()

    def ack(hint, **kw):
        return ops.call("ack_hint", {"run_id": run_id, "hint_id": hint, "action": "not_applicable",
                                     "note": "q is a search word, not the id of a record", **kw})
    assert code(lambda: ack(need)) == "bad_input"
    assert ack(need, evidence_ids=[ev])
    assert ack(plain)                                                            # a plain hint takes a reason


def test_closed_cells_answer_the_hints_that_asked_for_them(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    send(run_id, ws.target + "/search?q=1")
    sid = surface_id(ws, run_id, "/search")
    s = Store(ws.data)
    try:
        hid = raised(s, run_id, "H-id-seq", "GET /search :: q")
        other = raised(s, run_id, "H-method", "GET /search")                     # names no class a cell can settle
        for cls, st in (("idor", "tested_clean"), ("access_control_matrix", "open")):
            s.conn.execute("INSERT OR REPLACE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids) "
                           "VALUES (?,?,?,?,?,?)", (run_id, sid, "q", cls, st, json.dumps(["EV-1"])))
        assert hid not in hints.resolve_by_cells(s, run_id, [(sid, "q")])        # one class still open
        s.conn.execute("UPDATE coverage SET status='tested_clean' WHERE run_id=? AND surface_id=? AND param='q' AND "
                       "vuln_class='access_control_matrix'", (run_id, sid))
        assert hid in hints.resolve_by_cells(s, run_id, [(sid, "q")])
        row = s.conn.execute("SELECT status, evidence_ids FROM hints WHERE run_id=? AND id=?", (run_id, hid)).fetchone()
        assert row["status"] == "tested" and json.loads(row["evidence_ids"]) == ["EV-1"]
        assert s.conn.execute("SELECT status FROM hints WHERE run_id=? AND id=?", (run_id, other)).fetchone()[0] == "open"
    finally:
        s.close()


def test_a_new_api_resource_asks_for_its_write_methods_once(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    for path in ("/api/things", "/api/things/7", "/about"):
        ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": path})
    s = Store(ws.data)
    try:
        got = [r["target"] for r in s.conn.execute(
            "SELECT target FROM hints WHERE run_id=? AND hint_id='H-verb-drift'", (run_id,))]
    finally:
        s.close()
    assert got == ["API /api/things"]


def work(ws, run_id):
    s = Store(ws.data)
    try:
        return coverage.session_work(s, run_id)[1]
    finally:
        s.close()


def test_a_held_session_asks_for_a_signed_in_map_and_two_for_the_grid(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    assert work(ws, run_id) == {}
    ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})
    assert work(ws, run_id) == {"signed_in_map": ["account:user-a"]}
    ops.call("browser_attack_surface", {"run_id": run_id, "path": "/account", "session": "account:user-a"})
    assert work(ws, run_id) == {}
    make_jar(ws, run_id, "account:second", "second-cookie-value-22")            # a second identity
    assert work(ws, run_id) == {"access_replay_due": True}
    ops.call("access_replay", {"run_id": run_id})
    assert work(ws, run_id) == {"access_replay_due": True}                       # nothing signed in to replay yet
    send(run_id, ws.target + "/account", session="account:user-a")
    ops.call("access_replay", {"run_id": run_id})
    assert work(ws, run_id) == {}
    ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})    # the same identity signed in again
    assert work(ws, run_id) == {}
