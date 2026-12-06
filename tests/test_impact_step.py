"""The impact step (airt/impact_step.py): a proved finding of a class that leads somewhere keeps the run open until it
shows what it gives an attacker, or says why it stops. Four ways close it (a gained session that answered a later
request, a chained finding, impact evidence, a stop line or a reasoned record); a class that leads nowhere asks
nothing. Offline: the repository's local demo app, no real target."""
import pytest

from airt import critique, impact_step, ops, redact
from airt.brief import shape
from airt.store import Store

from .test_gained_session import FULL, sign_in_body
from .test_sessions_burp_handoff import FORM, code, enable, new_run, send

pytestmark = pytest.mark.unit

AUTH, SQLI, IDOR, SSRF, TRAVERSAL, XSS = "CWE-287", "CWE-89", "CWE-639", "CWE-918", "CWE-22", "CWE-79"
REASON = "the next step needs a second account that this engagement does not give"


@pytest.fixture(autouse=True)
def clean_registry():
    redact.clear()
    yield
    redact.clear()


def start(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL, max_requests=80)
    return ws, new_run(ws)


def propose(ws, run_id, evidence, cwe, path, validated=True, **extra):
    """A model finding of the class the CWE maps to, validated by a direct status change (the proof is not under test)."""
    out = ops.call("propose_finding", {"run_id": run_id, "title": f"Flaw {path}", "severity": "medium",
                                       "evidence_ids": [evidence], "cwe": cwe, "url": ws.target + path, **extra})
    if validated:
        store = Store(ws.data)
        try:
            store.conn.execute("UPDATE findings SET review_status='validated' WHERE id=?", (out["finding_id"],))
        finally:
            store.close()
    return out["finding_id"]


def evidence(run_id, ws, path):
    return send(run_id, ws.target + path)["evidence_id"]


def states(ws, run_id):
    store = Store(ws.data)
    try:
        return {s["finding_id"]: s for s in impact_step.state(store, run_id)}
    finally:
        store.close()


def status(run_id):
    return ops.call("coverage_status", {"run_id": run_id})


def test_a_proved_finding_of_a_listed_class_keeps_the_run_open(workspace):
    ws, run_id = start(workspace)
    fid = propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", param="id")
    st = status(run_id)
    assert st["complete"] is False and st["impact_open_total"] == 1
    (item,) = st["impact_open"]
    assert item["finding_id"] == fid and item["vuln_class"] == "sqli" and item["ask"] and item["step"]
    assert any("1 proved findings have no impact step" in why for why in st["incomplete_because"])
    assert states(ws, run_id)[fid]["status"] == "open" and states(ws, run_id)[fid]["by"] is None


def test_an_unproved_finding_and_a_class_that_leads_nowhere_ask_nothing(workspace):
    ws, run_id = start(workspace)
    propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", validated=False, param="id")
    propose(ws, run_id, evidence(run_id, ws, "/search?q=1"), XSS, "/search", param="q")
    st = status(run_id)
    assert st["impact_open_total"] == 0 and st["impact_open"] == []
    assert states(ws, run_id) == {}
    assert not any("impact step" in why for why in st["incomplete_because"])


def test_each_of_the_four_ways_closes_it(workspace):
    ws, run_id = start(workspace)
    # a gained session: the sign-in request is the proof, and the session answers a later request
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    gained = propose(ws, run_id, login["evidence_id"], AUTH, "/login")
    chained = propose(ws, run_id, evidence(run_id, ws, "/item?id=2"), SQLI, "/item", param="id")
    shown = propose(ws, run_id, evidence(run_id, ws, "/item?id=3"), IDOR, "/item", param="n")
    stopped = propose(ws, run_id, evidence(run_id, ws, "/fetch?u=1"), SSRF, "/fetch", param="u")
    reasoned = propose(ws, run_id, evidence(run_id, ws, "/file?f=1"), TRAVERSAL, "/file", param="f")
    got = states(ws, run_id)
    assert {s["status"] for s in got.values()} == {"open"} and len(got) == 5       # the session has answered nothing yet
    assert send(run_id, ws.target + "/account", session="gained:first")["status"] == 200
    assert states(ws, run_id)[gained]["by"] == "gained_session"
    # a finding chained from it
    propose(ws, run_id, evidence(run_id, ws, "/search?q=2"), XSS, "/search", param="q", chained_from=[chained])
    assert states(ws, run_id)[chained]["by"] == "chained_finding"
    # impact evidence that is not the proof's own
    out = ops.call("record_impact", {"run_id": run_id, "finding_id": shown, "outcome": "shown",
                                     "evidence_ids": [evidence(run_id, ws, "/account")]})
    assert out["state"]["status"] == "shown" and out["state"]["by"] == "impact_evidence"
    # a stop line, and a reasoned record
    ops.call("record_stop_line", {"run_id": run_id, "finding_id": stopped, "tier": "inferred", "why_stopped": "stop_line",
                                  "reasons": ["the step would reach beyond the scope"],
                                  "next_step": "fetch an internal address through the server's own request"})
    assert states(ws, run_id)[stopped] == {**states(ws, run_id)[stopped], "status": "stopped", "by": "stop_line"}
    out = ops.call("record_impact", {"run_id": run_id, "finding_id": reasoned, "outcome": "not_permitted", "note": REASON})
    assert out["state"]["status"] == "stopped" and out["impact_open_total"] == 0
    assert {s["status"] for s in states(ws, run_id).values()} == {"shown", "stopped"}
    assert status(run_id)["impact_open_total"] == 0


def test_a_gained_session_of_another_finding_does_not_close_it(workspace):
    ws, run_id = start(workspace)
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    send(run_id, ws.target + "/account", session="gained:first")
    other = propose(ws, run_id, evidence(run_id, ws, "/item?id=2"), SQLI, "/item", param="id")
    assert login["evidence_id"] and states(ws, run_id)[other]["status"] == "open"


def test_shown_needs_evidence_beyond_the_proof_and_a_reason_needs_twenty_characters(workspace):
    ws, run_id = start(workspace)
    proof = evidence(run_id, ws, "/item?id=1")
    fid = propose(ws, run_id, proof, SQLI, "/item", param="id")
    base = {"run_id": run_id, "finding_id": fid}
    assert code(lambda: ops.call("record_impact", {**base, "outcome": "shown"})) == "bad_input"
    assert code(lambda: ops.call("record_impact", {**base, "outcome": "shown", "evidence_ids": [proof]})) == "bad_input"
    assert code(lambda: ops.call("record_impact", {**base, "outcome": "shown", "evidence_ids": ["EV-000000000000"]})) == "bad_input"
    for outcome in ("not_reachable", "not_permitted"):
        assert code(lambda: ops.call("record_impact", {**base, "outcome": outcome, "note": "too short"})) == "bad_input"
        assert code(lambda: ops.call("record_impact", {**base, "outcome": outcome})) == "bad_input"
    assert code(lambda: ops.call("record_impact", {**base, "outcome": "maybe", "note": REASON})) == "bad_input"
    assert code(lambda: ops.call("record_impact", {**base, "finding_id": "F-nothing", "outcome": "not_reachable",
                                                   "note": REASON})) == "finding_not_found"
    assert states(ws, run_id)[fid]["status"] == "open"
    ok = ops.call("record_impact", {**base, "outcome": "not_reachable", "note": REASON})
    assert ok["state"]["status"] == "stopped" and ok["impact_open_total"] == 0


def test_a_finding_that_needs_no_step_cannot_be_given_one(workspace):
    ws, run_id = start(workspace)
    fid = propose(ws, run_id, evidence(run_id, ws, "/search?q=1"), XSS, "/search", param="q")
    assert code(lambda: ops.call("record_impact", {"run_id": run_id, "finding_id": fid, "outcome": "not_reachable",
                                                   "note": REASON})) == "bad_input"


def test_complete_run_refuses_while_a_step_is_open(workspace):
    ws, run_id = start(workspace)
    fid = propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", param="id")
    with pytest.raises(ops.OpError) as e:
        ops.call("complete_run", {"run_id": run_id})
    assert e.value.code == "impact_open" and "record_impact" in str(e.value)
    ops.call("record_impact", {"run_id": run_id, "finding_id": fid, "outcome": "not_permitted", "note": REASON})
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) != "impact_open"


def test_a_hard_stop_still_ends_the_run(workspace):
    ws, run_id = start(workspace)
    propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", param="id")
    ops.call("pause", {"run_id": run_id})
    st = status(run_id)
    assert st["hard_stop"] and st["impact_open_total"] == 1
    out = ops.call("complete_run", {"run_id": run_id})
    assert out["status"] == "finished" and out["reason"].startswith("hard stop")


def test_gate_g12_fails_until_the_step_is_taken(workspace):
    ws, run_id = start(workspace)
    fid = propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", param="id")

    def g12():
        store = Store(ws.data)
        try:
            gates = critique.evaluate_run(store, run_id)[fid]["gates"]
        finally:
            store.close()
        return next(g for g in gates if g["gate"] == "G12")
    assert "G12" in critique.GATES and g12()["result"] == "FAIL" and "record_impact" in g12()["reason"]
    assert any(x["gate"] == "G12" for f in ops.call("critique_findings", {"run_id": run_id})["findings"]
               for x in f["gates"] if x["result"] == "FAIL")
    ops.call("record_impact", {"run_id": run_id, "finding_id": fid, "outcome": "shown",
                               "evidence_ids": [evidence(run_id, ws, "/account")]})
    assert g12()["result"] == "PASS"


def test_the_brief_view_keeps_impact_open_and_the_report_says_what_was_shown(workspace):
    ws, run_id = start(workspace)
    fid = propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", param="id")
    brief = shape("coverage_status", status(run_id))
    assert brief["impact_open_total"] == 1 and brief["impact_open"][0]["finding_id"] == fid
    store = Store(ws.data)
    try:
        assert impact_step.report_lines(store, run_id)[fid].startswith("Impact shown: not yet")
    finally:
        store.close()
    shown = evidence(run_id, ws, "/account")
    ops.call("record_impact", {"run_id": run_id, "finding_id": fid, "outcome": "shown", "evidence_ids": [shown]})
    store = Store(ws.data)
    try:
        assert impact_step.report_lines(store, run_id)[fid] == f"Impact shown: yes ({shown})"
    finally:
        store.close()


def test_the_escalation_brief_carries_the_question_and_the_step(workspace):
    ws, run_id = start(workspace)
    fid = propose(ws, run_id, evidence(run_id, ws, "/item?id=1"), SQLI, "/item", param="id")
    brief = ops.call("plan_escalation", {"finding_id": fid})
    assert brief["impact_step"]["ask"] and brief["impact_step"]["step"] and "impact step" in brief["prompt"]


def test_the_catalog_names_every_class_that_leads_somewhere():
    from airt import coverage
    cat = impact_step.catalog()
    assert set(cat) == {"sqli", "nosqli", "ldap_injection", "xpath_injection", "command_injection", "ssti",
                        "path_traversal", "ssrf", "xxe", "deserialization", "file_upload", "jwt", "auth_session",
                        "account_takeover", "password_reset", "mfa_bypass", "default_credentials", "idor",
                        "mass_assignment", "access_control_matrix", "graphql", "oauth_oidc", "saml"}
    assert set(cat) <= set(coverage.rules()["classes"])
    assert all("stop_line" in e["accepts"] for e in cat.values())
