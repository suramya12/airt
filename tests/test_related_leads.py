"""Related leads: what lies beside a run's own work list, labelled, tagged and never an order.

The Stop hook and `coverage_status` carry a separate "Related leads" list: chain ideas from the run's own
findings, sibling runs of the same engagement, and other runs on the same data folder. Each lead names the run
it came from and whether it is in this run's scope. A lead outside the scope is shown with the way to ask for
it and never appears in `Next:`. No network."""
import json

from airt import brief, coverage, findings, guard, leads, ops
from airt.store import Store

from .conftest import free_port, start_args
from .test_authz import authorize
from .test_coverage_report import WSTG, auto


def start(ws):
    run_id = ops.call("start_engagement", start_args(ws, WSTG))["run_id"]
    authorize(run_id)
    return run_id


def other_engagement(ws):
    """A second engagement on the same data folder whose origin the first one's scope does not hold."""
    port = free_port()
    text = ws.manifest.read_text(encoding="utf-8").replace("engagement_id: demo-local", "engagement_id: other-local")
    (ws.manifest.parent / "other-local.yaml").write_text(text.replace(str(ws.port), str(port)), encoding="utf-8")
    origin = f"https://localhost:{port}"
    run_id = ops.call("start_engagement", {**start_args(ws, WSTG), "target_url": origin,
                                           "scope_id": "other-local"})["run_id"]
    authorize(run_id)
    return run_id, origin


def surface(run_id, path, param="q"):
    return ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": path, "params": [param]})


def names(session_id, run_id, ws):
    ok, _ = guard.decide({"session_id": session_id, "tool_name": "mcp__airt__authz_status",
                          "tool_input": {"run_id": run_id}, "cwd": str(ws.projects)}, "claude")
    assert ok


def hook(capsys, session_id):
    assert coverage.hook_stop_main(json.dumps({"hook_event_name": "Stop", "session_id": session_id})) == 0
    return capsys.readouterr().out


def related(ws, run_id):
    store = Store(ws.data)
    try:
        return leads.related(store, run_id)["related_leads"]
    finally:
        store.close()


def finding(ws, run_id, title, cwe, path, param=""):
    store = Store(ws.data)
    try:
        return findings.record_finding(store, run_id, source="model", adapter="send_request", live_or_fixture="live",
                                       title=title, severity="high", cwe=cwe, url=ws.target + path, param=param,
                                       extra={"source_kind": "model"})["id"]
    finally:
        store.close()


def test_a_session_at_a_hard_stop_ends_and_sees_the_other_run_only_as_a_related_lead(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine = start(ws)
    names("session-x", mine, ws)
    other, origin = other_engagement(ws)
    names("session-y", other, ws)
    surface(other, "/search")                                             # the other run has open cells
    ops.call("pause", {"run_id": mine})                                   # session X's run: a hard stop
    out = json.loads(hook(capsys, "session-x"))
    assert "decision" not in out                                          # the turn ends
    text = out["systemMessage"]
    assert "Related leads (not tested" in text and "Next:" not in text
    assert other in text and origin in text and "out of scope" in text and "needs analyst approval" in text
    assert hook(capsys, "session-x") == ""                                # said once, until the leads change
    surface(other, "/orders")
    assert hook(capsys, "session-x") == ""                                # a count that moved is not a new lead
    finding(ws, mine, "SQL injection in the sign-in form", "89", "/login", "username")
    finding(ws, mine, "Administration API answers any signed-in user", "862", "/api/admin/users")
    assert "propose_finding" in json.loads(hook(capsys, "session-x"))["systemMessage"]   # a new lead is said
    assert hook(capsys, "session-z") == ""                                # a session with no run hears nothing


def test_a_lead_outside_the_scope_never_appears_in_next(workspace):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine = start(ws)
    names("session-x", mine, ws)
    surface(mine, "/account/search")
    other, origin = other_engagement(ws)
    surface(other, "/search")
    store = Store(ws.data)
    try:
        d = coverage.gate_decision(store, session_id="session-x")
    finally:
        store.close()
    assert d["block"] and d["run_id"] == mine
    work, label, beside = d["reason"].partition("Related leads (not tested")
    assert label and "Next:" in work and "Next:" not in beside
    assert origin not in work and other not in work                       # the order is about this run only
    assert origin in beside and other in beside and "out of scope" in beside
    st = ops.call("coverage_status", {"run_id": mine})
    lead = next(x for x in st["related_leads"] if x["from_run"] == other)
    assert lead["kind"] == "other_run" and lead["scope"] == "out of scope" and lead["needs"] == "analyst approval"
    assert "request_scope_amendment" in lead["to_test"] and origin in lead["to_test"] and mine in lead["to_test"]
    assert "same data folder" in lead["basis"] and any(b.startswith("shared host") for b in lead["basis"])
    assert not [g for g in st["next"] if origin in (g["example_url"] or "")]
    short = brief.coverage_status(st)                                     # the brief view keeps the tag and the source
    assert [(x["from_run"], x["scope"]) for x in short["related_leads"]] == \
        [(x["from_run"], x["scope"]) for x in st["related_leads"]][:len(short["related_leads"])]


def test_two_findings_that_fit_together_give_a_chain_lead(workspace):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine = start(ws)
    way_in = finding(ws, mine, "SQL injection in the sign-in form", "89", "/login", "username")
    assert related(ws, mine) == []                                        # one finding alone chains with nothing
    target = finding(ws, mine, "Administration API answers any signed-in user", "862", "/api/admin/users")
    chain = [x for x in related(ws, mine) if x["kind"] == "chain"]
    assert len(chain) == 1 and chain[0]["findings"] == [way_in, target]
    assert chain[0]["scope"] == "in scope" and chain[0]["from_run"] == mine and "to_test" not in chain[0]
    assert way_in in chain[0]["lead"] and target in chain[0]["lead"] and "propose_finding" in chain[0]["lead"]
    assert "SQL injection in the sign-in form" not in chain[0]["lead"]    # a title is the target's text: never an order
    store = Store(ws.data)
    try:
        with store.tx():                                                  # the pair was tested and linked: no lead left
            store.conn.execute("UPDATE findings SET chained_from=? WHERE id=?", (json.dumps([way_in]), target))
        assert [x for x in leads.related(store, mine)["related_leads"] if x["kind"] == "chain"] == []
        with store.tx():
            store.conn.execute("UPDATE findings SET chained_from=NULL, review_status='false_positive' WHERE id=?",
                               (target,))
        assert leads.related(store, mine)["related_leads"] == []          # a refuted finding chains with nothing
    finally:
        store.close()


def test_a_sibling_run_of_the_same_engagement_is_an_in_scope_lead(workspace):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine, sibling = start(ws), start(ws)
    surface(mine, "/account/search")
    surface(sibling, "/account/search")
    surface(sibling, "/reports")
    lead = next(x for x in related(ws, mine) if x["from_run"] == sibling)
    assert lead["kind"] == "same_engagement" and lead["scope"] == "in scope" and "to_test" not in lead
    assert lead["surfaces"] == ["GET /reports"] and "add_surface" in lead["lead"]
    store = Store(ws.data)
    try:
        with store.tx():                                                  # a run with nothing left and nothing found
            store.conn.execute("DELETE FROM coverage WHERE run_id=?", (sibling,))
            store.conn.execute("DELETE FROM surface WHERE run_id=?", (sibling,))
        assert [x for x in leads.related(store, mine)["related_leads"] if x["from_run"] == sibling] == []
    finally:
        store.close()


def test_the_chain_rules_name_only_classes_the_catalog_has():
    known = set(coverage.rules()["classes"])
    seen = set()
    for r in leads.chain_rules():
        assert r["id"] not in seen and r["lead"].strip()
        seen.add(r["id"])
        assert set(r["first"]) <= known and set(r["second"]) <= known and r["first"] and r["second"]


def test_the_report_keeps_the_leads_of_this_engagement_and_no_other(workspace):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine = start(ws)
    read = lambda res, kind: open(res["files"][kind], encoding="utf-8").read()   # noqa: E731
    res = ops.call("build_report", {"run_id": mine, "formats": "md,html,json"})
    assert "Related leads (not tested)" not in read(res, "md") + read(res, "html")   # no lead: no appendix
    assert json.loads(read(res, "json"))["related_leads"] == {"total": 0, "leads": [], "left_out": 0}
    way_in = finding(ws, mine, "SQL injection in the sign-in form", "89", "/login", "username")
    target = finding(ws, mine, "Administration API answers any signed-in user", "862", "/api/admin/users")
    sibling = start(ws)
    surface(sibling, "/reports")
    other, origin = other_engagement(ws)                                  # another engagement on the data folder
    surface(other, "/search")
    assert [x for x in related(ws, mine) if x["from_run"] == other]       # the tester is told about it
    res = ops.call("build_report", {"run_id": mine, "formats": "md,html,docx,json"})
    import docx
    document = docx.Document(res["files"]["docx"])
    word = "\n".join([p.text for p in document.paragraphs]
                     + [c.text for t in document.tables for row in t.rows for c in row.cells])
    assert "Related leads (not tested)" in word and "GET /reports" in word and origin not in word
    for text, heading in ((read(res, "md"), "## "), (read(res, "html"), "<h3>")):
        part = text.split(heading + "Related leads (not tested)")[1].split(heading)[0]   # the appendix alone
        assert way_in in part and target in part and sibling in part and "GET /reports" in part
        assert "propose_finding" not in part and "add_surface" not in part   # a reader runs no operation
        assert other not in part and "other-local" not in part and origin not in text
    data = json.loads(read(res, "json"))
    assert "related_leads" in data["schema_doc"]
    kept = data["related_leads"]
    assert [x["kind"] for x in kept["leads"]] == ["chain", "same_engagement"] and kept["total"] == 2
    assert kept["left_out"] == 1                                          # counted, never named
    assert kept["leads"][0]["findings"] == [way_in, target] and kept["leads"][1]["from_run"] == sibling
    assert all(x["scope"] == "in scope" for x in kept["leads"])
    assert other not in json.dumps(kept) and origin not in read(res, "json")
