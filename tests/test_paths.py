"""Stop lines and attack paths: record_stop_line, list_paths, the report section and the leaked-secrets table. A local
HTTP base (the depth tests' fixture); nothing here sends a request beyond that base and nothing is performed."""
import json

import pytest

from airt import escalate, leaks, ops, paths, redact, report_paths, waf
from airt.store import Store

from .conftest import start_args
from .test_depth_floors_and_critique import code, rules_fixture, send, site, sql, start  # noqa: F401

STEP = "read the exported configuration of the second system with the credentials this response shows"
KEYS = {"stop_id", "finding_id", "asset", "next_step", "performed", "tier", "why_stopped", "reasons", "evidence_ids",
        "opens", "establishes"}


def finding(run_id, base, title, path, ev, parents=None, cwe="CWE-89"):
    body = {"run_id": run_id, "title": title, "severity": "high", "evidence_ids": [ev], "cwe": cwe, "url": base + path}
    if parents:
        body["chained_from"] = parents
    return ops.call("propose_finding", body)["finding_id"]


def stop(run_id, fid, **kw):
    args = {"run_id": run_id, "finding_id": fid, "next_step": STEP, "tier": "observed", "why_stopped": "stop_line", **kw}
    return ops.call("record_stop_line", args)


def events(ws, run_id):
    return [json.loads(r["payload_json"]) for r in sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type=? "
                                                         "ORDER BY id", run_id, paths.EVENT)]


@pytest.fixture
def run(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    ev = send(run_id, site + "/area")["evidence_id"]
    return ws, run_id, ev, site


# ---------------------------------------------------------------- record_stop_line
def test_a_stop_line_is_recorded_and_read_back(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Key in a response", "/a", ev)
    out = stop(run_id, a, tier="inferred", reasons=["the key is shaped like a cloud key", "no live check was made"],
               evidence_ids=[ev], asset="svc:10.0.0.7:8080", opens="read access to the second system's exports")
    assert set(out) == KEYS | {"run_id"} and out["stop_id"].startswith("SL-") and len(out["stop_id"]) == 11
    assert out["performed"] is False and out["asset"] == "svc:10.0.0.7:8080" and out["evidence_ids"] == [ev]
    (ev_payload,) = events(ws, run_id)
    assert set(ev_payload) == KEYS and ev_payload["performed"] is False and ev_payload["tier"] == "inferred"
    store = Store(ws.data)
    try:
        assert paths.stop_lines(store, run_id) == [ev_payload]
    finally:
        store.close()
    assert "performed" not in ops.OPS["record_stop_line"].optional + ops.OPS["record_stop_line"].required
    assert stop(run_id, a)["asset"].endswith("/a")                               # the finding's address by default


def test_every_refusal(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Key in a response", "/a", ev)
    dup = finding(run_id, base, "Same again", "/dup", ev)
    sql(ws, "UPDATE findings SET review_status='false_positive' WHERE id=?", dup)
    assert code(lambda: stop(run_id, "F-nope")) == "finding_not_found"
    assert code(lambda: stop(run_id, dup)) == "bad_input"
    assert code(lambda: stop(run_id, a, next_step="too short")) == "bad_input"
    assert code(lambda: stop(run_id, a, next_step="x" * 401)) == "bad_input"
    assert code(lambda: stop(run_id, a, tier="certain")) == "bad_input"
    assert code(lambda: stop(run_id, a, why_stopped="bored")) == "bad_input"
    assert code(lambda: stop(run_id, a, tier="inferred")) == "bad_input"          # no reasons
    assert code(lambda: stop(run_id, a, tier="assumed", reasons=[])) == "bad_input"
    assert code(lambda: stop(run_id, a, reasons=["r"] * 7)) == "bad_input"
    assert code(lambda: stop(run_id, a, evidence_ids=["EV-nope"])) == "bad_input"
    assert code(lambda: ops.call("record_stop_line", {"run_id": run_id, "finding_id": a, "next_step": STEP,
                                                      "tier": "observed", "why_stopped": "stop_line",
                                                      "performed": True})) == "bad_input"      # there is no such input
    assert events(ws, run_id) == []                                              # nothing was recorded
    other = ops.call("start_engagement", dict(start_args(ws), target_url=base))
    assert code(lambda: stop(other["run_id"], a)) == "finding_not_found"          # a finding of another run


def test_model_text_is_scrubbed_before_it_is_stored(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Key in a response", "/a", ev)
    redact.register("hunter2-registered-secret")                   # a value AIRT already knows must not be stored
    try:
        out = stop(run_id, a, tier="assumed", reasons=["it holds hunter2-registered-secret"],
                   next_step=STEP + " using hunter2-registered-secret", opens="hunter2-registered-secret", asset="hunter2-registered-secret")
    finally:
        redact.clear()
    assert "hunter2-registered-secret" not in json.dumps(out) and "hunter2-registered-secret" not in json.dumps(
        events(ws, run_id))


def test_a_repeated_record_replaces_the_earlier_one(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Key in a response", "/a", ev)
    first = stop(run_id, a, tier="assumed", reasons=["typical for this stack"])
    second = stop(run_id, a, tier="observed", why_stopped="scope", next_step="  " + STEP.upper() + "  ")
    other = stop(run_id, a, next_step="open the admin console of the second system with the same key")
    assert len(events(ws, run_id)) == 3
    store = Store(ws.data)
    try:
        lines = paths.stop_lines(store, run_id)
    finally:
        store.close()
    assert [x["stop_id"] for x in lines] == [second["stop_id"], other["stop_id"]] and first["stop_id"] not in str(lines)
    assert lines[0]["tier"] == "observed" and lines[0]["why_stopped"] == "scope"


# ---------------------------------------------------------------- paths
def test_paths_for_chains_lone_findings_two_parents_and_cycles(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Injection in search", "/a", ev)
    b = finding(run_id, base, "Admin area readable", "/b", ev, [a], cwe="CWE-284")
    c = finding(run_id, base, "Key in the admin export", "/c", ev, [b], cwe="CWE-200")
    lone = finding(run_id, base, "Debug page", "/lone", ev, cwe="CWE-215")
    nothing = finding(run_id, base, "Missing header", "/none", ev, cwe="CWE-693")
    s_c = stop(run_id, c, tier="inferred", reasons=["the key names a second system"])["stop_id"]
    s_lone = stop(run_id, lone)["stop_id"]
    store = Store(ws.data)
    try:
        found = paths.paths(store, run_id)
    finally:
        store.close()
    chain = [p for p in found if p["steps"][0]["finding_id"] == a]
    assert len(chain) == 1 and [s["finding_id"] for s in chain[0]["steps"]] == [a, b, c]
    assert [s["hop"] for s in chain[0]["steps"]] == [0, 1, 2]
    assert set(chain[0]["steps"][0]) == {"hop", "finding_id", "title", "severity", "vuln_class", "review_status", "url",
                                         "evidence_ids", "claim_level"} and chain[0]["steps"][0]["evidence_ids"] == [ev]
    assert chain[0]["steps"][1]["url"] == base + "/b" and [x["stop_id"] for x in chain[0]["stop_lines"]] == [s_c]
    (single,) = [p for p in found if p["steps"][0]["finding_id"] == lone]
    assert len(single["steps"]) == 1 and [x["stop_id"] for x in single["stop_lines"]] == [s_lone]
    assert nothing not in {s["finding_id"] for p in found for s in p["steps"]}
    # a stop line on an earlier step travels with the chain, marked with its finding id
    s_b = stop(run_id, b, next_step="use the admin session to create a second administrator account")["stop_id"]
    # a chain with no stop line at all, and a finding with two parents
    d = finding(run_id, base, "Second entry", "/d", ev, cwe="CWE-79")
    e = finding(run_id, base, "Joint result", "/e", ev, [d, c], cwe="CWE-639")
    store = Store(ws.data)
    try:
        found = paths.paths(store, run_id)
    finally:
        store.close()
    by_root = {}
    for p in found:
        by_root.setdefault(p["steps"][0]["finding_id"], []).append([s["finding_id"] for s in p["steps"]])
    assert by_root[a] == [[a, b, c, e]] and by_root[d] == [[d, e]]
    (long_one,) = [p for p in found if p["steps"][0]["finding_id"] == a]
    assert [(x["stop_id"], x["finding_id"]) for x in long_one["stop_lines"]] == [(s_b, b), (s_c, c)]
    (no_stop,) = [p for p in found if p["steps"][0]["finding_id"] == d]
    assert no_stop["stop_lines"] == []
    # a cycle has no root: it still gives one path and does not loop
    sql(ws, "UPDATE findings SET chained_from=? WHERE id=?", json.dumps([c]), a)
    store = Store(ws.data)
    try:
        found = paths.paths(store, run_id)
    finally:
        store.close()
    assert any([s["finding_id"] for s in p["steps"]][:3] == [a, b, c] for p in found)
    assert all(len({s["finding_id"] for s in p["steps"]}) == len(p["steps"]) for p in found)


def test_dead_findings_are_not_on_a_path(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Injection in search", "/a", ev)
    b = finding(run_id, base, "Admin area readable", "/b", ev, [a], cwe="CWE-284")
    sql(ws, "UPDATE findings SET review_status='duplicate' WHERE id=?", b)
    store = Store(ws.data)
    try:
        assert paths.paths(store, run_id) == []
    finally:
        store.close()


def test_list_paths_counts_and_controls(run):
    ws, run_id, ev, base = run
    quiet = ops.call("list_paths", {"run_id": run_id})
    assert quiet == {"run_id": run_id, "count": 0, "paths": [], "controls": {"waf": None},
                     "leads": {"secrets": 0, "components": 0}, "note": paths.NOTE}
    a = finding(run_id, base, "Injection in search", "/a", ev)
    stop(run_id, a)
    store = Store(ws.data)
    try:
        store.emit(run_id, "secret.seen", {"url": base + "/a", "kind": "api key", "rule": "r", "masked": "AKIA...(20)",
                                           "fingerprint": "f1", "opens": "the cloud account", "evidence_id": ev})
        store.emit(run_id, waf.EVENT, {"url": base + "/x", "method": "GET", "waf": "AWS WAF", "rule": "r",
                                       "test_class": "sqli", "test_param": "q", "test_family": "f", "evidence_id": ev})
        store.emit(run_id, "component.seen", {"component": "jquery", "version": "1.12.4", "ecosystem": "npm",
                                              "how": "url", "confidence": "read", "url": base + "/j.js",
                                              "evidence_id": ev})
    finally:
        store.close()
    out = ops.call("list_paths", {"run_id": run_id})
    assert out["count"] == 1 and out["leads"]["secrets"] == 1 and out["leads"]["components"] >= 1
    assert out["controls"]["waf"]["blocks"] == 1 and out["controls"]["waf"]["by_waf"] == {"AWS WAF": 1}
    assert "record_stop_line" in out["note"] and "performed" in out["note"]


def test_both_operations_are_registered_as_passive():
    for name in ("record_stop_line", "list_paths"):
        assert ops.OPS[name].exposure == "passive" and not ops.OPS[name].human_only
    assert ops.OPS["list_paths"].required == ("run_id",)
    assert ops.OPS["record_stop_line"].required == ("run_id", "finding_id", "next_step", "tier", "why_stopped")


# ---------------------------------------------------------------- the report
def build(run_id, formats="md,json,html"):
    res = ops.call("build_report", {"run_id": run_id, "formats": formats})
    return {f: open(res["files"][f], "rb").read().decode("utf-8", "replace") if f != "docx" else res["files"][f]
            for f in formats.split(",")}


def planted_report(run, secrets=True, blocks=True):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Injection in search", "/a", ev)
    b = finding(run_id, base, "Key in the admin export", "/b", ev, [a], cwe="CWE-200")
    lone = finding(run_id, base, "Debug page", "/lone", ev, cwe="CWE-215")
    stop(run_id, b, tier="inferred", reasons=["the key names a second system", "the name resolves inside scope"],
         evidence_ids=[ev], opens="read access to the second system's exports", asset="svc:10.0.0.7:8080")
    stop(run_id, lone, tier="observed", why_stopped="hop_limit", next_step="open the console linked from the debug page")
    store = Store(ws.data)
    try:
        if secrets:
            store.emit(run_id, "secret.seen", {"url": base + "/b", "kind": "cloud access key", "rule": "r",
                                               "masked": "AKIA...(20)", "fingerprint": "f1", "opens": "the cloud account",
                                               "evidence_id": ev})
        if blocks:
            for _ in range(3):
                store.emit(run_id, waf.EVENT, {"url": base + "/x", "method": "GET", "waf": "AWS WAF", "rule": "r",
                                               "test_class": "sqli", "test_param": "q", "test_family": "f",
                                               "evidence_id": ev})
    finally:
        store.close()
    return a, b, lone


def test_the_report_has_an_attack_paths_section_in_all_three_formats(run):
    docx = pytest.importorskip("docx")
    ws, run_id, ev, base = run
    a, b, lone = planted_report(run)
    out = build(run_id, "md,json,html,docx")
    d = json.loads(out["json"])
    assert [[s["finding_id"] for s in p["steps"]] for p in d["attack_paths"]] == [[a, b], [lone]]
    assert d["controls"]["waf"]["blocks"] == 3 and len(d["secret_leads"]) == 1
    assert all(x["performed"] is False for p in d["attack_paths"] for x in p["stop_lines"])
    for key in ("attack_paths", "controls", "secret_leads"):
        assert key in d["schema_doc"]
    md = out["md"]
    assert md.index("## Attack surface") < md.index("## Attack paths") < md.index("## Components" if "## Components" in md
                                                                                  else "## Leaked secrets (masked)")
    assert "### Path 1: Injection in search" in md and "### Path 2: Debug page" in md
    assert f"1. {a}, Injection in search, high, {base}/a" in md and f"2. {b}, Key in the admin export, high" in md
    for label in ("How AIRT got here", "What it saw", "Next step (inferred, not performed)", "Confidence",
                  "Why AIRT stopped"):
        assert md.count(f"**{label}:**") == 2, label
    assert f"**How AIRT got here:** {a} -> {b}" in md and f"**What it saw:** {ev}" in md
    assert "It would give an attacker: read access to the second system's exports" in md
    assert "**Confidence:** inferred: the key names a second system; the name resolves inside scope" in md
    assert "the engagement rule is to prove the step is possible and leave it untaken" in md and "the approved hop limit" in md
    assert "a firewall blocked 3 request(s) (AWS WAF: 3)" in md and "not counted as tests" in md
    page = out["html"]
    assert page.index("<h2>Attack surface</h2>") < page.index("<h2>Attack paths</h2>") < page.index("<h2>Coverage summary</h2>")
    assert "<h3>Path 1: Injection in search</h3><ol><li>" in page and "<b>Why AIRT stopped:</b>" in page
    assert "Next step (inferred, not performed)" in page and "a firewall blocked 3 request(s)" in page
    word = docx.Document(out["docx"])
    heads = [p.text for p in word.paragraphs if p.style.name.startswith("Heading")]
    assert "Attack paths" in heads and "Path 1: Injection in search" in heads and "Leaked secrets (masked)" in heads
    text = "\n".join(p.text for p in word.paragraphs)
    assert "Why AIRT stopped: the approved hop limit" in text and "Confidence: inferred: the key names" in text
    assert heads.index("Attack paths") < heads.index("Leaked secrets (masked)")


def test_a_chain_without_a_stop_line_says_so(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Injection in search", "/a", ev)
    finding(run_id, base, "Admin area readable", "/b", ev, [a], cwe="CWE-284")
    out = build(run_id)
    assert report_paths.NO_STOP in out["md"] and report_paths.NO_STOP in out["html"]
    assert json.loads(out["json"])["attack_paths"][0]["stop_lines"] == []


def test_the_secrets_table_shows_only_the_masked_form(run):
    ws, run_id, ev, base = run
    planted_report(run, blocks=False)
    out = build(run_id)
    md, page = out["md"], out["html"]
    assert md.index("## Leaked secrets (masked)") > md.index("## Attack paths")
    assert "| cloud access key | AKIA...(20) | " + base + "/b | the cloud account |" in md
    assert "<h2>Leaked secrets (masked)</h2>" in page and "<td>AKIA...(20)</td>" in page
    assert "firewall blocked" not in md                                          # no blocks: no controls paragraph
    store = Store(ws.data)
    try:
        leads = leaks.leads(store, run_id)
    finally:
        store.close()
    assert set(json.loads(out["json"])["secret_leads"][0]) == set(leads[0])


def test_no_paths_and_no_blocks_means_no_section_and_empty_keys(run):
    ws, run_id, ev, base = run
    finding(run_id, base, "Missing header", "/none", ev, cwe="CWE-693")
    out = build(run_id)
    d = json.loads(out["json"])
    assert d["attack_paths"] == [] and d["controls"] == {"waf": None} and d["secret_leads"] == []
    for text in (out["md"], out["html"]):
        assert "Attack paths" not in text and "Leaked secrets" not in text


# ---------------------------------------------------------------- the escalation brief
def test_the_escalation_brief_asks_for_stop_lines_and_carries_the_recorded_ones(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Injection in search", "/a", ev)
    other = finding(run_id, base, "Debug page", "/lone", ev, cwe="CWE-215")
    assert ops.call("plan_escalation", {"finding_id": a})["stop_lines"] == []
    mine = stop(run_id, a)
    stop(run_id, other)
    brief = ops.call("plan_escalation", {"finding_id": a})
    assert "record_stop_line" in brief["prompt"]
    assert "credentials, another system, a change of state" in brief["prompt"]
    assert [x["stop_id"] for x in brief["stop_lines"]] == [mine["stop_id"]]
    assert escalate.paths is paths


# ---------------------------------------------------------------- what the evidence establishes, and claim levels
def test_establishes_is_one_of_three_separate_claims_and_needs_observed_evidence(run):
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Internal address in a response", "/a", ev)
    assert paths.ESTABLISHES == ("reach", "access", "permission")
    assert stop(run_id, a)["establishes"] is None                                        # optional
    plain = dict(report_paths.stop_lines_for(ops.call("list_paths", {"run_id": run_id})["paths"][0])[0][1])
    assert "What the evidence establishes" not in plain
    out = stop(run_id, a, evidence_ids=[ev], establishes="Reach")                        # replaces the record above
    assert out["establishes"] == "reach"
    assert code(lambda: stop(run_id, a, evidence_ids=[ev], establishes="owned")) == "bad_input"
    assert code(lambda: stop(run_id, a, establishes="access")) == "bad_input"            # no evidence that shows it
    assert code(lambda: stop(run_id, a, tier="inferred", reasons=["it looks open"], evidence_ids=[ev],
                             establishes="access")) == "bad_input"                       # inferred is not seen
    (p,) = ops.call("list_paths", {"run_id": run_id})["paths"]
    ((line, rows),) = report_paths.stop_lines_for(p)
    assert line["establishes"] == "reach" and dict(rows)["What the evidence establishes"].startswith("reach: ")
    assert "let an attacker in" in dict(rows)["What the evidence establishes"]


def row_of(ws, finding_id):
    return dict(sql(ws, "SELECT * FROM findings WHERE id=?", finding_id)[0])


def test_claim_level_is_discovered_then_verified_then_demonstrated(run):
    from airt import findings
    ws, run_id, ev, base = run
    a = finding(run_id, base, "Order of another customer", "/a", ev)
    level = lambda: next(f for f in ops.call("list_findings", {"run_id": run_id})["findings"]     # noqa: E731
                         if f["finding_id"] == a)["claim_level"]
    assert findings.CLAIM_LEVELS == ("discovered", "verified", "demonstrated") and level() == "discovered"
    store = Store(ws.data)
    try:
        store.emit(run_id, "state_change.sent", {"finding_id": a, "decision_id": "D-0", "evidence_id": ev, "status": 403})
    finally:
        store.close()
    sql(ws, "UPDATE findings SET review_status='validated' WHERE id=?", a)
    assert level() == "discovered"                     # validated with no control request on record proves nothing yet
    store = Store(ws.data)
    try:
        store.emit(run_id, "finding.validated", {"finding_id": a, "checks": {"control": {"ok": True}}})
    finally:
        store.close()
    assert level() == "verified"                       # validated with a control; the refused change shows nothing
    sql(ws, "UPDATE findings SET review_status='proposed' WHERE id=?", a)
    store = Store(ws.data)
    try:
        store.emit(run_id, "state_change.sent", {"finding_id": a, "decision_id": "D-1", "evidence_id": ev, "status": 201})
    finally:
        store.close()
    assert level() == "discovered"                     # an approved change on an unproved finding proves nothing yet
    sql(ws, "UPDATE findings SET review_status='validated' WHERE id=?", a)
    assert level() == "demonstrated"
    b = finding(run_id, base, "Second issue", "/b", ev, parents=[a])
    sql(ws, "UPDATE findings SET review_status='confirmed' WHERE id=?", b)             # confirmed needs no control
    (p,) = ops.call("list_paths", {"run_id": run_id})["paths"]
    assert [s["claim_level"] for s in p["steps"]] == ["demonstrated", "verified"]
    sql(ws, "UPDATE findings SET review_status='validated' WHERE id=?", b)
    (p,) = ops.call("list_paths", {"run_id": run_id})["paths"]
    assert [s["claim_level"] for s in p["steps"]] == ["demonstrated", "discovered"]   # validated, no control for b
    store = Store(ws.data)
    try:
        assert findings.controlled_ids(store, run_id) == {a}
        assert findings.claim_level(row_of(ws, b), set(), findings.controlled_ids(store, run_id)) == "discovered"
        assert findings.claim_level(row_of(ws, b), set(), {b}) == "verified"
        assert findings.claim_level(row_of(ws, b), {b}, set()) == "demonstrated"
    finally:
        store.close()
    sql(ws, "UPDATE findings SET review_status='confirmed' WHERE id=?", b)
    sql(ws, "UPDATE findings SET review_status='false_positive' WHERE id=?", b)
    row = dict(sql(ws, "SELECT * FROM findings WHERE id=?", b)[0])
    assert findings.claim_level(row, {b}) == "discovered"


# ---------------------------------------------------------------- the analyst's hop limit
def test_a_chain_stops_at_the_hop_limit_the_analyst_set(run):
    ws, run_id, ev, base = run
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nhop_limit: 1\n", encoding="utf-8")
    sql(ws, "UPDATE runs SET manifest_digest=? WHERE run_id=?", __import__("hashlib").sha256(ws.manifest.read_bytes()).hexdigest(), run_id)
    a = finding(run_id, base, "First step", "/a", ev)
    b = finding(run_id, base, "Second step", "/b", ev, parents=[a])                # hop 1: inside the limit
    assert code(lambda: finding(run_id, base, "Third step", "/c", ev, parents=[b])) == "hop_limit"
    assert code(lambda: finding(run_id, base, "Third step", "/c", ev, parents=[a, b])) == "hop_limit"   # the longest chain counts
    assert finding(run_id, base, "Another second step", "/d", ev, parents=[a])     # a sibling at hop 1 is fine
    out = stop(run_id, b, why_stopped="hop_limit")                                 # the untaken step is still recorded
    assert out["why_stopped"] == "hop_limit" and out["performed"] is False


@pytest.mark.parametrize("value", [-1, 13, True, "2", 1.5])
def test_a_bad_hop_limit_is_refused(value):
    import yaml
    from pathlib import Path

    from airt.scope import Scope

    from .conftest import KIT
    data = yaml.safe_load((KIT / "projects" / "demo" / "engagements" / "demo-local.yaml").read_text(encoding="utf-8"))
    assert Scope(dict(data), "d", Path("x.yaml")).hop_limit is None
    assert Scope(dict(data, hop_limit=0), "d", Path("x.yaml")).hop_limit == 0
    data["hop_limit"] = value
    assert code(lambda: Scope(data, "d", Path("x.yaml"))) == "bad_manifest"
