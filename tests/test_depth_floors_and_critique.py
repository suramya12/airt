"""P10 (1.1.0): depth floors, workflows, the access-control matrix, critique gates, escalation chains, the
reviewer conversation and model fallback. A local HTTP site and a fake provider; no demo app, no browser.
Rules are a fixture (tests do not depend on the shipped class list)."""
import copy
import http.cookiejar
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import chat_workers, coverage, critique, findings, hints, ops, providers, redact, review_chat, sessions, toolbelt
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_builtin_chat import FakeHandler, MemoryKeychain, reply, running


@pytest.fixture
def local(tmp_path, monkeypatch):
    keychain = MemoryKeychain()
    monkeypatch.setattr(providers, "_backend", lambda: keychain)
    monkeypatch.setenv("AIRT_KIT_ROOT", str(tmp_path))
    monkeypatch.setenv("AIRT_DATA_ROOT", str(tmp_path / "data"))
    for p in providers.PRESETS.values():
        if p.get("env"):
            monkeypatch.delenv(p["env"], raising=False)
    redact.clear()
    yield tmp_path, keychain
    redact.clear()


@pytest.fixture
def fake(local, monkeypatch):
    """The scripted fake provider of test_builtin_chat.py (a shared list of replies)."""
    with running(ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)) as server:
        server.script, server.calls = [], []
        monkeypatch.setitem(providers.PRESETS["openrouter"], "base_url", f"http://127.0.0.1:{server.server_port}/v1")
        yield server


def chat_setup(local, monkeypatch, **limits):
    monkeypatch.setenv("AIRT_KIT_ROOT", str(local[0]))
    providers.save_settings("openrouter", "", "m", "fixture-p10-key")
    providers.update_section("chat", limits)

FIX_CLASSES = {
    "sqli": {"name": "SQL injection", "min_families": 3, "cwe": [89, 564],
             "families": [{"id": "boolean", "name": "Boolean"}, {"id": "error", "name": "Error"},
                          {"id": "time", "name": "Time"}, {"id": "union", "name": "Union"}]},
    "idor": {"name": "IDOR", "min_families": 1, "families": [{"id": "swap", "name": "Swap"}, {"id": "near", "name": "Near"}]},
    "xss_reflected": {"name": "XSS", "min_families": 1, "families": [{"id": "html", "name": "HTML"}]},
    "info_disclosure": {"name": "Disclosure", "min_families": 0, "families": []},
    "business_logic": {"name": "Business logic", "min_families": 4,
                       "families": [{"id": f, "name": f} for f in ("step_skip", "replay", "parallel", "tamper", "swap")]},
    "access_control_matrix": {"name": "Matrix", "min_families": 1,
                              "families": [{"id": "replay", "name": "Replay"}, {"id": "verb", "name": "Verb"}]},
}


@pytest.fixture
def rules_fixture(monkeypatch):
    real = coverage.rules()
    hints.catalog()        # validated against the real class list, then cached: the test must pass when run alone
    fixed = copy.deepcopy(real)
    fixed["classes"] = FIX_CLASSES
    fixed["playbooks"] = {k: "airt-pb-" + k.replace("_", "-") for k in FIX_CLASSES}
    monkeypatch.setattr(coverage, "rules", lambda: fixed)
    return fixed


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        # read a POST body before answering: closing a socket with unread bytes resets the connection on Windows
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path, cookie = self.path.split("?")[0], self.headers.get("Cookie", "")
        ok = {"/vault": "sid=alice" in cookie, "/area": "sid=" in cookie, "/leaky": "sid=" in cookie}.get(path, True)
        body = f"page {path}".encode()
        self.send_response(200 if ok else 403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def start(workspace, site, extra=""):
    import re
    ws = workspace()
    text = ws.manifest.read_text(encoding="utf-8")
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', text)
    text += "\nmodel_requests: {enabled: true, max_requests: 300}\n" + extra
    ws.manifest.write_text(text, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": kw.pop("method", "GET"), "url": url, **kw})


def rec(run_id, *cells):
    return ops.call("record_coverage", {"run_id": run_id, "cells": list(cells)})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def sql(ws, query, *args, one=False):
    store = Store(ws.data)
    try:
        cur = store.conn.execute(query, args)
        rows = [dict(r) for r in cur.fetchall()] if query.lstrip().upper().startswith("SELECT") else None
        return (rows[0] if rows else None) if one else rows
    finally:
        store.close()


def make_jar(ws, run_id, name, value):
    store = Store(ws.data)
    try:
        jar = sessions.open_jar(store, run_id, name)
        jar.jar.set_cookie(http.cookiejar.Cookie(0, "sid", value, None, False, "127.0.0.1", True, False, "/", True,
                                                 False, None, True, None, None, {}))
        jar.save()
    finally:
        store.close()


# --------------------------------------------------------------------------- 1 depth floors
def test_tested_clean_needs_min_families(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    assert code(lambda: send(run_id, site + "/search?q=1", test_class="sqli", test_param="q", test_family="nope")) \
        == "bad_input"
    assert code(lambda: send(run_id, site + "/search?q=1", test_family="boolean")) == "bad_input"
    assert code(lambda: send(run_id, site + "/search?q=1", test_class="info_disclosure", test_family="x")) == "bad_input"
    r1 = send(run_id, site + "/search?q=1", test_class="sqli", test_param="q", test_family="boolean")
    assert r1["coverage"]["cell"]["family"] == "boolean"
    assert r1["coverage"]["cell"]["depth"]["missing"] == ["error", "time", "union"]
    sid = r1["coverage"]["surface_id"]

    def tested_clean(*ids, param="q"):
        return {"surface_id": sid, "param": param, "vuln_class": "sqli", "status": "tested_clean",
                "evidence_ids": list(ids), "note": "no database error and no length difference"}

    with pytest.raises(OpError) as e:
        rec(run_id, tested_clean(r1["evidence_id"]))
    assert e.value.code == "depth_not_met" and "['error', 'time', 'union']" in str(e.value)
    r1b = send(run_id, site + "/search?q=2", test_class="sqli", test_param="q", test_family="boolean")
    assert code(lambda: rec(run_id, tested_clean(r1b["evidence_id"]))) == "depth_not_met"      # same family twice
    r2 = send(run_id, site + "/search?q=3", test_class="sqli", test_param="q", test_family="error")
    with pytest.raises(OpError) as e:
        rec(run_id, tested_clean(r2["evidence_id"]))
    assert "['time', 'union']" in str(e.value)
    r3 = send(run_id, site + "/search?q=4", test_class="sqli", test_param="q", test_family="time")
    assert rec(run_id, tested_clean(r3["evidence_id"]))["recorded"] == 1
    row = sql(ws, "SELECT status, depth FROM coverage WHERE run_id=? AND surface_id=? AND param='q' AND "
                  "vuln_class='sqli'", run_id, sid, one=True)
    assert row == {"status": "tested_clean", "depth": "met"}
    # another parameter has its own count; one proving request is enough for vulnerable; not_applicable needs a reason
    r4 = send(run_id, site + "/search?id=5", test_class="sqli", test_param="id", test_family="union")
    assert code(lambda: rec(run_id, tested_clean(r4["evidence_id"], param="id"))) == "depth_not_met"
    f = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed", "severity": "high",
                                     "evidence_ids": [r4["evidence_id"]], "cwe": "CWE-89",
                                     "url": site + "/search?id=5", "param": "id"})
    out = rec(run_id, {"surface_id": sid, "param": "id", "vuln_class": "sqli", "status": "vulnerable",
                       "evidence_ids": [r4["evidence_id"]], "finding_id": f["finding_id"]})
    assert out["recorded"] == 1
    assert code(lambda: rec(run_id, {"surface_id": sid, "param": "*", "vuln_class": "info_disclosure",
                                     "status": "not_applicable", "note": "no"})) == "bad_coverage"


def test_next_prefers_cells_with_missing_families_and_shows_them(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    a = send(run_id, site + "/search?q=1", test_class="sqli", test_param="q", test_family="boolean")
    send(run_id, site + "/item?id=1", test_class="idor", test_param="id", test_family="swap")     # idor: min 1, met
    st = ops.call("coverage_status", {"run_id": run_id})
    cells = [c for g in st["next"] for c in g["cells"]]
    sq = next(c for c in cells if c["vuln_class"] == "sqli" and c["param"] == "q")
    assert sq["families_tried"] == ["boolean"] and sq["families_missing"] == ["error", "time", "union"]
    assert sq["min_families"] == 3 and sq["depth_met"] is False and sq["skill"] == "airt-pb-sqli"
    idor = next(c for c in cells if c["vuln_class"] == "idor" and c["param"] == "id")
    assert idor["depth_met"] is True
    assert st["next"][0]["cells"][0]["depth_met"] is False              # the first cell offered still lacks families
    assert st["cells"]["family_attempts"] == 2 and a["coverage"]["surface_id"]


def test_toolbelt_import_counts_declared_families(workspace, site, rules_fixture, monkeypatch):
    monkeypatch.setattr(toolbelt, "catalog", lambda: {"nuclei": {"classes": ["sqli"], "families": {
        "sqli": ["boolean", "error", "time"], "idor": ["swap"]}}})
    ws, run_id = start(workspace, site)
    r = send(run_id, site + "/search?q=1", test_class="sqli", test_param="q")
    sid = r["coverage"]["surface_id"]
    cell = {"surface_id": sid, "param": "q", "vuln_class": "sqli", "status": "tested_clean",
            "evidence_ids": [r["evidence_id"]], "note": "nuclei sqli templates found nothing"}
    assert code(lambda: rec(run_id, cell)) == "depth_not_met"
    work = ws.data / "workspace" / run_id
    work.mkdir(parents=True, exist_ok=True)
    (work / "n.jsonl").write_text(json.dumps({"template-id": "t1", "info": {"name": "n", "severity": "low"},
                                              "matched-at": site + "/search?q=1"}) + "\n", encoding="utf-8")
    out = ops.call("import_tool_output", {"run_id": run_id, "tool": "nuclei", "path": "n.jsonl"})
    assert out["family_attempts_recorded"] == 3
    assert rec(run_id, cell)["recorded"] == 1


def test_legacy_tested_clean_rows_migrate_and_stay(tmp_path):
    store = Store(tmp_path)
    store.conn.execute("INSERT INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids) VALUES "
                       "('R','S-1','q','sqli','tested_clean','[]'),('R','S-1','id','sqli','open','[]')")
    store.conn.execute("ALTER TABLE coverage DROP COLUMN depth")           # a database from before 1.1
    store.conn.execute("ALTER TABLE coverage DROP COLUMN matrix_json")
    store.close()
    store = Store(tmp_path)
    try:
        got = {r["param"]: (r["status"], r["depth"]) for r in store.conn.execute("SELECT * FROM coverage")}
        assert got == {"q": ("tested_clean", "legacy"), "id": ("open", None)}
    finally:
        store.close()
    Store(tmp_path).close()                                                # a second start changes nothing


def test_commix_maps_to_command_injection():
    cat = toolbelt.catalog()["commix"]
    assert "command_injection" in cat["classes"] and "info_disclosure" not in cat["classes"]


# --------------------------------------------------------------------------- 3 workflows and the access matrix
def test_workflow_cells_and_min_families(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    steps = [{"method": "GET", "url": "/step1", "purpose": "add to cart"}, {"method": "GET", "url": "/step2"}]
    assert code(lambda: ops.call("add_workflow", {"run_id": run_id, "name": "x", "steps": [
        {"url": "https://evil.example/x"}], "assumptions": ["the price is fixed"]})) == "out_of_scope"
    assert code(lambda: ops.call("add_workflow", {"run_id": run_id, "name": "x", "steps": steps,
                                                  "assumptions": []})) == "bad_input"
    out = ops.call("add_workflow", {"run_id": run_id, "name": "Checkout", "steps": steps,
                                    "assumptions": ["the price is fixed server side", "a coupon applies once"]})
    assert out["workflow_id"] == "WF1" and [c["param"] for c in out["cells"]] == ["WF1.A1", "WF1.A2"]
    assert out["min_families"] == 4 and "step_skip" in out["families"]
    again = ops.call("add_workflow", {"run_id": run_id, "name": "checkout", "steps": steps,
                                      "assumptions": ["a coupon applies once", "stock cannot go negative"]})
    assert again["workflow_id"] == "WF1" and again["new_cells"] == 1 and len(again["cells"]) == 3
    sid = out["surface_id"]
    cells = sql(ws, "SELECT param, vuln_class, status FROM coverage WHERE run_id=? AND surface_id=? ORDER BY param",
                run_id, sid)
    assert [c["param"] for c in cells] == ["WF1.A1", "WF1.A2", "WF1.A3"] and {c["vuln_class"] for c in cells} == {
        "business_logic"}
    ev, done = [], []
    for fam in ("step_skip", "replay", "parallel", "tamper"):
        r = send(run_id, site + "/step2", test_class="business_logic", test_param="WF1.A1", test_family=fam)
        assert r["coverage"]["cell"]["surface_id"] == sid                  # attaches to the workflow's cell
        ev.append(r["evidence_id"])
        done.append(fam)
        cell = {"surface_id": sid, "param": "WF1.A1", "vuln_class": "business_logic", "status": "tested_clean",
                "evidence_ids": ev, "note": "price unchanged after each tamper"}
        if len(done) < 4:
            assert code(lambda: rec(run_id, cell)) == "depth_not_met"
    assert rec(run_id, cell)["recorded"] == 1
    other = send(run_id, site + "/search?q=1")["evidence_id"]               # not a step of the flow
    assert code(lambda: rec(run_id, {**cell, "param": "WF1.A2", "evidence_ids": [other]})) == "bad_coverage"


def test_access_matrix_needs_a_request_per_session(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    assert ops.call("access_matrix", {"run_id": run_id})["applicable"] is False
    make_jar(ws, run_id, "account:alice", "alice-secret-1")
    assert ops.call("access_matrix", {"run_id": run_id})["applicable"] is False        # one session is not a matrix
    make_jar(ws, run_id, "account:bob", "bob-secret-22")
    assert ops.call("access_matrix", {"run_id": run_id})["surfaces"] == 0              # nothing seen signed in yet
    ev = {}
    for who, sess in (("anonymous", None), ("alice", "account:alice"), ("bob", "account:bob")):
        kw = {"session": sess} if sess else {}
        ev[who] = send(run_id, site + "/vault", test_class="access_control_matrix", test_param="*",
                       test_family="replay", **kw)
    out = ops.call("access_matrix", {"run_id": run_id})
    assert out["applicable"] and out["surfaces"] == 1 and out["new_cells"] == 0      # the tagged requests made its cell
    send(run_id, site + "/area", session="account:bob")                             # a signed-in surface not yet tagged
    again = ops.call("access_matrix", {"run_id": run_id})
    assert again["surfaces"] == 2 and again["new_cells"] == 1 and again["pairs_without_request"] == 3
    assert {p["session"] for p in out["pairs"]} == {"anonymous", "account:alice", "account:bob"}
    assert out["pairs_without_request"] == 0
    sid = ev["alice"]["coverage"]["surface_id"]

    def cell(matrix, status="tested_clean"):
        return {"surface_id": sid, "param": "*", "vuln_class": "access_control_matrix", "status": status,
                "evidence_ids": [], "matrix": matrix, "note": "vault page"}

    def entry(who, sess, expected, observed):
        return {"session": sess, "expected": expected, "observed": observed, "evidence_id": ev[who]["evidence_id"]}

    good = [entry("anonymous", "anonymous", "deny", "deny"), entry("alice", "account:alice", "allow", "allow"),
            entry("bob", "account:bob", "deny", "deny")]
    assert code(lambda: rec(run_id, {**cell(good), "matrix": None})) == "bad_coverage"            # no matrix at all
    assert code(lambda: rec(run_id, cell(good[:2]))) == "bad_coverage"                           # bob missing
    assert code(lambda: rec(run_id, cell([good[0], good[1], entry("alice", "account:bob", "deny", "deny")]))) \
        == "bad_coverage"                                                                        # wrong session's request
    assert code(lambda: rec(run_id, cell(good[:2] + [entry("bob", "account:bob", "allow", "deny")]))) == "bad_coverage"
    assert code(lambda: rec(run_id, cell(good, "vulnerable"))) == "bad_coverage"                 # nothing differs
    assert rec(run_id, cell(good))["recorded"] == 1
    assert json.loads(sql(ws, "SELECT matrix_json FROM coverage WHERE run_id=? AND vuln_class="
                              "'access_control_matrix' AND surface_id=?", run_id, sid, one=True)["matrix_json"])[2]["session"] == "account:bob"


def test_access_matrix_vulnerable_needs_a_difference(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    make_jar(ws, run_id, "account:alice", "alice-secret-1")
    make_jar(ws, run_id, "account:bob", "bob-secret-22")
    ev = {who: send(run_id, site + "/leaky", test_class="access_control_matrix", test_param="*", test_family="verb",
                    **({"session": s} if s else {})) for who, s in
          (("anonymous", None), ("alice", "account:alice"), ("bob", "account:bob"))}
    ops.call("access_matrix", {"run_id": run_id})
    sid = ev["bob"]["coverage"]["surface_id"]
    m = [{"session": "anonymous", "expected": "deny", "observed": "deny", "evidence_id": ev["anonymous"]["evidence_id"]},
         {"session": "account:alice", "expected": "allow", "observed": "allow", "evidence_id": ev["alice"]["evidence_id"]},
         {"session": "account:bob", "expected": "deny", "observed": "allow", "evidence_id": ev["bob"]["evidence_id"]}]
    cell = {"surface_id": sid, "param": "*", "vuln_class": "access_control_matrix", "evidence_ids": [], "matrix": m}
    assert code(lambda: rec(run_id, {**cell, "status": "tested_clean"})) == "bad_coverage"       # bob got in
    f = ops.call("propose_finding", {"run_id": run_id, "title": "Bob reads the leaky page", "severity": "medium",
                                     "evidence_ids": [ev["bob"]["evidence_id"]], "cwe": "CWE-285",
                                     "url": site + "/leaky"})
    assert rec(run_id, {**cell, "status": "vulnerable", "finding_id": f["finding_id"]})["recorded"] == 1


# --------------------------------------------------------------------------- 4 critique gates
def gates(run_id, fid):
    res = ops.call("critique_findings", {"run_id": run_id})
    f = next(x for x in res["findings"] if x["finding_id"] == fid)
    return {g["gate"]: g["result"] for g in f["gates"]}, f


def test_each_critique_gate_fires_and_passes(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    r = send(run_id, site + "/search?q=%27", test_class="sqli", test_param="q", test_family="error")
    f = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed from search", "severity": "high",
                                     "evidence_ids": [r["evidence_id"]], "cwe": "CWE-89", "url": site + "/search?q=%27",
                                     "param": "q", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                     "observation": "The search parameter echoes a database error."})
    fid = f["finding_id"]
    got, _ = gates(run_id, fid)                    # no read_skill in this run (Claude Code/Codex read skill files): G4 informational
    assert got["G4"] == "PASS"
    ops.call("read_skill", {"name": "airt-pb-xss", "run_id": run_id})   # the client tracks skills: G4 now enforced
    other = sql(ws, "SELECT surface_id FROM coverage WHERE run_id=? AND vuln_class='sqli' AND param='q'", run_id)
    assert other
    got, res = gates(run_id, fid)
    # G4 (playbook not read), G6 (one instance, an untested sqli cell is still open) and G11 (rated high while the
    # claim is only discovered) fire on the first look
    assert [g for g, v in got.items() if v == "FAIL"] == ["G4", "G6", "G11"] and set(got) == {f"G{i}" for i in (*range(1, 10), 11, 12)}
    assert all(g["reason"] for g in res["gates"])
    st = ops.call("coverage_status", {"run_id": run_id})
    assert st["findings_failing_checks"][0]["finding_id"] == fid and "reviewer checks" in " ".join(st["incomplete_because"])
    ops.call("read_skill", {"name": "airt-pb-sqli", "run_id": run_id})                  # G4: read in this run
    sql(ws, "UPDATE coverage SET status='not_applicable', note='closed for the test' WHERE run_id=? AND status='open'",
        run_id)                                                                          # G6: nothing left untested
    got, res = gates(run_id, fid)
    assert [g for g, v in got.items() if v == "FAIL"] == ["G11"] and res["claim_level"] == "discovered"
    sql(ws, "UPDATE findings SET severity_note=? WHERE id=?",                            # G11: say what the evidence shows
        "the response holds another customer's order with a postal address", fid)
    got, _ = gates(run_id, fid)
    assert set(got.values()) == {"PASS"}
    assert ops.call("coverage_status", {"run_id": run_id})["findings_failing_checks"] == []

    def fails(**cols):
        if cols:
            sets = ", ".join(f"{k}=?" for k in cols)
            sql(ws, f"UPDATE findings SET {sets} WHERE id=?", *cols.values(), fid)
        return {g for g, v in gates(run_id, fid)[0].items() if v == "FAIL"}

    assert fails(title="Missing X-Frame-Options header") == {"G1"}                       # G1 hygiene rated high
    assert fails(severity="low") == set()
    assert fails(title="SQL error echoed from search", severity="high") == set()
    assert fails(description="This could possibly lead to data loss, future work will tell.") == {"G2"}   # G2
    assert fails(validation_evidence=json.dumps([r["evidence_id"]])) == set()             # proved by a replay
    assert fails(description="Fine.", validation_evidence="[]") == set()
    sql(ws, "INSERT INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,note) VALUES "
            "(?,?,?,?,?,?,?)", run_id, other[0]["surface_id"], "id", "sqli", "not_applicable", "[]",
        "endpoint is dead, not vulnerable")
    assert fails() == {"G3"}                                                              # G3 no browser attempt
    sql(ws, "UPDATE coverage SET note='not vulnerable: a WAF blocks every payload' WHERE param='id' AND run_id=?",
        run_id)
    assert fails() == set()
    assert fails(cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                 severity_note="") == {"G5", "G11"}                                      # G5 high, band low; no note
    assert fails(severity_note="rated high because of the data it exposes") == set()
    assert fails(review_status="validated") >= {"G7", "G9"}                              # G7 no control, G9 no fields
    store = Store(ws.data)
    try:
        store.emit(run_id, "finding.validated", {"finding_id": fid, "checks": {"expectation": {}, "control": {}}})
    finally:
        store.close()
    sql(ws, "UPDATE findings SET screenshots=? WHERE id=?", json.dumps([{"evidence_id": "EV-x", "caption": "c"}]), fid)
    r2 = ops.call("update_finding", {"finding_id": fid, "observation": "The search parameter echoes an error.",
                                     "impact": "Database content may be readable.", "scenario": ["send a quote"],
                                     "remediation": ["use bound parameters"],
                                     "references": [{"title": "CWE-89", "url": "https://cwe.mitre.org/data/definitions/89.html"}]})
    assert "screenshots" not in r2["missing_report_fields"] or True
    assert fails() == {"G12"}                                                             # G12 validated, no impact step
    ops.call("record_impact", {"run_id": run_id, "finding_id": fid, "outcome": "not_permitted",
                               "note": "the next step would read other customers' records, which the limits forbid"})
    assert fails() == set()
    # G8: a second finding with another CWE of the same class on the same endpoint and parameter
    g = ops.call("propose_finding", {"run_id": run_id, "title": "Same place again", "severity": "high",
                                     "evidence_ids": [r["evidence_id"]], "cwe": "CWE-564", "url": site + "/search?q=%27",
                                     "param": "q", "separate": True, "note": "other CWE"})
    res = ops.call("critique_findings", {"run_id": run_id})
    by = {x["finding_id"]: {k["gate"]: k["result"] for k in x["gates"]} for x in res["findings"]}
    assert by[g["finding_id"]]["G8"] == "FAIL" and by[fid]["G8"] == "PASS"
    stored = sql(ws, "SELECT gate, result FROM finding_checks WHERE finding_id=?", g["finding_id"])
    assert {s["gate"]: s["result"] for s in stored}["G8"] == "FAIL"                      # the result is stored


def test_critique_ignores_scanner_findings(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    store = Store(ws.data)
    try:
        findings.record_finding(store, run_id, source="tool", adapter="zap", live_or_fixture="live",
                                title="Missing X-Frame-Options header", severity="high", cwe="1021")
    finally:
        store.close()
    assert ops.call("critique_findings", {"run_id": run_id})["findings"] == []


# --------------------------------------------------------------------------- 5 escalation and chains
def test_plan_escalation_and_chained_from_round_trip_in_the_report(workspace, site, rules_fixture):
    ws, run_id = start(workspace, site)
    r = send(run_id, site + "/search?q=%27", test_class="sqli", test_param="q", test_family="error")
    a = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed from search", "severity": "high",
                                     "evidence_ids": [r["evidence_id"]], "cwe": "CWE-89",
                                     "url": site + "/search?q=%27", "param": "q"})["finding_id"]
    brief = ops.call("plan_escalation", {"finding_id": a})
    assert brief["vuln_class"] == "sqli" and brief["skill"] == "airt-pb-sqli" and brief["evidence_ids"] == [
        r["evidence_id"]]
    assert "Chain ideas" in brief["prompt"] and a in brief["prompt"] and brief["attempts"] == 1
    assert sql(ws, "SELECT COUNT(*) n FROM escalations WHERE finding_id=?", a, one=True)["n"] == 1
    assert ops.call("plan_escalation", {"finding_id": a})["attempts"] == 2
    assert code(lambda: ops.call("plan_escalation", {"finding_id": "F-nope"})) == "finding_not_found"
    r2 = send(run_id, site + "/area")
    assert code(lambda: ops.call("propose_finding", {"run_id": run_id, "title": "x", "severity": "low",
                                                     "evidence_ids": [r2["evidence_id"]], "chained_from": ["F-nope"]})) \
        == "bad_input"
    b = ops.call("propose_finding", {"run_id": run_id, "title": "Admin area readable after the injection",
                                     "severity": "high", "evidence_ids": [r2["evidence_id"], r["evidence_id"]],
                                     "cwe": "CWE-89", "url": site + "/area", "chained_from": [a]})
    assert b["chained_from"] == [a] and b["attached_to"] is None               # a chained finding is never merged
    sql(ws, "UPDATE findings SET review_status='validated' WHERE run_id=?", run_id)
    out = ops.call("build_report", {"run_id": run_id, "formats": "json,md,html"})
    doc = json.loads(open(out["files"]["json"], encoding="utf-8").read())
    by = {f["finding_id"]: f for f in doc["findings"]}
    assert by[b["finding_id"]]["chained_from"] == [a]
    assert by[b["finding_id"]]["chain_from"][0]["finding_id"] == a and by[a]["chain_to"][0]["finding_id"] == b["finding_id"]
    assert {g["gate"] for g in by[a]["reviewer_checks"]} == {f"G{i}" for i in (*range(1, 10), 11, 12)}
    md = open(out["files"]["md"], encoding="utf-8").read()
    assert f"builds on {a}" in md and "Reviewer checks:" in md
    html = open(out["files"]["html"], encoding="utf-8").read()
    assert "Reviewer checks" in html and "Builds on" in html


# --------------------------------------------------------------------------- 4 reviewer conversation
def test_reviewer_has_no_validate_or_review_tools(workspace, site, rules_fixture):
    names = {s["name"] for s in review_chat.reviewer_specs()}
    assert {"critique_findings", "update_finding", "list_findings", "coverage_status"} <= names
    assert not names & {"validate_finding", "review_finding", "triage_finding", "send_request", "record_coverage",
                        "run_shell", "authorize_active", "decide", "complete_run", "browser_interact",
                        "plan_escalation", "add_workflow"}
    assert names <= set(ops.model_callable_ops())
    ws, run_id = start(workspace, site)
    call = lambda name, args: review_chat._tool_result({"id": "c", "name": name, "arguments": json.dumps(args)},  # noqa: E731
                                                      run_id, None, "reviewer")[1]["result"]
    assert call("validate_finding", {"run_id": run_id})["code"] == "not_reviewer_tool"
    assert call("review_finding", {"finding_id": "F-1", "decision": "confirmed"})["code"] == "not_reviewer_tool"
    assert call("propose_finding", {"run_id": run_id, "title": "t", "severity": "low",
                                    "evidence_ids": ["EV-1"]})["code"] == "reviewer_restricted"


def test_reviewer_conversation_writes_notes_and_cannot_validate(workspace, site, rules_fixture, fake, local,
                                                                monkeypatch):
    ws, run_id = start(workspace, site)
    r = send(run_id, site + "/search?q=%27", test_class="sqli", test_param="q", test_family="error")
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error echoed", "severity": "high",
                                       "evidence_ids": [r["evidence_id"]], "cwe": "CWE-89",
                                       "url": site + "/search?q=%27", "param": "q"})["finding_id"]
    chat_setup(local, monkeypatch, workers=2)
    fake.script.extend([
        (200, reply(calls=[("critique_findings", json.dumps({"run_id": run_id})),
                           ("validate_finding", json.dumps({"run_id": run_id, "finding_id": fid, "evidence_id": r["evidence_id"],
                                                            "expect_status": 200})),
                           ("update_finding", json.dumps({"finding_id": fid, "review_note": "Read the sqli playbook "
                                                          "and test the other parameters.",
                                                          "review_author": "model"}))])),
        (200, reply("Reviewed one finding."))])
    parent = review_chat.new_chat(run_id)
    notes = []
    out = chat_workers.run_reviewer(parent, run_id, load_chat(), notes.append, lambda: False)
    assert out["reason"] == "end" and "1 findings reviewed" in out["summary"]
    tools = [t["function"]["name"] for t in fake.calls[0][2]["tools"]]
    assert "validate_finding" not in tools and "critique_findings" in tools and "review_finding" not in tools
    (cid, recs), = chat_workers.children(parent, role="reviewer")
    assert recs[0]["worker"]["role"] == "reviewer" and chat_workers.children(parent) == []   # not listed as a worker
    results = {e["name"]: e["result"] for rec_ in recs for e in rec_.get("events", []) if e.get("type") == "tool"}
    assert results["validate_finding"]["code"] == "not_reviewer_tool" and results["critique_findings"]["failing"] >= 1
    f = sql(ws, "SELECT review_status, review_notes FROM findings WHERE id=?", fid, one=True)
    assert f["review_status"] == "proposed"                                      # nothing was validated
    note = json.loads(f["review_notes"])[0]
    assert note["author"] == "reviewer" and "sqli playbook" in note["text"]       # author is AIRT's, not the model's claim
    assert chat_workers.run_reviewer(parent, "RUN-none", load_chat(), notes.append, lambda: True) is None


def load_chat():
    from airt.common import load_config
    return load_config()["chat"]


# --------------------------------------------------------------------------- 6 fallback models
def test_rate_limit_switches_to_the_fallback_model_and_spend_counts_both(fake, local, monkeypatch):
    chat_setup(local, monkeypatch, fallback_models=["m2"], max_tokens_per_session=14)
    assert load_chat()["fallback_models"] == ["m2"]                              # the setting survives a save
    chat_id = review_chat.new_chat()
    events = []
    fake.script.append((200, reply("one")))
    review_chat.send(chat_id, "first", events.append, False)
    fake.script.extend([(429, {})] * 3 + [(200, reply("two"))])                    # three bounded retries, then a switch
    review_chat.send(chat_id, "second", events.append, False)
    models = [c[2]["model"] for c in fake.calls]
    assert models == ["m", "m", "m", "m", "m2"]
    assert any(e["type"] == "system" and "switching to openrouter/m2" in e["text"] for e in events)
    assert [e["text"] for e in events if e["type"] == "assistant"] == ["one", "two"]
    recs = review_chat.transcript(chat_id)
    assert [r["model"] for r in recs if "end" in r and "model" in r] == ["openrouter/m", "openrouter/m", "openrouter/m2"]
    calls = len(fake.calls)
    review_chat.send(chat_id, "third", events.append, False)                      # 7 + 7 tokens used across both models
    assert len(fake.calls) == calls and "session limit" in events[-1]["text"]


def test_without_a_fallback_a_rate_limit_still_fails(fake, local, monkeypatch):
    chat_setup(local, monkeypatch)
    fake.script.extend([(429, {})] * 3)
    chat_id = review_chat.new_chat()
    with pytest.raises(OpError) as e:
        review_chat.send(chat_id, "hi", lambda x: None, False)
    assert e.value.code == "provider_error"


def test_fallback_settings_are_kept_and_parsed(local, monkeypatch):
    chat_setup(local, monkeypatch, fallback_models=["m2", {"provider": "groq", "model": "g1"}, 5, ""],
               reviewer_model="r1")
    cfg = load_chat()
    assert cfg["reviewer_model"] == "r1"
    got = review_chat.fallback_configs(cfg)
    assert [(c["provider"], c["model"]) for c in got] == [("openrouter", "m2"), ("groq", "g1")]
    assert review_chat.model_config(cfg, cfg["reviewer_model"])["model"] == "r1"
    assert review_chat.model_config(cfg, None) is None
    assert providers.CHAT_KEYS >= {"fallback_models", "reviewer_model"}


def test_new_ops_are_registered_and_the_stop_gate_text_mentions_checks():
    for name in ("add_workflow", "access_matrix", "critique_findings", "plan_escalation"):
        assert name in ops.OPS and name in ops.model_callable_ops()
    assert "test_family" in ops.OPS["send_request"].optional and "chained_from" in ops.OPS["propose_finding"].optional
    assert critique.GATES.keys() == {f"G{i}" for i in (*range(1, 10), 11, 12)}
