"""sweep_param (airt/sweep.py): AIRT's own first pass over one cell, offline against the bundled demo app.
Demo parameters used: /search q (reflected, SQL-error echo), /item id (SQL-error echo) and /page content (a
routing value the demo answers 404 for anything unknown: not injectable)."""
import json
import re
from urllib.parse import parse_qsl, urlsplit

import pytest

from airt import bridge, ops, payloads, pilot_detect
from airt.sweep import _rules as sweep_rules
from airt.common import OpError
from airt.store import Store

from .test_coverage_report import mark_looked
from .test_pilot_engine import setup as start_demo

pytestmark = pytest.mark.live


def surface_id(ws, run_id, path):
    store = Store(ws.data)
    try:
        return store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template=?",
                                  (run_id, path)).fetchone()["id"]
    finally:
        store.close()


def sweep(ws, run_id, path, param, test_class, **kw):
    return ops.call("sweep_param", {"run_id": run_id, "surface_id": surface_id(ws, run_id, path), "param": param,
                                    "test_class": test_class, **kw})


def attempted(ws, run_id, path, param, test_class):
    store = Store(ws.data)
    try:
        return {r["family"] for r in store.conn.execute(
            "SELECT DISTINCT family FROM coverage_attempts WHERE run_id=? AND surface_id=? AND param=? AND vuln_class=?",
            (run_id, surface_id(ws, run_id, path), param, test_class))}
    finally:
        store.close()


def count(ws, run_id, sql, *args):
    store = Store(ws.data)
    try:
        return store.conn.execute(sql, (run_id, *args)).fetchone()[0]
    finally:
        store.close()


def refused(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


# ----------------------------------------------------------------------------- what it finds
def test_the_sql_error_echo_is_a_candidate_with_a_repeat_and_a_control(workspace):
    ws, run_id = start_demo(workspace)
    out = sweep(ws, run_id, "/search", "q", "sqli", families=["error_based"], per_family=5)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] and out["candidates"] == 1 and out["stopped"] is None
    assert fam["signal"]["strength"] == "strong" and fam["expect"]
    baseline, probe, repeat, control = fam["evidence_ids"][0], *fam["evidence_ids"][-3:]
    assert baseline == out["baseline"]["evidence_id"] and len({baseline, probe, repeat, control}) == 4
    assert len(fam["evidence_ids"]) >= 4 and out["requests_sent"] == count(
        ws, run_id, "SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'")
    assert attempted(ws, run_id, "/search", "q", "sqli") == {"error_based"}       # the cell's attempts are recorded
    assert count(ws, run_id, "SELECT COUNT(*) FROM events WHERE run_id=? AND type='sweep.param'") == 1
    assert count(ws, run_id, "SELECT COUNT(*) FROM findings WHERE run_id=?") == 0                  # it proposes nothing


def test_every_family_tried_leaves_a_coverage_attempt(workspace):
    ws, run_id = start_demo(workspace)
    out = sweep(ws, run_id, "/item", "id", "sqli", per_family=1)
    tried = {f["family"] for f in out["families"] if f["verdict"] != "not_swept"}
    assert tried and attempted(ws, run_id, "/item", "id", "sqli") >= tried - {"blocked"}


def test_a_reflected_parameter_is_a_candidate_for_reflected_xss(workspace):
    ws, run_id = start_demo(workspace)
    out = sweep(ws, run_id, "/search", "q", "xss_reflected", families=["html_context"], per_family=3)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["signal"]["signal"] == "reflection" and out["candidates"] == 1


def test_a_parameter_that_is_not_injectable_gives_no_candidate_and_no_lead(workspace):
    """The false-positive test: /page content only routes to a page (unknown values answer 404)."""
    ws, run_id = start_demo(workspace)
    out = sweep(ws, run_id, "/page", "content", "sqli")
    assert out["verdict"] == "swept" and out["candidates"] == 0 and out["leads"] == 0 and out["stopped"] is None
    assert out["families"] and all(f["verdict"] in ("no_signal", "not_swept") for f in out["families"])


def test_a_signal_that_does_not_reproduce_is_a_lead_never_a_candidate(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)
    calls = []

    def once(*a, **k):
        calls.append(1)
        return (pilot_detect.result("sql_error", "strong", "seen once") if len(calls) == 1
                else pilot_detect.none("sql_error"))
    monkeypatch.setattr(pilot_detect, "detect", once)
    out = sweep(ws, run_id, "/page", "content", "sqli", families=["error_based"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "lead" and fam["reason"] == "did not reproduce"
    assert out["candidates"] == 0 and out["leads"] == 1


def test_a_control_that_shows_the_signal_too_is_a_lead(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)
    monkeypatch.setattr(pilot_detect, "detect", lambda *a, **k: pilot_detect.result("sql_error", "strong", "always"))
    out = sweep(ws, run_id, "/page", "content", "sqli", families=["error_based"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "lead" and fam["reason"] == "control changed" and out["candidates"] == 0


# ----------------------------------------------------------------------------- refusals and stops
def test_an_unapproved_run_is_refused_as_send_request_refuses_it_and_stores_nothing(workspace):
    ws, run_id = start_demo(workspace, approve=False)
    before = count(ws, run_id, "SELECT COUNT(*) FROM evidence WHERE run_id=?")
    direct = refused(lambda: ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/page"}))
    err = refused(lambda: ops.call("sweep_param", {"run_id": run_id, "surface_id": "S1", "param": "q",
                                                   "test_class": "sqli"}))
    assert err.code == direct.code == "active_not_authorized"
    assert count(ws, run_id, "SELECT COUNT(*) FROM evidence WHERE run_id=?") == before


def test_a_class_without_a_detector_is_not_sweepable(workspace):
    ws, run_id = start_demo(workspace)
    err = refused(lambda: sweep(ws, run_id, "/search", "q", "ssrf"))
    assert err.code == "not_sweepable" and all(c in str(err) for c in ("sqli", "xss_reflected", "crlf_injection"))
    assert "ssrf" not in str(err).split("are", 1)[1]


def test_stored_xss_is_not_sweepable_and_the_answer_says_how_it_is_tested(workspace):
    ws, run_id = start_demo(workspace)
    sid = surface_id(ws, run_id, "/search")
    err = refused(lambda: sweep(ws, run_id, "/search", "q", "xss_stored"))
    assert err.code == "not_sweepable" and "stored" in str(err) and "another page" in str(err)
    for word in ("Test records", "browser_xss_watch", "write operation"):
        assert word in err.next_step
    again = refused(lambda: ops.call("sweep_surface", {"run_id": run_id, "surface_id": sid, "classes": "xss_stored"}))
    assert again.code == "not_sweepable" and again.next_step == err.next_step
    ok, payload = bridge.invoke("sweep_param", {"run_id": run_id, "surface_id": sid, "param": "q",
                                                "test_class": "xss_stored"})
    assert not ok and payload["code"] == "not_sweepable" and "browser_xss_watch" in payload["next"]


def test_an_unknown_surface_or_parameter_is_not_found(workspace):
    ws, run_id = start_demo(workspace)
    err = refused(lambda: ops.call("sweep_param", {"run_id": run_id, "surface_id": "S999", "param": "q",
                                                   "test_class": "sqli"}))
    assert err.code == "not_found"
    assert refused(lambda: sweep(ws, run_id, "/search", "nope", "sqli")).code == "not_found"
    assert refused(lambda: sweep(ws, run_id, "/search", "q", "sqli", per_family=9)).code == "bad_input"
    assert refused(lambda: sweep(ws, run_id, "/search", "q", "sqli", families="nope")).code == "bad_input"
    assert count(ws, run_id, "SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'") == 0


def test_a_budget_that_runs_out_mid_sweep_stops_and_keeps_what_was_found(workspace):
    ws, run_id = start_demo(workspace, model_max=6)      # the first family needs 4 requests, the second is cut short
    out = sweep(ws, run_id, "/search", "q", "sqli", families=["error_based", "union_enum"], per_family=5)
    assert out["stopped"] == "budget_exhausted" and out["requests_sent"] == 6
    assert out["families"][0]["verdict"] == "candidate" and out["candidates"] == 1      # found before the budget ran out
    assert out["families"][1]["verdict"] == "not_swept" and out["families"][1]["reason"] == "stopped: budget_exhausted"
    assert len(out["families"][1]["evidence_ids"]) == 3                  # the baseline and the two probes it did send
    assert count(ws, run_id, "SELECT COUNT(*) FROM events WHERE run_id=? AND type='sweep.param'") == 1


def test_no_evasion_entry_is_ever_swept(workspace):
    ws, run_id = start_demo(workspace)
    by_id = {e["id"]: e for entries in payloads.catalog()["by_class"].values() for e in entries}
    for cls, path, param in (("nosqli", "/search", "q"), ("xss_reflected", "/search", "q")):
        out = sweep(ws, run_id, path, param, cls, per_family=5)
        tried = [i for f in out["families"] for i in f["tried"]]
        assert tried, cls
        assert not [i for i in tried if any(w in by_id[i]["context"].lower() for w in ("waf", "bypass"))]
        assert not [i for i in tried if payloads.CALLBACK_PLACEHOLDER in by_id[i]["value"]]
    assert "sweep_param" in ops.OPS and ops.OPS["sweep_param"].exposure == "active"


def test_a_baseline_that_sends_to_login_needs_a_session_and_nothing_is_probed(workspace):
    ws, run_id = start_demo(workspace)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/account", "params": ["tab"]})
    out = sweep(ws, run_id, "/account", "tab", "sqli")
    assert out["verdict"] == "needs_session" and out["requests_sent"] == 1 and out["families"] == []
    assert count(ws, run_id, "SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent'") == 1


# ----------------------------------------------------------------------------- a response that is not HTML
class Fake:
    """Stands in for send_request inside the sweep: `answer(args)` gives (status, headers, body). Every other
    operation goes through as it is."""

    def __init__(self, monkeypatch, answer):
        self.calls, self.answer, self.real = [], answer, bridge.invoke
        monkeypatch.setattr(bridge, "invoke", self)

    def __call__(self, name, args=None):
        if name != "send_request":
            return self.real(name, args)
        self.calls.append(dict(args))
        status, headers, body = self.answer(args)
        return True, {"status": status, "headers": [list(h) for h in headers], "body_excerpt": body,
                      "body_bytes": len(body), "elapsed_ms": 5, "matches": [], "evidence_id": f"EV-fake{len(self.calls)}"}


def value_of(args, param="content"):
    return dict(parse_qsl(urlsplit(args["url"]).query, keep_blank_values=True)).get(param, "")


def page_id(ws, run_id):
    return surface_id(ws, run_id, "/page")


@pytest.mark.parametrize("ctype, verdict", [("application/json", "lead"), ("text/html; charset=utf-8", "candidate")])
def test_a_reflection_in_a_response_that_is_not_html_is_only_a_lead(workspace, monkeypatch, ctype, verdict):
    ws, run_id = start_demo(workspace)

    def answer(args):
        value = value_of(args)
        return 200, [("Content-Type", ctype)], f"echo {value}" if value.startswith("airt") else "hello"
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "xss_reflected", families=["html_context"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == verdict and out["candidates"] == (verdict == "candidate")
    if verdict == "lead":
        assert fam["reason"].startswith("reflected verbatim in a response that is not HTML (application/json")


# ----------------------------------------------------------------------------- marker templates and pairs
def split_marker(value):
    m = re.search(r"(airt)\W+([0-9a-f]{8})", value)
    return m.group(1) + m.group(2) if m else None


def test_command_injection_templates_are_swept_first_and_a_real_execution_is_a_candidate(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    def answer(args):
        value, made = value_of(args), None
        if "echo" in value and split_marker(value):
            made = split_marker(value)                         # the shell joins the split marker and prints it
        return 200, [("Content-Type", "text/plain")], f"out {made}" if made else "fine"
    fake = Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "command_injection", families=["separator_chaining"], per_family=2)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] == ["tpl-1"] and fam["signal"]["signal"] == "command_injection"
    probes = [value_of(c) for c in fake.calls if c.get("test_family")]
    assert all(split_marker(v) and not re.search(r"airt[0-9a-f]{8}", v) for v in probes)     # never in one piece


def test_a_target_that_only_echoes_the_request_is_not_a_command_injection(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)
    Fake(monkeypatch, lambda args: (200, [("Content-Type", "text/html")], "you sent " + value_of(args)))
    out = sweep(ws, run_id, "/page", "content", "command_injection", families=["separator_chaining", "substitution"])
    assert out["candidates"] == 0 and out["leads"] == 0
    assert all(f["tried"][:2] == ["tpl-1", "tpl-2"] for f in out["families"])         # templates first, then entries


def test_a_response_header_carrying_the_marker_is_a_header_injection_candidate(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    def answer(args):
        m = re.search(r"[\r\n]X-Airt-Probe: (airt[0-9a-f]{8})", value_of(args))
        return 200, [("Content-Type", "text/html")] + ([("X-Airt-Probe", m.group(1))] if m else []), "page"
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "crlf_injection", families=["reflected_header_value"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] == ["tpl-1"] and fam["signal"]["signal"] == "header_injection"


def test_the_second_boolean_pair_is_tried_when_the_first_shows_no_difference(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)
    first, second = sweep_rules()["sqli"]["pairs"]

    def answer(args):
        return 200, [("Content-Type", "text/html")], "x" * 500 if value_of(args).endswith(second["fails"]) else "ok page"
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "sqli", families=["boolean_blind"])
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] == ["pair-1", "pair-2"] and first != second


# ----------------------------------------------------------------------------- sweep_surface
def test_a_surface_sweep_finds_both_classes_in_one_call(workspace):
    ws, run_id = start_demo(workspace)
    out = ops.call("sweep_surface", {"run_id": run_id, "surface_id": surface_id(ws, run_id, "/search"),
                                     "classes": "sqli,xss_reflected"})
    by_class = {c["test_class"]: c for c in out["cells"]}
    assert set(by_class) == {"sqli", "xss_reflected"} and out["stopped"] is None and out["verdict"] == "swept"
    assert by_class["sqli"]["verdict"] == by_class["xss_reflected"]["verdict"] == "candidate"
    assert out["candidates"] >= 2 and out["cells_skipped"] > 0 and out["cells_left"] == 0
    assert all(f["family"] for c in out["cells"] for f in c["families"]) and "skipped" not in out
    assert count(ws, run_id, "SELECT COUNT(*) FROM events WHERE run_id=? AND type='sweep.surface'") == 1
    assert count(ws, run_id, "SELECT COUNT(*) FROM findings WHERE run_id=?") == 0


def test_a_cell_closed_beforehand_is_skipped(workspace):
    ws, run_id = start_demo(workspace)
    sid = surface_id(ws, run_id, "/search")
    mark_looked(ws, run_id, [{"surface_id": sid, "param": "q", "vuln_class": "xss_reflected"}])
    ops.call("record_coverage", {"run_id": run_id, "cells": [{
        "surface_id": sid, "param": "q", "vuln_class": "xss_reflected", "status": "blocked",
        "note": "budget_exhausted: closed by hand before the sweep for this test"}]})
    out = ops.call("sweep_surface", {"run_id": run_id, "surface_id": sid, "classes": ["sqli", "xss_reflected"]})
    assert [c["test_class"] for c in out["cells"]] == ["sqli"]


def test_a_surface_sweep_stops_at_its_request_cap_and_keeps_what_was_found(workspace):
    ws, run_id = start_demo(workspace)
    out = ops.call("sweep_surface", {"run_id": run_id, "surface_id": surface_id(ws, run_id, "/search"),
                                     "classes": ["sqli", "xss_reflected"], "max_requests": 20})
    assert out["stopped"] == "request_cap" and out["requests_sent"] == 20 and out["candidates"] >= 1
    assert out["cells"][0]["test_class"] == "sqli" and out["cells_left"] >= 0


def test_a_surface_that_wants_a_session_ends_the_sweep_at_once(workspace):
    ws, run_id = start_demo(workspace)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/account", "params": ["tab"]})
    out = ops.call("sweep_surface", {"run_id": run_id, "surface_id": surface_id(ws, run_id, "/account"),
                                     "classes": ["sqli"]})
    assert out["verdict"] == "needs_session" and out["cells"] == [] and out["requests_sent"] == 1


def test_an_unapproved_run_is_refused_by_the_surface_sweep_and_stores_nothing(workspace):
    ws, run_id = start_demo(workspace, approve=False)
    before = count(ws, run_id, "SELECT COUNT(*) FROM evidence WHERE run_id=?")
    err = refused(lambda: ops.call("sweep_surface", {"run_id": run_id, "surface_id": "S1"}))
    assert err.code == "active_not_authorized" and "sweep_surface" in ops.OPS and "sweep_param" in ops.OPS
    assert count(ws, run_id, "SELECT COUNT(*) FROM evidence WHERE run_id=?") == before
    assert refused(lambda: ops.call("sweep_surface", {"run_id": run_id, "surface_id": "S1", "classes": ["ssrf"]})).code \
        in ("not_sweepable", "active_not_authorized")


# ----------------------------------------------------------------------------- the plain probes come first
def test_a_file_read_through_the_parameter_is_a_traversal_candidate_on_the_first_template(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    def answer(args):
        value = value_of(args)
        if value.startswith("../") and value.endswith("etc/passwd"):
            return 200, [("Content-Type", "text/html")], "<pre>root:x:0:0:root:/root:/bin/sh</pre>"
        return 404, [("Content-Type", "text/html")], "no such file"
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "path_traversal", families=["relative_traversal"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] == ["tpl-1"] and fam["signal"]["signal"] == "traversal"
    assert out["baseline"]["status"] == 404                    # no value answers 200 here; the made-up word stays


def test_an_evaluated_expression_next_to_the_marker_is_a_template_candidate(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    def answer(args):
        value = value_of(args)
        done = re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), value)
        return 200, [("Content-Type", "text/html")], "hello " + done
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "ssti", families=["arithmetic_probe"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] == ["tpl-1"] and fam["signal"]["signal"] == "template_eval"
    Fake(monkeypatch, lambda args: (200, [("Content-Type", "text/html")], "hello " + value_of(args)))
    out = sweep(ws, run_id, "/page", "content", "ssti", families=["arithmetic_probe", "engine_fingerprint"])
    assert out["candidates"] == 0                              # an echo of the expression is not an evaluation


def test_a_redirect_to_the_never_resolving_host_is_a_candidate_and_no_other_host_is_named(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)
    fake = Fake(monkeypatch, lambda args: (302, [("Location", value_of(args))], ""))
    out = sweep(ws, run_id, "/page", "content", "open_redirect", per_family=2)
    assert out["candidates"] >= 1 and all(f["verdict"] != "not_swept" for f in out["families"])
    probes = [value_of(c) for c in fake.calls if c.get("test_family")]
    assert probes and not any(payloads.CALLBACK_PLACEHOLDER in v for v in probes)
    named = {h for v in probes for h in re.findall(r"airt[0-9a-f]{8}\.[a-z]+", v)}
    assert named and all(h.endswith(".invalid") for h in named)
    Fake(monkeypatch, lambda args: (302, [("Location", "/home")], ""))
    assert sweep(ws, run_id, "/page", "content", "open_redirect", per_family=2)["candidates"] == 0


def test_a_database_error_shown_html_escaped_is_still_read(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    def answer(args):
        value = value_of(args)
        if value.endswith("'"):
            return 500, [("Content-Type", "text/html")], "<pre>unrecognized token: &quot;&#x27;x&#x27;&#x27;&quot;</pre>"
        return 200, [("Content-Type", "text/html")], "<ul></ul>"
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "sqli", families=["error_based"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["tried"] == ["tpl-1"] and fam["signal"]["signal"] == "sql_error"


def test_a_parameter_that_refuses_the_made_up_word_is_swept_from_a_number(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/lookup", "params": ["ref"]})  # no value seen

    def answer(args):
        value = value_of(args, "ref")
        if not value.isdigit():
            return 500, [("Content-Type", "text/html")], "SQLSTATE[42S22]: Column not found"
        return 200, [("Content-Type", "text/html")], "<ul><li>one</li></ul>"
    fake = Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/lookup", "ref", "sqli", families=["error_based"], per_family=1)
    (fam,) = out["families"]
    assert out["baseline"]["status"] == 200 and [value_of(c, "ref") for c in fake.calls[:2]] == ["airtbase", "1"]
    assert fam["verdict"] == "candidate" and fam["evidence_ids"][0] == out["baseline"]["evidence_id"]
    assert all(value_of(c, "ref").startswith("1") for c in fake.calls[2:])
    fake.calls.clear()                                         # a value the application itself showed is kept
    sweep(ws, run_id, "/page", "content", "sqli", families=["error_based"], per_family=1)
    assert value_of(fake.calls[0]) == value_of(fake.calls[1])[:-1] and not value_of(fake.calls[0]).isdigit()


def test_a_sign_in_form_that_refuses_a_made_up_password_is_swept_all_the_same(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/signin", "params": ["username", "password"]})
    fake = Fake(monkeypatch, lambda args: (401, [("Content-Type", "text/html")], "<p>Sign-in failed</p>"))
    out = sweep(ws, run_id, "/signin", "username", "sqli")
    assert out["verdict"] == "swept" and out["requests_sent"] > 1 and len(fake.calls) > 1
    assert out["candidates"] == 0 and out["families"]


def test_a_swept_cell_is_recorded_clean_without_naming_its_evidence(workspace):
    ws, run_id = start_demo(workspace)
    sid = surface_id(ws, run_id, "/page")
    out = sweep(ws, run_id, "/page", "content", "sqli")
    assert out["candidates"] == 0 and out["leads"] == 0
    cell = {"surface_id": sid, "param": "content", "vuln_class": "sqli", "status": "tested_clean",
            "note": "swept, no signal"}
    ops.call("record_coverage", {"run_id": run_id, "cells": [cell]})
    store = Store(ws.data)
    try:
        row = store.conn.execute("SELECT status, evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND "
                                 "param='content' AND vuln_class='sqli'", (run_id, sid)).fetchone()
        mine = {r[0] for r in store.conn.execute("SELECT evidence_id FROM coverage_attempts WHERE run_id=? AND "
                                                 "surface_id=? AND param='content' AND vuln_class='sqli'", (run_id, sid))}
    finally:
        store.close()
    kept = set(json.loads(row["evidence_ids"]))
    assert row["status"] == "tested_clean" and mine and kept & mine
    # a cell nothing was sent for still needs its evidence named
    other = dict(cell, vuln_class="xss_reflected")
    assert refused(lambda: ops.call("record_coverage", {"run_id": run_id, "cells": [other]}))


def test_a_form_that_sets_a_password_is_not_swept_under_a_session(workspace, monkeypatch):
    from airt import sweep as engine
    ws, run_id = start_demo(workspace)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/account/secret",
                             "params": ["password_new", "password_conf", "Change"]})
    fake = Fake(monkeypatch, lambda args: (200, [("Content-Type", "text/html")], "<p>Changed</p>"))
    for call in (lambda: sweep(ws, run_id, "/account/secret", "Change", "sqli", session="account:someone"),
                 lambda: ops.call("sweep_surface", {"run_id": run_id, "session": "account:someone",
                                                    "surface_id": surface_id(ws, run_id, "/account/secret")})):
        with pytest.raises(OpError) as err:
            call()
        assert err.value.code == "credential_change" and "Nothing was sent" in str(err.value)
    assert fake.calls == []
    # the refusal is a reason the cell may be recorded blocked
    sid = surface_id(ws, run_id, "/account/secret")
    out = ops.call("record_coverage", {"run_id": run_id, "cells": [{
        "surface_id": sid, "param": "Change", "vuln_class": "sqli", "status": "blocked",
        "note": "credential_change: the sweep would change the signed-in account's password"}]})
    assert out["recorded"] == 1

    def shape(*names):
        return engine._credential_change({"params": json.dumps([{"name": n} for n in names])})
    assert shape("password_new", "password_conf") and shape("newPassword") and shape("pass1", "pass2")
    assert shape("oldpass", "newpass") and shape("confirm_pwd")
    assert not shape("username", "password") and not shape("passport_number", "name") and not shape("q")
