"""A cell is closed as not applicable only where the class has nothing to work on. An input class on a parameter
the page takes, object access on a route with an id and a token class on a page that wants the token are tested
instead; the evidence named for a cell is that page's own answer; a page that turned a stranger away is tried
signed in first; and a page that takes files keeps its XML cell. Offline, on the demo app. No application names."""
import json

import pytest

from airt import coverage, ops
from airt.store import Store

from .test_coverage_report import code, go, mark_looked, send, surface_id

pytestmark = pytest.mark.unit


def surface(method="GET", template="/search", params=()):
    return {"method": method, "path_template": template, "params": json.dumps(list(params))}


def test_an_input_class_on_a_parameter_the_page_takes_is_tested():
    assert coverage.applies_here(surface(), "q", "xss_reflected")
    assert coverage.applies_here(surface(), "q", "sqli")
    assert coverage.applies_here(surface(), "*", "xss_reflected") is None       # the page as a whole
    assert coverage.applies_here(surface(), "q", "clickjacking") is None        # not a class of the value


def test_object_access_applies_where_the_route_takes_an_id():
    assert coverage.applies_here(surface(template="/api/items/{id}"), "*", "idor")
    assert coverage.applies_here(surface(template="/api/items/{id}"), "{id}", "access_control_matrix")
    assert coverage.applies_here(surface(template="/api/items"), "*", "idor") is None


def test_the_token_class_applies_on_a_page_that_did_not_answer_a_stranger():
    s, held = surface(template="/api/me"), ["account:user-a", "token:api"]
    assert coverage.applies_here(s, "*", "jwt", ["account:user-a"], [("", 401)]) is None      # no token in the run
    assert "token" in coverage.applies_here(s, "*", "jwt", held, [("", 401), ("token:api", 200)])
    assert coverage.applies_here(s, "*", "jwt", held, [])                        # nothing shows it is public
    assert coverage.applies_here(s, "*", "jwt", held, [("", 200)]) is None       # it answers without a token


def test_a_page_that_turned_a_stranger_away_waits_for_a_signed_in_try():
    held = ["account:user-a", "token:ua"]
    untried = coverage.session_untried
    assert untried("GET", [("", 302)], held)                                     # sent on to the sign-in
    assert untried("GET", [("", 401), ("token:ua", 401)], held)                  # a bearer token is not the cookie
    assert untried("POST", [("", 403)], held)
    assert untried("GET", [("", 401), ("account:user-a", 200)], held) is None    # tried signed in
    assert untried("GET", [("", 200)], held) is None                             # it answers a stranger
    assert untried("GET", [("", 404)], held) is None                             # a path that is not there
    assert untried("GET", [("", 500)], held) is None                             # an error says nothing of a sign-in
    assert untried("POST", [("", 302)], held) is None                            # a form answers with a redirect
    assert untried("GET", [("", 401)], ["token:ua"]) is None                     # no cookie session to try
    assert untried("GET", [], held) is None


def cells(ws, run_id, sql, args=()):
    s = Store(ws.data)
    try:
        return [dict(r) for r in s.conn.execute(sql, (run_id, *args))]
    finally:
        s.close()


def rec(run_id, *cs):
    return ops.call("record_coverage", {"run_id": run_id, "cells": list(cs)})


def test_a_parameter_cell_is_refused_and_the_page_cell_is_recorded(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    send(run_id, ws.target + "/search?q=1")
    sid = surface_id(ws, run_id, "/search")
    send(run_id, ws.target + "/search?q=%3Ci%3E", test_class="xss_reflected", test_param="q", test_family="html_context")
    cell = {"surface_id": sid, "param": "q", "vuln_class": "xss_reflected", "status": "not_applicable",
            "note": "the answer encodes the value, so nothing reflects"}
    assert code(lambda: rec(run_id, cell)) == "applies_here"
    ev = send(run_id, ws.target + "/search?q=1", test_class="info_disclosure", test_param="*",
              test_family="error_trigger")["evidence_id"]
    page = {"surface_id": sid, "param": "*", "vuln_class": "info_disclosure", "status": "not_applicable",
            "note": "the answer shows no error text, path or version", "evidence_ids": [ev]}
    assert rec(run_id, page)["recorded"] == 1


def test_the_evidence_named_for_a_cell_is_that_page_s_own_answer(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    send(run_id, ws.target + "/search?q=1")
    send(run_id, ws.target + "/")
    there = surface_id(ws, run_id, "/")
    ev = send(run_id, ws.target + "/search?q=1", test_class="info_disclosure", test_param="*",
              test_family="error_trigger")["evidence_id"]
    other = {"surface_id": there, "param": "*", "vuln_class": "info_disclosure", "status": "not_applicable",
             "note": "the answer shows no error text, path or version", "evidence_ids": [ev]}
    mark_looked(ws, run_id, [other])
    assert code(lambda: rec(run_id, other)) == "evidence_elsewhere"
    own = send(run_id, ws.target + "/", test_class="info_disclosure", test_param="*",
               test_family="error_trigger")["evidence_id"]
    assert rec(run_id, {**other, "evidence_ids": [own]})["recorded"] == 1
    # a class one response header decides for the whole site may name another page's answer
    wide = [c for c in cells(ws, run_id, "SELECT surface_id, param, vuln_class FROM coverage WHERE run_id=? AND "
                             "status='open' AND surface_id=? AND param='*'", (there,))
            if c["vuln_class"] in coverage.SITE_WIDE_CLASSES and coverage.class_families(c["vuln_class"])]
    assert wide, "the demo page has no open header-level cell"
    cell = {**wide[0], "status": "not_applicable", "note": "the header that decides it is the same on every page",
            "evidence_ids": [ev]}
    mark_looked(ws, run_id, [cell])
    assert rec(run_id, cell)["recorded"] == 1


def test_a_signed_in_page_cannot_close_on_signed_out_answers(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})
    assert send(run_id, ws.target + "/account")["status"] in (301, 302, 303, 307, 401, 403)
    sid = surface_id(ws, run_id, "/account")
    ev = send(run_id, ws.target + "/account", test_class="info_disclosure", test_param="*",
              test_family="error_trigger")["evidence_id"]
    cell = {"surface_id": sid, "param": "*", "vuln_class": "info_disclosure", "status": "not_applicable",
            "note": "the answer shows no error text, path or version", "evidence_ids": [ev]}
    assert code(lambda: rec(run_id, cell)) == "session_untried"
    ev2 = send(run_id, ws.target + "/account", session="account:user-a", test_class="info_disclosure",
               test_param="*", test_family="error_trigger")["evidence_id"]
    assert rec(run_id, {**cell, "evidence_ids": [ev, ev2]})["recorded"] == 1


def test_a_sign_in_form_is_not_asked_for_a_signed_in_try():
    form = surface("POST", "/login", [{"name": "username", "location": "body"},
                                      {"name": "password", "location": "body", "type_hint": "password"}])
    assert coverage.for_strangers(form) and not coverage.for_strangers(surface())


def test_the_xml_class_stays_open_where_files_are_uploaded(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": "/upload",
                             "params": [{"name": "file", "location": "body", "type_hint": "file"}]})
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/feed.xml"})
    rows = {(r["method"], r["path_template"]): r["status"] for r in cells(
        ws, run_id, "SELECT s.method, s.path_template, c.status FROM coverage c JOIN surface s ON s.run_id=c.run_id "
        "AND s.id=c.surface_id WHERE c.run_id=? AND c.vuln_class='xxe'")}
    assert rows[("POST", "/upload")] == "open"               # an uploaded file is XML input of its own
    assert rows[("GET", "/feed.xml")] == "not_applicable"    # no XML seen and nothing uploaded there
