"""2.6.3: a session the application gives through a sign-in flaw the run proved. In autonomous mode the run keeps it
in a `gained:` jar and tests what the sign-in protects; the manifest can switch that off, and the approval popup,
`authz_status` and `session_list` all say what happened. Demo app via workspace(build="b1")."""
import json
from urllib.parse import urlencode

import pytest

from airt import authz, credentials, ops, redact
from airt.scope import load_manifest
from airt.store import Store

from .test_coverage_report import surface_id
from .test_sessions_burp_handoff import FORM, all_text, code, cookie_values, enable, new_run, send

pytestmark = pytest.mark.unit
FULL = "autonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n"
OFF = "autonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60, gained_sessions: false}\n"


@pytest.fixture(autouse=True)
def clean_registry():
    redact.clear()
    yield
    redact.clear()


def used(ws, run_id) -> int:
    store = Store(ws.data)
    try:
        return store.get_run(run_id)["requests_used"]
    finally:
        store.close()


def sign_in_body(ws) -> str:
    """The test stands in for the request that got past the sign-in: the demo app answers it with a session cookie."""
    creds = credentials.resolve(credentials.load_profile("demo-local", ws.projects / "demo"), "user-a")
    body = urlencode({"username": creds["username"], "password": creds["password"]})
    redact.clear()
    return body


def test_a_gained_session_is_kept_named_and_used_behind_the_sign_in(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    assert ops.call("authz_status", {"run_id": run_id})["gained_sessions"] is True
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    assert login["session_gained"] == {"session": "gained:first", "evidence_id": login["evidence_id"]}
    assert "session=gained:first" in login["hint"]
    me = send(run_id, ws.target + "/account", session="gained:first")
    assert me["status"] == 200 and "Signed in as user-a" in me["body_excerpt"]
    assert "session_gained" not in me                                   # recorded once, by the request that gained it
    (jar,) = ops.call("session_list", {"run_id": run_id})["sessions"]
    assert jar["session"] == "gained:first" and jar["gained_by"] == login["evidence_id"]
    (value,) = cookie_values(ws, run_id)
    assert value not in json.dumps([login, me, jar]) + all_text(ws)


def test_a_plain_jar_is_not_called_gained(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="mine")
    assert "session_gained" not in login
    assert "gained_by" not in ops.call("session_list", {"run_id": run_id})["sessions"][0]


@pytest.mark.parametrize("extra, why", [("", "autonomy: full"), (OFF, "gained_sessions: false")])
def test_a_gained_session_is_refused_before_anything_is_sent(workspace, extra, why):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, extra)
    run_id = new_run(ws)
    before = used(ws, run_id)
    with pytest.raises(ops.OpError) as e:
        send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    assert e.value.code == "gained_session_disabled" and why in str(e.value)
    assert used(ws, run_id) == before
    assert ops.call("session_list", {"run_id": run_id})["sessions"] == []
    if extra:
        assert ops.call("authz_status", {"run_id": run_id})["gained_sessions"] is False
    assert code(lambda: send(run_id, ws.target + "/account", session="gained:first")) == "gained_session_disabled"


def test_the_approval_text_names_it_only_when_it_is_on(workspace):
    ws = workspace(build="b1", demo_idle=300)
    plain = authz._optin_text(load_manifest(ws.manifest))
    enable(ws, FULL)
    on = authz._optin_text(load_manifest(ws.manifest))
    assert plain == "" and "sign-in flaw it proved" in on and "inside this scope" in on
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace(FULL, OFF), encoding="utf-8")
    assert "sign-in flaw" not in authz._optin_text(load_manifest(ws.manifest))


def test_test_records_are_named_in_the_approval_and_can_be_switched_off(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    on = authz._optin_text(load_manifest(ws.manifest))
    assert "add test records of its own" in on and "does not change or delete what others own" in on
    run_id = new_run(ws)
    assert ops.call("authz_status", {"run_id": run_id})["test_records"] is True
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace(
        FULL, FULL.replace("}", ", test_records: false}")), encoding="utf-8")
    assert "test records" not in authz._optin_text(load_manifest(ws.manifest))


def test_needs_session_is_refused_once_the_run_holds_a_session(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    page = send(run_id, ws.target + "/search?q=1", test_class="sqli", test_param="q")
    cell = {"surface_id": surface_id(ws, run_id, "/search"), "param": "q", "vuln_class": "sqli", "status": "blocked",
            "note": "needs_session: the page only answers a signed-in user", "evidence_ids": [page["evidence_id"]]}
    send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    with pytest.raises(Exception) as refused:
        ops.call("record_coverage", {"run_id": run_id, "cells": [cell]})
    assert "this run has had gained:first" in str(refused.value) and "session=<name>" in str(refused.value)
