"""2.6.4: a run that loses the session it had gets it back with one operation. `session_reopen` replays the request
that gave the session (a gained jar, a captured token) from its own evidence; `coverage_status` warns when the run
holds no session any more; and a sign-in that gave a session names the run's other sign-in endpoints."""
import pytest

from airt import ops
from airt.store import Store

from .test_coverage_report import cov
from .test_gained_session import FULL, sign_in_body
from .test_sessions_burp_handoff import FORM, code, enable, new_run, send
from .test_token_variants import LOG, TOKEN, site, start  # noqa: F401  (site is a fixture)

pytestmark = pytest.mark.unit


def reopen(run_id, name):
    return ops.call("session_reopen", {"run_id": run_id, "session": name})


def events(ws, run_id, kind):
    store = Store(ws.data)
    try:
        return [p for _, p in store.events(run_id, kind)]
    finally:
        store.close()


def test_a_gained_session_that_was_lost_is_opened_again_from_its_own_evidence(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    assert not any("session_reopen" in w for w in cov(run_id)["warnings"])
    ops.call("session_clear", {"run_id": run_id})
    (warning,) = [w for w in cov(run_id)["warnings"] if "session_reopen" in w]
    assert "gained:first" in warning and "holds none now" in warning

    out = reopen(run_id, "gained:first")
    assert out["reopened"] is True and out["session"] == "gained:first" and out["session_cookies"]
    assert out["evidence_id"] != login["evidence_id"] and "session=gained:first" in out["next"]
    me = send(run_id, ws.target + "/account", session="gained:first")
    assert me["status"] == 200 and "Signed in as user-a" in me["body_excerpt"]
    (jar,) = ops.call("session_list", {"run_id": run_id})["sessions"]
    assert jar["gained_by"] == login["evidence_id"]                     # still named after the request that found it
    assert events(ws, run_id, "session.reopened")[-1]["reopened"] is True
    assert not any("session_reopen" in w for w in cov(run_id)["warnings"])


def test_a_replay_that_gives_no_session_is_reported_and_left(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    # a request that sets no cookie cannot have gained a session: there is nothing on record to replay
    send(run_id, ws.target + "/search?q=1", session="gained:none")
    assert code(lambda: reopen(run_id, "gained:none")) == "not_found"
    assert code(lambda: reopen(run_id, "gained:never-seen")) == "not_found"
    assert code(lambda: reopen(run_id, "manual:sso")) == "not_reopenable"
    assert code(lambda: reopen(run_id, "token:nothing")) == "not_found"


def test_a_captured_token_is_captured_again_from_the_request_that_gave_it(workspace, site):  # noqa: F811
    ws, run_id = start(workspace, site)
    (src,) = events(ws, run_id, "session.token_captured")
    assert src["session"] == "token:api" and src["from"] == "json:jwt" and src["scheme"] == "Bearer"
    assert TOKEN not in str(src)
    ops.call("session_clear", {"run_id": run_id, "session": "token:api"})
    assert code(lambda: send(run_id, site + "/me", session="token:api")) == "not_found"
    LOG.clear()
    out = reopen(run_id, "token:api")
    assert out["reopened"] is True and TOKEN not in str(out)
    assert LOG == []                                                     # the sign-in request only: no other page
    assert send(run_id, site + "/me", session="token:api")["status"] == 200


def test_a_sign_in_that_gave_a_session_names_the_other_sign_in_endpoints(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    api = ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": "/api/login",
                                   "params": ["username", "password"]})
    ops.call("add_surface", {"run_id": run_id, "method": "POST", "path": "/api/comments", "params": ["text"]})
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:first")
    others = login["other_sign_ins"]
    assert [o["path_template"] for o in others] == ["/api/login"] and others[0]["surface_id"] == api["surface_id"]
    assert "other_sign_ins" in login["hint"] and "capture_token" in login["hint"]
    again = send(run_id, ws.target + "/account", session="gained:first")
    assert "other_sign_ins" not in again
