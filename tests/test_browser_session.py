"""The browser operations signed in: a session jar's cookies open the pages a sign-in protects, for the crawl and
the page readers as for the screenshot. Demo app via workspace(build="b1"): /account redirects to /login without
a session and carries a sign-out link with one."""
import json

import pytest

from airt import ops
from airt.common import OpError
from airt.store import Store

from .test_sessions_burp_handoff import cookie_values, enable, new_run, send

pytestmark = pytest.mark.live


def signed_in(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws)
    run_id = new_run(ws)
    out = ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})
    return ws, run_id, out["session"]


def test_the_page_readers_open_a_protected_page_with_a_session_and_the_login_page_without(workspace):
    ws, run_id, session = signed_in(workspace)
    anon = ops.call("browser_navigate", {"run_id": run_id, "path": "/account"})
    assert anon["final_url"].endswith("/login") and "session" not in anon
    nav = ops.call("browser_navigate", {"run_id": run_id, "path": "/account", "session": session})
    assert nav["final_url"].endswith("/account") and nav["status"] == 200
    assert nav["session"] == session and nav["session_cookies_loaded"] == 1
    text = ops.call("browser_extract", {"run_id": run_id, "path": "/account", "session": session})
    assert "Signed in as user-a" in text["text"] and text["session"] == session
    links = ops.call("browser_extract", {"run_id": run_id, "path": "/account", "what": "links", "session": session})
    assert "/logout" in json.dumps(links["links"])
    surface = ops.call("browser_attack_surface", {"run_id": run_id, "path": "/account", "session": session})
    assert surface["url"].endswith("/account") and surface["session"] == session and surface["evidence_id"]
    (value,) = cookie_values(ws, run_id)
    assert value not in json.dumps([nav, text, links, surface])                 # the cookie value is never shown


def test_a_signed_in_crawl_revisits_what_the_signed_out_crawl_saw_and_never_signs_out(workspace):
    ws, run_id, session = signed_in(workspace)
    first = ops.call("browser_crawl", {"run_id": run_id})
    assert first["skipped_unsafe_links"] == 0 and "session" not in first        # /account sent it to /login
    crawl = ops.call("browser_crawl", {"run_id": run_id, "session": session})
    assert crawl["session"] == session and crawl["revisiting"] >= 2 and crawl["pages_visited"] >= 2
    assert crawl["skipped_unsafe_links"] == 1                                   # the sign-out link was seen, not followed
    again = ops.call("browser_crawl", {"run_id": run_id, "session": session})
    assert "revisiting" not in again                                            # once per session
    me = send(run_id, ws.target + "/account", session=session)
    assert me["status"] == 200 and "Signed in as user-a" in me["body_excerpt"]  # the session is still alive
    store = Store(ws.data)
    try:
        skipped = [r["url"] for r in store.conn.execute(
            "SELECT url FROM frontier WHERE run_id=? AND reason='state_changing'", (run_id,))]
    finally:
        store.close()
    assert len(skipped) == 1 and skipped[0].endswith("/logout")


def test_a_token_jar_or_an_unknown_name_is_refused_before_any_page_opens(workspace):
    ws, run_id, _ = signed_in(workspace)
    for op_name in ("browser_navigate", "browser_crawl", "browser_extract", "browser_attack_surface"):
        with pytest.raises(OpError) as err:
            ops.call(op_name, {"run_id": run_id, "session": "token:u1"})
        assert err.value.code == "bad_input"
