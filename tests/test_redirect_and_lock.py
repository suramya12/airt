import json
import time

import pytest

from airt import ops
from airt.browser.adapter import BrowserSession
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args

pytestmark = pytest.mark.live


def blocked_events(store):
    return [json.loads(r["payload_json"]) for r in
            store.conn.execute("SELECT payload_json FROM events WHERE type='scope.blocked'")]


def test_redirect_hop_to_out_of_scope_origin_is_blocked(workspace):
    ws = workspace("b1")
    store = Store(ws.data)
    scope = load_manifest(ws.manifest)
    with BrowserSession(store, scope, "RUN-TEST", "demo-local") as sess:
        page = sess.context("scope-test").new_page()
        with pytest.raises(Exception):
            page.goto(ws.target + "/go-elsewhere")          # 302 -> https://out-of-scope.example.invalid/
        ev = [e for e in blocked_events(store) if "out-of-scope.example.invalid" in e["url"]]
        assert ev, "router never saw the redirect hop"
        assert ev[0]["redirect_hop"] is True and ev[0]["navigation"] is True
        assert ev[0]["redirected_from"].endswith("/go-elsewhere")
        # in-scope page still works; denied path is blocked
        page2 = sess.context("scope-test").new_page()
        page2.goto(ws.target + "/notice")
        page3 = sess.context("scope-test").new_page()
        with pytest.raises(Exception):
            page3.goto(ws.target + "/admin")
        assert any(e["url"].endswith("/admin") for e in blocked_events(store))


def test_two_run_worker_calls_yield_one_worker(workspace):
    ws = workspace("b1", demo_idle=3, policy_idle=5)
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    a = ops.call("run_worker", {"run_id": run})
    b = ops.call("run_worker", {"run_id": run})
    assert a["status"] == "started" and b["status"] == "already_running" and a["pid"] == b["pid"]
    store = Store(ws.data)
    assert store.conn.execute("SELECT COUNT(*) FROM workers WHERE run_id=?", (run,)).fetchone()[0] == 1
    # The logout row needs an analyst decision, so the run does not finish: the worker exits idle, row waiting.
    end = time.time() + 180
    while time.time() < end and store.conn.execute(
            "SELECT COUNT(*) FROM events WHERE run_id=? AND type='worker.exited'", (run,)).fetchone()[0] < 1:
        time.sleep(1)
    st = ops.call("status", {"run_id": run})
    assert st["run_status"] == "running" and st["by_state"]["waiting"] == 1 and not st["worker"]["alive"], st
    started = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='worker.started'",
                                 (run,)).fetchone()[0]
    assert started == 1
    # finished rows are never re-run: each executed exactly once
    done = [r for r in store.list_rows(run) if r["state"] == "finished"]
    assert len(done) == 5 and all(r["attempts_n"] == 1 for r in done)


def test_multi_hop_redirect_chain_is_blocked(workspace):
    """/go-via is an in-scope 302 to /go-elsewhere, which is a 302 to an out-of-scope origin."""
    ws = workspace("b1")
    store = Store(ws.data)
    with BrowserSession(store, load_manifest(ws.manifest), "RUN-TEST", "demo-local") as sess:
        page = sess.context("scope-test").new_page()
        with pytest.raises(Exception):
            page.goto(ws.target + "/go-via")
        assert [e for e in blocked_events(store) if "out-of-scope.example.invalid" in e["url"]]
