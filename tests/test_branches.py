"""Branches of one run (airt/branches.py, airt/slots.py): `branch_run` puts a second run on the manifest of the first
so several sessions work one engagement at once. A branch needs its own approval. Every checklist row has one owner
among the parent and its branches, and a row moves only while nobody has started on it. The pace, the hold after an
outage and the number of requests in flight are those of the whole family. Offline: the counting site and the
starter are those of tests/test_pacing.py. No application names."""
import threading
import time

import pytest

from airt import branches, ops, pace, slots
from airt.common import OpError
from airt.store import Store

from .test_authz import authorize
from .test_harness_guard import allowed, call, guarded_run
from .test_pacing import batch, start
from .test_pacing import site  # noqa: F401  (the fixture)

pytestmark = pytest.mark.unit


def branch(run_id):
    return ops.call("branch_run", {"run_id": run_id})


def rows(ws_data, run_id):
    store = Store(ws_data)
    try:
        return [r["row_id"] for r in store.list_rows(run_id)]
    finally:
        store.close()


def data_of(run_id):
    from airt.common import data_root
    return data_root()


def get(run_id, site, path="/page", **kw):  # noqa: F811
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site.url + path, **kw})


def second_run(run_id):
    """Another run of the same engagement that is no branch."""
    store = Store(data_of(run_id))
    try:
        eng = store.get_engagement(store.get_run(run_id)["engagement_id"])
        path = store.conn.execute("SELECT path FROM inputs WHERE engagement_id=?", (eng["id"],)).fetchone()[0]
    finally:
        store.close()
    return ops.call("start_engagement", {"target_url": eng["target_url"], "scope_id": eng["scope_id"],
                                         "credential_profile": eng["credential_profile"], "checklist_path": path})["run_id"]


def code(fn):
    with pytest.raises(OpError) as err:
        fn()
    return err.value.code


def test_a_branch_shares_the_manifest_and_needs_its_own_approval(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    made = branch(parent)
    b = made["run_id"]
    assert b != parent and made["branch_of"] == parent
    assert "authorize_active" in made["next_action"] and b in made["next_action"]
    store = Store(data_of(parent))
    try:
        p, child = store.get_run(parent), store.get_run(b)
        assert child["engagement_id"] == p["engagement_id"] and child["manifest_digest"] == p["manifest_digest"]
        assert child["status"] == "created" and branches.family(store, b) == [parent, b]
    finally:
        store.close()
    assert ops.call("authz_status", {"run_id": parent})["authorized"] is True
    assert ops.call("authz_status", {"run_id": b})["authorized"] is False      # the parent's approval is not the branch's
    before = site.max_live
    assert code(lambda: get(b, site)) == "active_not_authorized" and site.max_live == before   # and nothing went out
    authorize(b)
    assert get(b, site)["status"] == 200
    assert ops.call("authz_status", {"run_id": parent})["authorized"] is True


def test_every_row_has_one_owner_among_the_parent_and_its_branches(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    data = data_of(parent)
    all_rows = rows(data, parent)
    assert len(all_rows) >= 6
    b1 = branch(parent)
    b2 = branch(parent)
    assert b1["rows"]["moved"] >= 1 and b2["rows"]["moved"] >= 1                 # each takes a share of the idle rows
    owned = {r: rows(data, r) for r in (parent, b1["run_id"], b2["run_id"])}
    flat = [row for part in owned.values() for row in part]
    assert sorted(flat) == sorted(all_rows) and len(set(flat)) == len(flat)      # the union is the parent's, no overlap
    idle = len(all_rows)                                                         # nothing was started: every row is idle
    assert all(len(part) >= idle // 3 - 1 for part in owned.values())            # an even share

    left = owned[parent]                                 # the parent hands the rest over: the two branches own it all
    half = len(left) // 2
    for to, part in ((b1["run_id"], left[:half]), (b2["run_id"], left[half:])):
        out = ops.call("reassign_rows", {"run_id": parent, "to_run_id": to, "row_ids": part})
        assert out["moved"] == len(part)
    assert rows(data, parent) == []
    both = rows(data, b1["run_id"]) + rows(data, b2["run_id"])
    assert sorted(both) == sorted(all_rows) and len(set(both)) == len(both)

    listed = ops.call("branch_status", {"run_id": b2["run_id"]})
    assert listed["root"] == parent and [m["run_id"] for m in listed["branches"]] == list(owned)
    assert [m["rows"]["total"] for m in listed["branches"]] == [0, len(rows(data, b1["run_id"])), len(rows(data, b2["run_id"]))]
    assert [m["authorized"] for m in listed["branches"]] == [True, False, False]


def test_a_row_moves_only_while_nobody_has_started_on_it(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    data = data_of(parent)
    b = branch(parent)["run_id"]
    mine = rows(data, parent)
    started, idle = mine[0], mine[1]
    store = Store(data)
    try:
        store.start_attempt(parent, started)
    finally:
        store.close()
    with pytest.raises(OpError) as err:
        ops.call("reassign_rows", {"run_id": parent, "to_run_id": b, "row_ids": [idle, started]})
    assert err.value.code == "row_not_idle" and started in str(err.value)
    assert idle in rows(data, parent)                                            # all or nothing: the idle one stayed too
    assert ops.call("reassign_rows", {"run_id": parent, "to_run_id": b, "row_ids": [idle]})["moved"] == 1
    assert idle in rows(data, b) and idle not in rows(data, parent)
    assert code(lambda: ops.call("reassign_rows", {"run_id": parent, "to_run_id": b, "row_ids": ["no-such-row"]})) \
        == "bad_input"

    other = second_run(parent)
    assert code(lambda: ops.call("reassign_rows", {"run_id": parent, "to_run_id": other, "row_ids": [mine[2]]})) \
        == "not_a_branch"                                                        # another run of the engagement is no branch


def test_a_branch_of_a_branch_joins_the_same_family_and_a_closed_run_has_no_branches(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    b = branch(parent)["run_id"]
    c = branch(b)
    assert c["branch_of"] == parent
    store = Store(data_of(parent))
    try:
        assert branches.family(store, c["run_id"]) == [parent, b, c["run_id"]]
        store.set_run_status(b, "stopped", "test")
    finally:
        store.close()
    assert code(lambda: branch(b)) == "run_closed"
    assert branch(parent)["branch_of"] == parent                                 # the family itself is still open


def test_requests_in_flight_are_counted_across_the_family(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    b = branch(parent)["run_id"]
    store = Store(data_of(parent))
    try:
        cap = 4
        assert pace.current(store, parent, cap)["limit"] == pace.START == 2
        with slots.slot(store, parent, cap, signed=False), slots.slot(store, b, cap, signed=False):
            assert slots.in_flight(store, parent) == 2
            began = time.monotonic()
            with pytest.raises(OpError) as err:                                  # a third waits, then is refused unsent
                with slots.slot(store, b, cap, signed=False, wait=0.3):
                    pass
            assert err.value.code == "target_busy" and time.monotonic() - began >= 0.3
        assert slots.in_flight(store, parent) == 0                               # both gave their slot back
        with slots.slot(store, parent, cap, signed=True):                        # requests with a session: one at a time
            with slots.slot(store, b, cap, signed=False):
                pass
            assert code(lambda: slots.slot(store, b, cap, signed=True, wait=0.2).__enter__()) == "target_busy"
        store.conn.execute("INSERT INTO target_slots(family, holder, run_id, signed, taken_at) VALUES (?,?,?,0,?)",
                           (parent, "gone-1", b, time.time() - slots.LEASE_SECONDS - 1))
        store.conn.execute("INSERT INTO target_slots(family, holder, run_id, signed, taken_at) VALUES (?,?,?,0,?)",
                           (parent, "gone-2", b, time.time() - slots.LEASE_SECONDS - 1))
        with slots.slot(store, parent, cap, signed=False, wait=0.2):             # a holder that died does not block
            pass
    finally:
        store.close()


def test_a_run_without_branches_takes_no_slot(workspace, site):  # noqa: F811
    run_id = start(workspace, site, 4)
    store = Store(data_of(run_id))
    try:
        with slots.slot(store, run_id, 4, signed=True), slots.slot(store, run_id, 4, signed=True):
            assert store.conn.execute("SELECT COUNT(*) FROM target_slots").fetchone()[0] == 0
    finally:
        store.close()


def test_two_branches_batching_at_once_stay_within_the_shared_limit(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    b = branch(parent)["run_id"]
    authorize(b)
    out: dict = {}
    items = [{"url": f"/p{n}"} for n in range(10)]

    def go(run_id):
        out[run_id] = batch(run_id, site, items)
    threads = [threading.Thread(target=go, args=(r,)) for r in (parent, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert all(out[r]["sent"] == len(items) and out[r]["refused"] == 0 for r in (parent, b))
    assert site.max_live <= pace.START and site.dropped == 0                     # never more at once than the limit


def test_the_pace_and_the_hold_belong_to_the_whole_family(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    b = branch(parent)["run_id"]
    authorize(b)
    site.down = True
    silent = batch(parent, site, [{"url": "/a"}, {"url": "/b"}])                 # the parent's batch meets silence ...
    assert silent["pace"]["concurrency"] == 1
    site.down = False
    assert batch(b, site, [{"url": "/c"}, {"url": "/d"}, {"url": "/e"}])["concurrency"] == 1    # ... the branch slows too
    site.down = True
    for n in range(6):
        try:
            get(parent, site, f"/down{n}")
        except OpError:
            pass
    site.down = False
    before = site.max_live, site.dropped
    health = ops.call("target_health", {"run_id": b})
    assert health["state"] == "target_unavailable" and health["retry_after_seconds"] > 0
    assert code(lambda: get(b, site, "/after")) == "target_unavailable"         # the hold the parent ran into holds the branch
    assert (site.max_live, site.dropped) == before


def test_from_claude_code_a_branch_starts_only_when_the_guard_saw_the_call(workspace, monkeypatch):
    ws, out = guarded_run(workspace, monkeypatch)
    parent = out["run_id"]
    assert code(lambda: branch(parent)) == "guard_missing"                       # the hook last saw another call
    assert allowed(call("mcp__airt__branch_run", "session-2", run_id=parent), "claude")
    made = branch(parent)
    assert made["branch_of"] == parent
    store = Store(data_of(parent))
    try:
        checked = [p for _, p in store.events(made["run_id"], "guard.checked")]
        assert len(checked) == 1 and checked[0]["guard"] == "verified"
    finally:
        store.close()


def test_a_run_that_gave_all_its_rows_away_still_answers(workspace, site):  # noqa: F811
    parent = start(workspace, site, 4)
    b = branch(parent)["run_id"]
    ops.call("reassign_rows", {"run_id": parent, "to_run_id": b, "row_ids": rows(data_of(parent), parent)})
    assert rows(data_of(parent), parent) == []
    for run_id in (parent, b):
        assert ops.call("status", {"run_id": run_id})["run_id"] == run_id
        assert "cells" in ops.call("coverage_status", {"run_id": run_id})
        assert ops.call("progress", {"run_id": run_id})
