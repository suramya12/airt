"""P13 item 4: reflection lenses per surface group; complete_run and the stop gate treat open lenses as incomplete."""
import pytest

from airt import coverage, lenses, ops
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_finding_grouping import saved_observation


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def make(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)                                  # without the run approval coverage_status reports a hard stop
    for method, path, params in (("POST", "/login", "user,pw"), ("GET", "/api/users", "id"), ("GET", "/account/view", "n"),
                                 ("GET", "/account/edit", "n"), ("GET", "/home", ""), ("GET", "/about", "")):
        args = {"run_id": run_id, "method": method, "path": path}
        if params:
            args["params"] = params
        ops.call("add_surface", args)
    return ws, run_id


def finish_everything_else(run_id):
    store = Store()
    try:
        store.conn.execute("UPDATE coverage SET status='not_applicable', note='closed for the lens test run' WHERE run_id=?",
                           (run_id,))
        store.conn.execute("UPDATE frontier SET status='done' WHERE run_id=?", (run_id,))
        store.conn.execute("UPDATE rows SET state='done' WHERE run_id=? AND state='model_testing'", (run_id,))
    finally:
        store.close()


def test_group_of():
    assert lenses.group_of("POST", "/login", []) == "auth"
    assert lenses.group_of("GET", "/x", [{"type_hint": "password"}]) == "auth"
    assert lenses.group_of("GET", "/api/users/{id}", []) == "api" and lenses.group_of("GET", "/v2/items", []) == "api"
    assert lenses.group_of("GET", "/account/view", []) == "/account/" and lenses.group_of("GET", "/home", []) == "site"


def test_groups_fold_singletons_and_cap(workspace):
    ws, run_id = make(workspace)
    store = Store()
    try:
        assert lenses.surface_groups(store, run_id) == {"/account/": 2, "api": 1, "auth": 1, "site": 2}
        scope = coverage._run_scope(store, run_id)[1]
        for i in range(12):
            for leaf in ("a", "b"):
                coverage.register_surface(store, scope, run_id, "GET", f"{scope.primary_origin}/dir{i}/{leaf}", (), "manual")
        groups = lenses.surface_groups(store, run_id)
        assert len(groups) <= lenses.MAX_GROUPS and {"auth", "api", "site"} <= set(groups) and "other" in groups
    finally:
        store.close()


def test_lenses_gate_completion_until_answered(workspace):
    ws, run_id = make(workspace)
    st = ops.call("coverage_status", {"run_id": run_id})
    assert st["complete"] is False and st["lenses_open"] == [] and st["cells"]["by_status"]["open"] > 0     # not yet
    finish_everything_else(run_id)
    st = ops.call("coverage_status", {"run_id": run_id})
    assert st["complete"] is False and st["lenses_open_total"] == 4 * 6 and len(st["lenses_open"]) <= 12
    assert st["lens_groups"] == ["/account/", "api", "auth", "site"]
    assert {"group", "lens", "question"} == set(st["lenses_open"][0]) and "lens" in " ".join(st["incomplete_because"])
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) == "lenses_open"
    store = Store()
    try:
        gate = coverage.gate_decision(store, run_id)
    finally:
        store.close()
    assert "reflection lens" in gate["reason"] or gate["why_allowed"]
    ev = saved_observation(ws, run_id, "/x")
    base = {"run_id": run_id, "group": "api", "lens": "channels", "answer": "api and web paths compared"}
    assert code(lambda: ops.call("record_lens", {**base, "reason": "short"})) == "bad_input"
    assert code(lambda: ops.call("record_lens", {**base, "group": "nowhere", "reason": "r" * 30})) == "bad_input"
    assert code(lambda: ops.call("record_lens", {**base, "lens": "vibes", "reason": "r" * 30})) == "bad_input"
    assert code(lambda: ops.call("record_lens", {**base, "answer": "", "reason": "r" * 30})) == "bad_input"
    assert code(lambda: ops.call("record_lens", {**base, "evidence_ids": ["EV-000000000000"]})) == "bad_input"
    one = ops.call("record_lens", {**base, "evidence_ids": [ev]})
    assert one["recorded"] == ["api"] and one["lenses_open_total"] == 23
    many = ops.call("record_lens", {"run_id": run_id, "group": "*", "lens": "exposure",
                                    "answer": "nothing exposed beyond the documented pages",
                                    "reason": "no docs, banners or errors were seen on any group"})
    assert len(many["recorded"]) == 4 and many["lenses_open_total"] == 19
    for lens in ("inputs_and_sinks", "client_state", "channels", "identities", "business_rules"):
        ops.call("record_lens", {"run_id": run_id, "group": "*", "lens": lens, "answer": f"{lens} reviewed",
                                 "reason": "reviewed this lens for every group and found nothing open"})
    st = ops.call("coverage_status", {"run_id": run_id})
    assert st["lenses_open_total"] == 0 and st["complete"] is True
    assert ops.call("complete_run", {"run_id": run_id})["status"] == "finished"


def test_a_new_group_reopens_the_lenses(workspace):
    ws, run_id = make(workspace)
    finish_everything_else(run_id)
    ops.call("record_lens", {"run_id": run_id, "group": "*", "lens": "channels", "answer": "checked",
                             "reason": "checked every group for a second channel"})
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/shop/items"})
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/shop/cart"})
    finish_everything_else(run_id)
    st = ops.call("coverage_status", {"run_id": run_id})
    assert "/shop/" in st["lens_groups"] and any(o["group"] == "/shop/" and o["lens"] == "channels" for o in st["lenses_open"])
