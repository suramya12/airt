"""Impact-first order of open test cells (manifest autonomy.order: impact) and the pace readout. Offline."""
from datetime import timedelta

import pytest

from airt import coverage, impact, ops
from airt.common import data_root
from airt.store import Store

from . import test_depth_floors_and_critique as base
from .test_depth_floors_and_critique import rec, send, start

site = base.site                                  # the local test server fixture

pytestmark = pytest.mark.unit
IMPACT = "\nautonomy: {mode: 'off', order: impact}\n"


def cells(st):
    return [c for g in st["next"] for c in g["cells"]]


def test_tiers_name_real_classes_once():
    tiers, classes = impact.tiers(), set(coverage.class_entries())
    assert set(tiers) <= classes and set(tiers.values()) == {1, 2}
    raw = coverage.rules()["impact_tiers"]
    assert not set(raw[1]) & set(raw[2])
    assert tiers["sqli"] == 1 and tiers["access_control_matrix"] == 1 and tiers["xss_reflected"] == 2
    assert "hardening" not in tiers                                   # unnamed classes are the last tier


def test_default_order_is_by_surface_and_has_no_pace(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/search?q=1")
    send(run_id, site + "/item?id=1")
    st = ops.call("coverage_status", {"run_id": run_id, "limit": 200})
    assert "pace" not in st
    seen = [g["path_template"] for g in st["next"]]
    assert seen.index("/search") < seen.index("/item")                # first seen, first offered
    first = [c["vuln_class"] for c in st["next"][seen.index("/search")]["cells"]]
    assert {impact.tiers().get(c, 3) for c in first} >= {1, 2}       # one surface, every tier, before the next surface


def test_impact_order_offers_every_first_tier_cell_before_the_rest(workspace, site):
    ws, run_id = start(workspace, site, IMPACT)
    send(run_id, site + "/search?q=1")
    send(run_id, site + "/item?id=1")
    st = ops.call("coverage_status", {"run_id": run_id, "limit": 200})
    tiers = [impact.tiers().get(c["vuln_class"], 3) for c in cells(st)]
    assert tiers == sorted(tiers) and tiers[0] == 1 and len(set(tiers)) >= 2
    pace = st["pace"]
    assert pace["order"] == "impact" and sum(pace["open_by_tier"].values()) == st["cells"]["by_status"]["open"]
    task = ops.call("next_task", {"run_id": run_id})
    assert impact.tiers()[task["cell"]["vuln_class"]] == 1


def test_a_cell_that_still_needs_requests_comes_before_one_that_only_needs_recording(workspace, site):
    ws, run_id = start(workspace, site, IMPACT)
    send(run_id, site + "/item?id=1", test_class="idor", test_param="id",
         test_family=coverage.class_families("idor")[0]["id"])
    st = ops.call("coverage_status", {"run_id": run_id, "limit": 200})
    met = [c.get("depth_met", True) for c in cells(st)]
    assert met == sorted(met)                                          # False (needs requests) sorts first


def test_pace_says_what_fits_in_the_time_left(workspace, site):
    ws, run_id = start(workspace, site, IMPACT)
    sid = send(run_id, site + "/search?q=1", test_class="sqli", test_param="q")["coverage"]["surface_id"]
    send(run_id, site + "/search?q=%3Cb%3E", test_class="xss_reflected", test_param="q", test_family="html_context")
    rec(run_id, {"surface_id": sid, "param": "q", "vuln_class": "xss_reflected",
                 "status": "not_applicable", "note": "the answer is plain text and never reflects the parameter"})
    store = Store(data_root())
    try:
        run, scope = coverage._run_scope(store, run_id)
        open_rows = [(r, {}) for r in store.conn.execute(
            "SELECT c.*, s.first_seen FROM coverage c JOIN surface s ON s.run_id=c.run_id AND s.id=c.surface_id "
            "WHERE c.run_id=? AND c.status='open'", (run_id,))]
        scope.budgets["max_minutes"] = 30
        from airt.scope import _ts
        p = impact.pace(store, run, scope, open_rows, now=_ts(run["created_at"]) + timedelta(minutes=20))
    finally:
        store.close()
    assert p["minutes_used"] == 20.0 and p["minutes_left"] == 10.0 and p["cells_closed"] >= 1
    assert p["fits"] == int(p["cells_closed"] / 20 * 10)
    if p["fits"] < len(open_rows):
        assert "untested" in p["say"] and "Tier 1" in p["say"]


def test_an_unknown_order_falls_back_to_surface(workspace, site):
    ws, run_id = start(workspace, site, "\nautonomy: {mode: 'off', order: fastest}\n")
    send(run_id, site + "/search?q=1")
    assert "pace" not in ops.call("coverage_status", {"run_id": run_id})
