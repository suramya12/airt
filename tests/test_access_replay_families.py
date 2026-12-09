"""access_replay tags what it sends with the family it tried (airt/access_replay.py), so the grid counts toward the
depth floor of the surface's access_control_matrix cell: the request with no session, the request under each
other session, and the GET variant of a request that is no GET. The site and helpers are those of
tests/test_access_replay.py. No application names."""
import pytest

from airt import access_replay, coverage, ops
from airt.common import OpError
from airt.store import Store

from .test_access_replay import by_session, replay, row, send, start
from .test_access_replay import site  # noqa: F401  (the fixture)

pytestmark = pytest.mark.unit

CLASS = "access_control_matrix"


def depth(ws, run_id, sid):
    store = Store(ws.data)
    try:
        return coverage.depth_state(store, run_id, sid, "*", CLASS)
    finally:
        store.close()


def attempts(ws, run_id, sid):
    store = Store(ws.data)
    try:
        return [dict(r) for r in store.conn.execute(
            "SELECT family, evidence_id, session, source FROM coverage_attempts WHERE run_id=? AND surface_id=? AND "
            "vuln_class=? ORDER BY id", (run_id, sid, CLASS))]
    finally:
        store.close()


def clean(sid, matrix):
    return {"surface_id": sid, "param": "*", "vuln_class": CLASS, "status": "tested_clean", "evidence_ids": [],
            "matrix": matrix, "note": "only the owner reads the page"}


def test_the_replayed_pairs_count_as_the_families_they_tried(workspace, site):  # noqa: F811
    ws, run_id = start(workspace, site)
    send(run_id, site + "/vault", session="account:alice")
    g = row(replay(run_id)["grid"], "/vault")
    sid, pairs = g["surface_id"], by_session(g)
    assert pairs["anonymous"]["test_family"] == "anonymous_replay"
    assert pairs["account:bob"]["test_family"] == "per_session_replay"
    assert "test_family" not in g["options"]                  # OPTIONS asks about the page: it tries nothing
    rows = attempts(ws, run_id, sid)
    assert {(a["family"], a["session"], a["source"]) for a in rows} == {
        ("anonymous_replay", None, "access_replay"), ("per_session_replay", "account:bob", "access_replay")}
    assert {a["evidence_id"] for a in rows} == {pairs["anonymous"]["evidence_id"], pairs["account:bob"]["evidence_id"]}
    state = depth(ws, run_id, sid)
    assert state["tried"] == ["anonymous_replay", "per_session_replay"] and state["min"] == 3 and not state["met"]

    matrix = [{"session": who, "expected": exp, "observed": exp, "evidence_id": ev} for who, exp, ev in (
        ("anonymous", "deny", pairs["anonymous"]["evidence_id"]), ("account:alice", "allow", g["owner_evidence_id"]),
        ("account:bob", "deny", pairs["account:bob"]["evidence_id"]))]
    with pytest.raises(OpError) as err:                       # two families of three: the floor still holds
        ops.call("record_coverage", {"run_id": run_id, "cells": [clean(sid, matrix)]})
    assert err.value.code == "depth_not_met" and "tried: ['anonymous_replay', 'per_session_replay']" in str(err.value)
    send(run_id, site + "/vault", session="account:bob", test_class=CLASS, test_param="*",
         test_family="sibling_route_gap")                     # the third family is the model's own
    assert ops.call("record_coverage", {"run_id": run_id, "cells": [clean(sid, matrix)]})["recorded"] == 1


def test_the_get_variant_of_a_request_that_is_no_get_counts_as_the_verb_family(workspace, site):  # noqa: F811
    ws, run_id = start(workspace, site)
    send(run_id, site + "/note", "POST", body="a=1", session="account:alice")
    g = row(replay(run_id)["grid"], "/note")
    variants = [p for p in g["pairs"] if p.get("method_variant") == "GET"]
    assert variants and all(p["test_family"] == "verb_drift" for p in variants)
    state = depth(ws, run_id, g["surface_id"])
    assert state["tried"] == ["anonymous_replay", "per_session_replay", "verb_drift"] and state["met"]


def test_one_session_tries_one_family(workspace, site):  # noqa: F811
    ws, run_id = start(workspace, site, second=False)
    send(run_id, site + "/vault", session="account:alice")
    g = row(replay(run_id)["grid"], "/vault")
    assert depth(ws, run_id, g["surface_id"])["tried"] == ["anonymous_replay"]


def test_a_pair_the_firewall_blocked_counts_for_nothing(workspace, site, monkeypatch):  # noqa: F811
    ws, run_id = start(workspace, site)
    send(run_id, site + "/vault", session="account:alice")
    monkeypatch.setattr(access_replay.waf, "classify", lambda status, headers, text: {"vendor": "a firewall"})
    g = row(replay(run_id)["grid"], "/vault")
    assert all(p["waf_block"] and "test_family" not in p for p in g["pairs"])
    assert attempts(ws, run_id, g["surface_id"]) == [] and depth(ws, run_id, g["surface_id"])["tried"] == []


def test_a_grid_from_before_gets_its_families_and_a_request_of_the_models_is_left_alone(workspace, site):  # noqa: F811
    ws, run_id = start(workspace, site)
    send(run_id, site + "/vault", session="account:alice")
    send(run_id, site + "/area", session="account:alice")
    mine = send(run_id, site + "/area", test_class=CLASS, test_param="*")       # the model's own, with no family
    first = replay(run_id)
    vault, area = row(first["grid"], "/vault"), row(first["grid"], "/area")
    assert by_session(area)["anonymous"]["evidence_id"] == mine["evidence_id"]  # it stands in for the pair ...
    assert "test_family" not in by_session(area)["anonymous"]                   # ... and AIRT gives it no family
    assert depth(ws, run_id, area["surface_id"])["tried"] == ["per_session_replay"]
    store = Store(ws.data)
    try:                                                      # a grid recorded before the families were written
        store.conn.execute("DELETE FROM coverage_attempts WHERE run_id=?", (run_id,))
        store.conn.commit()
    finally:
        store.close()
    assert depth(ws, run_id, vault["surface_id"])["tried"] == []
    again = replay(run_id, surface_ids=[vault["surface_id"]])
    assert again["sent"] == 0
    assert depth(ws, run_id, vault["surface_id"])["tried"] == ["anonymous_replay", "per_session_replay"]
