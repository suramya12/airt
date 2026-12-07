"""The Stop hook decides on the session's own run.

Two sessions share one data folder. Each one's turn end is decided by the runs that session named in an AIRT
call (the guard keeps that list), never by another session's run. No network."""
import json

from airt import coverage, guard, ops
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_coverage_report import WSTG, auto


def start(ws):
    run_id = ops.call("start_engagement", start_args(ws, WSTG))["run_id"]
    authorize(run_id)
    return run_id


def names(session_id, run_id, ws):
    """What the guard hook sees when a session calls an AIRT operation with a run ID."""
    ok, _ = guard.decide({"session_id": session_id, "tool_name": "mcp__airt__authz_status",
                          "tool_input": {"run_id": run_id}, "cwd": str(ws.projects)}, "claude")
    assert ok


def hook(capsys, session_id=None):
    event = {"hook_event_name": "Stop"}
    if session_id:
        event["session_id"] = session_id
    assert coverage.hook_stop_main(json.dumps(event)) == 0
    return capsys.readouterr().out


def gate(ws, session_id):
    store = Store(ws.data)
    try:
        return coverage.gate_decision(store, session_id=session_id)
    finally:
        store.close()


def test_a_session_at_a_hard_stop_ends_its_turn_while_another_run_is_open(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine, other = start(ws), start(ws)
    names("session-x", mine, ws)
    names("session-y", other, ws)
    ops.call("pause", {"run_id": mine})                                  # session X's run: a hard stop
    assert hook(capsys, "session-x") == ""                                # its turn ends; the other run is not its work
    blocked = json.loads(hook(capsys, "session-y"))
    assert blocked["decision"] == "block" and gate(ws, "session-y")["run_id"] == other
    assert hook(capsys, "session-z") == ""                                # a session that never called AIRT
    assert json.loads(hook(capsys))["decision"] == "block"                # no session id: as before, the latest run


def test_the_block_is_about_the_sessions_own_run_not_the_latest_one(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    mine = start(ws)
    names("session-x", mine, ws)
    other = start(ws)                                                     # started later: the latest activity
    names("session-y", other, ws)
    assert gate(ws, None)["run_id"] == other
    d = gate(ws, "session-x")
    assert d["block"] and d["run_id"] == mine
    rec = guard._read(guard._session_file("session-x"))
    assert rec["runs"] == [mine] and rec["data_root"] == str(ws.data)     # the session, its run, its data folder


def test_without_the_guards_record_the_gate_works_as_before(workspace, capsys):
    ws = workspace(build="b1", demo_idle=300)
    auto(ws)
    run_id = start(ws)
    assert not (ws.data / "guard" / "heartbeat.json").exists()            # no guard hook on this data folder
    d = gate(ws, "session-x")
    assert d["block"] and d["run_id"] == run_id
    assert coverage.session_runs("session-x") is None and coverage.session_runs(None) is None
