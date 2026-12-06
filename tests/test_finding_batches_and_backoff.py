"""Offline checks for finding batches and request backoff."""
import json
from datetime import datetime, timedelta, timezone
from email.message import Message
from unittest.mock import Mock

from airt import auditlog, bridge, ops, probe
from airt.store import Store

from .conftest import start_args
from .test_evidence_redaction import call, make_run
from .test_finding_grouping import saved_observation


def test_finding_batches_keep_order_scope_and_single_item_semantics(workspace):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    first, second = (saved_observation(ws, run_id, "/files/" + part) for part in ("one", "two"))
    fields = {"title": "Missing header", "severity": "low", "cwe": "693"}
    items = [{**fields, "evidence_ids": [first], "url": ws.target + "/files/one"},
             {**fields, "evidence_ids": [first], "url": "https://out-of-scope.invalid/"},
             "invalid item",
             {**fields, "evidence_ids": [second], "url": ws.target + "/files/two"}]
    specs = {s["name"]: s for s in bridge.tool_specs()}
    for name in ("propose_findings", "update_findings"):
        assert ops.OPS[name].exposure == "passive"
        assert specs[name]["input_schema"]["properties"]["items"]["type"] == "array"
    proposed, outside, malformed, attached = call("propose_findings", run_id=run_id, items=items)["results"]
    assert [item["index"] for item in (proposed, outside, malformed, attached)] == [1, 2, 3, 4]
    assert proposed["ok"] and attached["ok"] and attached["attached_to"] == proposed["finding_id"]
    assert attached["merge_reason"] and attached["instance_id"]
    assert outside["code"] == "out_of_scope" and malformed["code"] == "bad_input"

    other_run = call("start_engagement", **start_args(ws))["run_id"]
    finding_id = proposed["finding_id"]
    wrong_run = call("update_findings", run_id=other_run, items=[{"finding_id": finding_id, "impact": "Text"}])
    assert wrong_run["results"][0]["code"] == "finding_wrong_run"
    updates = [{"finding_id": finding_id, "impact": "Local impact"},
               {"finding_id": finding_id, "severity_override": "medium"},
               {"finding_id": finding_id, "review_note": "Spoofed reviewer", "review_author": "reviewer"},
               {"finding_id": finding_id, "review_note": "A model observation"}]
    updated = call("update_findings", items=json.dumps(updates))["results"]
    assert [item["ok"] for item in updated] == [True, False, False, True]
    assert updated[0]["updated"] == ["impact"] and updated[1]["code"] == "bad_input"
    assert updated[2]["code"] == "bad_input" and updated[3]["review_status"] == "proposed"
    assert call("verify_log")["ok"]


def test_backoff_refuses_traffic_and_clears_after_a_recorded_response(workspace, monkeypatch):
    ws, run_id = make_run(workspace)
    clock = datetime(2026, 12, 3, tzinfo=timezone.utc)

    def now():
        return clock.isoformat()

    monkeypatch.setattr(auditlog, "now_iso", now)
    monkeypatch.setattr(probe, "now_iso", now)
    fetch = Mock(side_effect=OSError("offline fixture"))
    monkeypatch.setattr(probe, "_fetch", fetch)

    sent_n = [0]

    def send():             # a request that began a stretch of silence is refused for the rest of the run: vary it
        sent_n[0] += 1
        return bridge.invoke("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + f"/?n={sent_n[0]}"})

    assert ops.OPS["target_health"].exposure == "passive"
    assert call("target_health", run_id=run_id)["state"] == "unknown"
    assert fetch.call_count == 0
    for _ in range(probe.HEALTH_ERROR_THRESHOLD - 1):
        assert send()[1]["code"] == "network_error"
    assert send()[1]["code"] == "target_unavailable"
    held = call("target_health", run_id=run_id)
    assert held["consecutive_network_errors"] == 5 and held["retry_after_seconds"] == 30
    assert send()[1]["code"] == "target_unavailable" and fetch.call_count == 5

    clock += timedelta(seconds=30)
    assert send()[1]["code"] == "target_unavailable" and fetch.call_count == 6
    assert call("target_health", run_id=run_id)["backoff_seconds"] == 60
    clock += timedelta(seconds=60)
    fetch.side_effect = None
    fetch.return_value = (200, Message(), b"local response", 1)
    ok, payload = send()
    assert ok and payload["status"] == 200
    healed = call("target_health", run_id=run_id)
    assert healed["state"] == "response_received" and healed["consecutive_network_errors"] == 0
    assert healed["retry_after_seconds"] == 0 and fetch.call_count == 7


def test_backoff_caps_and_ignores_incomplete_redirect_hops(workspace, monkeypatch):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    stamp = "2026-12-03T10:00:00Z"
    monkeypatch.setattr(auditlog, "now_iso", lambda: stamp)
    monkeypatch.setattr(probe, "now_iso", lambda: stamp)
    store = Store(ws.data)
    try:
        for _ in range(12):
            store.emit(run_id, "probe.sent", {"status": 302})
            store.emit(run_id, "probe.sent", {"error": "URLError"})
    finally:
        store.close()
    held = call("target_health", run_id=run_id)
    assert held["state"] == "target_unavailable" and held["consecutive_network_errors"] == 12
    assert held["backoff_seconds"] == held["retry_after_seconds"] == 600


def test_a_target_that_stays_silent_becomes_the_hard_stop_and_one_answer_clears_it(workspace, monkeypatch):
    ws, run_id = make_run(workspace)
    clock = datetime(2026, 12, 3, tzinfo=timezone.utc)

    def now():
        return clock.isoformat()

    monkeypatch.setattr(auditlog, "now_iso", now)
    monkeypatch.setattr(probe, "now_iso", now)
    fetch = Mock(return_value=(200, Message(), b"local response", 1))
    monkeypatch.setattr(probe, "_fetch", fetch)

    sent_n = [0]

    def send():             # a request that began a stretch of silence is refused for the rest of the run: vary it
        sent_n[0] += 1
        return bridge.invoke("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + f"/?n={sent_n[0]}"})

    ok, first = send()
    assert ok
    fetch.side_effect = OSError("offline fixture")
    for _ in range(probe.HEALTH_ERROR_THRESHOLD):
        send()
    assert call("coverage_status", run_id=run_id)["hard_stop"] is None        # a short outage is waited out
    clock += timedelta(seconds=probe.TARGET_DOWN_SECONDS)
    health = call("target_health", run_id=run_id)
    assert health["failing_seconds"] == probe.TARGET_DOWN_SECONDS and health["last_answer"]["evidence"] == first["evidence_id"]
    stop = call("coverage_status", run_id=run_id)["hard_stop"]
    assert "has not answered since" in stop and first["evidence_id"] in stop and "tell the analyst" in stop
    fetch.side_effect = None
    ok, _ = send()
    assert ok and call("coverage_status", run_id=run_id)["hard_stop"] is None
    assert call("target_health", run_id=run_id)["failing_since"] is None
