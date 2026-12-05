"""Offline regression tests for P12a approval visibility and popup context."""
import os
from datetime import datetime, timezone

from airt import authz, ops
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args
from .test_evidence_redaction import call


def test_start_names_approval_before_worker(workspace):
    ws = workspace()
    started = call("start_engagement", **start_args(ws))
    command = ".\\airt.cmd" if os.name == "nt" else "./airt.sh"
    approval = f"{command} authorize_active --run-id {started['run_id']}"
    assert started["next_action"].index(approval) < started["next_action"].index("run_worker")


def test_status_sees_committed_popup_approval_on_existing_connection(workspace):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    reader, writer = Store(ws.data), Store(ws.data)
    try:
        run = reader.get_run(run_id)
        assert authz.is_authorized(reader, run)[:2] == (False, "no_authorization")
        a = authz.ensure_proposal(writer, writer.get_run(run_id), load_manifest(ws.manifest))
        assert authz.is_authorized(reader, run)[:2] == (False, "pending")
        assert "requests: 500, minutes: 30, concurrency: 1" in authz.popup_proposal(a)["action"]
        decided = authz.approve(writer, a["id"], authz.auth_digest(a))
        assert authz.is_authorized(reader, run)[:2] == (True, "ok")
        status = call("authz_status", run_id=run_id)["authorization"]
        assert status["auth_id"] == a["id"] and status["decided_at"] == decided["decided_at"]
        assert ops.authorize_active_with_provider(None, run_id)["decided_at"] == decided["decided_at"]
        authz.revoke(writer, a["id"], "test revocation")
        assert authz.is_authorized(reader, run)[:2] == (False, "revoked")
    finally:
        reader.close()
        writer.close()


def test_existing_approval_and_status_agree_on_expiry(workspace):
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    writer = Store(ws.data)
    try:
        a = authz.ensure_proposal(writer, writer.get_run(run_id), load_manifest(ws.manifest),
                                  now=datetime(2026, 1, 1, tzinfo=timezone.utc))
        authz.approve(writer, a["id"], authz.auth_digest(a))
    finally:
        writer.close()
    status = call("authz_status", run_id=run_id)
    assert not status["authorized"] and status["reason"] == "expired"
    from .test_decisions import FakeProvider
    renewed = ops.authorize_active_with_provider(FakeProvider("approved"), run_id)   # ran out: a new popup renews it
    assert renewed["status"] == "approved" and renewed["auth_id"] != a["id"]
    assert call("authz_status", run_id=run_id)["authorized"]
