"""Run-level active-testing authorization: one human approval covers a run's active ops, and the
model's own identity (DB edits, CLI calls) can never stand in for it. Fail closed. No popup is opened."""
import json
from datetime import timedelta

import pytest

from airt import authz, ops
from airt.common import OpError
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args
from .test_decisions import FakeProvider, events, now


def make_run(ws):
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    store = Store(ws.data)
    return run_id, store, load_manifest(ws.manifest)


def authorize(run_id, answer="approved"):
    return ops.authorize_active_with_provider(FakeProvider(answer), run_id)


# 1 active work is blocked until the run is authorized
def test_active_blocked_without_authorization(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    st = ops.call("authz_status", {"run_id": run_id})
    assert st["authorized"] is False and st["next_action"].startswith("authorize_active")
    with pytest.raises(OpError) as e:
        ops._require_active_authorization(run_id)
    assert e.value.code == "active_not_authorized"


# 2 one popup approval authorizes the whole run; approval records who, not a signature
def test_authorize_active_enables_active_ops(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    out = authorize(run_id, "approved")
    assert out["status"] == "approved"
    ops._require_active_authorization(run_id)  # no longer raises
    assert ops.call("authz_status", {"run_id": run_id})["authorized"] is True
    ap = events(store, "authorization.approved")[0]
    assert ap["approver_os_user"] and ap["approved_via"] == "popup"
    assert "signature" not in json.dumps(ap).lower()


# 3 declining leaves active work blocked
def test_declined_keeps_active_blocked(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    assert authorize(run_id, "declined")["status"] == "declined"
    with pytest.raises(OpError):
        ops._require_active_authorization(run_id)


# 4 no answer (closed popup / timeout) -> pending, still blocked
def test_no_answer_pending(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    assert authorize(run_id, "no_answer")["status"] == "pending"
    ok, reason, _ = authz.is_authorized(store, store.get_run(run_id), "active")
    assert ok is False


# 5 an expired authorization is not valid
def test_expired_authorization_invalid(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    authorize(run_id, "approved")
    a = authz.latest_for_class(store, run_id, "active")
    ok, reason = authz.verify(a, store.get_run(run_id), now() + timedelta(days=400), store=store)
    assert (ok, reason) == (False, "expired")


# 6 stop/pause revokes the authorization
def test_revoke_blocks(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    authorize(run_id, "approved")
    assert events(store, "authorization.approved")   # was approved
    authz.revoke_active(store, run_id, "run stopped")
    assert events(store, "authorization.revoked")     # revocation logged
    ok, _, _ = authz.is_authorized(store, store.get_run(run_id), "active")
    assert ok is False                                # active work blocked again
    with pytest.raises(OpError):
        ops._require_active_authorization(run_id)


# 7 an approval from one run cannot authorize another
def test_stale_run(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    authorize(run_id, "approved")
    a = authz.latest_for_class(store, run_id, "active")
    run2 = store.get_run(ops.call("start_engagement", start_args(ws))["run_id"])
    assert authz.verify(a, run2, now(), store=store) == (False, "stale_run")


# 8 editing the manifest after approval invalidates it
def test_stale_manifest(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    authorize(run_id, "approved")
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    ok, reason, _ = authz.is_authorized(store, store.get_run(run_id), "active")
    assert (ok, reason) == (False, "stale_manifest")


# 9 a forged 'approved' flag with no digest is not an approval
def test_forged_flag_not_approved(workspace):
    ws = workspace()
    run_id, store, scope = make_run(ws)
    a = authz.create_authorization(store, store.get_run(run_id), scope)
    store.conn.execute("UPDATE authorizations SET status='approved', approved_digest=NULL WHERE id=?", (a["id"],))
    got = authz.verify(authz.get_authorization(store, a["id"]), store.get_run(run_id), now(), store=store)
    assert got == (False, "not_approved")
    with pytest.raises(OpError):
        ops._require_active_authorization(run_id)


# 10 tampering with an approved proposal's fields invalidates the digest
def test_digest_mismatch_on_edit(workspace):
    ws = workspace()
    run_id, store, _ = make_run(ws)
    authorize(run_id, "approved")
    a = authz.latest_for_class(store, run_id, "active")
    store.conn.execute("UPDATE authorizations SET origins='https://evil.example' WHERE id=?", (a["id"],))
    got = authz.verify(authz.get_authorization(store, a["id"]), store.get_run(run_id), now(), store=store)
    assert got == (False, "digest_mismatch")


# 11 active_testing: auto in the manifest pre-authorizes (no popup)
def test_auto_mode_bypasses_popup(workspace):
    ws = workspace()
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nactive_testing: auto\n", encoding="utf-8")
    run_id, store, scope = make_run(ws)
    assert scope.active_testing == "auto"
    ops._require_active_authorization(run_id)  # does not raise
    assert ops.call("authz_status", {"run_id": run_id})["authorized"] is True


# 12 governance: the human-only ops are never model-callable
def test_governance(workspace):
    callable_ops = ops.model_callable_ops()
    assert "authorize_active" not in callable_ops and "trust_status" not in callable_ops
    assert "decide" not in callable_ops
    assert "authz_status" in callable_ops
    assert OPS_HUMAN_ONLY("authorize_active") and OPS_HUMAN_ONLY("trust_status")


def OPS_HUMAN_ONLY(name):
    return ops.OPS[name].human_only
