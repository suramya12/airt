"""Intake writes valid manifests (open and credentialed) and start_engagement handles an open
target: sign-in checks become not applicable, passive checks still run. No network."""
import pytest

from airt import ops
from airt.common import OpError
from airt.scope import load_manifest

from .conftest import SYNTHETIC


def test_create_open_manifest_roundtrips(workspace):
    ws = workspace()
    out = ops.call("create_manifest", {
        "project": "demo", "scope_id": "open-local", "origins": ws.target,
        "authorization_ref": "TICKET-OPEN-1", "environment": "staging"})
    assert out["open_target"] is True and out["validated"] is True
    assert out["accounts"] == [] and out["active_testing"] == "approve"
    s = load_manifest(out["path"])
    assert s.origins == [ws.target] and not s.accounts
    assert s.authorization_ref == "TICKET-OPEN-1"


def test_create_requires_authorization(workspace):
    ws = workspace()
    with pytest.raises(OpError) as e:
        ops.call("create_manifest", {"project": "demo", "scope_id": "x", "origins": ws.target,
                                      "authorization_ref": "  ", "environment": "staging"})
    assert e.value.code == "bad_input"


def test_create_credentialed_and_describe(workspace):
    ws = workspace()
    ops.call("create_manifest", {
        "project": "demo", "scope_id": "cred-local", "origins": ws.target,
        "authorization_ref": "TICKET-2", "environment": "staging",
        "accounts": '{"user-a": {"role": "user"}}', "active_testing": "auto"})
    d = ops.call("describe_scope", {"scope_id": "cred-local"})
    assert d["open_target"] is False and d["accounts"] == {"user-a": "user"}
    assert d["active_testing"] == "auto"
    names = {s["scope_id"] for s in ops.call("list_scopes", {})["scopes"]}
    assert {"cred-local", "demo-local"} <= names


def test_no_overwrite_without_flag(workspace):
    ws = workspace()
    args = {"project": "demo", "scope_id": "dup", "origins": ws.target,
            "authorization_ref": "T", "environment": "staging"}
    ops.call("create_manifest", args)
    with pytest.raises(OpError) as e:
        ops.call("create_manifest", args)
    assert e.value.code == "exists"
    ops.call("create_manifest", {**args, "overwrite": True})     # explicit replace ok


def test_open_target_start_downgrades_signin_checks(workspace):
    ws = workspace()
    ops.call("create_manifest", {
        "project": "demo", "scope_id": "open-local", "origins": ws.target,
        "authorization_ref": "TICKET-OPEN-1", "environment": "staging"})
    out = ops.call("start_engagement", {
        "target_url": ws.target, "scope_id": "open-local", "credential_profile": "none",
        "checklist_path": str(SYNTHETIC)})
    assert out["open_target"] is True and out["account_alias"] is None
    from airt.store import Store
    from airt.common import data_root
    store = Store(data_root())
    try:
        all_rows = store.conn.execute(
            "SELECT check_id, state, reason FROM rows WHERE run_id=?", (out["run_id"],)).fetchall()
    finally:
        store.close()
    by_check = {r[0]: (r[1], r[2]) for r in all_rows}
    assert by_check["logout"][0] == "not_applicable" and "open target" in by_check["logout"][1]
    assert by_check["session-timeout"][0] == "not_applicable"
    assert by_check["hsts"][0] == "queued"              # passive check still runs


def test_open_scope_rejects_real_profile(workspace):
    ws = workspace()
    ops.call("create_manifest", {
        "project": "demo", "scope_id": "open2", "origins": ws.target,
        "authorization_ref": "T", "environment": "staging"})
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", {"target_url": ws.target, "scope_id": "open2",
                                      "credential_profile": "demo-local", "checklist_path": str(SYNTHETIC)})
    assert e.value.code == "open_target_no_credentials"
