"""Intake writes valid manifests (open and credentialed) and start_engagement handles an open
target: sign-in checks become not applicable, passive checks still run. No network."""
import copy
from pathlib import Path

import pytest
import yaml

from airt import ops
from airt.common import OpError, projects_dir
from airt.intake import RECON_PRESETS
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


# ----------------------------------------------------------------------------- attack path: the network block
def _recon_args(ws, **extra):
    return {"project": "demo", "scope_id": "attack-1", "origins": "https://app.example.test",
            "authorization_ref": "TICKET-ATK-1", "environment": "staging", **extra}


def _manifest_dict(out):
    return yaml.safe_load(Path(out["path"]).read_text(encoding="utf-8"))


@pytest.mark.parametrize("preset", sorted(RECON_PRESETS))
def test_each_recon_preset_writes_its_network_block_and_loads(workspace, preset):
    ws = workspace()
    out = ops.call("create_manifest", _recon_args(ws, recon_domain=" Example.TEST. ", recon_preset=preset))
    network = _manifest_dict(out)["network"]
    assert network == {"hosts": ["example.test"], "ports": RECON_PRESETS[preset]["ports"],
                       "protocols": RECON_PRESETS[preset]["protocols"], "recon": RECON_PRESETS[preset]["recon"]}
    assert "addresses" not in network and len(network["hosts"]) == 1 and "*" not in network["hosts"][0]
    s = load_manifest(out["path"])
    assert s.net.recon["passive_discovery"] is True
    assert RECON_PRESETS[preset]["recon"].get("port_scan") is None or s.net.recon["port_scan"]["profile"]


def test_recon_presets_are_not_changed_by_the_flags(workspace):
    ws = workspace()
    before = copy.deepcopy(RECON_PRESETS)
    out = ops.call("create_manifest", _recon_args(ws, recon_domain="example.test", recon_preset="deep",
                                                  recon_default_credentials="yes", recon_cloud_checks=True))
    recon = _manifest_dict(out)["network"]["recon"]
    assert recon["default_credentials"] is True and recon["cloud_checks"] is True
    assert load_manifest(out["path"]).net.recon["default_credentials"] is True
    assert RECON_PRESETS == before
    plain = ops.call("create_manifest", _recon_args(ws, scope_id="attack-2", recon_domain="example.test",
                                                    recon_preset="standard"))
    recon = _manifest_dict(plain)["network"]["recon"]
    assert "default_credentials" not in recon and "cloud_checks" not in recon


def test_no_network_block_without_recon_arguments(workspace):
    ws = workspace()
    out = ops.call("create_manifest", _recon_args(ws))
    assert "network" not in _manifest_dict(out)


@pytest.mark.parametrize("extra", [
    {"recon_domain": "example"}, {"recon_domain": "*.example.test"}, {"recon_domain": "203.0.113.5"},
    {"recon_domain": "::1"}, {"recon_domain": ("a" * 60 + ".") * 5 + "test"}, {"recon_domain": "bad name.test"},
    {"recon_domain": 7}, {"recon_domain": ["example.test"]},
    {"recon_domain": "example.test"}, {"recon_domain": "example.test", "recon_preset": "extreme"},
    {"recon_domain": "example.test", "recon_preset": "light", "recon_default_credentials": True},
    {"recon_preset": "light"}, {"recon_default_credentials": True}, {"recon_cloud_checks": True},
])
def test_recon_arguments_are_refused(workspace, extra):
    ws = workspace()
    with pytest.raises(OpError) as e:
        ops.call("create_manifest", _recon_args(ws, **extra))
    assert e.value.code == "bad_input"
    assert not list((projects_dir() / "demo").glob("engagements/attack-1*"))
