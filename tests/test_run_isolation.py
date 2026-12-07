"""Run isolation: two kit folders that share one data folder never touch each other's runs.

An engagement is keyed by its ID and the folder its manifest lives in. A manifest write that would land on an
engagement with an open approved run is refused and names the run. A stale approval says which manifest changed.
Runs left in `created` with no approval are listed first and closed only when the analyst names them. No network."""
import shutil
from datetime import datetime, timedelta, timezone

import pytest

from airt import ops
from airt.common import OpError
from airt.store import Store

from .conftest import KIT, start_args
from .test_decisions import FakeProvider


def approved_run(ws):
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    assert ops.authorize_active_with_provider(FakeProvider("approved"), run_id)["status"] == "approved"
    assert ops.call("authz_status", {"run_id": run_id})["authorized"] is True
    return run_id


def second_kit(ws, tmp_path, monkeypatch, with_manifest=False):
    """Another kit folder on the same machine: its own projects folder, the same data folder."""
    kit = tmp_path / "kit two"
    projects = kit / "projects"
    if with_manifest:
        shutil.copytree(KIT / "projects" / "demo", projects / "demo")
        mf = projects / "demo" / "engagements" / "demo-local.yaml"
        text = mf.read_text(encoding="utf-8").replace("8443", str(ws.port)).replace("max_requests: 500",
                                                                                    "max_requests: 400")
        assert "max_requests: 400" in text
        mf.write_text(text, encoding="utf-8")
    else:
        projects.mkdir(parents=True)
    monkeypatch.setenv("AIRT_PROJECTS_DIR", str(projects))
    return kit


def manifest_args(ws, **more):
    return {"project": "demo", "scope_id": "demo-local", "origins": ws.target, "authorization_ref": "TICKET-2",
            "environment": "staging", **more}


def test_second_kit_manifest_is_refused_and_the_first_run_stays_authorized(workspace, tmp_path, monkeypatch):
    ws = workspace()
    run_a = approved_run(ws)
    second_kit(ws, tmp_path, monkeypatch)
    with pytest.raises(OpError) as e:
        ops.call("create_manifest", manifest_args(ws))
    assert e.value.code == "manifest_in_use"
    text = str(e.value)
    assert run_a in text and str(ws.projects.parent) in text        # the run and the folder it was started from
    assert "stop" in text and "scope_id" in text                    # the ways out
    assert not (tmp_path / "kit two" / "projects" / "demo").exists()         # nothing was written
    assert ops.call("authz_status", {"run_id": run_a})["authorized"] is True


def test_second_kit_run_gets_its_own_engagement(workspace, tmp_path, monkeypatch):
    ws = workspace()
    run_a = approved_run(ws)
    kit_b = second_kit(ws, tmp_path, monkeypatch, with_manifest=True)
    out = ops.call("start_engagement", start_args(ws))
    run_b = out["run_id"]
    assert out["engagement"] == "demo-local"                        # the analyst still sees the manifest's own ID
    assert any(run_a in w and "other_run_open" in w for w in out["warnings"])
    store = Store(ws.data)
    try:
        a, b = store.get_run(run_a), store.get_run(run_b)
        assert a["engagement_id"] != b["engagement_id"]
        assert str(ws.manifest) == store.get_engagement(a["engagement_id"])["manifest_path"]
        assert str(kit_b) in store.get_engagement(b["engagement_id"])["manifest_path"]
    finally:
        store.close()
    assert ops.call("authz_status", {"run_id": run_a})["authorized"] is True
    assert ops.call("authz_status", {"run_id": run_b})["authorized"] is False     # never inherited
    again = ops.call("start_engagement", start_args(ws))            # the same kit comes back to its own engagement
    store = Store(ws.data)
    try:
        assert store.get_run(again["run_id"])["engagement_id"] == b["engagement_id"]
    finally:
        store.close()


def test_overwrite_under_an_open_approved_run_is_refused(workspace):
    ws = workspace()
    run_id = approved_run(ws)
    before = ws.manifest.read_bytes()
    with pytest.raises(OpError) as e:
        ops.call("create_manifest", manifest_args(ws, overwrite=True))
    assert e.value.code == "manifest_in_use" and run_id in str(e.value)
    assert "request_scope_amendment" in str(e.value)
    assert ws.manifest.read_bytes() == before
    assert ops.call("authz_status", {"run_id": run_id})["authorized"] is True
    ops.call("stop", {"run_id": run_id})
    assert ops.call("create_manifest", manifest_args(ws, overwrite=True))["validated"] is True


def test_a_run_that_is_not_approved_does_not_hold_the_manifest(workspace):
    ws = workspace()
    ops.call("start_engagement", start_args(ws))
    assert ops.call("create_manifest", manifest_args(ws, overwrite=True))["validated"] is True


def test_stale_manifest_says_which_file_changed_and_when(workspace):
    ws = workspace()
    run_id = approved_run(ws)
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\n# edited by hand\n", encoding="utf-8")
    st = ops.call("authz_status", {"run_id": run_id})
    assert st["authorized"] is False and st["reason"] == "stale_manifest"
    stale = st["stale"]
    assert stale["manifest"] == str(ws.manifest) and stale["folder"] == str(ws.projects.parent)
    assert stale["approved_digest"] != stale["on_disk_digest"] and stale["file_modified"]
    assert str(ws.manifest) in stale["what"] and "start_engagement" in stale["way_out"]
    with pytest.raises(OpError) as e:
        ops._require_active_authorization(run_id)
    assert e.value.code == "active_not_authorized" and str(ws.manifest) in str(e.value)


def test_stale_detail_for_a_missing_manifest(workspace):
    from airt import isolation
    ws = workspace()
    run_id = approved_run(ws)
    ws.manifest.unlink()
    store = Store(ws.data)
    try:
        detail = isolation.stale_detail(store, store.get_run(run_id))
    finally:
        store.close()
    assert detail["on_disk_digest"] is None and "is gone" in detail["what"]


def test_cleanup_runs_lists_first_and_closes_only_the_runs_named(workspace, monkeypatch):
    from airt import isolation
    ws = workspace()
    old_a = ops.call("start_engagement", start_args(ws))["run_id"]
    old_b = ops.call("start_engagement", start_args(ws))["run_id"]
    kept = approved_run(ws)
    fresh = ops.call("cleanup_runs", {})
    assert fresh["orphaned"] == [] and fresh["closed"] == []        # a run that waits for its approval is not listed
    later = datetime.now(timezone.utc) + timedelta(hours=3)
    monkeypatch.setattr(isolation, "_now", lambda: later)
    listed = ops.call("cleanup_runs", {})
    assert sorted(r["run_id"] for r in listed["orphaned"]) == sorted([old_a, old_b])
    assert listed["orphaned"][0]["folder"] == str(ws.projects.parent) and listed["orphaned"][0]["idle_hours"] >= 3
    assert listed["closed"] == [] and old_a in listed["next_action"]
    store = Store(ws.data)
    try:
        assert store.get_run(old_a)["status"] == "created"          # listing closes nothing
    finally:
        store.close()
    with pytest.raises(OpError) as e:
        ops.call("cleanup_runs", {"close": f"{old_a},{kept}"})      # an approved run is never closed this way
    assert e.value.code == "not_orphaned" and kept in str(e.value)
    done = ops.call("cleanup_runs", {"close": old_a})
    assert done["closed"] == [old_a] and [r["run_id"] for r in done["orphaned"]] == [old_b]
    assert ops.call("cleanup_runs", {"close": "all"})["closed"] == [old_b]
    store = Store(ws.data)
    try:
        assert [store.get_run(r)["status"] for r in (old_a, old_b, kept)] == ["stopped", "stopped", "created"]
    finally:
        store.close()


def test_cleanup_runs_is_the_analysts_command():
    assert ops.OPS["cleanup_runs"].human_only is True
    assert "cleanup_runs" not in ops.model_callable_ops()
