"""Offline coverage for analyst-approved text attachments."""
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from airt import artifact, bridge, ops, redact, sessions
from airt.common import OpError, sha256_bytes
from airt.store import Store
from airt.trust.provider import PresenceUnavailable

from .conftest import start_args
from .test_evidence_redaction import call

STAMP = "2026-12-03T10:30:02+05:30"


def attach(run_id, path, **extra):
    return ops.call("attach_artifact", {"run_id": run_id, "path": str(path), "tool": "Analyst notes",
                                        "captured_at": STAMP, **extra})


def test_artifact_redacts_links_and_verifies(workspace, tmp_path, monkeypatch):
    monkeypatch.setattr(redact, "_secrets", set())
    popup = Mock()
    popup.confirm.return_value = "approved"
    monkeypatch.setattr(artifact, "get_platform_provider", lambda: popup)
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    jar_value = "j!4"
    store = Store(ws.data)
    try:
        jar = sessions.open_jar(store, run_id, "manual:analyst")
        jar.jar.set_cookie(sessions._make_cookie({"name": "sample", "value": jar_value, "domain": "localhost"}))
        jar.save()
    finally:
        store.close()
    path = tmp_path / "Analyst notes.txt"
    raw = (f"Observation\nAuthorization: Bearer analyst-secret\nJar credential {jar_value}\n"
           '{"refresh_token":"short secret with spaces"}\n' + "z" * 20000).encode()
    path.write_bytes(raw)
    result = attach(run_id, path, note=f"Local notes {jar_value}")
    assert result["source_sha256"] == sha256_bytes(raw)
    assert result["source_bytes"] == len(raw) and result["secrets_withheld"] == 4
    assert path.name in popup.confirm.call_args.args[0]["action"]
    evidence_id = result["evidence_id"]
    stored = call("get_evidence", evidence_id=evidence_id)
    observation = stored["evidence"]["observation"]
    assert observation["text_truncated"] and observation["captured_at"] == STAMP
    assert observation["tool"] == "Analyst notes" and observation["note"] == "Local notes [withheld]"
    assert "Observation" in observation["text"]
    evidence_path = Path(stored["path"])
    evidence_bytes = evidence_path.read_bytes()
    assert sha256_bytes(evidence_bytes) == result["sha256"]
    assert all(value not in evidence_bytes for value in (jar_value.encode(), b"analyst-secret", b"short secret"))
    proposed = call("propose_finding", run_id=run_id, title="Verified analyst observation", severity="info",
                    evidence_ids=[evidence_id], url=ws.target + "/")
    assert proposed["review_status"] == "proposed"
    report = Path(call("build_report", run_id=run_id, formats="json")["files"]["json"])
    reference = json.loads(report.read_text(encoding="utf-8"))["findings"][0]["evidence"][0]
    assert reference["id"] == evidence_id
    assert (report.parent / reference["path"]).read_bytes() == evidence_bytes
    assert call("verify_log")["ok"]
    store = Store(ws.data)
    try:
        event = store.conn.execute("SELECT payload_json FROM events WHERE type='artifact.attached'").fetchone()
        assert json.loads(event[0])["evidence_id"] == evidence_id
        assert jar_value not in event[0] and "analyst-secret" not in event[0]
    finally:
        store.close()
    other = call("start_engagement", **start_args(ws))["run_id"]
    ok, result = bridge.invoke("propose_finding", {"run_id": other, "title": "Foreign attachment", "severity": "info",
                                                   "evidence_ids": [evidence_id]})
    assert not ok and result["code"] == "evidence_wrong_run"
    evidence_path.write_bytes(b"changed")
    ok, result = bridge.invoke("get_evidence", {"evidence_id": evidence_id})
    assert not ok and result["code"] == "evidence_tampered"


def test_artifact_requires_analyst_and_regular_external_text(workspace, tmp_path, monkeypatch):
    popup = Mock()
    monkeypatch.setattr(artifact, "get_platform_provider", lambda: popup)
    monkeypatch.setattr(artifact, "MAX_BYTES", 12)
    ws = workspace()
    run_id = call("start_engagement", **start_args(ws))["run_id"]
    assert ops.OPS["attach_artifact"].exposure == "passive"
    assert "attach_artifact" not in {spec["name"] for spec in bridge.tool_specs()}
    ok, error = bridge.invoke("attach_artifact", {"run_id": run_id})
    assert not ok and error["code"] == "not_model_callable"
    for location, content, code in [
        (ws.data / "note.txt", b"text", "bad_input"),
        (ws.projects / "demo" / "credentials" / "note.txt", b"text", "bad_input"),
        (tmp_path / "binary", b"\x00", "bad_input"),
        (tmp_path / "huge.txt", b"x" * 13, "artifact_too_large"),
    ]:
        location.write_bytes(content)
        with pytest.raises(OpError) as refused:
            attach(run_id, location)
        assert refused.value.code == code
    popup.confirm.assert_not_called()
    local = tmp_path / "note.txt"
    local.write_text("text", encoding="utf-8")
    popup.confirm.return_value = "declined"
    with pytest.raises(OpError) as refused:
        attach(run_id, local)
    assert refused.value.code == "not_approved"
    popup.confirm.side_effect = PresenceUnavailable
    with pytest.raises(OpError) as refused:
        attach(run_id, local)
    assert refused.value.code == "provider_unavailable"
    store = Store(ws.data)
    try:
        assert store.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0
    finally:
        store.close()
