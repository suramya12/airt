import sqlite3

import pytest

from airt import auditlog, redact
from airt.store import Store


def _store(tmp_path):
    s = Store(tmp_path)
    for i in range(4):
        s.emit("RUN-T", "test.event", {"i": i})
    return s


def test_chain_verifies(tmp_path):
    s = _store(tmp_path)
    assert auditlog.verify(s.conn)["ok"] is True


def test_events_are_append_only(tmp_path):
    s = _store(tmp_path)
    with pytest.raises(sqlite3.DatabaseError):
        s.conn.execute("UPDATE events SET type='x' WHERE id=2")
    with pytest.raises(sqlite3.DatabaseError):
        s.conn.execute("DELETE FROM events WHERE id=2")


def test_tamper_is_detected(tmp_path):
    s = _store(tmp_path)
    s.conn.execute("DROP TRIGGER events_no_update")
    s.conn.execute("UPDATE events SET payload_json='{\"i\":99}' WHERE id=2")
    assert auditlog.verify(s.conn) == {"ok": False, "first_bad_id": 2, "reason": "hash mismatch"}


def test_deletion_is_detected(tmp_path):
    s = _store(tmp_path)
    s.conn.execute("DROP TRIGGER events_no_delete")
    s.conn.execute("DELETE FROM events WHERE id=2")
    res = auditlog.verify(s.conn)
    assert res["ok"] is False and res["first_bad_id"] == 3


def test_event_payloads_are_scrubbed(tmp_path):
    s = Store(tmp_path)
    redact.register("hunter2-secret")
    try:
        s.emit("RUN-T", "test.event", {"note": "pw is hunter2-secret ok"})
    finally:
        redact.clear()
    stored = s.conn.execute("SELECT payload_json FROM events").fetchone()[0]
    assert "hunter2" not in stored and "[REDACTED]" in stored
    assert auditlog.verify(s.conn)["ok"]
