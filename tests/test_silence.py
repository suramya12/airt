"""What ran just before the target stopped answering: the stretch, the report section and `target_health`."""
import json
from datetime import datetime, timedelta, timezone
from email.message import Message
from unittest.mock import Mock

from airt import auditlog, bridge, ops, probe, report_silence, silence
from airt.store import Store

from .test_evidence_redaction import call, make_run

SECRET_QUERY = "q=hunter2secret"


class Rig:
    def __init__(self, workspace, monkeypatch):
        self.ws, self.run_id = make_run(workspace)
        self.clock = datetime(2026, 12, 3, tzinfo=timezone.utc)
        self.lost = 0
        monkeypatch.setattr(auditlog, "now_iso", self.now)
        monkeypatch.setattr(probe, "now_iso", self.now)
        self.fetch = Mock(return_value=(200, Message(), b"local response", 1))
        monkeypatch.setattr(probe, "_fetch", self.fetch)

    def now(self):
        return self.clock.isoformat()

    def send(self, path, **kw):
        self.clock += timedelta(seconds=1)
        return bridge.invoke("send_request", {"run_id": self.run_id, "method": "GET",
                                              "url": self.ws.target + path, **kw})

    def answered(self, n=3):
        for i in range(n):
            ok, out = self.send(f"/item/{i}?{SECRET_QUERY}", test_class="sqli", test_param="q",
                                  test_family="boolean_blind")
            assert ok, out

    def go_silent(self):
        self.fetch.side_effect = OSError("offline fixture")
        for _ in range(probe.HEALTH_ERROR_THRESHOLD):
            self.lost += 1
            assert not self.send(f"/lost/{self.lost}?" + SECRET_QUERY)[0]

    def streaks(self):
        store = Store(self.ws.data)
        try:
            return silence.streaks(store, self.run_id)
        finally:
            store.close()

    def report(self, fmts="md,html"):
        res = ops.call("build_report", {"run_id": self.run_id, "formats": fmts})
        return {f: open(p, encoding="utf-8").read() for f, p in res["files"].items()}


def test_a_run_without_silence_has_no_stretch_and_no_section(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.answered(2)
    assert rig.streaks() == []
    assert not report_silence.has_section(rig.streaks())
    files = rig.report()
    assert report_silence.TITLE not in files["md"] and report_silence.TITLE not in files["html"]
    assert "before_silence" not in call("target_health", run_id=rig.run_id)


def test_a_stretch_lists_the_answered_requests_before_it(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.answered(3)
    store = Store(rig.ws.data)
    try:
        store.emit(rig.run_id, "recon.scan_ports", {"host": "fixture"})
        store.emit(rig.run_id, "worker.note", {"x": 1})             # not active work: left out
    finally:
        store.close()
    rig.go_silent()
    (s,) = rig.streaks()
    assert s["unanswered"] == probe.HEALTH_ERROR_THRESHOLD and s["ended"] is None and s["began"]
    assert [r["path"] for r in s["before"]] == ["/item/0", "/item/1", "/item/2"]
    assert all(r["status"] == 200 and r["test_class"] == "sqli" and r["method"] == "GET" for r in s["before"])
    assert all(r["evidence_id"] and r["session"] is None for r in s["before"])
    assert all(r["test_family"] == "boolean_blind" for r in s["before"]) and s["classes_before"] == {"sqli": 3}
    assert s["other_activity"] == {"recon.scan_ports": 1}
    assert SECRET_QUERY not in json.dumps(s) and "?" not in json.dumps(s)


def test_requests_without_a_class_count_under_none_and_only_twenty_are_kept(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    for i in range(25):
        assert rig.send(f"/plain/{i}")[0]
    rig.go_silent()
    (s,) = rig.streaks()
    assert len(s["before"]) == silence.BEFORE and s["before"][0]["path"] == "/plain/5"
    assert s["before"][-1]["path"] == "/plain/24"
    assert s["classes_before"] == {"none": silence.BEFORE}


def test_the_report_names_the_section_and_the_last_answered_path(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.answered(3)
    rig.go_silent()
    files = rig.report()
    for fmt in ("md", "html"):
        assert report_silence.TITLE in files[fmt] and "/item/2" in files[fmt]
        assert SECRET_QUERY not in files[fmt] and "another network" in files[fmt]
    assert files["md"].index("Before the target stopped answering") > 0


def test_target_health_carries_before_silence_only_while_unavailable(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.answered(7)
    assert "before_silence" not in call("target_health", run_id=rig.run_id)
    rig.go_silent()
    health = call("target_health", run_id=rig.run_id)
    assert health["state"] == "target_unavailable"
    b = health["before_silence"]
    assert b["unanswered"] == probe.HEALTH_ERROR_THRESHOLD and b["classes_before"] == {"sqli": 7}
    assert [r["path"] for r in b["last_requests"]] == [f"/item/{i}" for i in range(2, 7)]
    assert "outage from a block" in b["note"] and "restart" in b["note"]             # the fixture's target is localhost
    assert SECRET_QUERY not in json.dumps(b)
    rig.clock += timedelta(seconds=probe.HEALTH_MAX_SECONDS)
    rig.fetch.side_effect = None
    assert rig.send("/back")[0]
    assert "before_silence" not in call("target_health", run_id=rig.run_id)


def test_a_stretch_that_ended_has_the_time_of_the_next_answer(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.answered(2)
    rig.go_silent()
    rig.clock += timedelta(seconds=probe.HEALTH_MAX_SECONDS)
    rig.fetch.side_effect = None
    assert rig.send("/back")[0]
    (s,) = rig.streaks()
    assert s["ended"] == rig.now() and s["ended"] > s["began"]
    assert [r["path"] for r in s["before"]] == ["/item/0", "/item/1"]
    rig.go_silent()
    rig.clock += timedelta(seconds=probe.HEALTH_MAX_SECONDS)
    old, new = rig.streaks()
    assert old["ended"] and new["ended"] is None and new["before"][-1]["path"] == "/back"


def test_a_request_with_a_class_and_no_family_still_shows_its_class(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    assert rig.send("/item/9?" + SECRET_QUERY, test_class="sqli", test_param="q")[0]
    rig.go_silent()
    (s,) = rig.streaks()
    assert s["before"][0]["test_class"] == "sqli" and s["before"][0]["test_family"] is None


def test_a_target_on_a_loopback_or_private_address_gets_restart_advice_and_not_another_network(workspace, monkeypatch):
    from types import SimpleNamespace
    rig = Rig(workspace, monkeypatch)
    rig.answered(4)
    rig.go_silent()
    for origin in ("http://127.0.0.1:8080", "https://[::1]", "http://10.1.2.3", "http://192.168.0.7:3000",
                   "http://localhost:3000", "http://app.localhost"):
        monkeypatch.setattr(probe, "load_manifest", lambda *a, _o=origin, **k: SimpleNamespace(origins=[_o]))
        note = call("target_health", run_id=rig.run_id)["before_silence"]["note"]
        assert "restart" in note and "analyst" in note and "another network" not in note, origin
    for origin in ("http://93.184.216.34", "https://shop.example"):                      # public, or a name: not resolved
        monkeypatch.setattr(probe, "load_manifest", lambda *a, _o=origin, **k: SimpleNamespace(origins=[_o]))
        assert "another network" in call("target_health", run_id=rig.run_id)["before_silence"]["note"], origin
