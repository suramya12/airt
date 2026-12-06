"""Containing an outage one of AIRT's own requests may have caused: the unanswered request is on record, a batch with a
request that makes the server work goes one at a time, a batch stops at its first unanswered request, and the request
that began a stretch of silence is not sent again in the run. Fakes as in tests/test_finding_batches_and_backoff.py."""
import json
import time
from datetime import datetime, timedelta, timezone
from email.message import Message
from unittest.mock import Mock

import pytest

from airt import auditlog, bridge, coverage, ops, probe, silence
from airt.batch import SERVER_WORK_CLASSES
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_evidence_redaction import call

pytestmark = pytest.mark.unit

THRESHOLD = probe.HEALTH_ERROR_THRESHOLD


class Rig:
    """A run whose target answers every URL except those with `hang` in the path."""

    def __init__(self, workspace, monkeypatch, concurrency=1, delay=0.0):
        ws = workspace()
        ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace(
            "max_concurrency: 1", f"max_concurrency: {concurrency}"), encoding="utf-8")
        with ws.manifest.open("a", encoding="utf-8") as manifest:
            manifest.write("\nautonomy: full\n")
        self.ws = ws
        self.run_id = call("start_engagement", **start_args(ws))["run_id"]
        authorize(self.run_id)
        self.clock = datetime(2026, 12, 3, tzinfo=timezone.utc)
        monkeypatch.setattr(auditlog, "now_iso", self.now)
        monkeypatch.setattr(probe, "now_iso", self.now)
        self.calls: list[str] = []
        self.down = False

        def fetch(opener, method, url, headers, data):
            self.calls.append(url)
            if "hang" in url or self.down:
                raise OSError("no answer fixture")
            if delay:
                time.sleep(delay)
            return 200, Message(), b"answer", 1

        monkeypatch.setattr(probe, "_fetch", Mock(side_effect=fetch))

    def now(self):
        return self.clock.isoformat()

    def url(self, path):
        return self.ws.target + path

    def send(self, path, **kw):
        self.clock += timedelta(seconds=1)
        return bridge.invoke("send_request", {"run_id": self.run_id, "method": "GET", "url": self.url(path), **kw})

    def batch(self, items, **kw):
        return ops.call("send_requests", {"run_id": self.run_id, "items": json.dumps(
            [{"method": "GET", **i, "url": self.url(i["url"])} for i in items]), **kw})

    def events(self, kind="probe.sent"):
        store = Store(self.ws.data)
        try:
            return [p for _, p in store.events(self.run_id, kind)]
        finally:
            store.close()

    def suspects(self):
        store = Store(self.ws.data)
        try:
            return silence.suspects(store, self.run_id)
        finally:
            store.close()

    def stretch(self, first="/hang/one", first_kw=None, more=THRESHOLD - 1):
        self.send(first, **(first_kw or {}))
        for i in range(more):
            self.send(f"/hang/more{i}")

    def recover(self):
        self.clock += timedelta(seconds=probe.HEALTH_MAX_SECONDS)
        ok, out = self.send("/fine/recovered")
        assert ok, out


def test_an_unanswered_request_keeps_its_purpose_class_family_and_fingerprint(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    family = coverage.class_families("ssrf")[0]["id"]
    ok, out = rig.send("/hang/a?x=1", purpose="fetch check", test_class="ssrf", test_param="x", test_family=family,
                       body=None, row_id="R001")
    assert not ok and out["code"] == "network_error" and "no answer" in out["error"]
    (event,) = rig.events()
    assert event["unanswered"] is True and event["purpose"] == "fetch check" and event["test_class"] == "ssrf"
    assert event["test_param"] == "x" and event["test_family"] == family and event["row_id"] == "R001"
    assert event["fingerprint"] == probe.request_fingerprint("GET", rig.url("/hang/a?x=1"), None)
    assert event["fingerprint"] != probe.request_fingerprint("GET", rig.url("/hang/a?x=2"), None)
    assert event["fingerprint"] != probe.request_fingerprint("GET", rig.url("/hang/a?x=1"), b"b")
    assert event["evidence_id"] in out["error"] and "session" not in event
    shown = ops.call("get_evidence", {"evidence_id": event["evidence_id"]})
    assert "no answer" in json.dumps(shown) and "/hang/a" in json.dumps(shown)


def test_a_batch_with_server_work_goes_one_at_a_time_and_stops_at_the_first_silence(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch, concurrency=4)
    out = rig.batch([{"url": "/fine/1"}, {"url": "/hang/2", "test_class": "ssrf"}, {"url": "/fine/3"},
                     {"url": "/fine/4"}])
    assert out["concurrency"] == 1 and out["sequential"] == "server_work" and out["stopped_at"] == 2
    codes = [r.get("code") for r in out["results"]]
    assert [r["ok"] for r in out["results"]] == [True, False, False, False]
    assert codes[1:] == ["network_error", "not_sent", "not_sent"]
    assert "not sent: an earlier request of this batch got no answer" in out["results"][2]["line"]
    assert len(rig.calls) == 2


def test_the_server_work_set_is_made_of_real_class_ids():
    assert SERVER_WORK_CLASSES <= set(coverage.class_entries()) and len(SERVER_WORK_CLASSES) == 5
    assert "ssrf" in SERVER_WORK_CLASSES


def test_a_timing_family_or_a_multipart_body_also_goes_one_at_a_time(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch, concurrency=4)
    timing = next(f["id"] for c in ("sqli", "command_injection") for f in coverage.class_families(c)
                  if "time" in f["id"])
    cls = "sqli" if any(f["id"] == timing for f in coverage.class_families("sqli")) else "command_injection"
    assert rig.batch([{"url": "/fine/1", "test_class": cls, "test_family": timing}, {"url": "/fine/2"}])[
        "sequential"] == "server_work"
    multipart = {"url": "/fine/3", "method": "POST", "headers": {"Content-Type": "multipart/form-data; boundary=b"},
                 "body": "--b--"}
    assert rig.batch([multipart, {"url": "/fine/4"}])["concurrency"] == 1
    plain = rig.batch([{"url": "/fine/5"}, {"url": "/fine/6"}])
    assert plain["concurrency"] == 2 and "sequential" not in plain


def test_a_plain_parallel_batch_stops_handing_out_items_after_a_silence(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch, concurrency=2, delay=0.3)
    out = rig.batch([{"url": "/hang/1"}] + [{"url": f"/fine/{i}"} for i in range(2, 9)])
    assert out["concurrency"] == 2 and "sequential" not in out and out["stopped_at"] == 1
    results = out["results"]
    assert results[0]["code"] == "network_error"
    assert all(r["code"] == "not_sent" for r in results[2:])
    assert len(rig.calls) <= 2 and out["sent"] <= 1


def test_suspects_name_the_first_unanswered_request_of_a_stretch_at_the_threshold(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.send("/fine/before?q=secret")
    rig.send("/hang/one?q=secret", purpose="first", test_class="ssrf", test_param="q")
    rig.send("/hang/two", test_class="ssrf")
    for i in range(THRESHOLD - 2):
        rig.send(f"/hang/more{i}")
    found = rig.suspects()
    assert [s["url"].rsplit("/", 1)[-1] for s in found] == ["one", "two"]          # the first, and the other ssrf one
    assert found[0]["purpose"] == "first" and found[0]["test_class"] == "ssrf" and "?" not in json.dumps(found)
    assert all(s["fingerprint"] and s["evidence_id"] and s["at"] for s in found)
    health = call("target_health", run_id=rig.run_id)
    assert health["suspects"]["count"] == 2 and len(health["suspects"]["requests"]) == 2
    (s,) = silence.streaks(Store(rig.ws.data), rig.run_id)
    assert [r["evidence_id"] for r in s["unanswered_requests"]][0] == found[0]["evidence_id"]


def test_no_suspect_below_the_threshold(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    for i in range(THRESHOLD - 1):
        rig.send(f"/hang/{i}")
    rig.clock += timedelta(seconds=probe.HEALTH_MAX_SECONDS)
    assert rig.send("/fine/answer")[0]
    assert rig.suspects() == [] and "suspects" not in call("target_health", run_id=rig.run_id)


def test_a_repeat_of_a_suspect_is_refused_and_sends_nothing_but_another_request_goes_out(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    rig.stretch(first_kw={"test_class": "sqli"})
    rig.recover()
    sent = len(rig.calls)
    ok, out = rig.send("/hang/one")
    assert not ok and out["code"] == "preceded_outage" and len(rig.calls) == sent
    assert "not sent again" in out["error"] and rig.suspects()[0]["evidence_id"] in out["error"]
    assert "Do not alter the request" in out["error"]
    ok, out = rig.send("/fine/other")
    assert ok and out["status"] == 200 and len(rig.calls) == sent + 1


def test_a_plain_request_that_met_an_outage_is_no_suspect_and_goes_out_again(workspace, monkeypatch):
    """A target that went down for its own reasons must not close ordinary traffic: a page load or a health canary
    that happened to be the first request without an answer carries no class and is sent again."""
    rig = Rig(workspace, monkeypatch)
    rig.stretch()
    rig.recover()
    assert rig.suspects() == [] and "suspects" not in call("target_health", run_id=rig.run_id)
    sent = len(rig.calls)
    ok, out = rig.send("/hang/one")
    assert out.get("code") != "preceded_outage" and len(rig.calls) == sent + 1


def test_validate_finding_surfaces_the_refusal_and_the_finding_stays_proposed(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    ok, first = rig.send("/later/x")
    assert ok
    prop = call("propose_finding", run_id=rig.run_id, title="Observation", severity="low",
                evidence_ids=[first["evidence_id"]], cwe="CWE-200", url=rig.url("/later/x"))
    rig.down = True
    rig.stretch(first="/later/x", first_kw={"test_class": "info_disclosure"})
    rig.down = False
    rig.recover()
    with pytest.raises(OpError) as err:
        ops.call("validate_finding", {"run_id": rig.run_id, "finding_id": prop["finding_id"],
                                      "evidence_id": first["evidence_id"], "expect_status": 200})
    assert err.value.code == "preceded_outage"
    rows = [f for f in ops.call("list_findings", {"run_id": rig.run_id})["findings"] if f["finding_id"] == prop["finding_id"]]
    assert rows and rows[0]["review_status"] == "proposed"


def _server_work_stretch(rig, family):
    rig.stretch(first_kw={"test_class": "ssrf", "test_param": "x", "test_family": family})
    rig.recover()
    return len(rig.calls)


def test_a_variant_of_a_server_work_suspect_is_refused_but_other_families_and_paths_go_out(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    one, two = (f["id"] for f in coverage.class_families("ssrf")[:2])
    sent = _server_work_stretch(rig, one)
    meta = {"test_class": "ssrf", "test_param": "x"}
    ok, out = rig.send("/hang/one?x=other", test_family=one, **meta)                    # the query is another
    assert not ok and out["code"] == "preceded_outage" and len(rig.calls) == sent
    ok, out = rig.send("/hang/one", method="GET", test_family=one, body="a=1", **meta)  # so is the body
    assert not ok and out["code"] == "preceded_outage" and len(rig.calls) == sent
    for word in ("ssrf", one, "GET /hang/one", "preceded_outage", "closed on this surface", "Do not alter"):
        assert word in out["error"]
    ok, out = rig.send("/hang/one?x=other", test_family=two, **meta)                    # another family goes out
    assert out.get("code") != "preceded_outage" and len(rig.calls) == sent + 1
    ok, out = rig.send("/fine/elsewhere?x=other", test_family=one, **meta)              # another path goes out
    assert ok and len(rig.calls) == sent + 2
    other = coverage.class_families("xxe")[0]["id"]
    ok, out = rig.send("/hang/one?x=other", test_family=other, test_class="xxe", test_param="x")   # another class
    assert out.get("code") != "preceded_outage" and len(rig.calls) == sent + 3


def test_a_suspect_that_is_not_server_work_still_needs_the_identical_request(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    family = coverage.class_families("sqli")[0]["id"]
    rig.stretch(first_kw={"test_class": "sqli", "test_param": "x", "test_family": family})
    rig.recover()
    sent = len(rig.calls)
    ok, out = rig.send("/hang/one?x=other", test_class="sqli", test_param="x", test_family=family)
    assert out.get("code") != "preceded_outage" and len(rig.calls) == sent + 1
    ok, out = rig.send("/hang/one")
    assert not ok and out["code"] == "preceded_outage" and len(rig.calls) == sent + 1


def test_the_refusal_code_is_a_blocked_code_with_a_report_sentence():
    from airt import report_cells
    assert "preceded_outage" in coverage.REFUSALS
    assert coverage.refusal_of("blocked: preceded_outage after the first request") == "preceded_outage"
    assert "went silent" in report_cells.reason_text("preceded_outage")
