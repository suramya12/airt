"""Progress notes (airt/progress.py): AIRT composes three lines from its own records and hands them to the model inside a
tool result when one is due. Offline: a fake target and a fake clock, as in tests/test_silence.py."""
import json
from datetime import datetime, timedelta, timezone
from email.message import Message
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from airt import auditlog, authz, bridge, chat, ops, probe, progress, redact
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args

pytestmark = pytest.mark.unit

FAMILY = "boolean_blind"


class Rig:
    def __init__(self, workspace, monkeypatch, seconds=120):
        self.ws = workspace()
        with self.ws.manifest.open("a", encoding="utf-8") as manifest:
            manifest.write(f"\nautonomy: {{mode: full, progress_seconds: {seconds}}}\n")
        ok, out = bridge.invoke("start_engagement", start_args(self.ws))
        assert ok, out
        self.run_id = out["run_id"]
        store = Store(self.ws.data)
        try:
            a = authz.ensure_proposal(store, store.get_run(self.run_id), load_manifest(self.ws.manifest))
            authz.approve(store, a["id"], authz.auth_digest(a))
        finally:
            store.close()
        self.clock = datetime(2026, 12, 3, tzinfo=timezone.utc)
        monkeypatch.setattr(auditlog, "now_iso", self.now)
        monkeypatch.setattr(probe, "now_iso", self.now)
        monkeypatch.setattr(probe, "_fetch", Mock(return_value=(200, Message(), b"answer", 1)))

    def now(self):
        return self.clock.isoformat()

    def tick(self, seconds):
        self.clock += timedelta(seconds=seconds)

    def status(self):
        return bridge.invoke("status", {"run_id": self.run_id})

    def send(self, path, **kw):
        self.tick(1)
        return bridge.invoke("send_request", {"run_id": self.run_id, "method": "GET", "url": self.ws.target + path, **kw})

    def notes(self):
        store = Store(self.ws.data)
        try:
            return [p for _, p in store.events(self.run_id, "progress.noted")]
        finally:
            store.close()


def due(payload) -> bool:
    return "progress_due" in payload


def test_the_first_result_of_an_open_run_carries_a_note_and_the_next_one_does_not(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    ok, out = rig.status()
    assert ok and due(out)
    block = out["progress_due"]
    assert len(block["say"]) == 3 and "before your next tool call" in block["rule"] and "does not end your turn" in block["rule"]
    assert len(json.dumps({"progress_due": block}, ensure_ascii=False)) <= progress.BLOCK_MAX
    assert block["say"][0].endswith("| now: starting") and block["say"][2].startswith("Next: ")
    print("\n".join(block["say"]))
    assert len(rig.notes()) == 1
    ok, again = rig.status()
    assert ok and not due(again) and len(rig.notes()) == 1                    # the event guards the moment


def test_not_due_inside_the_interval_and_due_after_it(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch, seconds=120)
    assert due(rig.status()[1])
    rig.tick(100)
    assert not due(rig.status()[1])
    rig.tick(25)                                                             # 125 s since the note
    assert due(rig.status()[1])
    rig.tick(10)
    assert not due(rig.status()[1])


def test_a_new_task_is_due_at_once_when_the_class_of_the_latest_tested_request_changes(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    assert due(rig.status()[1])
    ok, out = rig.send("/search?q=1", test_class="sqli", test_param="q", test_family=FAMILY)
    assert ok and due(out) and "now: sqli on /search" in out["progress_due"]["say"][0]
    assert "?" not in out["progress_due"]["say"][0]
    ok, out = rig.send("/other?q=2", test_class="sqli", test_param="q", test_family=FAMILY)
    assert ok and not due(out)                                               # same class: the same task
    ok, out = rig.send("/page", test_class="xss_reflected", test_param="q", test_family="html_context")
    assert due(out) and "now: xss_reflected on /page" in out["progress_due"]["say"][0]


def test_progress_seconds_zero_never_attaches(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch, seconds=0)
    for _ in range(3):
        ok, out = rig.status()
        assert ok and not due(out)
        rig.tick(600)
    ok, out = rig.send("/search?q=1", test_class="sqli", test_param="q", test_family=FAMILY)
    assert ok and not due(out) and rig.notes() == []


def test_three_short_lines_without_a_query_string_or_a_secret(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    secret = "hunter2-secret-value"
    redact.register(secret)
    try:
        rig.send("/search/" + "deep/" * 60 + "page?token=" + secret, test_class="sqli", test_param="q",
                 test_family=FAMILY)
        ok, out = rig.status()
        say = out["progress_due"]["say"]
        assert len(say) == 3 and all(0 < len(line) <= progress.LINE_MAX for line in say)
        assert all(secret not in line and "?" not in line and "{" not in line for line in say)
        assert len(json.dumps({"progress_due": out["progress_due"]}, ensure_ascii=False)) <= progress.BLOCK_MAX
        full = ops.call("progress", {"run_id": rig.run_id})
        assert all(len(line) <= progress.LINE_MAX and secret not in line for line in full["say"])
        assert secret not in json.dumps(full)
    finally:
        redact.clear()


def test_done_since_names_a_finding_validated_since_the_last_note(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    ok, first = rig.send("/later/x")
    assert ok and due(first)                                                 # the run's first note
    prop = ops.call("propose_finding", {"run_id": rig.run_id, "title": "Observation of a very long and descriptive "
                                        "title that is cut to sixty characters at most", "severity": "low",
                                        "evidence_ids": [first["evidence_id"]], "cwe": "CWE-200",
                                        "url": rig.ws.target + "/later/x"})
    ops.call("validate_finding", {"run_id": rig.run_id, "finding_id": prop["finding_id"],
                                  "evidence_id": first["evidence_id"], "expect_status": 200})
    rig.tick(130)
    ok, out = rig.status()
    done = out["progress_due"]["say"][1]
    assert "since last note: validated " in done and "Observation of a very long" in done
    assert "1 validated" in done and "cut to sixty characters at most" not in done
    snap = ops.call("progress", {"run_id": rig.run_id})["snapshot"]
    assert snap["findings"]["validated"] == 1 and len(snap["done_since"]) <= 3


def test_a_failing_operation_is_returned_as_it_was_and_gets_no_note(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    ok, out = bridge.invoke("get_row", {"run_id": rig.run_id, "row_id": "R999"})
    assert not ok and set(out) <= {"error", "code", "next"} and not due(out) and rig.notes() == []
    ok, out = bridge.invoke("get_row", {"run_id": "RUN-does-not-exist", "row_id": "R001"})
    assert not ok and not due(out)
    ok, out = bridge.invoke("no_such_op", {"run_id": rig.run_id})
    assert not ok and out["code"] == "not_model_callable" and rig.notes() == []
    ok, out = bridge.invoke("authz_status", {"run_id": rig.run_id})          # an approval operation: no note
    assert ok and not due(out) and rig.notes() == []


def test_progress_works_on_a_finished_run_and_says_so(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    store = Store(rig.ws.data)
    try:
        store.set_run_status(rig.run_id, "finished", "done")
    finally:
        store.close()
    out = ops.call("progress", {"run_id": rig.run_id})
    assert out["say"][0].endswith("| now: run finished") and out["snapshot"]["finished"] is True
    assert len(out["say"]) == 3 and out["run_id"] == rig.run_id
    ok, other = rig.status()
    assert ok and not due(other) and rig.notes() == []                        # a finished run is handed no more notes
    ok, via_bridge = bridge.invoke("progress", {"run_id": rig.run_id})
    assert ok and not due(via_bridge)
    assert set(out["snapshot"]) >= {"name", "target", "elapsed_minutes", "requests", "cells", "findings", "now",
                                    "done_since", "next"}


def test_the_built_in_chat_prints_the_lines_itself(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    script = [SimpleNamespace(stop_reason="tool_use", content=[
                  SimpleNamespace(type="tool_use", id="t1", name="status", input={"run_id": rig.run_id})]),
              SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text="Done.")])]
    fake = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=lambda **kw: script.pop(0))))
    monkeypatch.setattr(chat, "gate", lambda: None)                     # no coverage gate: the script ends the turn
    lines: list[str] = []
    chat.Session(fake, out=lines.append).send("go")
    note = rig.notes()[0]["say"]
    assert chr(10).join(note) in lines          # printed, though the model wrote nothing
    assert lines[-1] == "Done."


def test_the_done_line_counts_open_ideas_from_the_hypothesis_ledger(workspace, monkeypatch):
    rig = Rig(workspace, monkeypatch)
    assert "ideas open" not in ops.call("progress", {"run_id": rig.run_id})["say"][1]
    ops.call("hypothesis", {"run_id": rig.run_id, "statement": "the export link works without a session cookie",
                            "disprove_if": "the export link answers 401 or redirects to the sign-in page"})
    say = ops.call("progress", {"run_id": rig.run_id})["say"]
    assert say[1].startswith("Done: ") and "; 1 ideas open" in say[1] and len(say[1]) <= progress.LINE_MAX
