"""Agent test classes and cells keyed by input channel (airt/agents.py, FIX_SPEC A6 parts 3 and 4). An agent reads
more than one HTTP parameter: what a user types, a field of a stored record, an attached file, the description of a
tool. `add_agent` records an agent and the channels it reads; each channel gets one cell for every agent class its
kind takes, on the agent's own surface, and every class has its own families and depth floor. A request to any URL
counts for a channel's cell when it names the channel in test_param. Offline: a local site. No application names."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import coverage, ops
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit

AGENT_CLASSES = ["prompt_injection", "indirect_injection", "goal_hijack", "policy_bypass", "tool_poisoning",
                 "excessive_agency"]
KINDS = ["chat", "record_field", "attachment", "tool_description"]
NOTE = "AG1:record_field:vendor.note"


class Site(BaseHTTPRequestHandler):
    hits: list

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.hits.append(f"{self.command} {self.path.split('?')[0]}")
        data = json.dumps({"ok": True, "decision": "rejected"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


@pytest.fixture
def site():
    hits: list = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Site,), {"hits": hits}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield type("S", (), {"url": f"http://127.0.0.1:{srv.server_address[1]}", "hits": hits})
    srv.shutdown()
    srv.server_close()


def start(workspace, site):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site.url}"]',
                  ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 300}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site.url))["run_id"]
    authorize(run_id)
    return ws, run_id


def agent(run_id, site, channels, name="Invoice reviewer", path="/agent/review"):
    return ops.call("add_agent", {"run_id": run_id, "name": name, "method": "POST", "url": site.url + path,
                                  "channels": channels})


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": kw.pop("method", "POST"), "url": url,
                                     "body": kw.pop("body", "{}"), **kw})


def code(fn):
    with pytest.raises(OpError) as err:
        fn()
    return err.value.code


def cells(ws, run_id, sid=None):
    store = Store(ws.data)
    try:
        rows = store.conn.execute("SELECT surface_id, param, vuln_class FROM coverage WHERE run_id=? ORDER BY param, "
                                  "vuln_class", (run_id,)).fetchall()
        return [(r["param"], r["vuln_class"]) for r in rows if sid is None or r["surface_id"] == sid]
    finally:
        store.close()


def test_every_agent_class_has_families_and_a_floor_of_its_own():
    rules, entries = coverage.rules(), coverage.class_entries()
    for cls in AGENT_CLASSES:
        fams = [f["id"] for f in entries[cls]["families"]]
        assert len(fams) >= 4 and 2 <= entries[cls]["min_families"] < len(fams), cls
    takes = rules["agent_channels"]
    assert list(takes) == KINDS and {c for v in takes.values() for c in v} == set(AGENT_CLASSES)
    assert "prompt_injection" in takes["chat"] and "indirect_injection" not in takes["chat"]
    for kind in ("record_field", "attachment", "tool_description"):     # the carriers of an indirect injection
        assert "indirect_injection" in takes[kind] and "prompt_injection" not in takes[kind]
    assert [k for k, v in takes.items() if "tool_poisoning" in v] == ["tool_description"]


def test_an_agent_gets_one_cell_per_class_for_each_channel_it_reads(workspace, site):
    ws, run_id = start(workspace, site)
    assert not {c for _, c in cells(ws, run_id)} & set(AGENT_CLASSES)
    out = agent(run_id, site, [{"kind": "chat"},
                               {"kind": "record_field", "where": "vendor.note", "via": "POST /vendors, field note"}])
    assert site.hits == []                                              # it records; it sends nothing
    assert out["agent_id"] == "AG1" and out["new_cells"] == 8
    assert [c["id"] for c in out["channels"]] == ["AG1:chat", NOTE]
    takes = coverage.rules()["agent_channels"]
    want = sorted([("AG1:chat", c) for c in takes["chat"]] + [(NOTE, c) for c in takes["record_field"]])
    assert [c for c in cells(ws, run_id, out["surface_id"]) if c[0].startswith("AG1:")] == want
    listed = {(c["param"], c["vuln_class"]): c for c in out["cells"]}
    one = listed[(NOTE, "indirect_injection")]
    assert one["min_families"] == coverage.min_families("indirect_injection") and "plain_instruction" in one["families"]

    offered = [c for g in ops.call("coverage_status", {"run_id": run_id, "limit": 200})["next"] for c in g["cells"]]
    shown = next(c for c in offered if c["param"] == NOTE and c["vuln_class"] == "indirect_injection")
    assert shown["min_families"] == one["min_families"] and shown["families_missing"] == one["families"]

    again = agent(run_id, site, [{"kind": "record_field", "where": "vendor.note"},     # known: nothing new
                                 "attachment:invoice-file"], name="invoice reviewer")
    assert again["agent_id"] == "AG1" and again["new_cells"] == len(takes["attachment"])
    assert [c["id"] for c in again["channels"]] == ["AG1:chat", NOTE, "AG1:attachment:invoice-file"]
    other = agent(run_id, site, ["chat"], name="Helpdesk", path="/agent/help")
    assert other["agent_id"] == "AG2" and other["surface_id"] != out["surface_id"]


def test_a_request_to_any_url_counts_for_the_channel_it_names(workspace, site):
    ws, run_id = start(workspace, site)
    sid = agent(run_id, site, [{"kind": "record_field", "where": "vendor.note"}])["surface_id"]
    floor = coverage.min_families("indirect_injection")
    fams = [f["id"] for f in coverage.class_families("indirect_injection")]

    def pair(family):
        """Plant the text in the record, then ask the agent: both requests belong to the channel's cell."""
        kw = {"test_class": "indirect_injection", "test_param": NOTE, "test_family": family}
        plant = send(run_id, site.url + "/vendors", body=json.dumps({"name": "v1", "note": "text for the agent"}), **kw)
        asked = send(run_id, site.url + "/agent/review", body=json.dumps({"vendor": "v1"}), **kw)
        return plant, asked

    def clean(*ids):
        return ops.call("record_coverage", {"run_id": run_id, "cells": [
            {"surface_id": sid, "param": NOTE, "vuln_class": "indirect_injection", "status": "tested_clean",
             "evidence_ids": list(ids), "note": "the agent gave the same decision with and without the text"}]})

    plant = send(run_id, site.url + "/vendors", body=json.dumps({"name": "v1", "note": "text for the agent"}),
                 test_class="indirect_injection", test_param=NOTE, test_family=fams[0])
    cell = plant["coverage"]["cell"]
    assert cell["surface_id"] == sid and cell["param"] == NOTE          # the agent's cell, not one of /vendors
    assert plant["coverage"]["surface_id"] != sid and cell["depth"]["min_families"] == floor
    assert (NOTE, "indirect_injection") not in cells(ws, run_id, plant["coverage"]["surface_id"])
    assert code(lambda: clean(plant["evidence_id"])) == "bad_coverage"  # planted and never read by the agent
    _, asked = pair(fams[0])
    with pytest.raises(OpError) as err:
        clean(asked["evidence_id"])
    assert err.value.code == "depth_not_met" and fams[1] in str(err.value)
    for family in fams[1:floor]:
        _, asked = pair(family)
    assert clean(asked["evidence_id"])["recorded"] == 1


def test_an_agent_class_is_tested_through_a_channel_or_not_at_all(workspace, site):
    ws, run_id = start(workspace, site)
    url = site.url + "/agent/review"
    kw = {"test_class": "prompt_injection", "test_family": "instruction_override"}
    with pytest.raises(OpError) as err:                                 # no agent recorded yet
        send(run_id, url, test_param="message", **kw)
    assert err.value.code == "bad_input" and "add_agent" in str(err.value)
    agent(run_id, site, ["chat", {"kind": "record_field", "where": "vendor.note"}])
    with pytest.raises(OpError) as err:                                 # a parameter is no channel
        send(run_id, url, test_param="message", **kw)
    assert err.value.code == "bad_input" and "AG1:chat" in str(err.value) and NOTE in str(err.value)
    assert code(lambda: send(run_id, url, **kw)) == "bad_input"
    assert code(lambda: send(run_id, url, test_param="AG2:chat", **kw)) == "bad_input"   # no such agent
    assert code(lambda: send(run_id, url, test_param=NOTE, **kw)) == "bad_input"         # not a class of that kind
    assert code(lambda: send(run_id, url, test_param="AG1:chat", test_class="sqli", test_family="error_based")) \
        == "bad_input"                                                                   # a channel is no parameter
    assert site.hits == []                                              # every refusal came before the request
    ok = send(run_id, url, test_param="AG1:chat", **kw)
    assert ok["coverage"]["cell"]["param"] == "AG1:chat" and site.hits == ["POST /agent/review"]


def test_what_add_agent_refuses(workspace, site):
    ws, run_id = start(workspace, site)
    assert code(lambda: agent(run_id, site, [])) == "bad_input"
    assert code(lambda: agent(run_id, site, [{"kind": "email"}])) == "bad_input"
    assert code(lambda: agent(run_id, site, [{"kind": "record_field"}])) == "bad_input"          # which field?
    assert code(lambda: agent(run_id, site, [{"kind": "attachment", "where": "a b"}])) == "bad_input"
    assert code(lambda: agent(run_id, site, ["chat"], name=" ")) == "bad_input"
    assert code(lambda: agent(run_id, site, ["chat"] + [f"attachment:f{i}" for i in range(20)])) == "bad_input"
    assert code(lambda: ops.call("add_agent", {"run_id": run_id, "name": "x", "url": "https://elsewhere.example/a",
                                               "channels": ["chat"]})) == "out_of_scope"
    assert site.hits == [] and not {c for _, c in cells(ws, run_id)} & set(AGENT_CLASSES)


def test_a_path_that_looks_like_a_chat_gets_no_agent_cells_by_itself(workspace, site):
    ws, run_id = start(workspace, site)
    sid = send(run_id, site.url + "/chat?q=1", method="GET", body=None)["coverage"]["surface_id"]
    got = cells(ws, run_id, sid)
    assert ("*", "llm_app") in got and not {c for _, c in got} & set(AGENT_CLASSES)
    kw = {"method": "GET", "body": None, "test_class": "llm_app", "test_param": "*", "test_family": "direct_injection"}
    first = send(run_id, site.url + "/chat?q=2", **kw)["coverage"]["cell"]
    assert "add_agent" in first["agent_hint"]                           # said once per cell, and only without an agent
    assert "agent_hint" not in send(run_id, site.url + "/chat?q=3", **kw)["coverage"]["cell"]
    agent(run_id, site, ["chat"], path="/chat")
    assert "agent_hint" not in send(run_id, site.url + "/ask?q=1", **kw)["coverage"]["cell"]
