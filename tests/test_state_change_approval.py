"""P12d G9 state-changing proof: one analyst-approved send per exact request. Offline."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import bridge, ops, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_decisions import FakeProvider
from .test_finding_grouping import saved_observation

HITS: list = []


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        HITS.append((self.command, self.path, body))
        data = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_DELETE = do_POST

    def do_GET(self):
        data = b"balance 100"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def site():
    HITS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


def start(workspace, site):
    import re as _re
    ws = workspace()
    text = _re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 100, "
                           "methods: [GET, POST, PUT, PATCH, DELETE]}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    ev = saved_observation(ws, run_id, "/x")
    f = ops.call("propose_finding", {"run_id": run_id, "title": "Transfer without confirmation", "severity": "medium",
                                     "cwe": "352", "evidence_ids": [ev], "url": site + "/transfer"})
    return ws, run_id, f["finding_id"], ev


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def decide(decision_id, answer="approved"):
    return ops.decide_with_provider(FakeProvider(answer), decision_id)


def test_state_change_needs_an_approved_decision_and_is_allowed_exactly_once(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    req = {"method": "POST", "url": site + "/transfer", "body": "to=2&amount=1"}
    undo = {"method": "POST", "url": site + "/transfer", "body": "to=1&amount=1"}
    args = {"run_id": run_id, "method": "POST", "url": req["url"], "body": req["body"], "state_changing": True,
            "finding_id": fid}
    assert code(lambda: ops.call("send_request", args)) == "state_change_not_approved"          # nothing requested yet
    out = ops.call("request_state_change", {"run_id": run_id, "finding_id": fid, "request": req, "undo": undo})
    assert out["status"] == "pending" and "decide --decision-id " + out["decision_id"] in out["command"]
    assert code(lambda: ops.call("send_request", args)) == "state_change_not_approved"          # pending is not enough
    assert [d["decision_id"] for d in ops.call("waiting", {"run_id": run_id})["pending_decisions"]] == [out["decision_id"]]
    assert HITS == []
    assert decide(out["decision_id"])["status"] == "approved"
    # a different body is a different request
    other = dict(args, body="to=2&amount=999")
    assert code(lambda: ops.call("send_request", other)) == "state_change_not_approved"
    before = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/balance"})["evidence_id"]
    sent = ops.call("send_request", dict(args, before_evidence_id=before))
    assert sent["status"] == 200 and HITS == [("POST", "/transfer", b"to=2&amount=1")]
    sc = sent["state_change"]
    assert sc["decision_id"] == out["decision_id"] and sc["before_evidence_id"] == before
    assert sc["evidence_id"] == sent["evidence_id"] and sc["undo"]["method"] == "POST" and sc["undo"]["body"] == "to=1&amount=1"
    assert code(lambda: ops.call("send_request", args)) == "state_change_not_approved"          # used up
    assert len(HITS) == 1
    store = Store()
    try:
        kinds = [r[0] for r in store.conn.execute("SELECT type FROM events WHERE run_id=? AND type LIKE 'state_change.%' "
                                                  "OR type='decision.used' ORDER BY id", (run_id,))]
    finally:
        store.close()
    assert "state_change.requested" in kinds and "state_change.sent" in kinds and "decision.used" in kinds
    assert ops.call("verify_log", {})["ok"]


def test_declined_and_invalid_requests(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    req = {"method": "POST", "url": site + "/transfer", "body": "a=1"}
    undo = {"method": "DELETE", "url": site + "/transfer/1"}
    d = ops.call("request_state_change", {"run_id": run_id, "finding_id": fid, "request": json.dumps(req), "undo": undo})
    assert decide(d["decision_id"], "declined")["status"] == "declined"
    args = {"run_id": run_id, "method": "POST", "url": req["url"], "body": req["body"], "state_changing": "true",
            "finding_id": fid}
    assert code(lambda: ops.call("send_request", args)) == "state_change_not_approved" and HITS == []
    base = {"run_id": run_id, "finding_id": fid, "undo": undo}
    assert code(lambda: ops.call("request_state_change", {**base, "request": {"method": "GET", "url": site + "/"}})) == "bad_input"
    assert code(lambda: ops.call("request_state_change", {**base, "request": {"method": "POST", "url": "https://elsewhere.example/"}})) == "out_of_scope"
    assert code(lambda: ops.call("request_state_change", {**base, "request": {"method": "POST", "url": site + "/t",
                                                                               "headers": {"Authorization": "x"}}})) == "header_blocked"
    assert code(lambda: ops.call("request_state_change", {**base, "finding_id": "F-nope", "request": req})) == "finding_wrong_run"
    assert code(lambda: ops.call("send_request", {"run_id": run_id, "method": "POST", "url": req["url"],
                                                  "state_changing": True})) == "bad_input"        # no finding_id
    assert code(lambda: ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/",
                                                  "finding_id": fid})) == "bad_input"


def test_model_cannot_approve_and_plain_sends_are_unchanged(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    assert "decide" not in ops.model_callable_ops() and "request_state_change" in ops.model_callable_ops()
    ok, payload = bridge.invoke("decide", {"decision_id": "D-x"})
    assert not ok and payload["code"] == "not_model_callable"
    plain = ops.call("send_request", {"run_id": run_id, "method": "POST", "url": site + "/plain", "body": "x=1"})
    assert plain["status"] == 200 and "state_change" not in plain
