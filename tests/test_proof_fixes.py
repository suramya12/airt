"""Proofs that replay, and a detector that does not cry wolf: a redirect to where the application already sends
its own users is not an open redirect; the proof of a create request is replayed under a new e-mail address when
the first address is taken (only in a run that may add test records); a field the API should not return has its
own CWE; and a call that lost its arguments says how to send it again. Offline. No application names."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import bridge, coverage, ops, pilot_detect, review

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit


def answer(status, location=None):
    return {"status": status, "headers": {"Location": location} if location else {}, "body": ""}


def test_a_redirect_to_where_the_application_already_sends_users_is_not_open():
    origins = ["http://app.test"]
    base = answer(302, "https://partner.example/start")
    same_host = pilot_detect.open_redirect(base, answer(302, "https://partner.example/other?x=1"), origins)
    assert same_host["strength"] == pilot_detect.NONE and "already redirects" in same_host["detail"]
    foreign = pilot_detect.open_redirect(base, answer(302, "https://m1.invalid/"), origins)
    assert foreign["strength"] == pilot_detect.STRONG
    assert pilot_detect.open_redirect(answer(200), answer(302, "https://m1.invalid/"), origins)["strength"] \
        == pilot_detect.STRONG                                        # no redirect before: any foreign host counts


def test_a_create_request_gets_a_new_address_and_nothing_else_does():
    req = {"method": "POST", "url": "http://app.test/signup",
           "body": json.dumps({"email": "airt-probe@example.test", "role": "admin"})}
    fresh = review.fresh_identity(req)
    new = json.loads(fresh["body"])
    assert new["role"] == "admin" and new["email"] != "airt-probe@example.test"
    assert re.fullmatch(r"airt-probe-v[0-9a-f]{6}@example\.test", new["email"])
    assert review.fresh_identity({**req, "method": "GET"}) is None
    assert review.fresh_identity({**req, "method": "DELETE"}) is None
    assert review.fresh_identity({**req, "body": '{"name": "x"}'}) is None
    assert review.fresh_identity({**req, "body": None}) is None


class Signup(BaseHTTPRequestHandler):
    seen: set

    def log_message(self, *a):
        pass

    def _answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._answer(200, {})

    def do_POST(self):
        doc = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode() or "{}")
        if doc.get("email") in self.seen:
            return self._answer(409, {"error": "that address is taken"})
        self.seen.add(doc.get("email"))
        self._answer(201, {"email": doc.get("email"), "role": doc.get("role", "member")})   # the role is taken as sent


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Signup,), {"seen": set()}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def proposed(workspace, site, autonomy=""):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]',
                  ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 50}\n" + autonomy, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    proof = ops.call("send_request", {"run_id": run_id, "method": "POST", "url": site + "/signup",
                                      "headers": {"Content-Type": "application/json"},
                                      "body": json.dumps({"email": "airt-probe@example.test", "role": "admin"})})
    assert proof["status"] == 201
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "The sign-up takes the role the client sends",
                                       "severity": "high", "evidence_ids": [proof["evidence_id"]], "cwe": "CWE-915",
                                       "url": site + "/signup"})["finding_id"]
    return {"run_id": run_id, "finding_id": fid, "evidence_id": proof["evidence_id"],
            "expect_regex": '"role": "admin"', "expect_status": 201}


def test_a_proof_whose_address_is_taken_is_replayed_under_a_new_one(workspace, site):
    out = ops.call("validate_finding", proposed(workspace, site))
    assert out["checks"]["expectation"]["all"] and out["checks"]["fresh_identity"]["replaced"] == "e-mail address"
    assert out["checks"]["fresh_identity"]["evidence_id"] in out["replay_evidence_ids"]
    assert len(out["replay_evidence_ids"]) >= 2                       # the refused replay is kept as evidence too


def test_no_second_record_is_made_where_the_run_may_not_add_test_records(workspace, site):
    out = ops.call("validate_finding", proposed(workspace, site, "autonomy: {mode: 'off', test_records: false}\n"))
    assert not out["checks"]["expectation"]["all"] and "fresh_identity" not in out["checks"]
    assert out["review_status"] == "proposed"


def test_a_field_the_api_should_not_return_is_information_exposure():
    assert coverage.rules()["cwe_class"]["213"] == "info_disclosure"


def test_a_call_that_lost_its_arguments_says_how_to_send_it_again(workspace):
    ok, out = bridge.invoke("coverage_status", {})
    assert not ok and out["code"] == "bad_input" and "no arguments" in out["error"]
    assert "schema" in out["error"] and "run_id_filled" not in out
    ok, out = bridge.invoke("send_requests", {"run_id": "RUN-nothing"})
    assert not ok and ("only run_id" in out["error"] or out["code"] != "bad_input")
    ok, out = bridge.invoke("send_request", {"run_id": "RUN-nothing", "method": "GET", "url": "not a url"})
    assert not ok and "no arguments" not in out["error"] and "only run_id" not in out["error"]
