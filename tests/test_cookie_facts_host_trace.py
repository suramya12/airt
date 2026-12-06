"""2.6.3: what a tester needs and 2.6.2 withheld or refused. A Set-Cookie answer comes with facts about the value
(never the value); `match` also reads the response headers; a Host header may carry a name nobody owns or a host of
the scope; TRACE is in the default method list. Demo app via workspace(build="b1")."""
import hashlib
import json
import time
from email.message import Message

import pytest

from airt import probe, redact

from .test_gained_session import sign_in_body
from .test_sessions_burp_handoff import FORM, all_text, code, cookie_values, enable, new_run, send

pytestmark = pytest.mark.unit
FULL = "autonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n"


@pytest.fixture(autouse=True)
def clean():
    redact.clear()
    probe._cookie_seen.clear()
    yield
    redact.clear()
    probe._cookie_seen.clear()


def answer(*cookies) -> Message:
    msg = Message()
    for c in cookies:
        msg["Set-Cookie"] = c
    return msg


def test_a_counter_a_clock_and_a_hashed_counter_are_named_without_the_value():
    first = probe._cookie_facts("R1", answer("sid=41; Path=/"))
    assert first == [{"name": "sid", "length": 2, "alphabet": "digits"}]
    (second,) = probe._cookie_facts("R1", answer("sid=42; Path=/"))
    assert second["step_from_last"] == 1 and second["same_as_last"] is False
    (again,) = probe._cookie_facts("R1", answer("sid=42"))
    assert again["same_as_last"] is True and again["step_from_last"] == 0
    (clock,) = probe._cookie_facts("R1", answer(f"t={int(time.time())}; HttpOnly"))
    assert clock["follows"] == "the clock"
    (hashed,) = probe._cookie_facts("R1", answer("h=" + hashlib.md5(b"7").hexdigest()))   # noqa: S324
    assert hashed == {"name": "h", "length": 32, "alphabet": "hex", "follows": "md5 of a small counter"}
    (strong,) = probe._cookie_facts("R1", answer("s=" + hashlib.sha256(b"not a counter").hexdigest()))
    assert "follows" not in strong
    assert probe._cookie_facts("R2", answer("sid=43")) == [{"name": "sid", "length": 2, "alphabet": "digits"}]


def test_a_sign_in_answer_carries_cookie_facts_and_no_value(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    one = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:a")
    two = send(run_id, ws.target + "/login", "POST", headers=FORM, body=sign_in_body(ws), session="gained:b")
    (fact,) = one["set_cookie_facts"]
    assert fact["length"] >= 16 and fact["alphabet"] in ("hex", "mixed", "letters") and "same_as_last" not in fact
    assert two["set_cookie_facts"][0]["same_as_last"] is False          # a fresh id per sign-in
    for value in cookie_values(ws, run_id):
        assert value not in json.dumps([one, two]) + all_text(ws)
    assert '"set_cookie_facts"' in all_text(ws)                         # the evidence holds the facts


def test_match_reads_the_response_headers_too(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    out = send(run_id, ws.target + "/", match="(?i)^content-type: ")
    assert out["header_matches"] and out["header_matches"][0].lower().startswith("content-type: ")
    assert "header_matches" not in send(run_id, ws.target + "/", match="no such text anywhere 7f3a")


def test_a_host_header_may_name_nobody_or_the_scope_and_nothing_else(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    out = send(run_id, ws.target + "/", headers={"Host": "airt-check.invalid"})
    assert isinstance(out["status"], int)
    own = ws.target.split("//", 1)[1]
    assert isinstance(send(run_id, ws.target + "/", headers={"Host": own})["status"], int)
    for other in ("intranet.corp.example.com", "localhost.evil.io", "10.0.0.5"):
        assert code(lambda o=other: send(run_id, ws.target + "/", headers={"Host": o})) == "header_blocked"
    assert code(lambda: send(run_id, ws.target + "/", headers={"Host": "airt-check.invalid"},
                             follow_redirects=True)) == "bad_input"
    assert code(lambda: send(run_id, ws.target + "/", headers={"Cookie": "a=b"})) == "header_blocked"
    assert '"Host": "airt-check.invalid"' in all_text(ws)               # the evidence shows what was sent


def test_trace_is_sent_and_delete_still_needs_the_manifest(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    assert isinstance(send(run_id, ws.target + "/", "TRACE")["status"], int)
    assert code(lambda: send(run_id, ws.target + "/", "DELETE")) == "method_blocked"
