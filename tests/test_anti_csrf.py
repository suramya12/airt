"""The anti-CSRF header of a session (airt/anticsrf.py, airt/probe.py): `session_csrf` tells a cookie session which
header the application wants on a write and where its value comes from (a cookie, a field of a JSON answer, a
response header, a page). AIRT then reads a fresh value and adds the header to every write of that session, also
when `validate_finding` or a sweep replays the request. The value is never part of the stored request. A request
can leave the header out or send its own, which is how the application's check itself is tested. Offline: a local
site that refuses a write without the current value. No application names."""
import http.cookiejar
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, sessions
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit

HEADER = "X-CSRF-Token"


class State:
    def __init__(self):
        self.tokens: dict[str, str] = {}
        self.issued = 0
        self.writes: list[tuple[str, str]] = []
        self.single_use = False
        self.seen_on_get: list[str] = []

    def issue(self, sid: str) -> str:
        self.issued += 1
        self.tokens[sid] = f"csrfvalue{self.issued:04d}{sid}longenough"
        return self.tokens[sid]


class Site(BaseHTTPRequestHandler):
    state: State

    def log_message(self, *a):
        pass

    def _sid(self) -> str:
        m = re.search(r"sid=(\w+?)cookie\d+", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""

    def _answer(self, code, body, ctype="text/plain", extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        s, sid, path = self.state, self._sid(), self.path.split("?")[0]
        if self.headers.get(HEADER):
            s.seen_on_get.append(path)
        if path == "/api/csrf":
            self._answer(200, json.dumps({"data": {"csrf": s.issue(sid)}}), "application/json")
        elif path == "/page":
            t = s.issue(sid)
            self._answer(200, f'<html><head><meta name="csrf-token" content="{t}"></head><body><form>'
                              f'<input type="hidden" name="_csrf" value="{t}"></form></body></html>', "text/html")
        elif path == "/hdr":
            self._answer(200, "ok", extra=[(HEADER, s.issue(sid))])
        elif path == "/cookie":
            self._answer(200, "ok", extra=[("Set-Cookie", f"XSRF-TOKEN={s.issue(sid)}; Path=/")])
        elif path == "/empty":
            self._answer(200, json.dumps({"data": {}}), "application/json")
        else:
            self._answer(200, "page")

    def do_POST(self):
        s, sid = self.state, self._sid()
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        owner = (re.search(r"owner=(\w+)", self.path) or [None, sid])[1]
        if not sid:
            return self._answer(403, json.dumps({"error": "sign in first"}), "application/json")
        sent = self.headers.get(HEADER)
        if not sent or sent != s.tokens.get(sid):
            return self._answer(403, json.dumps({"error": "csrf_error"}), "application/json")
        if s.single_use:
            s.tokens.pop(sid)
        s.writes.append((sid, owner))
        self._answer(200, f"note saved for {owner} by {sid}")


@pytest.fixture
def site():
    state = State()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Site,), {"state": state}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state.url = f"http://127.0.0.1:{srv.server_address[1]}"
    yield state
    srv.shutdown()
    srv.server_close()


def start(workspace, site):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site.url}"]',
                  ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 300}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site.url))["run_id"]
    authorize(run_id)
    store = Store(ws.data)
    try:
        for name in ("alice", "bob"):
            jar = sessions.open_jar(store, run_id, name)
            jar.jar.set_cookie(http.cookiejar.Cookie(0, "sid", name + "cookie0001", None, False, "127.0.0.1", True, False, "/", True,
                                                     False, None, True, None, None, {}))
            jar.save()
            (sessions._file(store, run_id, name).with_suffix(".primed")).write_text("x", encoding="utf-8")
    finally:
        store.close()
    return ws, run_id


def send(run_id, site, path, method="GET", **kw):
    return ops.call("send_request", {"run_id": run_id, "method": method, "url": site.url + path, **kw})


def write(run_id, site, session="alice", path="/notes", **kw):
    return send(run_id, site, path, "POST", session=session, body="text=hello", **kw)


def csrf(run_id, site, source, url=None, session="alice", header=HEADER):
    args = {"run_id": run_id, "session": session, "header": header, "source": source}
    if url:
        args["url"] = site.url + url
    return ops.call("session_csrf", args)


def code(fn):
    with pytest.raises(OpError) as err:
        fn()
    return err.value.code


def test_a_refused_write_says_that_the_session_can_carry_the_header(workspace, site):
    ws, run_id = start(workspace, site)
    out = write(run_id, site)
    assert out["status"] == 403 and "anti_csrf" not in out
    assert "session_csrf" in out["hint"] and not site.writes


@pytest.mark.parametrize("source,url", [("json:data.csrf", "/api/csrf"), ("html:csrf-token", "/page"),
                                        ("html:_csrf", "/page"), ("header:" + HEADER, "/hdr"),
                                        ("cookie:XSRF-TOKEN", None)])
def test_the_session_carries_the_header_on_a_write(workspace, site, source, url):
    ws, run_id = start(workspace, site)
    if url is None:
        send(run_id, site, "/cookie", session="alice")                 # the application sets the cookie itself
    made = csrf(run_id, site, source, url)
    assert made["anti_csrf"] == {"header": HEADER, "source": source, **({"url": site.url + url} if url else {})}
    assert made["value_found"] is True
    out = write(run_id, site)
    assert out["status"] == 200 and out["anti_csrf"] == {"header": HEADER, "sent": True}
    assert site.writes == [("alice", "alice")]
    send(run_id, site, "/plain", session="alice")
    assert site.seen_on_get == []                                      # a read carries no anti-CSRF header
    listed = {s["session"]: s for s in ops.call("session_list", {"run_id": run_id})["sessions"]}
    assert listed["alice"]["anti_csrf"]["header"] == HEADER and "anti_csrf" not in listed["bob"]
    store = Store(ws.data)
    try:                                                               # the stored request holds no value
        row = store.conn.execute("SELECT path FROM evidence WHERE id=?", (out["evidence_id"],)).fetchone()
        text = (store.data_root / row["path"]).read_text(encoding="utf-8") if row else ""
    finally:
        store.close()
    request = json.loads(text)["observation"]["request"]
    assert HEADER not in request["headers"] and request["anti_csrf"] == HEADER


def test_every_write_gets_a_fresh_value(workspace, site):
    ws, run_id = start(workspace, site)
    site.single_use = True                                             # the application takes a value once
    csrf(run_id, site, "json:data.csrf", "/api/csrf")
    before = site.issued
    assert [write(run_id, site)["status"] for _ in range(3)] == [200, 200, 200]
    assert site.issued == before + 3 and len(site.writes) == 3         # one read before each write, not more


def test_a_request_can_leave_the_header_out_or_send_its_own(workspace, site):
    ws, run_id = start(workspace, site)
    csrf(run_id, site, "json:data.csrf", "/api/csrf")
    before = site.issued
    left_out = write(run_id, site, headers={HEADER: None})
    assert left_out["status"] == 403 and left_out["anti_csrf"] == {"header": HEADER, "sent": False,
                                                                     "reason": "left out by the request"}
    own = write(run_id, site, headers={HEADER: "not-the-value"})
    assert own["status"] == 403 and own["anti_csrf"]["reason"] == "the request sent its own"
    assert site.issued == before and not site.writes                   # nothing was read for either
    assert write(run_id, site)["status"] == 200


def test_validate_finding_replays_a_write_with_a_fresh_value(workspace, site):
    ws, run_id = start(workspace, site)
    csrf(run_id, site, "json:data.csrf", "/api/csrf", session="bob")
    proof = write(run_id, site, session="bob", path="/notes?owner=alice")      # bob writes alice's note
    control = write(run_id, site, session="bob", path="/notes?owner=alice")
    assert proof["status"] == 200 and "note saved for alice by bob" in proof["body_excerpt"]
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "A user writes another user's note",
                                       "severity": "medium", "evidence_ids": [proof["evidence_id"]],
                                       "cwe": "CWE-639", "url": site.url + "/notes"})["finding_id"]
    site.issue("bob")                                                   # the value the proof went out with is gone
    writes = len(site.writes)
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": proof["evidence_id"],
                                        "expect_status": 200, "expect_regex": "saved for alice by bob",
                                        "control_evidence_id": control["evidence_id"],
                                        "control_session": "anonymous"})
    assert out["passed"] is True and out["review_status"] == "validated"
    assert len(site.writes) == writes + 1                              # the replay was accepted, the control was not


def test_a_control_the_csrf_check_may_have_refused_validates_nothing(workspace, site):
    ws, run_id = start(workspace, site)
    csrf(run_id, site, "json:data.csrf", "/api/csrf", session="bob")
    proof = write(run_id, site, session="bob", path="/notes?owner=alice")
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "A user writes another user's note",
                                       "severity": "medium", "evidence_ids": [proof["evidence_id"]],
                                       "cwe": "CWE-639", "url": site.url + "/notes"})["finding_id"]
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": proof["evidence_id"], "expect_status": 200,
            "control_evidence_id": proof["evidence_id"], "control_session": "alice"}
    out = ops.call("validate_finding", args)          # alice sends no header: her 403 is the CSRF check, no control
    assert out["passed"] is False and out["review_status"] == "proposed" and "session_csrf" in out["note"]
    csrf(run_id, site, "json:data.csrf", "/api/csrf", session="alice")
    out = ops.call("validate_finding", args)          # with it the control is a real one, and it matches
    assert out["passed"] is False and "also matched" in out["note"]


def test_a_jar_that_is_dropped_takes_its_setting_with_it(workspace, site):
    ws, run_id = start(workspace, site)
    csrf(run_id, site, "json:data.csrf", "/api/csrf")
    ops.call("session_drop", {"run_id": run_id, "name": "alice"})
    store = Store(ws.data)
    try:
        assert not list((store.data_root / "sessions" / run_id).glob("*.csrf"))
    finally:
        store.close()


def test_a_refused_write_costs_no_read_and_a_null_cannot_name_a_blocked_header(workspace, site):
    ws, run_id = start(workspace, site)
    csrf(run_id, site, "json:data.csrf", "/api/csrf")
    before = site.issued
    assert code(lambda: send(run_id, site, "/notes", "POST", session="alice", body="x=1",
                             headers={"Cookie": None})) == "header_blocked"
    assert code(lambda: ops.call("send_request", {"run_id": run_id, "method": "POST", "session": "alice",
                                                  "url": "http://elsewhere.invalid/notes"})) == "out_of_scope"
    assert site.issued == before


def test_what_session_csrf_refuses_and_how_it_is_switched_off(workspace, site):
    ws, run_id = start(workspace, site)
    assert code(lambda: csrf(run_id, site, "json:data.csrf", "/api/csrf", session="nobody")) == "not_found"
    assert code(lambda: csrf(run_id, site, "json:data.csrf", "/api/csrf", session="token:t1")) == "bad_input"
    assert code(lambda: csrf(run_id, site, "json:data.csrf")) == "bad_input"                 # no page to read it from
    assert code(lambda: csrf(run_id, site, "query:x", "/api/csrf")) == "bad_input"
    assert code(lambda: csrf(run_id, site, "json:data.csrf", "/api/csrf", header="Cookie")) == "bad_input"
    assert code(lambda: ops.call("session_csrf", {"run_id": run_id, "session": "alice", "header": HEADER,
                                                  "source": "json:data.csrf",
                                                  "url": "http://elsewhere.invalid/csrf"})) == "out_of_scope"
    missing = csrf(run_id, site, "json:data.csrf", "/empty")
    assert missing["value_found"] is False and "no value" in missing["note"]
    out = write(run_id, site)
    assert out["status"] == 403 and out["anti_csrf"]["sent"] is False and "no value" in out["anti_csrf"]["reason"]
    csrf(run_id, site, "json:data.csrf", "/api/csrf")
    assert write(run_id, site)["status"] == 200
    off = ops.call("session_csrf", {"run_id": run_id, "session": "alice", "source": "off"})
    assert off["anti_csrf"] is None
    assert "anti_csrf" not in write(run_id, site)
