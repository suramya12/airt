"""P12d G1 token jars and G2 jar priming plus login hints. Offline: a local HTTP site, no browser."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, redact, sessions
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

TOKEN = "tok-SECRET-9f8e7d6c5b4a"
HDR_TOKEN = "hdrkey-ABCDEF-1234567890"
LOG: list = []


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, cookie, auth = self.path.split("?")[0], self.headers.get("Cookie", ""), self.headers.get("Authorization")
        LOG.append(("GET", path, cookie, auth, self.headers.get("X-Api-Key")))
        if path == "/":
            return self.reply(200, b"start", [("Set-Cookie", "pre=abc12345; Path=/")])
        if path == "/nocookie":
            return self.reply(200, b"start without cookie")
        if path == "/me":
            ok = auth == f"Bearer {TOKEN}" or self.headers.get("X-Api-Key") == HDR_TOKEN
            return self.reply(200 if ok else 401, b"me ok" if ok else b"no")
        if path == "/echo":                                   # reflects the credential it was sent
            return self.reply(200, f"you sent {auth} {self.headers.get('X-Api-Key')}".encode())
        self.reply(404, b"nope")

    def do_POST(self):
        path, cookie = self.path.split("?")[0], self.headers.get("Cookie", "")
        LOG.append(("POST", path, cookie, None, None))
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path == "/login":
            if "pre=abc12345" in cookie:
                body = json.dumps({"ok": True, "data": {"items": [{"jwt": TOKEN}]}}).encode()
                return self.reply(200, body, [("X-Auth", HDR_TOKEN)])
            return self.reply(500, b"missing pre-cookie", [("Set-Cookie", "sid=freshcookie1; Path=/")])
        if path == "/redir":
            return self.reply(302, b"", [("Location", "/login")])
        self.reply(404, b"nope")


@pytest.fixture
def site():
    LOG.clear()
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
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 200}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url, method="GET", **kw):
    return ops.call("send_request", {"run_id": run_id, "method": method, "url": url, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


# --------------------------------------------------------------------------- G1 token jars
def test_capture_token_from_json_and_inject_it_without_ever_showing_it(workspace, site):
    ws, run_id = start(workspace, site)
    out = send(run_id, site + "/login", "POST", session="sess1", body="u=a",
               capture_token={"session": "api", "from": "json:data.items.0.jwt", "scheme": "Bearer"})
    cap = out["token_capture"]
    assert cap["captured"] is True and cap["session"] == "token:api" and len(cap["hash_prefix"]) == 8
    assert TOKEN not in json.dumps(out)
    listed = ops.call("session_list", {"run_id": run_id})["sessions"]
    entry = next(s for s in listed if s["session"] == "token:api")
    assert entry["kind"] == "token" and entry["inject_header"] == "Authorization" and TOKEN not in json.dumps(listed)
    # the header is injected host-side; the server received it, the model never sees it
    got = send(run_id, site + "/me", session="token:api")
    assert got["status"] == 200 and got["session"] == "token:api"
    echo = send(run_id, site + "/echo", session="token:api")
    assert TOKEN not in json.dumps(echo) and "[REDACTED]" in echo["body_excerpt"]
    assert any(e[3] == f"Bearer {TOKEN}" for e in LOG)
    # nothing but the jar file holds the value: not evidence, not the event log, not the database
    holders = [p for p in ws.data.rglob("*") if p.is_file() and TOKEN.encode() in p.read_bytes()]
    assert [p.name for p in holders] == ["t_api.json"], holders
    # the model's own Authorization header stays refused
    assert code(lambda: send(run_id, site + "/me", headers={"Authorization": "Bearer x"})) == "header_blocked"


def test_capture_token_from_header_with_custom_inject_header_and_misses(workspace, site):
    ws, run_id = start(workspace, site)
    cap = send(run_id, site + "/login", "POST", session="sess1",
               capture_token={"session": "key", "from": "header:X-Auth", "inject_header": "X-Api-Key"})["token_capture"]
    assert cap["captured"] and cap["inject_header"] == "X-Api-Key"
    assert send(run_id, site + "/me", session="token:key")["status"] == 200
    miss = send(run_id, site + "/me", capture_token={"session": "none", "from": "json:nope.path"})["token_capture"]
    assert miss["captured"] is False
    assert code(lambda: send(run_id, site + "/me", session="token:none")) == "not_found"
    for bad in ({"session": "x", "from": "cookie:a"}, {"session": "x", "from": "json:a", "scheme": "Basic"},
                {"session": "x", "from": "json:a", "inject_header": "Cookie"}, {"session": "x", "from": "json:a", "q": 1},
                {"session": "bad name", "from": "json:a"}):
        assert code(lambda bad=bad: send(run_id, site + "/me", capture_token=bad)) == "bad_input"


def test_token_jar_drop_clear_and_replay_with_validate_finding(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/login", "POST", session="sess1",
         capture_token={"session": "api", "from": "json:data.items.0.jwt", "scheme": "Bearer"})
    proof = send(run_id, site + "/me", session="token:api")["evidence_id"]
    control = send(run_id, site + "/me")["evidence_id"]                       # anonymous: 401
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "Profile readable", "severity": "low",
                                       "evidence_ids": [proof], "cwe": "CWE-639", "url": site + "/me"})["finding_id"]
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": proof,
                                        "expect_status": 200, "control_evidence_id": control})
    assert out["passed"] is True                                            # replayed with the token jar
    assert sum(1 for e in LOG if e[1] == "/me" and e[3] == f"Bearer {TOKEN}") >= 2
    assert ops.call("session_drop", {"run_id": run_id, "name": "token:api"})["dropped"] == "token:api"
    assert not any(s["session"] == "token:api" for s in ops.call("session_list", {"run_id": run_id})["sessions"])
    assert code(lambda: ops.call("session_drop", {"run_id": run_id, "name": "token:api"})) == "not_found"
    send(run_id, site + "/login", "POST", session="sess1", capture_token={"session": "again", "from": "json:data.items.0.jwt"})
    assert ops.call("session_clear", {"run_id": run_id})["cleared"].count("token:again") == 1


def test_token_values_join_shell_redaction_and_cookie_ops_refuse_token_names(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/login", "POST", session="sess1",
         capture_token={"session": "api", "from": "json:data.items.0.jwt"})
    redact.clear()                                                          # a fresh process: only the file knows it
    store = Store(ws.data)
    try:
        values = sessions.redaction_values(store, run_id)
        assert TOKEN in values
        text, count = redact.output(f"curl said {TOKEN} twice {TOKEN}", values)
        assert TOKEN not in text and count == 2
        assert code(lambda: sessions.open_jar(store, run_id, "token:api")) == "bad_input"
    finally:
        store.close()


# --------------------------------------------------------------------------- G2 jar priming and hints
def test_first_post_in_a_jar_is_primed_once(workspace, site):
    ws, run_id = start(workspace, site)
    out = send(run_id, site + "/login", "POST", session="sess1", body="u=a")
    assert out["status"] == 200 and out["primed"]["url"] == site + "/" and "hint" not in out
    assert [(m, p) for m, p, *_ in LOG] == [("GET", "/"), ("POST", "/login")]
    assert "pre=abc12345" in LOG[1][2]                                      # the POST carried the priming cookie
    send(run_id, site + "/login", "POST", session="sess1")
    assert [(m, p) for m, p, *_ in LOG][2:] == [("POST", "/login")]         # already primed: no second GET
    send(run_id, site + "/me", session="sess2")                             # a GET first: that jar counts as used
    send(run_id, site + "/login", "POST", session="sess2")
    assert [(m, p) for m, p, *_ in LOG][3:] == [("GET", "/me"), ("POST", "/login")]
    send(run_id, site + "/login", "POST")                                   # no jar: nothing to prime
    assert LOG[-1][:2] == ("POST", "/login") and LOG[-2][:2] == ("POST", "/login")


def test_prime_url_and_budget_and_scope(workspace, site):
    ws, run_id = start(workspace, site)
    out = send(run_id, site + "/login", "POST", session="s3", prime_url=site + "/nocookie")
    assert out["primed"]["url"] == site + "/nocookie" and LOG[0][1] == "/nocookie"
    assert out["budget"]["used"] == 2                                       # the priming GET is counted
    assert code(lambda: send(run_id, site + "/login", "POST", session="s4", prime_url="https://other.example/")) \
        == "out_of_scope"
    assert [p for m, p, *_ in LOG].count("/login") == 1                     # the refused priming stopped the POST
    primed = send(run_id, site + "/login", "POST", session="s5", prime_url=site + "/nocookie")
    assert primed["primed"]["evidence_id"] != primed["evidence_id"]


def test_login_hints(workspace, site):
    ws, run_id = start(workspace, site)
    # 5xx but the jar gained a cookie
    out = send(run_id, site + "/login", "POST", session="a1", prime_url=site + "/nocookie")
    assert out["status"] == 500 and "gained a cookie" in out["hint"]
    # 302 into an empty jar
    out = send(run_id, site + "/redir", "POST", session="a2", prime_url=site + "/nocookie")
    assert out["status"] == 302 and "empty" in out["hint"]
    # 5xx with an empty jar
    redir = send(run_id, site + "/missing", "POST", session="a3", prime_url=site + "/nocookie")
    assert "hint" not in redir                                              # a 404 is not a login symptom
    ok = send(run_id, site + "/login", "POST", session="a4")
    assert ok["status"] == 200 and "hint" not in ok
    assert "hint" not in send(run_id, site + "/me", session="a5")           # only POSTs get the hint


def test_token_jar_is_bound_to_the_origin_that_issued_it(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/login", "POST", session="sess1", body="u=a",
         capture_token={"session": "api", "from": "json:data.items.0.jwt", "scheme": "Bearer"})
    entry = next(s for s in ops.call("session_list", {"run_id": run_id})["sessions"] if s["session"] == "token:api")
    assert entry["origin"] and site.startswith(entry["origin"].rsplit(":", 1)[0])
    jar = ws.data / "sessions" / run_id / "t_api.json"
    data = json.loads(jar.read_text(encoding="utf-8"))
    for other in ("https://other.test:443", ""):                    # another origin, or a jar with none recorded
        jar.write_text(json.dumps({**data, "origin": other}), encoding="utf-8")
        before = len(LOG)
        assert code(lambda: send(run_id, site + "/me", session="token:api")) == "token_origin_mismatch"
        assert len(LOG) == before                                    # refused before anything was sent
