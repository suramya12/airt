"""P3: session jars (signed-in testing), Burp Community chaining and 'Save items' import, the
computer-control handoff, the fixed popup title, and the skills wiring. Demo app via workspace(build="b1");
the Burp proxy is a small fake that records what reaches it."""
import base64
import json
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import urlencode, urlsplit

import pytest
import yaml

from airt import credentials, ops, redact
from airt.adapters.burp import parse_items_xml
from airt.checklist import mapping
from airt.common import OpError
from airt.proxy import ScopeProxy, _pipe
from airt.scope import load_manifest
from airt.store import Store
from airt.trust import provider

from .conftest import KIT, start_args
from .test_authz import authorize

ITEMS = KIT / "examples" / "adapter-fixtures" / "burp" / "items.xml"
PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def enable(ws, extra="", max_requests=60):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + f"\nmodel_requests: {{enabled: true, max_requests: {max_requests}}}\n" + extra,
                           encoding="utf-8")


def new_run(ws, authorized=True):
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    if authorized:
        authorize(run_id)
    return run_id


def send(run_id, url, method="GET", **kw):
    return ops.call("send_request", {"run_id": run_id, "method": method, "url": url, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def all_text(ws) -> str:
    """Everything AIRT wrote that a model or analyst could read: events, evidence files, ops output files."""
    store = Store(ws.data)
    try:
        parts = [json.dumps([tuple(r) for r in store.conn.execute("SELECT * FROM events")])]
    finally:
        store.close()
    for p in (ws.data / "evidence").rglob("*.json"):
        parts.append(p.read_text(encoding="utf-8"))
    return "\n".join(parts)


def cookie_values(ws, run_id) -> list[str]:
    vals = []
    for p in (ws.data / "sessions" / run_id).glob("s_*.json"):
        vals += [c["value"] for c in json.loads(p.read_text(encoding="utf-8"))]
    return vals


# ---------------------------------------------------------------- fakes
class Upstream:
    """A fake Burp proxy listener: records every CONNECT and absolute-URI request, then relays."""

    def __init__(self):
        self.log = []
        up = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_CONNECT(self):
                up.log.append(("CONNECT", self.path))
                host, _, port = self.path.rpartition(":")
                try:
                    s = socket.create_connection((host, int(port)), timeout=10)
                except OSError:
                    return self.send_error(502)
                self.send_response(200, "Connection Established")
                self.end_headers()
                self.close_connection = True
                _pipe(self.connection, s)

            def _forward(self):
                up.log.append((self.command, self.path))
                p = urlsplit(self.path)
                s = socket.create_connection((p.hostname, p.port or 80), timeout=10)
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                lines = [f"{self.command} {(p.path or '/') + ('?' + p.query if p.query else '')} HTTP/1.1"]
                lines += [f"{k}: {v}" for k, v in self.headers.items()
                          if k.lower() not in ("proxy-connection", "connection")]
                s.sendall(("\r\n".join(lines + ["Connection: close"]) + "\r\n\r\n").encode("latin-1") + body)
                self.close_connection = True
                _pipe(self.connection, s)

            do_GET = do_POST = do_HEAD = _forward

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"hello from the target"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def upstream():
    u = Upstream()
    yield u
    u.close()


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def chain_on(monkeypatch, upstream):
    monkeypatch.setenv("AIRT_BURP_CHAIN", "true")
    monkeypatch.setenv("AIRT_BURP_PROXY", upstream.url)


def point_at_site(ws, port):
    text = ws.manifest.read_text(encoding="utf-8")
    text = re.sub(r'origins: \["https://localhost:\d+"\]',
                  f'origins: ["http://127.0.0.1:{port}", "https://127.0.0.1:{port}"]', text)
    ws.manifest.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------- 1 session jar
def test_session_jar_signs_in_through_send_request_and_never_shows_cookie_values(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws)
    run_id = new_run(ws)
    creds = credentials.resolve(credentials.load_profile("demo-local", ws.projects / "demo"), "user-a")
    body = urlencode({"username": creds["username"], "password": creds["password"]})
    redact.clear()                  # the test plays the analyst here; the engine refuses to send registered secrets
    login = send(run_id, ws.target + "/login", "POST", headers=FORM, body=body, session="demo-login")
    assert login["status"] == 302 and login["session"] == "demo-login" and login["via_burp"] is False
    assert "sid" in login["session_cookies"]
    (value,) = cookie_values(ws, run_id)
    assert len(value) >= 16
    me = send(run_id, ws.target + "/account", session="demo-login", purpose="signed in")
    assert me["status"] == 200 and "Signed in as user-a" in me["body_excerpt"]
    anon = send(run_id, ws.target + "/account")
    assert anon["status"] == 302 and "Signed in" not in anon["body_excerpt"]      # control: no jar, no session
    listing = ops.call("session_list", {"run_id": run_id})
    (jar,) = listing["sessions"]
    assert jar["session"] == "demo-login" and jar["cookies"][0]["name"] == "sid"
    assert jar["cookies"][0]["secure"] is True and jar["cookies"][0]["expires"] is None
    shown = json.dumps([login, me, anon, listing])
    assert value not in shown and value not in all_text(ws)
    # the model still cannot send cookies itself, and names are checked
    assert code(lambda: send(run_id, ws.target + "/account", headers={"Cookie": "sid=x"})) == "header_blocked"
    assert code(lambda: send(run_id, ws.target + "/account", session="bad name!")) == "bad_input"
    assert code(lambda: send(run_id, ws.target + "/account", session="..")) == "bad_input"
    # validate_finding replays with the session the stored request used
    from .test_review_report import propose
    fid = propose(run_id, me["evidence_id"], url=ws.target + "/account", title="Account page")["finding_id"]
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": me["evidence_id"],
                                        "expect_regex": "Signed in as user-a", "control_evidence_id": anon["evidence_id"]})
    assert out["passed"] is True and out["review_status"] == "validated", out
    # an explicit session input wins, and an unknown jar is simply empty (the control is anonymous)
    out2 = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": me["evidence_id"],
                                         "expect_regex": "Signed in as user-a", "session": "empty-jar"})
    assert out2["passed"] is False
    assert value not in json.dumps([out, out2]) and value not in all_text(ws)
    # clearing removes the jar
    assert ops.call("session_clear", {"run_id": run_id, "session": "demo-login"})["cleared"] == ["demo-login"]
    assert [s["session"] for s in ops.call("session_list", {"run_id": run_id})["sessions"]] == ["empty-jar"]
    assert send(run_id, ws.target + "/account", session="demo-login")["status"] == 302


def test_session_from_account_builds_a_jar_that_reaches_the_account_page(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws)
    run_id = new_run(ws)
    out = ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})
    assert out["session"] == "account:user-a" and [c["name"] for c in out["cookies"]] == ["sid"]
    (jar_file,) = (ws.data / "sessions" / run_id).glob("s_*.json")
    assert jar_file.name == "s_account%3Auser-a.json"             # ':' never reaches the file system
    (value,) = cookie_values(ws, run_id)
    me = send(run_id, ws.target + "/account", session="account:user-a")
    assert me["status"] == 200 and "Signed in as user-a" in me["body_excerpt"]
    assert value not in json.dumps([out, me, ops.call("session_list", {"run_id": run_id})]) + all_text(ws)
    assert code(lambda: ops.call("session_from_account", {"run_id": run_id, "account": "nobody"})) == "bad_input"
    assert ops.call("session_clear", {"run_id": run_id})["cleared"] == ["account:user-a"]


def test_session_from_account_is_an_active_op_and_sessions_are_listed_for_the_model(workspace):
    from airt import bridge
    ws = workspace()
    run_id = new_run(ws, authorized=False)
    assert code(lambda: ops.call("session_from_account", {"run_id": run_id, "account": "user-a"})) \
        == "active_not_authorized"
    names = {s["name"]: s for s in bridge.tool_specs()}
    assert {"session_list", "session_clear", "session_from_account", "request_handoff", "submit_handoff",
            "burp_import_items"} <= set(names)
    assert "session" in names["send_request"]["input_schema"]["properties"]
    assert "session" in names["validate_finding"]["input_schema"]["properties"]
    assert ops.OPS["session_from_account"].exposure == "active" and ops.OPS["session_list"].exposure == "passive"


# ---------------------------------------------------------------- 2 Burp chaining
def test_send_request_is_chained_through_burp_after_the_scope_check(workspace, site, upstream, monkeypatch):
    ws = workspace()
    point_at_site(ws, site)
    enable(ws)
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=f"http://127.0.0.1:{site}"))["run_id"]
    authorize(run_id)
    direct = send(run_id, f"http://127.0.0.1:{site}/a")
    assert direct["via_burp"] is False and upstream.log == []
    chain_on(monkeypatch, upstream)
    out = send(run_id, f"http://127.0.0.1:{site}/b?x=1")
    assert out["via_burp"] is True and out["status"] == 200 and "hello from the target" in out["body_excerpt"]
    assert upstream.log == [("GET", f"http://127.0.0.1:{site}/b?x=1")]
    # out of scope: refused by AIRT's own check, never reaches Burp
    before = list(upstream.log)
    assert code(lambda: send(run_id, "http://127.0.0.1:9/never")) == "out_of_scope"
    assert code(lambda: send(run_id, f"http://127.0.0.1:{site}/admin/x")) == "out_of_scope"      # path_deny
    assert upstream.log == before
    store = Store(ws.data)
    try:
        sent = [json.loads(r[0]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type='probe.sent'", (run_id,))]
    finally:
        store.close()
    assert [e["via_burp"] for e in sent] == [False, True]
    # chain on but Burp not answering: sent directly, and the result says so
    monkeypatch.setenv("AIRT_BURP_PROXY", "http://127.0.0.1:9")
    dead = send(run_id, f"http://127.0.0.1:{site}/c")
    assert dead["via_burp"] is False and "did not answer" in dead["burp_chain_note"]


def test_https_traffic_is_chained_with_connect_and_tls_follows_the_manifest(workspace, upstream, monkeypatch):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws)
    run_id = new_run(ws)
    chain_on(monkeypatch, upstream)
    out = send(run_id, ws.target + "/")
    assert out["via_burp"] is True and out["status"] == 200 and "AIRT demo app" in out["body_excerpt"]
    assert upstream.log == [("CONNECT", f"localhost:{ws.port}")]
    # a CA file that is not a certificate is a configuration error, not a silent downgrade
    bad = ws.data.parent / "not-a-cert.der"
    bad.write_bytes(b"this is not a certificate")
    monkeypatch.setenv("AIRT_BURP_CA_CERT", str(bad))
    assert code(lambda: send(run_id, ws.target + "/")) == "bad_config"
    monkeypatch.setenv("AIRT_BURP_CA_CERT", str(ws.data.parent / "missing.der"))
    again = send(run_id, ws.target + "/")                       # configured but absent: follows tls.verify, says so
    assert again["via_burp"] is True and "ca_cert file not found" in again["burp_chain_note"]


def test_scope_proxy_upstream_mode_checks_scope_first(workspace, site, upstream):
    ws = workspace()
    point_at_site(ws, site)
    scope = load_manifest(ws.manifest)

    def raw(port, data):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        s.settimeout(10)
        s.sendall(data)
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
        s.close()
        return b"".join(chunks)

    with ScopeProxy(scope, upstream=upstream.url) as px:
        ok = raw(px.port, f"GET http://127.0.0.1:{site}/p?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{site}\r\n\r\n".encode())
        assert b"200" in ok.split(b"\r\n")[0] and b"hello from the target" in ok
        assert upstream.log == [("GET", f"http://127.0.0.1:{site}/p?q=1")]
        s = socket.create_connection(("127.0.0.1", px.port), timeout=10)
        s.sendall(f"CONNECT 127.0.0.1:{site} HTTP/1.1\r\nHost: 127.0.0.1:{site}\r\n\r\n".encode())
        tunnel = s.recv(4096)
        s.close()
        assert tunnel.startswith(b"HTTP/1.") and b" 200 " in tunnel.split(b"\r\n")[0]
        assert upstream.log[-1] == ("CONNECT", f"127.0.0.1:{site}")
        seen = list(upstream.log)
        # everything below fails AIRT's check, so the upstream must not see any of it
        for req in (f"GET http://127.0.0.1:{site}/admin HTTP/1.1\r\nHost: x\r\n\r\n",
                    "GET http://evil.example.invalid/ HTTP/1.1\r\nHost: evil.example.invalid\r\n\r\n",
                    "CONNECT evil.example.invalid:443 HTTP/1.1\r\nHost: evil.example.invalid:443\r\n\r\n",
                    "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n"):
            answer = raw(px.port, req.encode())
            assert b" 403 " in answer.split(b"\r\n")[0] and b"X-AIRT-Blocked" in answer, req
        assert upstream.log == seen
        assert len(px.blocked) == 4


def test_scope_proxy_reports_a_refusing_upstream_as_blocked(workspace, site):
    ws = workspace()
    point_at_site(ws, site)
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()
    with ScopeProxy(load_manifest(ws.manifest), upstream=f"http://127.0.0.1:{port}") as px:
        s = socket.create_connection(("127.0.0.1", px.port), timeout=10)
        s.sendall(f"CONNECT 127.0.0.1:{site} HTTP/1.1\r\n\r\n".encode())
        assert b" 403 " in s.recv(4096).split(b"\r\n")[0]
        s.close()


def test_browser_traffic_is_chained_through_burp(workspace, upstream, monkeypatch):
    ws = workspace(build="b1")
    run_id = new_run(ws, authorized=False)
    chain_on(monkeypatch, upstream)
    out = ops.call("browser_navigate", {"run_id": run_id, "path": "/"})
    assert out["status"] == 200 and out["via_burp"] is True and "tls.verify: false" in out["burp_tls_note"]
    assert ("CONNECT", f"localhost:{ws.port}") in upstream.log
    monkeypatch.delenv("AIRT_BURP_CHAIN")
    assert ops.call("browser_navigate", {"run_id": run_id, "path": "/"})["via_burp"] is False


def test_run_shell_traffic_is_chained_through_burp(workspace, site, upstream, monkeypatch):
    ws = workspace()
    point_at_site(ws, site)
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=f"http://127.0.0.1:{site}"))["run_id"]
    authorize(run_id)
    chain_on(monkeypatch, upstream)
    fetch = ("import urllib.request,sys;"
             f"print(urllib.request.urlopen('http://127.0.0.1:{site}/s', timeout=15).read().decode())")
    out = ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": [sys.executable, "-c", fetch]})
    assert out["via_burp"] is True and "hello from the target" in out["output"], out
    assert upstream.log == [("GET", f"http://127.0.0.1:{site}/s")]


# ---------------------------------------------------------------- 2b burp_import_items
def items_file(ws, tmp_path, text=None):
    text = (text if text is not None else ITEMS.read_text(encoding="utf-8")).replace("8443", str(ws.port))
    p = tmp_path / "items.xml"
    p.write_text(text, encoding="utf-8")
    return p


def test_burp_import_items_reads_both_encodings_and_drops_out_of_scope(workspace, tmp_path):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    out = ops.call("burp_import_items", {"run_id": run_id, "items_path": str(items_file(ws, tmp_path))})
    assert out["items_in_file"] == 3 and out["imported"] == 2 and out["dropped_out_of_scope"] == 1
    get, post = out["items"]
    assert (get["method"], get["path"], get["status"], get["params"]) == ("GET", "/account", 200, ["id", "tab"])
    assert (post["method"], post["path"], post["status"]) == ("POST", "/login", 302)       # the plain (not base64) item
    assert post["params"] == ["username", "password", "next"] and get["length"] > 0
    ev = ops.call("get_evidence", {"evidence_id": get["evidence_id"]})["evidence"]["observation"]
    hdrs = dict(ev["request"]["headers"])
    assert hdrs["Cookie"] == "[value withheld]" and hdrs["Authorization"] == "[value withheld]"
    assert "Signed in as user-a" in ev["response"]["body"]
    assert ev["response"]["headers"][1][1].startswith("sid=[value withheld]") and "Secure" in ev["response"]["headers"][1][1]
    text = all_text(ws)
    assert "FIXTURE-COOKIE" not in text and "FIXTURE-TOKEN" not in text and "evil.example.invalid" not in text
    again = ops.call("burp_import_items", {"run_id": run_id, "items_path": str(items_file(ws, tmp_path))})
    assert again["imported"] == 2 and again["dropped_out_of_scope"] == 1
    store = Store(ws.data)
    try:
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE type='burp.import_items'").fetchone()[0] == 2
    finally:
        store.close()


def test_burp_import_items_rejects_bad_files_and_caps_bodies(workspace, tmp_path):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    for name, text in (("not xml", "nope"), ("wrong root", "<issues/>"),
                       ("dtd", '<!DOCTYPE items [<!ENTITY a "b">]><items><item/></items>')):
        p = tmp_path / "bad.xml"
        p.write_text(text, encoding="utf-8")
        assert code(lambda: ops.call("burp_import_items", {"run_id": run_id, "items_path": str(p)})) == "bad_report", name
    assert code(lambda: ops.call("burp_import_items", {"run_id": run_id, "items_path": str(tmp_path / "x")})) == "bad_input"
    big = "A" * (300 * 1024)
    resp = base64.b64encode(f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{big}".encode()).decode()
    xml = (f'<items><item><url>https://localhost:1/big</url><method>GET</method><status>200</status>'
           f'<request base64="false">GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n</request>'
           f'<response base64="true">{resp}</response></item></items>')
    items, total = parse_items_xml(xml.encode())
    assert total == 1 and items[0]["response"]["body_truncated"] is True
    assert len(items[0]["response"]["body"]) == 256 * 1024
    many = "<items>" + "<item><url>https://localhost:1/x</url></item>" * 520 + "</items>"
    items, total = parse_items_xml(many.encode())
    assert total == 520 and len(items) == 500


# ---------------------------------------------------------------- 3 handoff
def test_request_handoff_gives_instructions_with_the_fixed_rules(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    out = ops.call("request_handoff", {"run_id": run_id, "tool": "burp", "expected": "screenshot",
                                       "task": "In Burp Repeater send GET /account and screenshot it.",
                                       "target_url": ws.target + "/account"})
    hid, folder = out["handoff_id"], out["drop_folder"]
    assert re.fullmatch(r"H-[0-9a-f]{8}", hid) and (ws.data / "handoffs" / run_id / hid).is_dir()
    text = out["instructions"]
    assert "In Burp Repeater send GET /account" in text and folder in text
    assert "Use computer control only on this target's in-scope pages and on the named tool." in text
    assert "Never click, type into, or move any window titled 'AIRT approval'" in text
    assert "Never type passwords, tokens, or MFA codes." in text and "then call submit_handoff" in text
    wait = ops.call("waiting", {"run_id": run_id})
    assert [h["handoff_id"] for h in wait["open_handoffs"]] == [hid] and wait["open_handoffs"][0]["tool"] == "burp"
    assert code(lambda: ops.call("request_handoff", {"run_id": run_id, "tool": "gimp", "expected": "file", "task": "x"})) \
        == "bad_input"
    assert code(lambda: ops.call("request_handoff", {"run_id": run_id, "tool": "zap", "expected": "video", "task": "x"})) \
        == "bad_input"
    assert code(lambda: ops.call("request_handoff", {"run_id": run_id, "tool": "zap", "expected": "file", "task": "x",
                                                    "target_url": "https://evil.example.invalid/"})) == "out_of_scope"
    store = Store(ws.data)
    try:
        ev = [json.loads(r[0]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE type='handoff.requested'")]
    finally:
        store.close()
    assert [e["handoff_id"] for e in ev] == [hid]
    assert ops.OPS["request_handoff"].exposure == "passive" and not ops.OPS["submit_handoff"].human_only


def test_submit_handoff_ingests_files_from_the_drop_folder_only(workspace, tmp_path):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    h = ops.call("request_handoff", {"run_id": run_id, "tool": "burp", "expected": "file", "task": "export items"})
    from pathlib import Path
    folder = Path(h["drop_folder"])
    (folder / "shot.png").write_bytes(PNG)
    (folder / "shot2.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"jpeg-bytes" * 20)
    items = items_file(ws, tmp_path)
    (folder / "history.xml").write_bytes(items.read_bytes())
    (folder / "notes.txt").write_text("repeater note", encoding="utf-8")
    (folder / "blob.bin").write_bytes(b"\x00\x01\x02\xff\xfe")
    outside = tmp_path / "outside.png"
    outside.write_bytes(PNG + b"outside")
    # nothing outside the folder is accepted, however it is written
    for bad in (str(outside), "../../outside.png", str(folder / ".." / ".." / ".." / "outside.png")):
        assert code(lambda: ops.call("submit_handoff", {"handoff_id": h["handoff_id"], "files": json.dumps([bad])})) \
            == "path_outside_handoff", bad
    assert [o["handoff_id"] for o in ops.call("waiting", {"run_id": run_id})["open_handoffs"]] == [h["handoff_id"]]
    out = ops.call("submit_handoff", {"handoff_id": h["handoff_id"], "note": "done"})
    by = {f["file"]: f for f in out["files"]}
    assert by["shot.png"]["type"] == "png" and by["shot2.jpg"]["type"] == "jpeg"
    assert by["history.xml"]["type"] == "burp_items" and by["history.xml"]["imported"] == 2
    assert by["history.xml"]["dropped_out_of_scope"] == 1 and by["notes.txt"]["type"] == "text"
    assert "rejected" in by["blob.bin"]
    assert out["status"] == "submitted" and len(out["evidence_ids"]) == 1 + 1 + 2 + 1
    png_ev = ops.call("get_evidence", {"evidence_id": by["shot.png"]["evidence_ids"][0]})
    assert png_ev["kind"] == "png" and png_ev["path"].endswith(".png")
    assert ops.call("get_evidence", {"evidence_id": by["shot2.jpg"]["evidence_ids"][0]})["path"].endswith(".jpg")
    note = ops.call("get_evidence", {"evidence_id": by["notes.txt"]["evidence_ids"][0]})["evidence"]
    assert note["observation"]["text"] == "repeater note"
    assert ops.call("waiting", {"run_id": run_id})["open_handoffs"] == []
    store = Store(ws.data)
    try:
        sub = [json.loads(r[0]) for r in store.conn.execute("SELECT payload_json FROM events WHERE type='handoff.submitted'")]
    finally:
        store.close()
    assert len(sub) == 1 and sub[0]["handoff_id"] == h["handoff_id"] and sub[0]["rejected"] == 1
    assert ops.call("verify_log", {})["ok"] is True
    assert code(lambda: ops.call("submit_handoff", {"handoff_id": "H-deadbeef"})) == "handoff_not_found"
    assert code(lambda: ops.call("submit_handoff", {"handoff_id": "nope"})) == "bad_input"
    empty = ops.call("request_handoff", {"run_id": run_id, "tool": "other", "expected": "text", "task": "t"})
    assert code(lambda: ops.call("submit_handoff", {"handoff_id": empty["handoff_id"]})) == "handoff_empty"


def test_submit_handoff_records_zap_reports_as_findings(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    from pathlib import Path
    h = ops.call("request_handoff", {"run_id": run_id, "tool": "zap", "expected": "file", "task": "export"})
    folder = Path(h["drop_folder"])
    report = {"site": [{"@name": ws.target, "alerts": [{"pluginid": "10020", "alert": "Missing Anti-clickjacking Header",
                                                         "riskdesc": "Medium (Medium)", "cweid": "1021",
                                                         "instances": [{"uri": ws.target + "/login"}]}]}]}
    (folder / "zap-report.json").write_text(json.dumps(report), encoding="utf-8")
    out = ops.call("submit_handoff", {"handoff_id": h["handoff_id"]})
    assert out["files"][0]["type"] == "zap_report" and out["files"][0]["findings"] == 1
    assert ops.call("list_findings", {"run_id": run_id})["count"] == 1


# ---------------------------------------------------------------- 3b handoff_hint on ops that cannot act
def test_ops_that_cannot_act_carry_a_handoff_hint(workspace, tmp_path, monkeypatch):
    ws = workspace()
    monkeypatch.delenv("AIRT_ADAPTER_FIXTURES", raising=False)
    monkeypatch.setenv("AIRT_BURP_ADDR", "http://127.0.0.1:9")
    monkeypatch.setenv("AIRT_ZAP_ADDR", "http://127.0.0.1:9")
    monkeypatch.setenv("PATH", str(tmp_path))
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    collection = tmp_path / "c.json"
    collection.write_text("{}", encoding="utf-8")
    for name, extra, tool in (("burp_scan", {}, "burp"), ("zap_spider", {}, "zap"), ("zap_passive_read", {}, "zap"),
                              ("zap_active_scan", {}, "zap"), ("newman_run", {"collection_path": str(collection)}, "other")):
        with pytest.raises(OpError) as err:
            ops.call(name, {"run_id": run_id, **extra})
        msg = str(err.value)
        assert err.value.code == "tool_unavailable", name
        assert "handoff_hint" in msg and "request_handoff" in msg and run_id in msg, name
        hint = json.loads(msg[msg.index('request_handoff with ') + len("request_handoff with "):])
        assert hint["tool"] == tool and hint["run_id"] == run_id and hint["task"]
        assert hint["expected"] in ("file", "screenshot", "text")
        ops.call("request_handoff", hint)                       # the hint is a valid call as it stands
    assert "Burp Community" in str(_err(lambda: ops.call("burp_scan", {"run_id": run_id})))
    # fixtures stay opt-in
    assert ops.call("burp_scan", {"run_id": run_id, "allow_fixture": True})["mode"] == "fixture"


def _err(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


# ---------------------------------------------------------------- popup title
def test_approval_popup_title_is_the_fixed_constant():
    assert provider.POPUP_TITLE == "AIRT approval"
    tk = mock.MagicMock()
    root = tk.Tk.return_value
    with mock.patch.dict(sys.modules, {"tkinter": tk}):
        answer = provider.PopupProvider().confirm({
            "action": "a", "account_alias": "u", "environment": "e", "row_id": "R001", "check_id": "c",
            "reason": "r", "expires_at": "x", "effect_if_declined": "d", "id": "D-1"})
    assert answer == "no_answer"
    root.title.assert_called_once_with("AIRT approval")
    assert "AIRT approval" in (KIT / "AGENTS.md").read_text(encoding="utf-8")


# ---------------------------------------------------------------- autonomous needs for specialist rows
def write_checklist(tmp_path, titles):
    p = tmp_path / "specialist.csv"
    lines = ["Testcase Description,Severity,Owasp Top 10 Category (2021) ,CWE ID,Status (Pass/Fail/In progress),Observation,"]
    lines += [f"{t},High,Injection (A03),CWE-89,,," for t in titles]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


SPECIALIST = ["Testing for SQL Injection", "Testing for XSS Injection", "Test SSRF",
              "Testing for Local File Inclusion", "Testing for Command Injection", "Testing for NoSQL injection",
              "Fingerprint Web Server"]


def test_autonomous_specialist_rows_name_the_matching_playbook(workspace, tmp_path):
    ws = workspace()
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nautonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws, write_checklist(tmp_path, SPECIALIST)))["run_id"]
    needs = {r["title"]: r["needs"] for r in _rows(ws, run_id)}
    tail = ", then propose_finding/validate_finding and annotate_row"
    assert needs["Testing for SQL Injection"] == "autonomous model testing: follow airt-playbooks > SQL injection" + tail
    assert needs["Testing for XSS Injection"] == "autonomous model testing: follow airt-playbooks > Reflected/stored XSS" + tail
    assert needs["Test SSRF"] == "autonomous model testing: follow airt-playbooks > SSRF" + tail
    assert needs["Testing for Local File Inclusion"].endswith("airt-playbooks > Path traversal / LFI" + tail)
    assert "no dedicated airt-playbooks entry" in needs["Testing for Command Injection"]
    assert "no dedicated airt-playbooks entry" in needs["Testing for NoSQL injection"]
    assert needs["Fingerprint Web Server"] == ops.AUTONOMOUS_NEEDS                       # unmapped rows are unchanged
    assert all(r["route"] == "specialist" for r in _rows(ws, run_id) if r["title"] != "Fingerprint Web Server")
    wait = ops.call("waiting", {"run_id": run_id})["parked_rows"]
    assert any("airt-playbooks > SQL injection" in p["needs"] for p in wait)
    dry = ops.call("dry_run", start_args(ws, write_checklist(tmp_path, SPECIALIST)))
    assert dry["rows"]["specialist"] == 6


def test_specialist_rows_keep_their_text_when_autonomy_is_off(workspace, tmp_path):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws, write_checklist(tmp_path, SPECIALIST)))["run_id"]
    spec = yaml.safe_load((KIT / "airt" / "catalog" / "specialist.yaml").read_text(encoding="utf-8"))["needs"]
    rows = {r["title"]: r for r in _rows(ws, run_id)}
    assert rows["Testing for SQL Injection"]["needs"] == spec and rows["Test SSRF"]["needs"] == spec
    assert rows["Fingerprint Web Server"]["needs"] == "analyst triage"
    assert "playbook" not in spec


def _rows(ws, run_id):
    store = Store(ws.data)
    try:
        return [dict(r) for r in store.list_rows(run_id)]
    finally:
        store.close()


# ---------------------------------------------------------------- skills and AGENTS.md wiring
NEW_SKILLS = {
    "airt-autonomous": ["authz_status", "browser_crawl", "browser_screenshot", "browser_attack_surface",
                        "burp_import_items", "zap_spider", "recheck_scanner_findings", "send_request",
                        "propose_finding", "validate_finding", "annotate_row", "build_report", "request_handoff",
                        "submit_handoff", "session_from_account", "triage_finding", "list_findings", "export_csv"],
    "airt-playbooks": ["send_request", "validate_finding", "propose_finding", "annotate_row", "session_from_account",
                       "session_clear", "browser_attack_surface"],
    "airt-burp-community": ["burp_import_items", "burp_scan", "request_handoff", "submit_handoff", "send_request"],
    "airt-computer-use": ["request_handoff", "submit_handoff", "burp_import_items", "annotate_row"],
}


def frontmatter(path):
    parts = path.read_text(encoding="utf-8").split("---")
    return yaml.safe_load(parts[1]), "---".join(parts[2:])


def test_new_skills_exist_are_wired_and_mirrored():
    src, dst = KIT / ".agents" / "skills", KIT / ".claude" / "skills"
    assert sorted(p.parent.name for p in src.glob("*/SKILL.md")) == sorted(p.parent.name for p in dst.glob("*/SKILL.md"))
    for sk in src.glob("*/SKILL.md"):
        assert (dst / sk.parent.name / "SKILL.md").read_bytes() == sk.read_bytes(), f"run `airt integrate`: {sk.parent.name}"
    for name, op_names in NEW_SKILLS.items():
        meta, body = frontmatter(src / name / "SKILL.md")
        assert meta["name"] == name and len(meta["description"]) > 40, name
        for o in op_names:
            assert o in ops.OPS and o in body, (name, o)
    # every backticked snake_case token that looks like an op name must be a real op
    # coverage class ids (request_smuggling, ...) are named in the playbooks index and are not ops
    classes = set(yaml.safe_load((KIT / "airt" / "catalog" / "coverage-rules.yaml").read_text(encoding="utf-8"))["classes"])
    for name in NEW_SKILLS:
        body = (src / name / "SKILL.md").read_text(encoding="utf-8")
        for tok in set(re.findall(r"`([a-z]+(?:_[a-z]+)+)`", body)):
            if tok.split("_")[0] in ("zap", "burp", "browser", "session", "send", "validate", "propose", "annotate",
                                      "request", "submit", "list", "recheck", "triage", "build", "export", "authz",
                                      "run", "get", "newman", "review"):
                assert tok in ops.OPS or tok in classes or tok in ("authorize_active", "burp_chain_note", "run_not_active",
                                                                         "send_this"), (name, tok)   # send_this: plan_marker result field
    for name in ("airt-intake", "airt-run-checklist"):
        body = (src / name / "SKILL.md").read_text(encoding="utf-8")
        assert frontmatter(src / name / "SKILL.md")[0]["name"] == name
    intake = (src / "airt-intake" / "SKILL.md").read_text(encoding="utf-8")
    assert "Burp Suite **Community**" in intake and "computer control" in intake
    run = (src / "airt-run-checklist" / "SKILL.md").read_text(encoding="utf-8")
    for link in ("airt-autonomous", "airt-playbooks", "airt-burp-community", "airt-computer-use"):
        assert link in run, link


def test_playbook_names_in_needs_text_are_headings_of_the_playbooks_skill():
    body = (KIT / ".agents" / "skills" / "airt-playbooks" / "SKILL.md").read_text(encoding="utf-8")
    headings = set(re.findall(r"^## (.+)$", body, re.M))
    assert {name for _, name in mapping.PLAYBOOKS if name} <= headings
    for needed in ("SQL injection", "Reflected/stored XSS", "IDOR / broken access control", "SSRF",
                   "Path traversal / LFI", "Open redirect", "CSRF", "Authentication & session"):
        assert needed in headings, needed
    assert body.count("CWE-") >= 8 and body.count("CVSS:3.1") >= 8


def test_agents_md_has_the_new_sections_and_no_stale_fixture_text():
    text = (KIT / "AGENTS.md").read_text(encoding="utf-8")
    assert "## Computer control" in text and "## Findings" in text
    assert 'Never click, type into, or move any window titled "AIRT approval"' in text
    assert "uses recorded fixtures" not in text and "tool_unavailable" in text and "handoff_hint" in text
    assert "AIRT_ADAPTER_FIXTURES" in text and "allow_fixture" in text
    assert "review_finding" in text.split("## Findings")[1]
    for sk in (KIT / ".agents" / "skills").glob("*/SKILL.md"):
        body = sk.read_text(encoding="utf-8")
        assert "uses recorded fixtures" not in body and "falls back to fixtures" not in body, sk
