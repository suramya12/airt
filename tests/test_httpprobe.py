"""runner/httpprobe.py: the HTTP client the recon operations run inside the gated container. Driven here in this
process against a local server; the gate itself is tested in tests/test_netgate_firewall.py."""
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
KIT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("httpprobe", KIT / "runner" / "httpprobe.py")
httpprobe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(httpprobe)


PAGE = b"<html><title> Staff\n portal </title>hello</html>"


class Handler(BaseHTTPRequestHandler):
    seen: list = []
    server_version, sys_version = "testd/1.0", ""

    def do_GET(self):
        Handler.seen.append((self.path, dict(self.headers)))
        if self.path == "/admin" and "Authorization" not in self.headers:
            return self.answer(401, b"sign in", {"WWW-Authenticate": 'Basic realm="console"'})
        if self.path == "/locked":
            return self.answer(429, b"too many attempts, account locked")
        if self.path == "/.env":
            return self.answer(200, b"DB_PASSWORD=not-a-real-one\n", {"Set-Cookie": "sid=abc123"})
        self.answer(200, PAGE, {"X-Frame-Options": "DENY"})

    def answer(self, status, body, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    Handler.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def job(port, path="/", **more):
    return {"address": "127.0.0.1", "port": port, "host": "app.example.test", "scheme": "http", "path": path, **more}


def test_one_request_gives_the_facts_and_never_the_body(server):
    r = httpprobe.probe(job(server, find=[r"hel+o", r"absent"], contains=["Staff", "nothing"]))
    assert r["status"] == 200 and r["server"] == "testd/1.0" and r["title"] == "Staff portal"
    assert r["headers"] == {"x-frame-options": "DENY"} and r["length"] == len(PAGE) and len(r["body_sha256"]) == 64
    assert r["found"] == ["hello", None] and r["contained"] == [True, False]
    assert "hello" not in json.dumps({k: v for k, v in r.items() if k != "found"})       # the body stays here
    path, headers = Handler.seen[0]
    assert path == "/" and headers["Host"] == f"app.example.test:{server}" and headers["User-Agent"] == "AIRT/recon"
    assert r["transcript"].startswith("GET / HTTP/1.1\nHost: app.example.test:")
    assert "HTTP/1.0 200 OK" in r["transcript"] or "HTTP/1.1 200 OK" in r["transcript"]
    assert f"(body: {len(PAGE)} bytes, sha256 " + r["body_sha256"] in r["transcript"]


def test_credentials_and_cookies_are_named_and_not_shown(server):
    r = httpprobe.probe(job(server, "/.env", headers={"Authorization": "Basic dXNlcjpwYXNz"}, find=["DB_PASSWORD="]))
    assert Handler.seen[0][1]["Authorization"] == "Basic dXNlcjpwYXNz"                    # sent as given
    assert "dXNlcjpwYXNz" not in r["transcript"] and "Authorization: <withheld>" in r["transcript"]
    assert "abc123" not in r["transcript"] and "Set-Cookie: <withheld>" in r["transcript"]
    assert "not-a-real-one" not in json.dumps(r) and r["found"] == ["DB_PASSWORD="]


def test_nothing_listening_is_no_answer(server):
    assert httpprobe.probe(job(1), timeout=1) is None
    assert httpprobe.probe({**job(server), "scheme": "https"}, timeout=2) is None        # plain HTTP is not TLS
    assert httpprobe.is_address("203.0.113.5") and httpprobe.is_address("2001:db8::1")
    assert not httpprobe.is_address("app.example.test")


def test_a_batch_stops_where_its_rule_says(server, tmp_path, capsys):
    stop = {"status_in": [423, 429], "status_not_in": [401, 403]}
    jobs = [job(server, "/admin", stop=stop), job(server, "/admin", stop=stop), job(server, "/locked", stop=stop),
            job(server, "/admin", stop=stop)]
    lines = []
    httpprobe.run(jobs, write=lines.append)
    results = [json.loads(line.split(" ", 1)[1]) for line in lines]
    assert [r["status"] for r in results] == [401, 401, 429] and len(Handler.seen) == 3    # the fourth was not sent
    assert all(line.startswith("AIRT_HTTP_RESULT ") for line in lines) and results[2]["index"] == 2
    lines.clear()
    httpprobe.run([job(server, "/admin", headers={"Authorization": "Basic eDp5"}, stop=stop), job(server)],
                  write=lines.append)
    assert len(lines) == 1 and json.loads(lines[0].split(" ", 1)[1])["status"] == 200       # it worked: stop
    lines.clear()
    httpprobe.run([job(server, find=["hello"], stop={"on_find": True}), job(server)], write=lines.append)
    assert len(lines) == 1
    lines.clear()
    httpprobe.run([job(1), job(server)], send=lambda j: None if j["port"] == 1 else httpprobe.probe(j),
                  write=lines.append)
    first = json.loads(lines[0].split(" ", 1)[1])
    assert first == {"index": 0, "answered": False, "transcript": first["transcript"]} and len(lines) == 2
    assert "(no answer)" in first["transcript"]
    lines.clear()
    httpprobe.run([job(1, stop={"on_no_answer": True}), job(server)], send=lambda j: None, write=lines.append)
    assert len(lines) == 1
    f = tmp_path / "jobs.json"
    f.write_text(json.dumps([job(server)]), encoding="utf-8")
    assert httpprobe.main([str(f)]) == 0 and capsys.readouterr().out.startswith("AIRT_HTTP_RESULT {")
    assert httpprobe.main([]) == 2


def test_the_client_names_its_version_for_the_evidence_record(capsys):
    assert httpprobe.main(["--version"]) == 0
    assert capsys.readouterr().out.startswith("httpprobe 1 (Python 3.")
    assert httpprobe.main([]) == 2
