"""send_request response access: full stored body, match / paging, and in-scope redirect following."""
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops
from airt.common import OpError

from .conftest import start_args
from .test_authz import authorize

FILL = "0123456789abcdef" * 600                # 9600 characters, longer than the 4000 character excerpt
PAGE = FILL + '<p>Results for <script>alert("NEEDLE")</script> end</p>' + FILL * 2


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        # read a POST body before answering: closing a socket with unread bytes resets the connection on Windows
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        if path == "/big":
            body, code, loc = PAGE.encode(), 200, None
        elif path == "/hit":
            body, code, loc = ("x" * 100 + "".join(f"<m{i}>" for i in range(60))).encode(), 200, None
        elif path == "/go-big":
            body, code, loc = b"", 302, "/big"
        elif path == "/go-out":
            body, code, loc = b"", 302, "http://out-of-scope.example.invalid/x"
        elif path.startswith("/hop"):
            n = int(path[4:])
            body, code, loc = b"", 302, f"/hop{n + 1}"
        elif path == "/post-303":
            body, code, loc = b"", 303, "/big"
        else:
            body, code, loc = b"nf", 404, None
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _run(workspace, site, max_requests=20):
    ws = workspace()
    text = ws.manifest.read_text(encoding="utf-8")
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', text)
    text += f"\nmodel_requests: {{enabled: true, max_requests: {max_requests}}}\n"
    ws.manifest.write_text(text, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def _send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": kw.pop("method", "GET"), "url": url, **kw})


def test_full_body_is_stored_while_the_excerpt_stays_short(workspace, site):
    ws, run_id = _run(workspace, site)
    r = _send(run_id, site + "/big")
    assert len(r["body_excerpt"]) == 4000 and "NEEDLE" not in r["body_excerpt"]
    view = ops.call("get_evidence", {"evidence_id": r["evidence_id"]})["evidence"]["observation"]["response"]
    assert view["body_excerpt"] == r["body_excerpt"]
    assert view["body_full"] == PAGE[:20000] and "20000 of 28855" in view["body_full_note"]   # view stays small
    from airt import evidence
    from airt.store import Store
    store = Store(ws.data)
    try:
        path = store.conn.execute("SELECT path FROM evidence WHERE id=?", (r["evidence_id"],)).fetchone()[0]
    finally:
        store.close()
    stored = evidence.read_json(ws.data, path)["observation"]["response"]
    assert stored["body_full"] == PAGE and "NEEDLE" in stored["body_full"] and stored["body_bytes"] == len(PAGE)
    assert "body_slice" not in r and "matches" not in r


def test_match_returns_hits_with_context_and_offsets(workspace, site):
    ws, run_id = _run(workspace, site)
    r = _send(run_id, site + "/big", match=r"alert\(.NEEDLE.\)")
    hit, = r["matches"]
    assert hit["offset"] == PAGE.index("alert(") and hit["match"] == 'alert("NEEDLE")'
    assert hit["before"] == PAGE[hit["offset"] - 120:hit["offset"]] and hit["before"].endswith("<script>")
    assert len(hit["after"]) == 120 and r["matches_truncated"] is False
    assert _send(run_id, site + "/big", match="absent-text")["matches"] == []
    many = _send(run_id, site + "/hit", match=r"<m\d+>")
    assert len(many["matches"]) == 50 and many["matches_truncated"] is True
    with pytest.raises(OpError) as err:
        _send(run_id, site + "/big", match="(unclosed")
    assert err.value.code == "bad_input"


def test_body_paging(workspace, site):
    ws, run_id = _run(workspace, site)
    r = _send(run_id, site + "/big", body_offset=9600, body_length=60)
    assert r["body_slice"] == PAGE[9600:9660] and r["body_slice_offset"] == 9600
    assert r["body_total_chars"] == len(PAGE)
    assert len(_send(run_id, site + "/big", body_offset="0")["body_slice"]) == 20000       # default and max
    assert _send(run_id, site + "/big", body_offset=len(PAGE) + 5)["body_slice"] == ""
    for bad in ({"body_length": 20001}, {"body_offset": -1}, {"body_length": "abc"}, {"body_length": 0}):
        with pytest.raises(OpError) as err:
            _send(run_id, site + "/big", **bad)
        assert err.value.code == "bad_input"


def test_redirects_are_not_followed_by_default(workspace, site):
    ws, run_id = _run(workspace, site)
    r = _send(run_id, site + "/go-big")
    assert r["status"] == 302 and r["redirect"] == {"location": site + "/big", "in_scope": True, "followed": False}
    assert "redirect_chain" not in r and r["budget"]["used"] == 1


def test_follow_redirects_in_scope_counts_each_hop(workspace, site):
    ws, run_id = _run(workspace, site)
    r = _send(run_id, site + "/go-big", follow_redirects=True, match="NEEDLE")
    assert r["status"] == 200 and r["final_url"] == site + "/big" and r["redirect"] is None
    assert r["redirect_chain"] == [{"url": site + "/go-big", "status": 302, "location": site + "/big"}]
    assert r["budget"]["used"] == 2 and len(r["matches"]) == 1
    post = _send(run_id, site + "/post-303", method="POST", body="a=1", follow_redirects="true")
    assert post["status"] == 200 and post["final_url"] == site + "/big"
    from airt.store import Store
    store = Store(ws.data)
    try:
        assert store.get_run(run_id)["requests_used"] == 4
        sent = [e for e in store.conn.execute("SELECT payload_json FROM events WHERE type='probe.sent'")]
        assert len(sent) == 4
    finally:
        store.close()
    assert ops.call("verify_log", {})["ok"] is True


def test_follow_stops_at_first_out_of_scope_hop(workspace, site):
    ws, run_id = _run(workspace, site)
    r = _send(run_id, site + "/go-out", follow_redirects=True)
    assert r["status"] == 302 and r["budget"]["used"] == 1 and r["redirect_chain"] == []
    assert r["redirect"]["stopped_out_of_scope"] is True and r["redirect"]["in_scope"] is False
    assert r["redirect"]["followed"] is False
    from airt.store import Store
    store = Store(ws.data)
    try:
        blocked = store.conn.execute("SELECT payload_json FROM events WHERE type='probe.blocked'").fetchall()
        assert len(blocked) == 1 and "out-of-scope.example.invalid" in blocked[0][0]
    finally:
        store.close()


def test_follow_limit_is_five_hops_and_budget_is_enforced(workspace, site):
    ws, run_id = _run(workspace, site, max_requests=20)
    r = _send(run_id, site + "/hop1", follow_redirects=True)
    assert r["status"] == 302 and len(r["redirect_chain"]) == 5 and r["budget"]["used"] == 6
    assert r["redirect"]["stopped_max_redirects"] is True and r["redirect"]["stopped_out_of_scope"] is False


def test_follow_stops_when_the_request_budget_runs_out(workspace, site):
    ws, run_id = _run(workspace, site, max_requests=3)
    r = _send(run_id, site + "/hop1", follow_redirects=True)
    assert r["budget"]["used"] == 3 and r["redirect"]["stopped_budget"] is True
    with pytest.raises(OpError) as err:
        _send(run_id, site + "/big")
    assert err.value.code == "budget_exhausted"


def test_demo_go_via_redirects_in_scope_then_out(workspace):
    ws = workspace(build="b1")
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nmodel_requests: {enabled: true, max_requests: 5}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    r = _send(run_id, ws.target + "/go-via", follow_redirects=True)
    assert r["redirect_chain"] == [{"url": ws.target + "/go-via", "status": 302,
                                    "location": ws.target + "/go-elsewhere"}]
    assert r["final_url"] == ws.target + "/go-elsewhere" and r["status"] == 302 and r["budget"]["used"] == 2
    assert r["redirect"]["stopped_out_of_scope"] is True and r["redirect"]["location"].startswith("https://out-of")
