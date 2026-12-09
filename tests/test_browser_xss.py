"""Script execution proved in AIRT's own browser: a query parameter written into the page unescaped, a fragment
parameter that reaches a DOM sink, a page that escapes correctly, the resumable sweep, a stored value shown on another
page, and the finding validator. Every entry is read from the catalog; no value is written in this file. Local site."""
import html
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from airt import ops, payloads, redact
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.live

APP = """<html><body><a href="#/home">home</a> <a href="#/search?q=test">search</a><div id="out"></div>
<script>
function show() {
  var h = location.hash.replace(/^#/, ''), i = h.indexOf('?'), q = '';
  if (i >= 0) { var m = /(?:^|&)q=([^&]*)/.exec(h.slice(i + 1)); q = m ? decodeURIComponent(m[1]) : ''; }
  document.getElementById('out').innerHTML = q;
}
window.addEventListener('hashchange', show); show();
</script></body></html>"""
STORED: list[str] = []


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, text):
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = (parse_qs(parts.query).get("q") or [""])[0]
        if parts.path == "/reflect":
            self._send(f"<html><body><div id=o>{q}</div></body></html>")
        elif parts.path == "/safe":
            self._send(f"<html><body><div id=o>{html.escape(q)}</div></body></html>")
        elif parts.path == "/app":
            self._send(APP)
        elif parts.path == "/wall":
            self._send("<html><body>" + "".join(f"<p>{t}</p>" for t in STORED) + "</body></html>")
        else:
            self._send("<html><body>home</body></html>")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        STORED.append((parse_qs(raw).get("text") or [""])[0])
        self._send("saved")


@pytest.fixture
def site():
    STORED.clear()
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
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 600}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": kw.pop("method", "GET"), "url": url, **kw})


def surface_of(ws, run_id, template):
    store = Store(ws.data)
    try:
        return store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template=?",
                                  (run_id, template)).fetchone()["id"]
    finally:
        store.close()


def library_values() -> list[str]:
    return [e["value"] for e in payloads.catalog()["browser"]["xss_reflected"]]


def all_events(ws, run_id) -> str:
    store = Store(ws.data)
    try:
        return json.dumps([dict(r) for r in store.conn.execute("SELECT type, payload_json FROM events WHERE run_id=?",
                                                               (run_id,))])
    finally:
        store.close()


def test_the_browser_entries_stay_out_of_the_sweeps_and_the_lookup():
    browser = payloads.catalog()["browser"]["xss_reflected"]
    assert len(browser) in (12, 14) and all("{CALL}" in e["value"] for e in browser)
    assert {e["family"] for e in browser} == {"html_context", "attribute_context", "js_string_context", "url_context",
                                             "dom_sink"}
    assert not any("{CALL}" in e["value"] for e in payloads.catalog()["by_class"]["xss_reflected"])
    assert not any(e["id"].startswith("xss-browser") for e in payloads.lookup("xss_reflected", limit=25)["entries"])


def test_a_query_value_that_runs_is_proved_and_an_escaped_one_is_not(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/reflect?q=1")
    send(run_id, site + "/safe?q=1")
    bad = ops.call("browser_xss_check", {"run_id": run_id, "surface_id": surface_of(ws, run_id, "/reflect"),
                                         "param": "q"})
    assert bad["executed"] is True and bad["where"] == "query" and bad["signal"] in ("dialog", "call")
    assert bad["evidence_id"] and bad["baseline_evidence_id"] and bad["entry_id"].startswith("xss-browser-")
    assert bad["tried"] >= 1 and bad["family"]
    good = ops.call("browser_xss_check", {"run_id": run_id, "surface_id": surface_of(ws, run_id, "/safe"),
                                          "param": "q"})
    assert good["executed"] is False and good["evidence_id"] is None and good["entry_id"] is None
    assert good["tried"] == 6 and good["baseline_evidence_id"]
    for out in (bad, good):
        assert not any(v in json.dumps(out) for v in library_values())
    assert not any(v in all_events(ws, run_id) for v in library_values())


def test_the_check_refuses_what_it_cannot_open(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/reflect?q=1")
    sid = surface_of(ws, run_id, "/reflect")
    for args in ({"surface_id": sid, "param": "other"}, {"surface_id": "S-nope", "param": "q"},
                 {"surface_id": sid, "param": "q", "families": "no_such_family"},
                 {"surface_id": sid, "param": "q", "max_entries": 0}):
        with pytest.raises(Exception) as err:
            ops.call("browser_xss_check", {"run_id": run_id, **args})
        assert getattr(err.value, "code", "") in ("not_found", "bad_input")


def test_a_fragment_value_that_reaches_a_dom_sink_is_proved(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("browser_crawl", {"run_id": run_id, "start_path": "/app"})
    out = ops.call("browser_xss_check", {"run_id": run_id, "surface_id": surface_of(ws, run_id, "/app"),
                                         "param": "q", "route": "#/search"})
    assert out["executed"] is True and out["where"] == "fragment" and out["route"] == "#/search"
    assert out["signal"] in ("dialog", "call") and out["evidence_id"]
    assert not any(v in json.dumps(out) for v in library_values())


def test_the_sweep_finds_both_and_is_resumable(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/reflect?q=1")
    send(run_id, site + "/safe?q=1")
    ops.call("browser_crawl", {"run_id": run_id, "start_path": "/app"})
    first = ops.call("browser_xss_sweep", {"run_id": run_id})
    by = {(c["where"], c["surface_id"]): c for c in first["checks"]}
    assert first["checked"] == 3 and first["left"] == 0 and first["stopped"] is None and first["executed"] == 2
    assert by[("query", surface_of(ws, run_id, "/reflect"))]["executed"] is True
    assert by[("query", surface_of(ws, run_id, "/safe"))]["executed"] is False
    frag = by[("fragment", surface_of(ws, run_id, "/app"))]
    assert frag["executed"] is True and frag["route"] == "#/search" and frag["param"] == "q"
    assert len(first["leads"]) == 2 and all(lead["evidence_id"] for lead in first["leads"])
    assert not any(v in json.dumps(first) for v in library_values())
    again = ops.call("browser_xss_sweep", {"run_id": run_id})
    assert again["checked"] == 0 and again["left"] == 0 and again["leads"] == []
    assert not any(v in all_events(ws, run_id) for v in library_values())


def test_the_sweep_stops_at_max_checks_and_goes_on_next_time(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/reflect?q=1")
    send(run_id, site + "/safe?q=1")
    one = ops.call("browser_xss_sweep", {"run_id": run_id, "max_checks": 1})
    assert one["checked"] == 1 and one["left"] == 1
    two = ops.call("browser_xss_sweep", {"run_id": run_id, "max_checks": 5})
    assert two["checked"] == 1 and two["left"] == 0


def test_the_watch_reports_a_stored_value_that_runs(workspace, site):
    ws, run_id = start(workspace, site)
    empty = ops.call("browser_xss_watch", {"run_id": run_id, "path": "/wall"})
    assert empty["executed"] is False and empty["marker"].startswith("airt_") and empty["evidence_id"] is None
    entry = next(e for e in payloads.catalog()["browser"]["xss_reflected"] if e["id"] == "xss-browser-001")
    value = entry["value"].replace(payloads.CALL_PLACEHOLDER, empty["marker"] + "()")
    send(run_id, site + "/comment", method="POST", body=urlencode({"text": value}),
         headers={"Content-Type": "application/x-www-form-urlencoded"})
    seen = ops.call("browser_xss_watch", {"run_id": run_id, "path": "/wall"})
    assert seen["executed"] is True and seen["signal"] == "call" and seen["marker"] == empty["marker"]
    assert seen["evidence_id"] and value not in json.dumps(seen)
    assert value not in all_events(ws, run_id)


def test_validate_finding_accepts_an_executed_browser_check_as_the_replay(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/reflect?q=1")
    check = ops.call("browser_xss_check", {"run_id": run_id, "surface_id": surface_of(ws, run_id, "/reflect"),
                                           "param": "q"})
    assert check["executed"]
    prop = ops.call("propose_finding", {"run_id": run_id, "title": "Reflected script execution", "severity": "medium",
                                        "evidence_ids": [check["evidence_id"]], "cwe": "CWE-79",
                                        "url": site + "/reflect?q=1", "param": "q"})
    done = ops.call("validate_finding", {"run_id": run_id, "finding_id": prop["finding_id"],
                                         "evidence_id": check["evidence_id"]})
    assert done["passed"] is True and done["checks"]["browser"]["executed"] is True
    assert done["review_status"] == "validated" and len(done["replay_evidence_ids"]) == 2
    # the baseline load is the control: critique gate G7 passes without an HTTP control request
    assert done["checks"]["control"]["kind"] == "browser_baseline"
    gates = ops.call("critique_findings", {"run_id": run_id})
    g7 = [g for f in gates["findings"] if f["finding_id"] == prop["finding_id"] for g in f["gates"] if g["gate"] == "G7"]
    assert g7 and g7[0]["result"] == "PASS"
