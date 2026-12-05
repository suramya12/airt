"""Firewall blocks are noticed and never counted as a test: the signature catalog, the send_request label and
event, the depth floor, the `waf_blocked` refusal code and the coverage_status summary. A local HTTP site; no
network. Rules are the depth tests' fixture (the shipped class list does not matter here)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from airt import ops, waf
from airt.common import OpError

from .test_depth_floors_and_critique import code, rec, rules_fixture, send, sql, start  # noqa: F401

ROWS = yaml.safe_load(waf.CATALOG.read_text(encoding="utf-8"))["rows"]
EVENT_KEYS = {"url", "method", "waf", "rule", "test_class", "test_param", "test_family", "evidence_id"}
SECRET_BODY = "BLOCKPAGE-BODY-TEXT-7731"


class Firewalled(BaseHTTPRequestHandler):
    """/blocked answers like a firewall, /plain403 and /missing like an application, anything else is a page."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        status, headers, body = 200, {}, f"page {path}"
        if path == "/blocked":
            status, headers, body = 403, {"X-Amzn-Waf-Action": "block"}, SECRET_BODY
        elif path == "/plain403":
            status, body = 403, "Forbidden: you may not see this order"
        elif path == "/missing":
            status, body = 404, "Not Found"
        data = body.encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Firewalled)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


# ----------------------------------------------------------------------------- the catalog
def test_the_catalog_has_the_products_and_unique_ids():
    ids = [r["id"] for r in ROWS]
    assert len(ids) >= 15 and len(ids) == len(set(ids))
    names = " ".join(r["waf"] for r in ROWS)
    for product in ("AWS WAF", "AWS load balancer", "Cloudflare", "Akamai", "Imperva", "F5", "ModSecurity",
                    "Azure Front Door", "unidentified firewall"):
        assert product in names, product
    for r in ROWS:
        assert r["where"] in ("header", "body") and (r["where"] == "body" or r.get("header")), r["id"]
        assert r["sample"] and set(r) <= {"id", "waf", "status", "where", "header", "pattern", "sample"}, r["id"]


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_every_sample_classifies_as_its_own_row(row):
    status = (row.get("status") or [200])[0]
    headers = [[row["header"], row["sample"]]] if row["where"] == "header" else [["Content-Type", "text/html"]]
    body = row["sample"] if row["where"] == "body" else "<html>ordinary</html>"
    assert waf.classify(status, headers, body) == {"waf": row["waf"], "rule": row["id"]}
    if row.get("status"):                                     # the same text with a status the row does not allow
        other = next(s for s in (200, 404, 500) if s not in row["status"])
        assert waf.classify(other, headers, body) is None or waf.classify(other, headers, body)["rule"] != row["id"]


def test_headers_may_be_a_dict_and_the_body_may_be_bytes():
    assert waf.classify(403, {"X-Amzn-Waf-Action": "block"}, b"")["waf"] == "AWS WAF"
    assert waf.classify(403, [["Server", "awselb/2.0"]], "")["waf"] == "AWS load balancer"


@pytest.mark.parametrize("status, headers, body", [
    (403, [["Server", "nginx/1.24.0"]], "<h1>403 Forbidden</h1>"),
    (403, [], "Forbidden: you may not see this order"),
    (403, [["Content-Type", "application/json"]], '{"error": "forbidden", "message": "role admin needed"}'),
    (404, [["Server", "Apache/2.4.57"]], "<h1>Not Found</h1> The requested URL was not found on this server."),
    (404, [], ""),
    (200, [["Server", "awselb/2.0"]], "welcome"),
    (200, [], "A blog post about how a firewall blocks things"),
    (429, [], "Too many requests"),
])
def test_an_ordinary_error_from_an_application_is_not_a_block(status, headers, body):
    assert waf.classify(status, headers, body) is None


def test_only_the_first_16_kb_of_the_body_is_scanned():
    sample = "Your request was blocked by the web application firewall."
    assert waf.classify(403, [], "x" * 100 + sample)["rule"] == "generic-request-blocked"
    assert waf.classify(403, [], "x" * 16384 + sample) is None


def test_a_broken_row_is_skipped_and_the_good_rows_still_match(monkeypatch):
    good = {"id": "ok", "waf": "Test WAF", "where": "body", "pattern": "blocked here", "sample": "blocked here"}
    broken = [None, "text", {"id": "a"}, {"id": "b", "waf": "x", "where": "body", "pattern": "[unclosed"},
              {"id": "c", "waf": "x", "where": "header", "pattern": "x"}, {"id": "d", "waf": "x", "where": "nowhere",
              "pattern": "x"}, {"id": "e", "waf": "x", "where": "body", "pattern": "x", "status": 7}]
    monkeypatch.setattr(waf, "catalog", lambda: broken + [good])
    assert waf.classify(403, [], "it was blocked here") == {"waf": "Test WAF", "rule": "ok"}
    assert waf.classify(403, [], "nothing") is None


# ----------------------------------------------------------------------------- send_request, depth, status
def test_a_blocked_request_is_labelled_logged_and_never_counted(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    clean = send(run_id, site + "/ok?q=1", test_class="xss_reflected", test_param="q", test_family="html")
    assert "waf_block" not in clean and clean["coverage"]["cell"]["family"] == "html"
    sid = clean["coverage"]["surface_id"]
    assert sql(ws, "SELECT COUNT(*) n FROM events WHERE run_id=? AND type='waf.block'", run_id, one=True)["n"] == 0

    r = send(run_id, site + "/blocked?q=secret-value", test_class="sqli", test_param="q", test_family="boolean")
    assert r["status"] == 403 and r["waf_block"] == {"waf": "AWS WAF", "rule": "aws-waf-action-header"}
    assert "firewall" in r["note"] and "does not count as a test" in r["note"] and "hint" not in r
    assert r["coverage"]["cell"]["waf_blocked"] is True and "family" not in r["coverage"]["cell"]
    (ev,) = sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type='waf.block'", run_id)
    payload = json.loads(ev["payload_json"])
    assert set(payload) == EVENT_KEYS and payload["evidence_id"] == r["evidence_id"]
    assert payload["url"] == site + "/blocked?q=" and "secret-value" not in json.dumps(payload)
    assert payload["method"] == "GET" and payload["waf"] == "AWS WAF" and payload["rule"] == "aws-waf-action-header"
    assert (payload["test_class"], payload["test_param"], payload["test_family"]) == ("sqli", "q", "boolean")
    assert SECRET_BODY not in json.dumps(payload)
    assert sql(ws, "SELECT COUNT(*) n FROM coverage_attempts WHERE run_id=? AND evidence_id=?", run_id,
               r["evidence_id"], one=True)["n"] == 0                      # not a tried family

    # a cell whose only requests were blocked cannot be closed clean; the message says so
    cell = {"surface_id": r["coverage"]["surface_id"], "param": "q", "vuln_class": "xss_reflected",
            "status": "tested_clean", "evidence_ids": [r["evidence_id"]], "note": "nothing came back"}
    only_blocked = send(run_id, site + "/blocked?q=2", test_class="xss_reflected", test_param="q", test_family="html")
    assert only_blocked["waf_block"]
    on_blocked = send(run_id, site + "/blocked?z=1", test_class="xss_reflected", test_param="z", test_family="html")
    cell.update(surface_id=on_blocked["coverage"]["surface_id"], param="z", evidence_ids=[on_blocked["evidence_id"]])
    with pytest.raises(OpError) as e:
        rec(run_id, cell)
    assert e.value.code == "depth_not_met" and "firewall blocked 1 request" in str(e.value)

    # the unblocked request counts, as it did before
    ok = send(run_id, site + "/ok?q=3", test_class="xss_reflected", test_param="q", test_family="html")
    assert rec(run_id, {"surface_id": sid, "param": "q", "vuln_class": "xss_reflected", "status": "tested_clean",
                        "evidence_ids": [ok["evidence_id"]], "note": "the value is encoded"})["recorded"] == 1


def test_a_plain_403_and_404_from_the_application_carry_no_label(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    for path in ("/plain403", "/missing"):
        send(run_id, site + path + "?q=1")              # a plain request maps the surface; a probe alone would not
        r = send(run_id, site + path + "?q=1", test_class="xss_reflected", test_param="q", test_family="html")
        assert "waf_block" not in r and r["coverage"]["cell"]["family"] == "html", path
    assert sql(ws, "SELECT COUNT(*) n FROM events WHERE run_id=? AND type='waf.block'", run_id, one=True)["n"] == 0
    assert "waf" not in ops.call("coverage_status", {"run_id": run_id})


def test_record_coverage_accepts_blocked_with_waf_blocked(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    r = send(run_id, site + "/blocked?q=1", test_class="xss_reflected", test_param="q", test_family="html")
    cell = {"surface_id": r["coverage"]["surface_id"], "param": "q", "vuln_class": "xss_reflected", "status": "blocked",
            "evidence_ids": [r["evidence_id"]]}
    assert code(lambda: rec(run_id, cell)) == "bad_coverage"                       # still needs a note
    assert rec(run_id, {**cell, "note": "waf_blocked: the firewall answered every request"})["recorded"] == 1
    row = sql(ws, "SELECT status FROM coverage WHERE run_id=? AND surface_id=? AND param='q' AND "
                  "vuln_class='xss_reflected'", run_id, cell["surface_id"], one=True)
    assert row == {"status": "blocked"}


def test_coverage_status_summarises_the_blocks(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    send(run_id, site + "/blocked?q=1", test_class="xss_reflected", test_param="q", test_family="html")
    send(run_id, site + "/blocked?id=1", test_class="sqli", test_param="id", test_family="union")
    send(run_id, site + "/blocked?id=2")
    status = ops.call("coverage_status", {"run_id": run_id})
    assert status["waf"]["blocks"] == 3 and status["waf"]["by_waf"] == {"AWS WAF": 3}
    assert status["waf"]["by_class"] == {"xss_reflected": 1, "sqli": 1, "unclassified": 1}
    assert status["waf"]["first_block"] and set(status["waf"]) == {"blocks", "by_waf", "by_class", "first_block"}


def test_a_broken_catalog_never_fails_a_request(workspace, site, rules_fixture, monkeypatch):  # noqa: F811
    ws, run_id = start(workspace, site)
    monkeypatch.setattr(waf, "catalog", lambda: [None, {"id": "x", "waf": "y", "where": "body", "pattern": "["}])
    r = send(run_id, site + "/blocked?q=1", test_class="xss_reflected", test_param="q", test_family="html")
    assert r["status"] == 403 and "waf_block" not in r and r["coverage"]["cell"]["family"] == "html"
    monkeypatch.setattr(waf, "catalog", lambda: 1 / 0)                       # even a catalog that cannot load
    assert send(run_id, site + "/blocked?q=2")["status"] == 403
