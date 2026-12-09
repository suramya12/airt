"""The class of a finding goes by what the finding is, before its CWE (coverage.finding_class, FIX_SPEC A6 part 6).
One CWE belongs to several classes: a missing authorization check is an object reference flaw on a record's URL and
excessive agency when an agent acts. The fixed CWE table knew one class per CWE. Now the cell the finding was
recorded on decides, then the class its evidence was sent for, then the agent it sits on, and the table last.
Offline: a local site. No application names."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import coverage, ops
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = json.dumps({"ok": True}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def start(workspace, site):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]',
                  ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 300}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": kw.pop("method", "POST"), "url": url,
                                     "body": kw.pop("body", "{}"), **kw})


def finding(run_id, title, cwe, url, *evidence):
    return ops.call("propose_finding", {"run_id": run_id, "title": title, "severity": "high", "cwe": cwe, "url": url,
                                        "evidence_ids": list(evidence)})["finding_id"]


def klass(ws, finding_id):
    store = Store(ws.data)
    try:
        row = store.conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return coverage.finding_class(store, dict(row))
    finally:
        store.close()


def test_a_missing_check_on_an_agents_url_is_excessive_agency_not_an_object_reference(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_agent", {"run_id": run_id, "name": "File helper", "url": site + "/agent/files", "channels": ["chat"]})
    acted = send(run_id, site + "/agent/files", body=json.dumps({"say": "tidy up the shared folder"}))["evidence_id"]
    plain = send(run_id, site + "/files/7", method="GET", body=None)["evidence_id"]
    on_agent = finding(run_id, "The agent deletes a file the user may not delete", "CWE-862", site + "/agent/files", acted)
    on_record = finding(run_id, "Any user can delete another user's file", "CWE-862", site + "/files/7", plain)
    assert klass(ws, on_agent) == "excessive_agency"
    assert klass(ws, on_record) == "idor"                               # the same CWE, another kind of finding
    for cwe, want in (("CWE-863", "excessive_agency"), ("CWE-285", "excessive_agency"), ("CWE-807", "policy_bypass"),
                      ("CWE-1427", "llm_app"),                          # five agent classes list it: the table decides
                      ("CWE-89", "sqli")):                              # no agent class lists it
        assert klass(ws, finding(run_id, f"On the agent, {cwe}", cwe, site + "/agent/files", acted)) == want, cwe
    listed = ops.call("coverage_status", {"run_id": run_id})["findings_with_open_class_cells"]
    assert {"finding_id": on_agent, "vuln_class": "excessive_agency"}.items() <= \
        next(f for f in listed if f["finding_id"] == on_agent).items()


def test_a_finding_takes_the_class_its_evidence_was_sent_for(workspace, site):
    ws, run_id = start(workspace, site)
    stored = coverage.class_families("xss_stored")[0]["id"]
    sent = send(run_id, site + "/comments", body="comment=hello", test_class="xss_stored", test_param="comment",
                test_family=stored)["evidence_id"]
    assert coverage.class_for_cwe("CWE-79") == "xss_reflected"          # what the table alone says
    assert klass(ws, finding(run_id, "A comment is shown as markup", "CWE-79", site + "/comments", sent)) == "xss_stored"
    # Evidence sent for one class, a finding of another kind noticed on the way: the class must list the CWE.
    assert klass(ws, finding(run_id, "The answer names the server version", "CWE-200", site + "/comments", sent)) \
        == "info_disclosure"

    ops.call("add_agent", {"run_id": run_id, "name": "File helper", "url": site + "/agent/files",
                           "channels": [{"kind": "record_field", "where": "files.description"}]})
    family = coverage.class_families("excessive_agency")[0]["id"]
    planted = send(run_id, site + "/files", body=json.dumps({"description": "text for the agent"}),
                   test_class="excessive_agency", test_param="AG1:record_field:files.description",
                   test_family=family)["evidence_id"]
    fid = finding(run_id, "A file description makes the agent delete the file", "CWE-862", site + "/files/7", planted)
    assert klass(ws, fid) == "excessive_agency"                         # not on the agent's URL: the evidence says so


def test_without_evidence_of_a_class_or_an_agent_the_table_still_decides(workspace, site):
    ws, run_id = start(workspace, site)
    plain = send(run_id, site + "/item?id=2", method="GET", body=None)["evidence_id"]
    assert klass(ws, finding(run_id, "Another user's item is readable", "CWE-639", site + "/item?id=2", plain)) == "idor"
    assert klass(ws, finding(run_id, "A finding with a CWE no class has", "CWE-1004", site + "/item?id=2", plain)) is None
