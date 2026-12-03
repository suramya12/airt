"""P13 item 5: work packets (next_task), coverage_status packet, propose_finding self-check."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import packets, ops, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = f"<p>moved to {self.path.partition('?')[2]}</p>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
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


def test_packet_has_everything_a_model_needs_and_stays_small(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/go", "params": "next"})
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/go?next=needle99",
                              "test_class": "open_redirect", "test_param": "next", "test_family": "absolute_url"})
    pk = ops.call("next_task", {"run_id": run_id, "worker": ["open_redirect"]})
    assert pk["task"] == "cell" and pk["cell"]["vuln_class"] == "open_redirect" and pk["cell"]["param"] == "next"
    assert pk["cell"]["method"] == "GET" and pk["cell"]["path_template"] == "/go"
    assert pk["param"]["role"] == "url" and pk["param"]["reflected_in"] == ["text"]
    assert "absolute_url" in pk["families"]["tried"] and pk["families"]["next"] == pk["families"]["missing"][0]
    assert pk["families"]["next"] != "absolute_url" and pk["families"]["need"] == 3
    assert pk["guidance"]["skill"] == "airt-pb-open-redirect"
    assert pk["guidance"]["family"].startswith(pk["families"]["next"] + " (")                 # the matching bullet
    assert pk["guidance"]["proof"] and pk["baseline"]["method"] == "GET" and pk["baseline"]["url"].endswith("/go")
    assert any(p["name"] == "next" for p in pk["baseline"]["params"])
    assert any(h.startswith("H-sink-many") for h in pk["hints"])
    assert f"test_family={pk['families']['next']}" in pk["how"] and pk["proof_needs"]
    assert len(json.dumps(pk)) <= packets.MAX_CHARS                                            # about 1,500 tokens
    assert len(json.dumps(pk)) / 4 <= 1500


def test_worker_filter_coverage_status_packet_and_empty_cases(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/go", "params": "next"})
    st = ops.call("coverage_status", {"run_id": run_id})
    assert st["packet"]["task"] == "cell" and st["packet"]["left"]["open_cells"] == st["cells"]["by_status"]["open"]
    only = ops.call("next_task", {"run_id": run_id, "worker": "ssrf"})
    assert only["cell"]["vuln_class"] == "ssrf" and only["guidance"]["skill"] == "airt-pb-ssrf"
    none = ops.call("next_task", {"run_id": run_id, "worker": "websocket"})
    assert none["task"] is None and "no open cell" in none["note"]
    with pytest.raises(OpError):
        ops.call("next_task", {"run_id": "RUN-nope"})


def test_packet_falls_through_to_the_next_lens(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/go"})
    store = Store()
    try:
        store.conn.execute("UPDATE coverage SET status='not_applicable', note='closed for the packet test' WHERE run_id=?", (run_id,))
        store.conn.execute("UPDATE frontier SET status='done' WHERE run_id=?", (run_id,))
        store.conn.execute("UPDATE rows SET state='done' WHERE run_id=? AND state='model_testing'", (run_id,))
    finally:
        store.close()
    pk = ops.call("next_task", {"run_id": run_id})
    assert pk["task"] == "lens" and pk["group"] == "site" and pk["lens"] == "inputs_and_sinks" and pk["question"]


def test_family_guidance_parser():
    g = packets.family_guidance("airt-pb-open-redirect", "scheme_relative")
    assert g["family"].startswith("scheme_relative (Scheme-relative and backslash):") and g["proof"].startswith("`expect_status`")
    assert packets.family_guidance("airt-pb-open-redirect", "nope")["family"] == ""
    assert packets.family_guidance("airt-pb-missing", "x") == {"skill": "airt-pb-missing", "family": "", "proof": ""}


def test_packet_carries_the_parameters_own_hint_in_full_and_no_unrelated_ones(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/go", "params": "next"})
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/go?next=needle99"})
    from airt import hints as _h
    from airt.store import Store
    with __import__("contextlib").closing(Store()) as store:
        _h.fire(store, run_id, "response_kind", {"api_docs"})                              # run-wide, about other classes
    pk = ops.call("next_task", {"run_id": run_id, "worker": ["open_redirect"]})
    assert all("(GET /go :: next)" in h for h in pk["hints"][:2])                          # the parameter's own first
    own = next(h for h in pk["hints"] if h.startswith("H-sink-many [HN-"))
    assert own.rstrip().endswith("not only the first.")                                    # the whole question
    assert not any(h.startswith("H-api-docs") for h in pk["hints"]) and len(pk["hints"]) <= 3
    assert len(json.dumps(pk)) <= packets.MAX_CHARS
