"""Proof markers: the manifest section, plan_marker (one approval through request_state_change), the derived status,
the cleanup record, the complete_run gate and the report section. A local HTTP site; the marker is sent only in the
test that approves it, and only to that site."""
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from airt import markers, ops, redact, report_markers
from airt.common import OpError
from airt.scope import Scope
from airt.store import Store

from .conftest import KIT, start_args
from .test_authz import authorize
from .test_decisions import FakeProvider
from .test_finding_grouping import saved_observation

HITS: list = []
TEXT = re.compile(r"AIRT-MARKER engagement=demo-local finding=(F-\w+) marker=(MK-[0-9a-f]{8}) "
                  r"placed=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) expires=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) owner=AIRT test team")


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        HITS.append((self.command, self.path, body))
        data = b'{"ok":true}'
        self.send_response(500 if self.path.endswith("/broken") else 200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_DELETE = do_POST

    def do_GET(self):
        data = b"inbox"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def site():
    HITS.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


def start(workspace, site, section=True, enabled="true"):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    text += "\nmodel_requests: {enabled: true, max_requests: 100, methods: [GET, POST, PUT, PATCH, DELETE]}\n"
    if section:
        text += (f'markers:\n  enabled: {enabled}\n  owner: "AIRT test team"\n  destinations:\n'
                 f'    - {{name: inbox, url_prefix: "{site}/inbox/", approved_by: "Dana Reyes, client security"}}\n')
    ws.manifest.write_text(text, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    ev = saved_observation(ws, run_id, "/x")
    f = ops.call("propose_finding", {"run_id": run_id, "title": "Anyone can write to the inbox", "severity": "medium",
                                     "cwe": "284", "evidence_ids": [ev], "url": site + "/inbox/"})
    return ws, run_id, f["finding_id"], ev


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def plan(site, run_id, fid, **kw):
    args = {"run_id": run_id, "finding_id": fid, "destination": "inbox",
            "request": {"method": "POST", "url": site + "/inbox/new?x=1", "body": '{"text": "{{marker}}"}'},
            "undo": {"method": "DELETE", "url": site + "/inbox/last"}, **kw}
    return ops.call("plan_marker", args)


def undo(run_id, out):
    """Send the undo the plan returned, as the model would, and give its evidence id."""
    return ops.call("send_request", {"run_id": run_id, **{k: v for k, v in out["undo_this"].items() if v is not None}})["evidence_id"]


def decide(decision_id, answer="approved"):
    return ops.decide_with_provider(FakeProvider(answer), decision_id)


def place(site, run_id, fid, out):
    """Approve the plan and send the request the plan returned: the marker is now placed."""
    assert decide(out["decision_id"])["status"] == "approved"
    return ops.call("send_request", {"run_id": run_id, "state_changing": True, "finding_id": fid, **out["send_this"]})


def listed(run_id):
    return ops.call("list_markers", {"run_id": run_id})


def events(ws, run_id, kind):
    store = Store(ws.data)
    try:
        return [json.loads(r[0]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, kind))]
    finally:
        store.close()


# ----------------------------------------------------------------------------- the manifest
def manifest_with(section):
    data = yaml.safe_load((KIT / "projects" / "demo" / "engagements" / "demo-local.yaml").read_text(encoding="utf-8"))
    data["markers"] = section
    return Scope(data, "digest", Path("demo-local.yaml"))


def dest(**kw):
    return {"name": "inbox", "url_prefix": "https://localhost:8443/inbox/", "approved_by": "Dana Reyes", **kw}


def test_the_manifest_section_is_parsed_with_its_defaults():
    assert manifest_with(None).markers == {"enabled": False, "owner": "", "ttl_hours": 72, "destinations": []}
    got = manifest_with({"enabled": True, "owner": " AIRT   team ", "destinations": [dest()]}).markers
    assert got == {"enabled": True, "owner": "AIRT team", "ttl_hours": 72,
                   "destinations": [{"name": "inbox", "url_prefix": "https://localhost:8443/inbox/",
                                     "approved_by": "Dana Reyes"}]}
    assert manifest_with({"enabled": True, "owner": "AIRT team", "ttl_hours": 720}).markers["ttl_hours"] == 720


@pytest.mark.parametrize("section", [
    "text", {"enabled": True, "destinations": [dest()]},                                    # no owner
    {"enabled": True, "owner": "o" * 101}, {"ttl_hours": 0}, {"ttl_hours": 721}, {"ttl_hours": "soon"},
    {"destinations": [dest(url_prefix="https://elsewhere.test/inbox/")]},                   # out of scope
    {"destinations": [dest(url_prefix="https://localhost:8443/admin/")]},                   # denied path
    {"destinations": [dest(url_prefix="")]}, {"destinations": [dest(approved_by="")]},
    {"destinations": [dest(), dest()]}, {"destinations": [dest(name="")]}, {"destinations": ["inbox"]},
    {"destinations": [dest(name=f"d{i}") for i in range(11)]}], ids=lambda s: str(s)[:40])
def test_a_bad_markers_section_is_refused(section):
    with pytest.raises(OpError) as e:
        manifest_with(section)
    assert e.value.code == "bad_manifest"
    assert len(manifest_with({"destinations": [dest(name=f"d{i}") for i in range(10)]}).markers["destinations"]) == 10


# ----------------------------------------------------------------------------- plan_marker
@pytest.mark.parametrize("mode", ["no_section", "enabled_false"])
def test_without_the_opt_in_every_plan_is_refused_and_nothing_is_recorded(workspace, site, mode):
    ws, run_id, fid, ev = start(workspace, site, section=mode == "enabled_false", enabled="false")
    assert code(lambda: plan(site, run_id, fid)) == "markers_not_enabled"
    assert ops.call("waiting", {"run_id": run_id})["pending_decisions"] == []
    assert events(ws, run_id, "marker.planned") == [] and listed(run_id)["markers"] == []


def test_the_destination_and_the_request_url_are_checked(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    other = {"method": "POST", "body": "{{marker}}"}
    assert code(lambda: plan(site, run_id, fid, destination="nowhere")) == "bad_input"
    for url in (site + "/other/new", site + "/inbox", site + "/inbox/../admin/x", site + "/inbox/%2e%2e/other",
                site.replace("127.0.0.1", "localhost") + "/inbox/new", site + "9/inbox/new"):
        assert code(lambda: plan(site, run_id, fid, request=dict(other, url=url))) == "marker_destination_mismatch", url
    assert ops.call("waiting", {"run_id": run_id})["pending_decisions"] == []
    inside = {"method": "POST", "url": site + "/inbox/new", "body": "{{marker}}"}
    for url in (site + "/other/last", site + "/inboxes/last", site + "/inbox/..%5cadmin", site + "/inbox/%252e%252e/x"):
        assert code(lambda: plan(site, run_id, fid, request=inside, undo={"method": "DELETE", "url": url})) ==             "marker_destination_mismatch", url                          # the undo is held to the destination too
    assert ops.call("waiting", {"run_id": run_id})["pending_decisions"] == []


def test_a_prefix_is_compared_by_path_segment():
    from airt import markers
    bare, slash = "https://app.test/api/notes", "https://app.test/api/notes/"
    for url in ("https://app.test/api/notes", "https://app.test/api/notes/1", "https://app.test/api/notes/a/b?x=1"):
        assert markers._inside(url, bare), url
    for url in ("https://app.test/api/notes-admin/x", "https://app.test/api/notesX", "https://app.test/api",
                "https://app.test.evil.test/api/notes/1", "https://user@app.test/api/notes/1",
                "http://app.test/api/notes/1", "https://app.test/api/notes/../admin",
                "https://app.test/api/notes/%252e%252e/admin", "https://app.test/api/notes/..%5cadmin"):
        assert not markers._inside(url, bare), url
    assert markers._inside("https://app.test/api/notes/1", slash) and not markers._inside("https://app.test/api/notes", slash)


def test_the_placeholder_must_be_in_the_body_exactly_once_and_undo_is_required(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    url = site + "/inbox/new"
    for bad in ({"method": "POST", "url": url, "body": "no placeholder"}, {"method": "POST", "url": url},
                {"method": "POST", "url": url, "body": "{{marker}} and {{marker}}"},
                {"method": "POST", "url": url + "?m={{marker}}", "body": "{{marker}}"},
                {"method": "POST", "url": url, "headers": {"X-Note": "{{marker}}"}, "body": "{{marker}}"}):
        assert code(lambda: plan(site, run_id, fid, request=bad)) == "bad_input", bad
    assert code(lambda: plan(site, run_id, fid, undo=None)) == "bad_input"
    assert code(lambda: plan(site, run_id, fid, undo={"method": "GET", "url": url})) == "bad_input"      # not a state change
    assert code(lambda: plan(site, run_id, "F-nope")) == "finding_wrong_run"
    assert events(ws, run_id, "marker.planned") == [] and HITS == []


def test_the_marker_text_has_one_shape_and_the_event_holds_its_hash_not_the_value(workspace, site):
    import hashlib
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid, note="proof for the inbox finding")
    m = TEXT.fullmatch(out["marker_text"])
    assert m and m.group(1) == fid and m.group(2) == out["marker_id"]
    placed, expires = (datetime.strptime(m.group(i), "%Y-%m-%dT%H:%M:%SZ") for i in (3, 4))
    assert expires - placed == timedelta(hours=72) and out["expires_at"] == m.group(4)
    assert out["status"] == "pending" and out["decision_id"] and out["send_this"]["body"] == f'{{"text": "{out["marker_text"]}"}}'
    (ev_,) = events(ws, run_id, "marker.planned")
    assert ev_ == {"marker_id": out["marker_id"], "finding_id": fid, "decision_id": out["decision_id"],
                   "destination": "inbox", "url": site + "/inbox/new?x=", "expires_at": out["expires_at"],
                   "owner": "AIRT test team", "text_sha256": hashlib.sha256(out["marker_text"].encode()).hexdigest(),
                   "note": "proof for the inbox finding",
                   "undo": {"method": "DELETE", "url": site + "/inbox/last"}}
    assert out["marker_id"] != plan(site, run_id, fid)["marker_id"] and HITS == []


def test_the_popup_shows_the_substituted_request_and_nothing_is_sent_by_planning(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    seen = []

    class Recording(FakeProvider):
        def confirm(self, proposal):
            seen.append(proposal)
            return "approved"

    out = plan(site, run_id, fid)
    assert HITS == []
    assert ops.decide_with_provider(Recording(), out["decision_id"])["status"] == "approved"
    (d,) = seen
    assert d["kind"] == "state_change" and d["row_id"] == fid and d["status"] == "pending"
    assert out["marker_id"] in d["action"] and "{{marker}}" not in d["action"] and "AIRT-MARKER" in d["action"]
    assert f"POST {site}/inbox/new?x=" in d["action"] and "Recorded undo: DELETE" in d["action"]
    assert out["request_sha256"] in d["action"] and HITS == []
    assert ops.OPS["plan_marker"].exposure == "passive" and "never change or append to an existing business record" \
        in ops.OPS["plan_marker"].doc and "proves that a write was possible and nothing more" in ops.OPS["plan_marker"].doc


# ----------------------------------------------------------------------------- the derived status
def test_a_marker_goes_from_planned_to_placed_and_the_sent_request_carries_the_text(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    (m,) = listed(run_id)["markers"]
    assert m["status"] == "planned" and m["placed_at"] is None and m["cleanup"] is None and listed(run_id)["open"] == 0
    assert decide(out["decision_id"])["status"] == "approved"
    assert listed(run_id)["markers"][0]["status"] == "approved" and HITS == []
    sent = ops.call("send_request", {"run_id": run_id, "state_changing": True, "finding_id": fid, **out["send_this"]})
    assert sent["status"] == 200 and len(HITS) == 1 and HITS[0][0:2] == ("POST", "/inbox/new?x=1")
    assert out["marker_text"].encode() in HITS[0][2]
    got = listed(run_id)
    (m,) = got["markers"]
    assert m["status"] == "placed" and m["after_evidence_id"] == sent["evidence_id"] and m["placed_at"]
    assert got["open"] == 1 and got["open_ids"] == [m["marker_id"]] and m["destination"] == "inbox"
    assert set(m) == {"marker_id", "finding_id", "decision_id", "destination", "url", "owner", "expires_at",
                      "text_sha256", "note", "planned_at", "status", "placed_at", "after_evidence_id", "cleanup",
                      "undo"}


def test_a_declined_marker_is_declined_and_never_open(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    assert decide(out["decision_id"], "declined")["status"] == "declined"
    got = listed(run_id)
    assert got["markers"][0]["status"] == "declined" and got["open"] == 0
    assert code(lambda: ops.call("leave_marker", {"run_id": run_id, "marker_id": out["marker_id"],
                                                  "by": "Dana Reyes"})) == "bad_input"
    assert code(lambda: ops.call("record_marker_cleanup", {"run_id": run_id, "marker_id": out["marker_id"],
                                                           "outcome": "left_by_agreement"})) == "analyst_only"


def test_a_placed_marker_past_its_expiry_shows_expired_not_removed(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    place(site, run_id, fid, plan(site, run_id, fid))
    store = Store(ws.data)
    try:
        soon = datetime.now(timezone.utc) + timedelta(hours=71)
        late = datetime.now(timezone.utc) + timedelta(hours=73)
        assert markers.markers(store, run_id, soon)[0]["status"] == "placed"
        assert markers.markers(store, run_id, late)[0]["status"] == "expired_not_removed"
        assert markers.open_ids(store, run_id) == [markers.markers(store, run_id)[0]["marker_id"]]
    finally:
        store.close()


# ----------------------------------------------------------------------------- the cleanup record
def cleanup(run_id, mid, outcome, **kw):
    """The model's operation for its own undo, the analyst's for what the client agreed."""
    if outcome == "left_by_agreement":
        return ops.call("leave_marker", {"run_id": run_id, "marker_id": mid, **kw})
    return ops.call("record_marker_cleanup", {"run_id": run_id, "marker_id": mid, "outcome": outcome, **kw})


def test_an_undo_that_failed_does_not_remove_the_marker(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid, undo={"method": "DELETE", "url": site + "/inbox/broken"})
    place(site, run_id, fid, out)
    failed = undo(run_id, out)                                   # the site answers 500
    assert code(lambda: cleanup(run_id, out["marker_id"], "removed", evidence_id=failed)) == "marker_undo_failed"
    assert listed(run_id)["open"] == 1 and events(ws, run_id, "marker.cleanup") == []
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) == "markers_open"


def test_the_cleanup_rules(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    mid = out["marker_id"]
    assert code(lambda: cleanup(run_id, mid, "removed", evidence_id=ev)) == "bad_input"        # not placed yet
    place(site, run_id, fid, out)
    assert code(lambda: cleanup(run_id, "MK-00000000", "removed", evidence_id=ev)) == "marker_not_found"
    assert code(lambda: cleanup(run_id, mid, "vanished", evidence_id=ev)) == "bad_input"
    assert code(lambda: cleanup(run_id, mid, "removed")) == "bad_input"                         # no evidence
    assert code(lambda: cleanup(run_id, mid, "removed", evidence_id="EV-nope")) == "bad_input"   # not of this run
    assert code(lambda: cleanup(run_id, mid, "left_by_agreement")) == "bad_input"               # no by
    assert code(lambda: cleanup(run_id, mid, "left_by_agreement", by="D")) == "bad_input"
    assert listed(run_id)["open"] == 1 and events(ws, run_id, "marker.cleanup") == []
    failed = cleanup(run_id, mid, "cleanup_failed", note="the delete answered 500")
    assert failed["open"] == 1 and listed(run_id)["markers"][0]["status"] == "cleanup_failed"
    after = listed(run_id)["markers"][0]["after_evidence_id"]
    for other in (ev, after):                           # a read, or the request that placed it, removes nothing
        assert code(lambda: cleanup(run_id, mid, "removed", evidence_id=other)) == "marker_undo_mismatch"
    assert listed(run_id)["open"] == 1
    gone = undo(run_id, out)
    done = cleanup(run_id, mid, "removed", evidence_id=gone, note="deleted by hand")
    assert done["open"] == 0 and done["outcome"] == "removed"
    (m,) = listed(run_id)["markers"]
    assert m["status"] == "removed" and m["cleanup"]["evidence_id"] == gone and m["cleanup"]["note"] == "deleted by hand"
    assert code(lambda: cleanup(run_id, mid, "cleanup_failed")) == "bad_input"                   # closed
    assert [e["outcome"] for e in events(ws, run_id, "marker.cleanup")] == ["cleanup_failed", "removed"]
    assert set(events(ws, run_id, "marker.cleanup")[1]) == {"marker_id", "outcome", "evidence_id", "by", "note"}


def test_a_marker_left_by_agreement_is_closed_and_names_who_agreed(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    place(site, run_id, fid, out)
    done = cleanup(run_id, out["marker_id"], "left_by_agreement", by="Dana Reyes, client security")
    assert done["open"] == 0 and done["by"] == "Dana Reyes, client security"
    (m,) = listed(run_id)["markers"]
    assert m["status"] == "left_by_agreement" and m["cleanup"]["by"] == "Dana Reyes, client security"
    store = Store(ws.data)
    try:                                                         # a cleanup also closes a marker that had expired
        assert markers.markers(store, run_id, datetime.now(timezone.utc) + timedelta(days=30))[0]["status"] == \
            "left_by_agreement"
    finally:
        store.close()


def test_complete_run_refuses_while_a_marker_is_open(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    mid = out["marker_id"]
    assert listed(run_id)["open"] == 0                          # planned only: nothing is in the target yet
    place(site, run_id, fid, out)
    with pytest.raises(OpError) as e:
        ops.call("complete_run", {"run_id": run_id})
    assert e.value.code == "markers_open" and mid in str(e.value)
    cleanup(run_id, mid, "cleanup_failed")
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) == "markers_open"
    cleanup(run_id, mid, "removed", evidence_id=undo(run_id, out))
    try:                                                         # the marker gate is open; coverage decides the rest
        ops.call("complete_run", {"run_id": run_id})
    except OpError as after:
        assert after.code != "markers_open"


# ----------------------------------------------------------------------------- the report
def test_the_report_data_and_its_three_renderers(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    assert not report_markers.has_section([]) and not report_markers.has_section(None)
    out = plan(site, run_id, fid)
    place(site, run_id, fid, out)
    ev = undo(run_id, out)
    cleanup(run_id, out["marker_id"], "removed", evidence_id=ev)
    store = Store(ws.data)
    try:
        data = markers.report_data(store, run_id)
    finally:
        store.close()
    assert report_markers.has_section(data) and [m["marker_id"] for m in data] == [out["marker_id"]]
    row = report_markers.rows(data)[0]
    assert row[0] == out["marker_id"] and row[1] == fid and row[2] == "inbox" and row[5] == "removed" and row[6] == ev
    assert report_markers.HEAD == ("Marker", "Finding", "Destination", "Placed", "Expires", "Status", "Cleanup evidence")
    md = "\n".join(report_markers.render_md(data))
    assert md.startswith("## Proof markers") and f"| {out['marker_id']} | {fid} | inbox |" in md and "| removed |" in md
    html = report_markers.render_html(data)
    assert html.startswith("<h2>Proof markers</h2>") and out["marker_id"] in html and "<table" in html

    class Doc:
        def __init__(self):
            self.calls = []

        def add_heading(self, text, level):
            self.calls.append(("heading", text, level))

        def add_paragraph(self, text):
            self.calls.append(("paragraph", text))

    doc, tables = Doc(), []
    report_markers.render_docx(doc, lambda d, head, rows: tables.append((head, rows)), data)
    assert doc.calls[0] == ("heading", "Proof markers", 1) and tables == [(report_markers.HEAD, report_markers.rows(data))]


def test_the_renderers_escape_and_show_an_unplaced_marker():
    data = [{"marker_id": "MK-1<b>", "finding_id": "F-1", "destination": "in|box", "status": "planned", "placed_at": None,
             "expires_at": "2026-12-08T10:00:00Z", "cleanup": None}]
    assert "MK-1&lt;b&gt;" in report_markers.render_html(data) and "<b>" not in report_markers.render_html(data)
    md = "\n".join(report_markers.render_md(data))
    assert "in\\|box" in md and "not placed" in md
    assert len(report_markers.render_md([dict(data[0])] * 250)) > len(report_markers.render_md(data)) and \
        "Showing 200 of 250 markers." in "\n".join(report_markers.render_md([dict(data[0])] * 250))


def test_the_whole_log_still_verifies_and_the_operations_are_passive(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    place(site, run_id, fid, out)
    cleanup(run_id, out["marker_id"], "removed", evidence_id=undo(run_id, out))
    assert ops.call("verify_log", {})["ok"]
    for name in ("plan_marker", "list_markers", "record_marker_cleanup"):
        assert ops.OPS[name].exposure == "passive" and not ops.OPS[name].human_only
    assert ops.OPS["plan_marker"].required == ("run_id", "finding_id", "destination", "request", "undo")
    assert ops.OPS["record_marker_cleanup"].optional == ("evidence_id", "note")
    assert ops.OPS["leave_marker"].human_only and "leave_marker" not in ops.model_callable_ops()
    assert code(lambda: cleanup(run_id, out["marker_id"], "removed", evidence_id=ev, by="the client")) == "bad_input"


def test_the_undo_can_name_the_marker_it_removes(workspace, site):
    ws, run_id, fid, _ = start(workspace, site)
    out = plan(site, run_id, fid, undo={"method": "DELETE", "url": site + "/inbox/{{marker_id}}", "body": "{{marker}}"})
    assert out["undo_this"]["url"] == f"{site}/inbox/{out['marker_id']}" and out["undo_this"]["body"] == out["marker_text"]
    (requested,) = events(ws, run_id, "state_change.requested")
    assert requested["undo"]["url"].endswith("/inbox/" + out["marker_id"])       # the popup and the record show it


def test_a_removed_marker_is_the_proof_of_depth_on_the_reach_map(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    place(site, run_id, fid, out)
    cleanup(run_id, out["marker_id"], "removed", evidence_id=undo(run_id, out))
    row = next(a for a in ops.call("reach_map", {"run_id": run_id})["assets"] if a["asset"] == site)
    (mark,) = row["proof"]["markers"]
    assert mark["marker_id"] == out["marker_id"] and mark["status"] == "removed" and mark["removed_at"]
    assert mark["finding_id"] == fid and mark["placed_at"] and row["proof"]["actions"] == []   # no sweep ran
    assert ops.call("reach_map", {"run_id": run_id})["counts"]["proved"] == 1


def test_an_undo_request_sent_before_the_marker_was_placed_does_not_remove_it(workspace, site):
    ws, run_id, fid, ev = start(workspace, site)
    out = plan(site, run_id, fid)
    early = undo(run_id, out)                                    # undo-shaped, answered 2xx, but nothing is placed yet
    place(site, run_id, fid, out)
    mid = out["marker_id"]
    e = pytest.raises(OpError, lambda: cleanup(run_id, mid, "removed", evidence_id=early)).value
    assert e.code == "marker_undo_mismatch" and "before" in str(e) and "placed" in str(e)
    assert listed(run_id)["open"] == 1 and events(ws, run_id, "marker.cleanup") == []
    cleanup(run_id, mid, "removed", evidence_id=undo(run_id, out))           # the normal order still works
    assert listed(run_id)["open"] == 0 and listed(run_id)["markers"][0]["status"] == "removed"
