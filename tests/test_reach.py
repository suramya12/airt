"""The reach map: record_reach, reach_map, the report section and the session pack file. A local HTTP base (the depth
tests' fixture); nothing here sends a request beyond that base, and reach_map and record_reach send none."""
import json
import zipfile

import pytest

from airt import ops, reach, report_reach, scorecard
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_depth_floors_and_critique import code, rules_fixture, send, site, sql, start  # noqa: F401
from .test_paths import finding, stop

KEYS = {"run_id", "claim_id", "asset", "kind", "establishes", "evidence_ids", "account", "operation", "finding_id",
        "verdict", "reasons", "recorded_at"}
MAP_KEYS = {"run_id", "vantage", "vantages", "sweeps", "limits", "assets", "not_reached", "onward", "decoys", "counts", "note"}
OPERATION = "list the files in the export folder of the second system"


@pytest.fixture
def run(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    ev = send(run_id, site + "/area")["evidence_id"]
    return ws, run_id, ev, site


def claim(run_id, asset, establishes, ev, **kw):
    return ops.call("record_reach", {"run_id": run_id, "asset": asset, "establishes": establishes,
                                     "evidence_ids": [ev] if isinstance(ev, str) else ev, **kw})


def the_map(run_id):
    return ops.call("reach_map", {"run_id": run_id})


def row(run_id, asset):
    return next(a for a in the_map(run_id)["assets"] if a["asset"] == asset)


def address_of(base):
    return base.split("://", 1)[1].rsplit(":", 1)[0]


def test_a_reach_claim_is_recorded_and_shown(run):
    ws, run_id, ev, base = run
    out = claim(run_id, base + "/some/path?x=1", "reach", ev)
    assert set(out) == KEYS and out["claim_id"].startswith("RC-") and len(out["claim_id"]) == 11
    assert out["asset"] == base and out["kind"] == "webapp" and out["evidence_ids"] == [ev] and out["account"] is None
    data = the_map(run_id)
    assert set(data) == MAP_KEYS and data["limits"]["origins"] == [base] and data["limits"]["hop_limit"] is None
    app = row(run_id, base)
    assert app["reach"]["shown"] and app["reach"]["sources"] == ["claim"] and app["reach"]["evidence_ids"] == [ev]
    assert app["reach"]["at"] == out["recorded_at"] and app["level"] == "reach" and app["scope"] == "in_scope"
    assert not app["access"]["shown"] and not app["permission"]["shown"] and data["not_reached"] == []
    assert data["counts"]["reach"] == 1 and data["counts"]["access"] == 0
    assert ops.OPS["record_reach"].exposure == "passive" and ops.OPS["reach_map"].exposure == "passive"
    assert "reach never implies access" in ops.OPS["record_reach"].doc and "sends nothing" in ops.OPS["record_reach"].doc


def test_access_needs_an_account_and_permission_needs_an_operation(run):
    ws, run_id, ev, base = run
    assert code(lambda: claim(run_id, base, "access", ev)) == "bad_input"
    assert code(lambda: claim(run_id, base, "access", ev, account="x" * 61)) == "bad_input"
    assert code(lambda: claim(run_id, base, "permission", ev)) == "bad_input"
    assert code(lambda: claim(run_id, base, "permission", ev, operation="list them")) == "bad_input"
    assert code(lambda: claim(run_id, base, "permission", ev, operation="x" * 201)) == "bad_input"
    assert code(lambda: claim(run_id, base, "everything", ev)) == "bad_input"
    assert code(lambda: claim(run_id, base, "reach", [])) == "bad_input"
    assert code(lambda: claim(run_id, base, "reach", ["EV-1"] * 31)) == "bad_input"
    assert code(lambda: claim(run_id, base, "reach", ev, verdict="maybe")) == "bad_input"
    assert code(lambda: claim(run_id, base, "reach", ev, finding_id="F-nope")) == "finding_not_found"
    assert code(lambda: claim(run_id, "not an asset!", "reach", ev)) == "bad_input"
    assert sql(ws, "SELECT id FROM events WHERE run_id=? AND type=?", run_id, reach.EVENT) == []


def test_an_asset_outside_the_scope_is_refused_with_the_stop_line_hint(run):
    ws, run_id, ev, base = run
    for asset in ("https://other.example.test", "other.example.test", "10.9.9.9", "10.9.9.9:80",
                  f"{address_of(base)}:1"):
        with pytest.raises(OpError) as e:
            claim(run_id, asset, "reach", ev)
        assert e.value.code == "out_of_scope" and "record_stop_line" in str(e.value) and "scope" in str(e.value)
    assert claim(run_id, address_of(base), "reach", ev)["kind"] == "address"      # an in-scope address passes
    assert len(sql(ws, "SELECT id FROM events WHERE run_id=? AND type=?", run_id, reach.EVENT)) == 1


def test_evidence_of_another_run_is_refused(run):
    ws, run_id, ev, base = run
    other = ops.call("start_engagement", dict(start_args(ws), target_url=base))["run_id"]
    assert code(lambda: claim(other, base, "reach", ev)) == "bad_input"
    assert code(lambda: claim(run_id, base, "reach", "EV-nope")) == "bad_input"
    dead = finding(run_id, base, "Dup", "/dup", ev)
    sql(ws, "UPDATE findings SET review_status='duplicate' WHERE id=?", dead)
    assert code(lambda: claim(run_id, base, "reach", ev, finding_id=dead)) == "bad_input"
    live = finding(run_id, base, "Live", "/live", ev)
    assert claim(run_id, base, "reach", ev, finding_id=live)["finding_id"] == live


def test_each_claim_stands_alone(run):
    ws, run_id, ev, base = run
    addr = address_of(base)
    claim(run_id, addr, "access", ev, account="analyst test account")
    one = row(run_id, addr)
    assert one["access"]["shown"] and one["access"]["account"] == "analyst test account"
    assert not one["reach"]["shown"] and not one["permission"]["shown"] and one["level"] == "access"
    service = base.split("://", 1)[1]
    claim(run_id, service, "permission", ev, operation=OPERATION)
    two = row(run_id, service)
    assert two["kind"] == "service" and two["permission"]["shown"] and two["permission"]["operations"] == [OPERATION]
    assert not two["access"]["shown"] and not two["reach"]["shown"] and two["level"] == "permission"
    data = the_map(run_id)
    assert [a["level"] for a in data["assets"]][:2] == ["permission", "access"]          # the highest claim sorts first
    assert data["counts"] == {**data["counts"], "reach": 0, "access": 1, "permission": 1}


def test_a_finding_on_the_origin_sets_reach_only(run):
    ws, run_id, ev, base = run
    fid = finding(run_id, base, "Key in a response", "/a", ev)
    app = row(run_id, base)
    assert app["reach"]["shown"] and app["reach"]["sources"] == ["finding"] and ev in app["reach"]["evidence_ids"]
    assert not app["access"]["shown"] and not app["permission"]["shown"] and app["level"] == "reach"
    assert app["findings"] == {"total": 1, "discovered": 1, "verified": 0, "demonstrated": 0}
    sql(ws, "UPDATE findings SET review_status='validated' WHERE id=?", fid)       # replayed, with no control request
    assert row(run_id, base)["findings"] == {"total": 1, "discovered": 1, "verified": 0, "demonstrated": 0}
    sql(ws, "UPDATE findings SET review_status='confirmed' WHERE id=?", fid)       # the analyst confirmed it
    assert row(run_id, base)["findings"] == {"total": 1, "discovered": 0, "verified": 1, "demonstrated": 0}
    sql(ws, "UPDATE findings SET review_status='false_positive' WHERE id=?", fid)
    gone = row(run_id, base)
    assert gone["findings"]["total"] == 0 and not gone["reach"]["shown"]                 # a dead finding shows nothing


def test_a_stop_line_that_establishes_access_shows_access(run):
    ws, run_id, ev, base = run
    fid = finding(run_id, base, "Key in a response", "/a", ev)
    stop(run_id, fid, asset=address_of(base), establishes="access", evidence_ids=[ev])
    one = row(run_id, address_of(base))
    assert one["access"]["shown"] and one["access"]["evidence_ids"] == [ev] and one["access"]["account"] is None
    assert not one["reach"]["shown"] and not one["permission"]["shown"] and one["level"] == "access"
    stop(run_id, fid, asset=address_of(base), establishes="reach", evidence_ids=[ev],
         next_step="open the admin console of the second system with the same key")
    assert row(run_id, address_of(base))["reach"]["sources"] == ["stop_line"]
    stop(run_id, fid, asset="10.9.9.9", establishes="permission", evidence_ids=[ev],
         next_step="write a file to the second system with the same key")
    assert all(a["asset"] != "10.9.9.9" for a in the_map(run_id)["assets"])              # outside the scope: no row


def test_onward_rows_are_never_performed_and_carry_the_hop(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site, "hop_limit: 0\n")
    ev = send(run_id, site + "/area")["evidence_id"]
    fid = finding(run_id, site, "Key in a response", "/a", ev)
    stop(run_id, fid, asset="svc:10.0.0.7:8080", tier="inferred", reasons=["the key looks like a cloud key"],
         why_stopped="scope")
    stop(run_id, fid, next_step="open the admin console of the second system with the same key")
    data = the_map(run_id)
    assert data["limits"]["hop_limit"] == 0 and len(data["onward"]) == 2 and data["counts"]["onward"] == 2
    far, near = data["onward"]
    assert far["performed"] is False and near["performed"] is False and far["hop"] == 1
    assert far["beyond_hop_limit"] is True and far["from_finding"] == fid and far["from_asset"] == site
    assert far["asset"] == "svc:10.0.0.7:8080" and far["in_scope"] is False and far["why_stopped"] == "scope"
    assert near["in_scope"] is True and near["tier"] == "observed" and near["stop_id"].startswith("SL-")
    assert data["counts"]["onward_out_of_scope"] == 1


def test_a_chained_finding_is_one_hop_further(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site, "hop_limit: 3\n")
    ev = send(run_id, site + "/area")["evidence_id"]
    first = finding(run_id, site, "Key in a response", "/a", ev)
    second = finding(run_id, site, "Second system read", "/b", ev, parents=[first])
    stop(run_id, second)
    (row_,) = the_map(run_id)["onward"]
    assert row_["from_finding"] == second and row_["hop"] == 2 and row_["beyond_hop_limit"] is False


def test_recording_the_same_asset_and_claim_again_keeps_the_latest(run):
    ws, run_id, ev, base = run
    later = send(run_id, base + "/area2")["evidence_id"]
    claim(run_id, base, "reach", ev)
    second = claim(run_id, base.replace("http://", "HTTP://") + "/other", "reach", later)
    assert len(sql(ws, "SELECT id FROM events WHERE run_id=? AND type=?", run_id, reach.EVENT)) == 2
    store = Store(ws.data)
    try:
        assert [c["claim_id"] for c in reach.claims(store, run_id)] == [second["claim_id"]]
    finally:
        store.close()
    assert row(run_id, base)["reach"]["evidence_ids"] == [later]


def test_a_likely_decoy_needs_reasons_and_is_listed(run):
    ws, run_id, ev, base = run
    addr = address_of(base)
    assert code(lambda: claim(run_id, addr, "reach", ev, verdict="likely_decoy")) == "bad_input"
    assert code(lambda: claim(run_id, addr, "reach", ev, verdict="likely_decoy", reasons=["r"] * 7)) == "bad_input"
    claim(run_id, addr, "reach", ev, verdict="likely_decoy", reasons=["it answers every path with the same page"])
    data = the_map(run_id)
    (decoy,) = data["decoys"]
    assert decoy["asset"] == addr and decoy["reasons"] == ["it answers every path with the same page"]
    assert decoy["evidence_ids"] == [ev] and decoy["at"] and data["counts"]["decoys"] == 1
    kept = row(run_id, addr)
    assert kept["verdict"] == "likely_decoy" and kept["verdict_reasons"] == decoy["reasons"] and kept["reach"]["shown"]
    claim(run_id, addr, "reach", ev, verdict="real")                    # the latest verdict wins
    assert the_map(run_id)["decoys"] == [] and row(run_id, addr)["verdict"] == "real"


def test_the_report_holds_a_reach_map_section(run):
    docx = pytest.importorskip("docx")
    ws, run_id, ev, base = run
    claim(run_id, base, "reach", ev)
    claim(run_id, address_of(base), "access", ev, account="analyst test account")
    claim(run_id, address_of(base), "reach", ev, verdict="likely_decoy", reasons=["it answers every path alike"])
    fid = finding(run_id, base, "Key in a response", "/a", ev)
    stop(run_id, fid)
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,json,html,docx"})["files"]
    md = open(res["md"], encoding="utf-8").read()
    html = open(res["html"], encoding="utf-8").read()
    assert "## Reach map" in md and "<h2>Reach map</h2>" in html
    assert "| Asset | Reach | Access | Permission | Findings |" in md
    assert "shown (1 evidence), account analyst test account" in md and "not shown" in md
    assert "Likely decoys: " + address_of(base) in md and "did not take them" in md
    assert md.index("## Attack paths") < md.index("## Reach map") and "—" not in md.split("## Reach map")[1].split("\n## ")[0]
    data = json.load(open(res["json"], encoding="utf-8"))
    assert set(data["reach_map"]) == MAP_KEYS and "reach_map" in data["schema_doc"]
    heads = [p.text for p in docx.Document(res["docx"]).paragraphs if p.style.name.startswith("Heading")]
    assert "Reach map" in heads


def test_the_section_renders_rows_without_a_run():
    assert not report_reach.has_section(None) and not report_reach.has_section({"assets": [], "onward": []})
    base = {"shown": True, "evidence_ids": ["EV-1", "EV-2"]}
    data = {"assets": [{"asset": "10.0.0.5", "kind": "address", "verdict": None, "reach": base,
                        "access": {**base, "account": "test <b>account</b>"},
                        "permission": {**base, "operations": [OPERATION, "read a report"]},
                        "findings": {"total": 3, "discovered": 1, "verified": 1, "demonstrated": 1},
                        "proof": {"actions": ["A-000012", "A-000013", "A-000014", "A-000015"],
                                  "markers": [{"marker_id": "MK-77", "status": "removed",
                                               "removed_at": "2026-12-08T10:02:00Z"}]}},
                       {"asset": "10.0.0.6", "kind": "address", "verdict": "likely_decoy",
                        "reach": {"shown": False, "evidence_ids": []},
                        "access": {"shown": False, "account": None, "evidence_ids": []},
                        "permission": {"shown": False, "operations": [], "evidence_ids": []},
                        "findings": {"total": 0, "discovered": 0, "verified": 0, "demonstrated": 0}}],
            "not_reached": ["10.0.0.6"], "onward": [], "decoys": [{"asset": "10.0.0.6"}],
            "sweeps": [{"vantage": "local", "probes_sent": 120, "baseline": "ok"},
                       {"vantage": "local", "probes_sent": 9, "baseline": "none",
                        "baseline_reason": "the origin is a loopback address"}],
            "counts": {"assets": 2, "proved": 1}}
    assert report_reach.has_section(data) and report_reach.has_section({"onward": [{}]})
    first, second = report_reach.rows(data)
    assert first == ("10.0.0.5", "shown (2 evidence)", "shown (2 evidence), account test <b>account</b>",
                     f"shown (2 evidence): {OPERATION}; read a report", "3 (1 discovered, 1 verified, 1 demonstrated)",
                     "probes A-000012, A-000013, A-000014 +1\nmarker MK-77 removed 2026-12-08T10:02:00Z")
    assert second == ("10.0.0.6\nverdict: likely decoy", "not shown", "not shown", "not shown", "none", "none")
    assert report_reach.render_md(data)[0] == "## Reach map" and report_reach.HEAD == (
        "Asset", "Reach", "Access", "Permission", "Findings", "Proof")
    html = report_reach.render_html(data)
    assert "&lt;b&gt;account" in html and "<b>" not in html and "10.0.0.6<br>verdict: likely decoy" in html
    said = report_reach.lines(data)
    assert said[0] == "Measured sweeps: 2 from 1 position(s), 129 probe(s) sent."
    assert said[1].startswith("1 of them ran without a control pair (the origin is a loopback address).")
    assert "establishes nothing" in said[1] and said[2] == "In scope and no answer shown: 10.0.0.6."
    assert said[3].startswith("Likely decoys: 10.0.0.6.") and "is reported as a finding" in said[3]
    assert said[4].startswith("1 asset(s) carry proof") and "removed it" in said[4] and len(said) == 5


def test_the_session_pack_holds_reach_map_json(run):
    ws, run_id, ev, base = run
    claim(run_id, base, "reach", ev)
    out = ops.call("export_session_pack", {"run_id": run_id})
    assert "reach-map.json" in [f["name"] for f in out["files"]]
    with zipfile.ZipFile(out["path"]) as z:
        assert "reach-map.json" in z.namelist() and "reach-map.json" in z.read("README.txt").decode("utf-8")
        text = z.read("reach-map.json").decode("utf-8")
        data = json.loads(text)
    assert set(data) == MAP_KEYS and data["run_id"] == run_id and data["assets"][0]["asset"] == base
    assert text.startswith('{\n  "run_id"')                                          # indent 2


def test_recording_and_reading_the_map_send_no_request(run):
    ws, run_id, ev, base = run

    def sent():
        store = Store(ws.data)
        try:
            return len(scorecard.actions(store, run_id))
        finally:
            store.close()

    before = sent()
    assert before >= 1
    claim(run_id, base, "reach", ev)
    claim(run_id, address_of(base), "access", ev, account="analyst test account")
    the_map(run_id)
    ops.call("build_report", {"run_id": run_id, "formats": "md"})
    assert sent() == before
