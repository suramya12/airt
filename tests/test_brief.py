"""Brief view: the compact shape of the large model-facing results, and the `view` argument of the bridge. Offline."""
import json

import pytest

from airt import bridge, brief, ops

from .conftest import start_args

pytestmark = pytest.mark.unit


def _status() -> dict:
    return {
        "run_id": "RUN-1", "lenses_open": [], "lenses_open_total": 0, "lens_groups": [], "run_status": "active",
        "complete": False, "incomplete_because": ["3 open test cells"], "hard_stop": None, "warnings": [], "surfaces": 2,
        "provenance_counts": {"crawl": 2}, "source_only": [],
        "cells": {"total": 5, "by_status": {"open": 3, "tested_clean": 2},
                  "by_class": {"sqli": {"open": 2, "tested_clean": 1}, "xss_reflected": {"open": 1}, "cors": {"tested_clean": 1}},
                  "family_attempts": 4, "auto_not_applicable": 0},
        "frontier": {"queued": 0}, "recon": {"expected": False, "open": [], "open_total": 0},
        "rows": {"model_testing": 2, "model_testing_without_class": 1, "model_testing_without_class_ids": ["R011"]},
        "findings_missing_report_fields": [{"finding_id": "F-1", "title": "t", "missing": ["impact"]}],
        "findings_unvalidated": ["F-2"],
        "findings_with_open_class_cells": [{"finding_id": "F-1", "vuln_class": "sqli", "open_cells": 2}],
        "findings_failing_checks": [{"finding_id": "F-1", "title": "t", "fails": [{"gate": "G6", "reason": "long reason"}]}],
        "tech": {"detected": []},
        "next": [{"surface_id": "S-1", "method": "GET", "path_template": "/a", "example_url": "http://x/a", "cells": [
            {"param": "q", "vuln_class": "sqli", "playbook": "pb", "skill": "airt-pb-sqli", "evidence_attached": 1,
             "min_families": 4, "families_tried": ["a"], "families_missing": ["b", "c", "d", "e", "f"], "depth_met": False},
            {"param": "r", "vuln_class": "xss_reflected", "playbook": "pb", "skill": "airt-pb-xss", "evidence_attached": 0,
             "min_families": 1, "families_tried": ["a", "b"], "families_missing": ["c"], "depth_met": True}]}],
        "pace": {"order": "impact"}, "hints_open_total": 3, "note": "keep testing",
        "hints_open": [
            {"hint_id": f"HN-{i}", "id": "H-same", "say": "same text", "consider": ["x"], "skill": "airt-method",
             "target": f"GET /p{i} :: q", "status": "open"} for i in range(7)
        ] + [{"hint_id": "HN-9", "id": "H-other", "say": "other text", "skill": "airt-pb", "target": "T", "status": "open"}],
        "packet": {"task": "cell", "guidance": "kept as it is"},
    }


def test_coverage_status_brief():
    full = _status()
    out = brief.shape("coverage_status", full)
    assert out["view"] == "brief" and "view: \"full\"" in out["omitted"]
    for key in ("run_id", "run_status", "complete", "incomplete_because", "hard_stop", "warnings", "frontier", "pace", "note",
                "packet", "tech", "surfaces", "hints_open_total", "provenance_counts", "source_only"):
        assert out[key] == full[key]
    assert out["cells"] == {"total": 5, "by_status": {"open": 3, "tested_clean": 2}, "family_attempts": 4,
                            "auto_not_applicable": 0, "open_by_class": {"sqli": 2, "xss_reflected": 1}}
    assert out["rows"] == {"model_testing": 2, "model_testing_without_class": 1}
    assert "recon" not in out and "lenses_open" not in out and "lens_groups" not in out
    cells = out["next"][0]["cells"]
    assert out["next"][0] == {"surface_id": "S-1", "method": "GET", "example_url": "http://x/a", "cells": cells}
    assert cells[0] == {"param": "q", "vuln_class": "sqli", "skill": "airt-pb-sqli", "families_missing": ["b", "c", "d"],
                        "families_missing_total": 5, "need": 3}
    assert cells[1]["need"] == 0 and "families_missing_total" not in cells[1]
    same, other = out["hints_open"]
    assert same == {"id": "H-same", "say": "same text", "skill": "airt-method", "count": 7,
                    "targets": [f"GET /p{i} :: q" for i in range(5)], "hint_ids": [f"HN-{i}" for i in range(5)]}
    assert other["count"] == 1 and other["say"] == "other text"
    assert out["findings_failing_checks"] == [{"finding_id": "F-1", "fails": ["G6"]}]
    assert out["findings_with_open_class_cells"] == ["F-1"] and out["findings_unvalidated"] == ["F-2"]
    assert out["findings_missing_report_fields"] == [{"finding_id": "F-1", "missing": ["impact"]}]


def test_coverage_status_keeps_recon_and_lenses_when_open():
    full = {**_status(), "recon": {"open": ["h"], "open_total": 1}, "lenses_open_total": 1, "lenses_open": [{"lens": "a"}],
            "lens_groups": [["a"]]}
    out = brief.shape("coverage_status", full)
    assert out["recon"] == full["recon"] and out["lenses_open"] == full["lenses_open"] and out["lens_groups"] == [["a"]]


def test_list_findings_brief():
    finding = {"finding_id": "F-1", "title": "T", "severity": "high", "review_status": "validated", "claim_level": "verified",
               "cwe": "89", "url": "http://x/a", "param": "q", "evidence_ids": ["EV-1"], "row_id": None, "source": "model",
               "duplicate_of": None, "likely_false_positive": False, "superseded_by": "F-9", "severity_note": "",
               "chained_from": ["F-0"], "observation": "o", "impact": "", "scenario": ["s"], "remediation": [],
               "references": [{"title": "r"}], "instances": [{"instance_id": "I-1"}, {"instance_id": "I-2"}],
               "screenshots": [{"evidence_id": "EV-2"}], "review_notes": [{"text": "n"}], "cvss_vector": "v"}
    out = brief.shape("list_findings", {"run_id": "RUN-1", "count": 1, "counts_by_status": {"validated": 1},
                                        "findings": [finding]})
    assert out["view"] == "brief" and out["omitted"] and out["count"] == 1 and out["counts_by_status"] == {"validated": 1}
    assert out["findings"] == [{
        "finding_id": "F-1", "title": "T", "severity": "high", "review_status": "validated", "claim_level": "verified",
        "cwe": "89", "url": "http://x/a", "param": "q", "evidence_ids": ["EV-1"], "superseded_by": "F-9",
        "chained_from": ["F-0"], "instances": 2, "screenshots": 1, "missing": ["impact", "remediation"]}]


def test_critique_findings_brief():
    gates = [{"gate": "G1", "name": "n", "result": "PASS", "reason": "ok"},
             {"gate": "G6", "name": "n", "result": "FAIL", "reason": "one URL"},
             {"gate": "G9", "name": "n", "result": "WARN", "reason": "figures"}]
    out = brief.shape("critique_findings", {
        "run_id": "RUN-1", "failing": 1, "passing": 0, "note": "n", "findings": [{
            "finding_id": "F-1", "title": "x" * 200, "severity": "low", "review_status": "proposed", "claim_level": "discovered",
            "vuln_class": "sqli", "gates": gates, "fails": []}],
        "run_gates": [{"gate": "G10", "result": "WARN", "reason": "r"}, {"gate": "G11", "result": "PASS", "reason": "ok"}]})
    assert out["view"] == "brief" and out["omitted"] and out["failing"] == 1 and out["note"] == "n"
    (f,) = out["findings"]
    assert len(f["title"]) == 90 and "gates" not in f
    assert f["fails"] == [{"gate": "G6", "reason": "one URL"}, {"gate": "G9", "reason": "figures"}] and f["gates_passed"] == 1
    assert [g["gate"] for g in out["run_gates"]] == ["G10"] and out["run_gates_passed"] == 1


def test_doctor_brief():
    out = brief.shape("doctor", {
        "ok": False, "version": "2.6.0",
        "checks": [{"name": "python", "ok": True, "detail": "3"}, {"name": "chromium", "ok": False, "detail": "missing"}],
        "optional": [{"name": "zap", "ok": False, "mode": "unavailable", "detail": "long"},
                     {"name": "postman", "ok": True, "mode": "live", "detail": "newman"}]})
    assert out["view"] == "brief" and out["omitted"] and out["ok"] is False and out["version"] == "2.6.0"
    assert out["checks"] == [{"name": "chromium", "ok": False, "detail": "missing"}] and out["checks_ok"] == 1
    assert out["optional_missing"] == ["zap"] and out["optional_present"] == ["postman"] and "optional" not in out


def _family(name, verdict, **kw):
    return {"family": name, "verdict": verdict, "reason": kw.pop("reason", ""), "tried": ["a"], "signal": {"detail": "d"},
            "evidence_ids": kw.pop("evidence_ids", ["EV-base"]), "expect": {}, **kw}


FAMILIES = [_family("boolean", "candidate", reason="reproduced", evidence_ids=["EV-base", "EV-1", "EV-2"]),
            _family("time", "lead", reason="did not reproduce", evidence_ids=["EV-base", "EV-3"]),
            _family("error", "no_signal"),
            _family("oob", "not_swept", reason="needs a hand-written pair"),
            _family("union", "blocked", reason="a firewall answered")]


def test_sweep_param_brief():
    out = brief.shape("sweep_param", {"run_id": "RUN-1", "surface_id": "S-1", "param": "q", "baseline": {"evidence_id": "EV-base"},
                                      "candidates": 1, "leads": 1, "next": "n", "families": FAMILIES})
    assert out["view"] == "brief" and "families" not in out and out["candidates"] == 1 and out["baseline"]
    assert out["signals"] == [
        {"family": "boolean", "verdict": "candidate", "reason": "reproduced", "evidence": ["EV-base", "EV-1", "EV-2"]},
        {"family": "time", "verdict": "lead", "reason": "did not reproduce", "evidence": ["EV-base", "EV-3"]}]
    assert out["not_swept"] == [{"family": "oob", "reason": "needs a hand-written pair"},
                                {"family": "union", "reason": "a firewall answered"}]
    assert out["families_no_signal"] == 1 and out["evidence"] == ["EV-base", "EV-1", "EV-2", "EV-3"]


def test_sweep_surface_brief_caps_evidence():
    many = [_family(f"f{i}", "candidate", evidence_ids=[f"EV-{i}a", f"EV-{i}b"]) for i in range(10)]
    out = brief.shape("sweep_surface", {"run_id": "RUN-1", "surface_id": "S-1", "verdict": "swept", "next": "n", "cells": [
        {"param": "q", "test_class": "sqli", "verdict": "candidate", "candidates": 10, "leads": 0, "families": many},
        {"param": "r", "test_class": "ssti", "verdict": "no_signal", "candidates": 0, "leads": 0, "families": FAMILIES[2:3]}]})
    assert out["view"] == "brief" and out["verdict"] == "swept" and out["next"] == "n"
    first, second = out["cells"]
    assert set(first) == {"param", "test_class", "verdict", "candidates", "leads", "signals", "not_swept", "families_no_signal",
                          "evidence"}
    assert len(first["evidence"]) == 12 and first["evidence"][:3] == ["EV-0a", "EV-0b", "EV-1a"]
    assert len(first["signals"]) == 10 and second["families_no_signal"] == 1 and second["signals"] == []


def test_record_coverage_brief():
    hints = [{"hint_id": "HN-1", "id": "H-a", "say": "text", "skill": "s", "target": "t1"},
             {"hint_id": "HN-2", "id": "H-a", "target": "t2", "same_as": "HN-1"}]
    out = brief.shape("record_coverage", {"run_id": "RUN-1", "recorded": 1, "open_remaining": 4, "complete": False,
                                          "next": [{"surface_id": "S-1"}], "packet": {"task": "cell"}, "hints": hints,
                                          "hints_more": 2})
    assert out["view"] == "brief" and out["omitted"] and "next" not in out and "packet" not in out
    assert out["recorded"] == 1 and out["hints_more"] == 2
    assert out["hints"] == [{"id": "H-a", "say": "text", "skill": "s", "targets": ["t1", "t2"], "hint_ids": ["HN-1", "HN-2"],
                             "count": 2}]


def test_shape_passes_through_and_survives_errors(monkeypatch):
    other = {"anything": [1, 2]}
    assert brief.shape("get_evidence", other) is other
    assert brief.shape("coverage_status", ["not", "a", "dict"]) == ["not", "a", "dict"]
    assert set(brief.VIEWS) == {"coverage_status", "list_findings", "critique_findings", "doctor", "sweep_surface",
                                "sweep_param", "record_coverage"}
    for name in brief.VIEWS:                        # odd or empty input never raises and is either shaped or returned
        assert isinstance(brief.shape(name, {}), dict)
        assert isinstance(brief.shape(name, {"cells": None, "findings": [None, 3], "checks": "x", "families": [1]}), dict)

    def boom(result):
        raise KeyError("x")
    monkeypatch.setitem(brief.VIEWS, "doctor", boom)
    full = {"ok": True, "version": "1", "checks": [], "optional": []}
    assert brief.shape("doctor", full) is full


def test_bridge_view_argument(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    ok, out = bridge.invoke("coverage_status", {"run_id": run_id})
    assert ok and out["view"] == "brief" and "omitted" in out and "open_by_class" in out["cells"]
    ok, out = bridge.invoke("coverage_status", {"run_id": run_id, "view": "brief"})
    assert ok and out["view"] == "brief"
    args = {"run_id": run_id, "view": "full"}
    ok, out = bridge.invoke("coverage_status", args)
    assert ok and "view" not in out and "by_class" in out["cells"] and args == {"run_id": run_id, "view": "full"}
    assert json.loads(bridge.dumps(out))["run_id"] == run_id
    ok, err = bridge.invoke("coverage_status", {"run_id": run_id, "view": "tiny"})
    assert not ok and err["code"] == "bad_input"
    ok, out = bridge.invoke("list_scopes", {"view": "full"})                   # an op outside VIEWS never sees `view`
    assert ok and "view" not in out


def test_tool_specs_offer_view_only_for_shaped_ops():
    specs = {s["name"]: s["input_schema"] for s in bridge.tool_specs()}
    prop = specs["coverage_status"]["properties"]["view"]
    assert prop["enum"] == ["brief", "full"] and prop["type"] == "string"
    assert "view" not in specs["coverage_status"]["required"]
    assert "view" not in specs["get_evidence"]["properties"]
    for name in set(brief.VIEWS) & set(specs):
        assert "view" in specs[name]["properties"]
