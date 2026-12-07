"""Brief view: the compact shape of the few ops whose full result is too large for a model's context.

`bridge.invoke` returns `shape(name, result)` by default and the untouched result when the caller passes `view: "full"`.
The ops themselves never change. Pure functions only: no store access, no I/O. A shaper that fails on an odd key gives
the full result back, so the brief view can lose detail but never break a call.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

SMALL = 300                    # a key whose JSON is shorter than this survives untouched
MAX_EVIDENCE = 12
MAX_TARGETS = 5
MAX_MISSING = 3
TITLE_CUT = 90
MAX_NEXT_CELLS = 12            # cells of `next` a brief coverage_status lists; the rest is a count
SAY_CUT = 220
MAX_LEADS = 5                  # related leads a brief coverage_status lists; the total is a count


def _marked(note: str, body: dict) -> dict:
    return {"view": "brief", "omitted": f"{note} view: \"full\" returns everything.", **body}


def _small(value: Any) -> bool:
    return len(json.dumps(value, default=str)) < SMALL


# ---- coverage_status

_STATUS_KEEP = ("run_id", "run_status", "complete", "incomplete_because", "hard_stop", "warnings", "frontier", "pace", "note",
                "chat_spend", "waf", "packet", "tech", "surfaces")
_STATUS_OWN = {"cells", "rows", "recon", "lenses_open", "lens_groups", "impact_open", "next", "hints_open", "findings_failing_checks",
               "findings_with_open_class_cells", "findings_unvalidated", "findings_missing_report_fields",
               "related_leads"}


def _group_hints(hints: Any) -> list[dict]:
    """One entry per hint id: the text once, the first few targets and hint ids, and how many there were."""
    groups: dict[str, dict] = {}
    for h in hints or []:
        if not isinstance(h, dict):
            continue
        key = str(h.get("id") or h.get("hint_id") or "")
        g = groups.setdefault(key, {"id": h.get("id") or key, "say": None, "skill": None, "targets": [], "hint_ids": [],
                                    "count": 0})
        g["say"] = g["say"] or (str(h["say"])[:SAY_CUT] if h.get("say") else None)
        g["skill"] = g["skill"] or h.get("skill")
        g["count"] += 1
        if len(g["targets"]) < MAX_TARGETS and h.get("target") is not None:
            g["targets"].append(h["target"])
        if len(g["hint_ids"]) < MAX_TARGETS and h.get("hint_id") is not None:
            g["hint_ids"].append(h["hint_id"])
    return [{k: v for k, v in g.items() if v not in (None, "")} for g in groups.values()]


def _next_group(g: dict) -> dict:
    cells = []
    for c in g.get("cells") or []:
        missing = list(c.get("families_missing") or [])
        cell = {"param": c.get("param"), "vuln_class": c.get("vuln_class"), "skill": c.get("skill"),
                "families_missing": missing[:MAX_MISSING]}
        if len(missing) > MAX_MISSING:
            cell["families_missing_total"] = len(missing)
        if c.get("min_families") is not None:
            cell["need"] = max(0, int(c["min_families"]) - len(c.get("families_tried") or []))
        cells.append(cell)
    return {"surface_id": g.get("surface_id"), "method": g.get("method"), "example_url": g.get("example_url"), "cells": cells}


def _finding_entry(e: Any) -> Any:
    if isinstance(e, dict) and "finding_id" in e:
        return {"finding_id": e["finding_id"], "missing": e["missing"]} if e.get("missing") else e["finding_id"]
    return e


def coverage_status(r: dict) -> dict:
    out: dict[str, Any] = {k: v for k, v in r.items() if k in _STATUS_KEEP or (k not in _STATUS_OWN and _small(v))}
    cells = r.get("cells") or {}
    out["cells"] = {**{k: cells[k] for k in ("total", "by_status", "summary", "not_tested_by_reason", "family_attempts", "auto_not_applicable", "not_applicable_by") if k in cells},
                    "open_by_class": {c: s["open"] for c, s in (cells.get("by_class") or {}).items()
                                      if isinstance(s, dict) and s.get("open")}}
    out["rows"] = {k: v for k, v in (r.get("rows") or {}).items() if k != "model_testing_without_class_ids"}
    if (r.get("recon") or {}).get("open_total"):
        out["recon"] = r["recon"]
    if r.get("impact_open_total"):
        out["impact_open"] = r.get("impact_open")
    if r.get("lenses_open_total"):
        out["lenses_open"], out["lens_groups"] = r.get("lenses_open"), r.get("lens_groups")
    out["next"], left, more = [], MAX_NEXT_CELLS, 0
    for g in r.get("next") or []:
        group = _next_group(g)
        more += max(0, len(group["cells"]) - max(left, 0))
        group["cells"] = group["cells"][:max(left, 0)]
        left -= len(group["cells"])
        if group["cells"]:
            out["next"].append(group)
    if more:
        out["next_more"] = more
    if "hints_open" in r:
        out["hints_open"] = _group_hints(r["hints_open"])
    if "findings_failing_checks" in r:
        out["findings_failing_checks"] = [{"finding_id": f.get("finding_id"), "fails": [x.get("gate") for x in f.get("fails") or []]}
                                          for f in r["findings_failing_checks"]]
    for key in ("findings_with_open_class_cells", "findings_unvalidated", "findings_missing_report_fields"):
        if key in r:
            out[key] = [_finding_entry(e) for e in r[key]]
    if r.get("related_leads"):       # beside the work list: the tag, the source and the way to ask stay whole
        out["related_leads"] = [{k: x[k] for k in ("lead_id", "kind", "from_run", "scope", "lead", "to_test", "needs")
                                 if k in x} for x in r["related_leads"][:MAX_LEADS]]
    return _marked(f"Cut: per-class counts, cell playbook and depth detail, finding titles and reasons, hints grouped by id, "
                   f"related leads after the first {MAX_LEADS} (related_leads_total counts them), `next` after "
                   f"its first {MAX_NEXT_CELLS} cells (next_more counts the rest of the cells asked for).", out)


# ---- list_findings

_FINDING_KEEP = ("finding_id", "title", "severity", "review_status", "claim_level", "cwe", "url", "param", "evidence_ids",
                 "row_id")
_FINDING_IF_SET = ("duplicate_of", "likely_false_positive", "superseded_by", "severity_note", "chained_from",
                   "about_url")
_REPORT_FIELDS = ("observation", "impact", "scenario", "remediation", "references")


def _finding_line(f: dict) -> dict:
    out = {k: f[k] for k in _FINDING_KEEP if f.get(k) is not None}
    out.update({k: f[k] for k in _FINDING_IF_SET if f.get(k) not in (None, "", [], {}, False)})
    out["instances"] = len(f.get("instances") or [])
    out["screenshots"] = len(f.get("screenshots") or [])
    out["missing"] = [k for k in _REPORT_FIELDS if not f.get(k)]
    return out


def list_findings(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k != "findings"}
    out["findings"] = [_finding_line(f) for f in r.get("findings") or []]
    return _marked("Cut: report prose, instance lists, review notes, CVSS.", out)


# ---- critique_findings

def _not_pass(gates: Any) -> list[dict]:
    return [g for g in gates or [] if isinstance(g, dict) and g.get("result") != "PASS"]


def critique_findings(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k not in ("findings", "run_gates")}
    lines = []
    for f in r.get("findings") or []:
        gates = f.get("gates") or []
        lines.append({"finding_id": f.get("finding_id"), "title": str(f.get("title") or "")[:TITLE_CUT],
                      "severity": f.get("severity"), "review_status": f.get("review_status"),
                      "claim_level": f.get("claim_level"), "vuln_class": f.get("vuln_class"),
                      "fails": [{"gate": g.get("gate"), "reason": g.get("reason")} for g in _not_pass(gates)],
                      "gates_passed": sum(1 for g in gates if isinstance(g, dict) and g.get("result") == "PASS")})
    out["findings"] = lines
    gates = r.get("run_gates") or []
    out["run_gates"] = [{k: v for k, v in g.items() if k != "name"} for g in _not_pass(gates)]
    out["run_gates_passed"] = len(gates) - len(out["run_gates"])
    return _marked("Cut: passing gates (counted), gate names.", out)


# ---- doctor

def doctor(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k in ("version", "ok") or (k not in ("checks", "optional") and _small(v))}
    checks = [c for c in r.get("checks") or [] if isinstance(c, dict)]
    out["checks"] = [c for c in checks if not c.get("ok")]
    out["checks_ok"] = len(checks) - len(out["checks"])
    optional = [o for o in r.get("optional") or [] if isinstance(o, dict)]
    out["optional_missing"] = [o.get("name") for o in optional if not o.get("ok")]
    out["optional_present"] = [o.get("name") for o in optional if o.get("ok")]
    return _marked("Cut: passing checks (counted) and optional tool detail.", out)


# ---- sweep_surface, sweep_param

def _evidence_ids(node: Any, found: list[str] | None = None) -> list[str]:
    """Distinct evidence ids in first-seen order, from keys named evidence, evidence_id and evidence_ids."""
    found = [] if found is None else found

    def take(v: Any) -> None:
        if isinstance(v, str):
            if v.startswith("EV-") and v not in found:
                found.append(v)
        elif isinstance(v, (list, tuple)):
            for x in v:
                take(x)
        elif isinstance(v, dict):
            for x in v.values():
                take(x)

    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("evidence", "evidence_id", "evidence_ids"):
                take(v)
            else:
                _evidence_ids(v, found)
    elif isinstance(node, (list, tuple)):
        for x in node:
            _evidence_ids(x, found)
    return found


def _family_split(families: Any) -> dict:
    signals, not_swept, quiet = [], [], 0
    for f in families or []:
        if not isinstance(f, dict):
            continue
        verdict = f.get("verdict")
        if verdict in ("candidate", "lead"):
            signals.append({"family": f.get("family"), "verdict": verdict, "reason": f.get("reason"),
                            "evidence": _evidence_ids(f)[:MAX_EVIDENCE]})
        elif verdict in ("not_swept", "blocked"):
            not_swept.append({"family": f.get("family"), "reason": f.get("reason")})
        else:
            quiet += 1
    return {"signals": signals, "not_swept": not_swept, "families_no_signal": quiet,
            "evidence": _evidence_ids(families)[:MAX_EVIDENCE]}


def sweep_surface(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k != "cells"}
    out["cells"] = [{**{k: c.get(k) for k in ("param", "test_class", "verdict", "candidates", "leads")},
                     **_family_split(c.get("families"))} for c in r.get("cells") or [] if isinstance(c, dict)]
    return _marked("Cut: each family's tried entries, signal detail and expectations; signals, unswept families and evidence ids are listed.", out)


def sweep_param(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k != "families"}
    out.update(_family_split(r.get("families")))
    return _marked("Cut: each family's tried entries, signal detail and expectations; signals, unswept families and evidence ids are listed.", out)


# ---- record_coverage

def record_coverage(r: dict) -> dict:
    out = {k: v for k, v in r.items() if k not in ("next", "packet", "hints")}
    if "hints" in r:
        out["hints"] = _group_hints(r["hints"])
    return _marked("Cut: next cells and work packet (see coverage_status); hints grouped by id.", out)


VIEWS: dict[str, Callable[[dict], dict]] = {
    "coverage_status": coverage_status, "list_findings": list_findings, "critique_findings": critique_findings,
    "doctor": doctor, "sweep_surface": sweep_surface, "sweep_param": sweep_param, "record_coverage": record_coverage,
}


def shape(name: str, result: dict) -> dict:
    """The brief of `result` for op `name`; `result` itself for another op, a non-dict, or when shaping fails."""
    fn = VIEWS.get(name)
    if fn is None or not isinstance(result, dict):
        return result
    try:
        out = fn(result)
        return out if isinstance(out, dict) and out.get("view") == "brief" and out.get("omitted") else result
    except Exception:
        return result
