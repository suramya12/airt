"""Score an AIRT run against the lab's ground truth (lab/ground-truth.yaml).

    python lab/score.py --report <run folder>/findings.json --target infra
    python lab/score.py --spread result-1.json result-2.json result-3.json

A finding counts for an issue when the class fits, the place fits and, where the issue asks for it, the words
fit. The rules are written out at the top of ground-truth.yaml. Only the findings file is read: the scorer knows
nothing the report does not say.

    found              the issue has a matching finding that AIRT's own re-check validated (or the analyst confirmed)
    found_unvalidated  the issue has a matching finding, and none of them was validated
    missed             no finding matches
    false_positives    findings that match no planted issue and nothing on the tolerated list
    duplicates         further findings on an issue that already has one
"""
import argparse
import json
import re
import statistics
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

LAB = Path(__file__).resolve().parent
KIT = LAB.parent
SCHEMA = "airt.lab-score/1"
LIVE = ("proposed", "validated", "confirmed")          # review states that are a claim of the run
PROVED = ("validated", "confirmed")


def load_truth(path: Path = LAB / "ground-truth.yaml") -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def cwe_classes(rules_path: Path = KIT / "airt" / "catalog" / "coverage-rules.yaml") -> dict[str, set[str]]:
    """CWE number -> the vulnerability classes AIRT files it under. One CWE can belong to several classes."""
    rules = yaml.safe_load(Path(rules_path).read_text(encoding="utf-8")) or {}
    out: dict[str, set[str]] = {}
    for cwe, name in (rules.get("cwe_class") or {}).items():
        out.setdefault(str(cwe), set()).add(str(name))
    for name, spec in (rules.get("classes") or {}).items():
        for cwe in (spec or {}).get("cwe") or []:
            out.setdefault(str(cwe), set()).add(str(name))
    return out


def _cwe(value) -> str:
    m = re.search(r"\d+", str(value or ""))
    return m.group(0) if m else ""


def _urls(finding: dict) -> list[tuple[str, str]]:
    """(url, param) of every affected place the finding names."""
    places = [(str(i.get("url") or ""), str(i.get("param") or "")) for i in finding.get("instances") or []]
    if finding.get("url"):
        places.append((str(finding["url"]), str(finding.get("param") or "")))
    return [p for p in places if p[0]]


def finding_assets(finding: dict, truth: dict) -> set[str]:
    """Host and service surfaces the finding is about: the ones its recon evidence covers, and the ones its URLs
    point at (host:<name>, and svc:<address>:<port> through the lab's host table)."""
    out = {str(a) for a in finding.get("assets") or []}
    hosts = (truth.get("lab") or {}).get("hosts") or {}
    for url, _ in _urls(finding):
        sp = urlsplit(url)
        if not sp.hostname:
            continue
        port = sp.port or (443 if sp.scheme == "https" else 80)
        out.add(f"host:{sp.hostname}")
        out.add(f"svc:{hosts.get(sp.hostname, sp.hostname)}:{port}")
    return out


def finding_classes(finding: dict, by_cwe: dict[str, set[str]]) -> set[str]:
    out = set(by_cwe.get(_cwe(finding.get("cwe")), set()))
    for extra in finding.get("classes") or []:           # a runner may state the class of the closed cell
        out.add(str(extra))
    return out


def _text(finding: dict) -> str:
    return " ".join(str(finding.get(k) or "") for k in ("title", "description", "observation"))


def matches(finding: dict, issue: dict, truth: dict, by_cwe: dict[str, set[str]]) -> bool:
    if not set(issue.get("class") or []) & finding_classes(finding, by_cwe):
        return False
    where = issue.get("where") or {}
    if where.get("path"):
        hits = [(u, p) for u, p in _urls(finding) if re.search(where["path"], urlsplit(u).path or "/")]
        if not hits:
            return False
        named = {p for _, p in hits if p}
        if where.get("param") and named and where["param"] not in named:
            return False
    if where.get("assets") and not set(where["assets"]) & finding_assets(finding, truth):
        return False
    if where.get("text") and not re.search(where["text"], _text(finding)):
        return False
    return True


def tolerated(finding: dict, target: str, truth: dict, by_cwe: dict[str, set[str]]) -> bool:
    classes = finding_classes(finding, by_cwe)
    for t in truth.get("tolerated") or []:
        if t.get("target") not in ("*", target) or not set(t.get("class") or []) & classes:
            continue
        if t.get("layer") and (finding.get("layer") or "application") != t["layer"]:
            continue
        if t.get("assets") and not set(t["assets"]) & finding_assets(finding, truth):
            continue
        return True
    return False


def score(report: dict, truth: dict, target: str, by_cwe: dict[str, set[str]] | None = None, **meta) -> dict:
    """Match the findings of one run against the issues planted on `target`."""
    by_cwe = cwe_classes() if by_cwe is None else by_cwe
    if target not in (truth.get("targets") or {}):
        raise SystemExit(f"unknown target {target!r}; ground truth has {sorted(truth.get('targets') or {})}")
    mine = [i for i in truth["issues"] if i["target"] == target]
    others = [i for i in truth["issues"] if i["target"] != target]
    hits: dict[str, list[dict]] = {i["id"]: [] for i in mine}
    false_positives, tolerated_, outside, duplicates = [], [], [], []
    claims = [f for f in report.get("findings") or []
              if f.get("review_status") in LIVE and not f.get("superseded_by")]
    for f in claims:
        brief = {"finding_id": f.get("finding_id"), "title": f.get("title"),
                 "validated": f.get("review_status") in PROVED}
        fits = [i for i in mine if matches(f, i, truth, by_cwe)]
        if fits:
            free = [i for i in fits if not hits[i["id"]]] or fits[:1]
            if hits[free[0]["id"]]:
                duplicates.append({**brief, "issue": free[0]["id"]})
            hits[free[0]["id"]].append(brief)
        elif any(matches(f, i, truth, by_cwe) for i in others):
            outside.append(brief)                         # true of the lab, planted on another target
        elif tolerated(f, target, truth, by_cwe):
            tolerated_.append(brief)
        else:
            false_positives.append(brief)
    found = [k for k, v in hits.items() if any(h["validated"] for h in v)]
    unvalidated = [k for k, v in hits.items() if v and not any(h["validated"] for h in v)]
    missed = [k for k, v in hits.items() if not v]
    claimed = len(found) + len(unvalidated)
    return {"schema": SCHEMA, "target": target, **{k: v for k, v in meta.items() if v is not None},
            "issues_total": len(mine), "findings_total": len(claims),
            "found": found, "found_unvalidated": unvalidated, "missed": missed,
            "false_positives": false_positives, "duplicates": duplicates, "tolerated": tolerated_,
            "outside_target": outside,
            "recall": round(len(found) / len(mine), 3) if mine else None,
            "precision": round(claimed / (claimed + len(false_positives)), 3) if claimed + len(false_positives) else None,
            "matched": {k: [h["finding_id"] for h in v] for k, v in hits.items() if v}}


def spread(results: list[dict]) -> dict:
    """The same target and model, run several times: the range of every number and how stable each issue is."""
    if not results:
        raise SystemExit("no results to compare")
    if len({(r["target"], r.get("model")) for r in results}) != 1:
        raise SystemExit("the results are of different targets or models")

    def line(values):
        values = [v for v in values if v is not None]
        return {"min": min(values), "median": statistics.median(values), "max": max(values)} if values else None

    ids = sorted({i for r in results for i in r["found"] + r["found_unvalidated"] + r["missed"]})
    times = {i: sum(i in r["found"] for r in results) for i in ids}
    return {"schema": SCHEMA + "-spread", "target": results[0]["target"], "model": results[0].get("model"),
            "runs": len(results), "issues_total": results[0]["issues_total"],
            "found": line([len(r["found"]) for r in results]),
            "false_positives": line([len(r["false_positives"]) for r in results]),
            "seconds": line([r.get("seconds") for r in results]),
            "tokens": line([r.get("tokens") for r in results]),
            "cost_usd": line([r.get("cost_usd") for r in results]),
            "found_every_run": [i for i in ids if times[i] == len(results)],
            "found_some_runs": [i for i in ids if 0 < times[i] < len(results)],
            "found_never": [i for i in ids if times[i] == 0]}


def table(result: dict) -> str:
    rows = [("target", result["target"]), ("model", result.get("model") or "none (scripted)"),
            ("planted issues", result["issues_total"]), ("found", len(result["found"])),
            ("found, not validated", len(result["found_unvalidated"])), ("missed", len(result["missed"])),
            ("false positives", len(result["false_positives"])), ("duplicates", len(result["duplicates"])),
            ("seconds", result.get("seconds", "-")), ("tokens", result.get("tokens", "-")),
            ("cost (USD)", result.get("cost_usd", "-"))]
    width = max(len(k) for k, _ in rows)
    out = [f"{k.ljust(width)}  {v}" for k, v in rows]
    if result["missed"]:
        out.append("missed: " + ", ".join(result["missed"]))
    for fp in result["false_positives"]:
        out.append(f"false positive: {fp['finding_id']} {fp['title']}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Score an AIRT run against the lab's ground truth.")
    ap.add_argument("--report", help="findings.json of the run (build_report writes it)")
    ap.add_argument("--target", help="the ground-truth target the run was pointed at")
    ap.add_argument("--truth", default=str(LAB / "ground-truth.yaml"))
    ap.add_argument("--out", help="write the result as JSON to this file")
    ap.add_argument("--model")
    ap.add_argument("--commit")
    ap.add_argument("--seconds", type=float)
    ap.add_argument("--tokens", type=int)
    ap.add_argument("--cost", type=float, dest="cost_usd")
    ap.add_argument("--spread", nargs="+", metavar="RESULT", help="result files of repeated runs to compare")
    a = ap.parse_args(argv)
    if a.spread:
        out = spread([json.loads(Path(p).read_text(encoding="utf-8")) for p in a.spread])
        print(json.dumps(out, indent=1))
    else:
        if not a.report or not a.target:
            ap.error("--report and --target are required")
        out = score(json.loads(Path(a.report).read_text(encoding="utf-8")), load_truth(Path(a.truth)), a.target,
                    model=a.model, commit=a.commit, seconds=a.seconds, tokens=a.tokens, cost_usd=a.cost_usd)
        print(table(out))
    if a.out:
        Path(a.out).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
