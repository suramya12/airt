"""Read-only comparison of two runs of the same client: which endpoints are new, gone or still there, which
vulnerability classes were tested before but not now, and which earlier findings have no retest.

It never copies coverage, permissions or scope from one run to the other: a surface seen in an old run still
needs the current manifest's authorization."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from . import coverage
from .common import OpError, data_root
from .ops import _truthy, op
from .scope import load_manifest
from .store import Store

TESTED = ("tested_clean", "vulnerable")


def _client(store: Store, run) -> str | None:
    """The manifest's `client`, else the engagement name prefix (the part before the first - or _)."""
    scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
    explicit = str(scope.data.get("client") or "").strip().lower()
    if explicit:
        return explicit
    parts = re.split(r"[-_]", scope.engagement_id.strip().lower(), maxsplit=1)
    return parts[0] if len(parts) == 2 and parts[0] else None


def _key(method: str, template: str) -> str:
    return f"{str(method).upper()} {coverage.path_template(template)}"


def _surfaces(store: Store, run_id: str) -> dict:
    return {r["id"]: _key(r["method"], r["path_template"]) for r in store.conn.execute(
        "SELECT id,method,path_template FROM surface WHERE run_id=?", (run_id,))}


def _tested(store: Store, run_id: str, ids: dict) -> dict:
    """(surface key, class) -> True when some cell was tested clean or found vulnerable."""
    out: dict = {}
    for r in store.conn.execute("SELECT surface_id,vuln_class,status FROM coverage WHERE run_id=?", (run_id,)):
        k = (ids.get(r["surface_id"]), r["vuln_class"])
        if k[0]:
            out[k] = out.get(k, False) or r["status"] in TESTED
    return out


def compare(store: Store, run_a: str, run_b: str) -> dict:
    if run_a == run_b:
        raise OpError("compare two different runs", "bad_input")
    ra, rb = store.get_run(run_a), store.get_run(run_b)
    ca, cb = _client(store, ra), _client(store, rb)
    if not ca or not cb:
        raise OpError("cannot tell which client these runs belong to: set `client` in both manifests", "client_unknown")
    if ca != cb:
        raise OpError(f"the runs belong to different clients ('{ca}' and '{cb}'); nothing is compared",
                      "different_client")
    ids_a, ids_b = _surfaces(store, run_a), _surfaces(store, run_b)
    a, b = set(ids_a.values()), set(ids_b.values())
    ta, tb = _tested(store, run_a, ids_a), _tested(store, run_b, ids_b)
    diffs = sorted(({"surface": s, "vuln_class": c, "in_b": "not tested" if (s, c) in tb else "no cell"}
                    for (s, c), done in ta.items() if done and s in b and not tb.get((s, c))),
                   key=lambda x: (x["surface"], x["vuln_class"]))
    retested = {r["finding_id"] for r in store.conn.execute("SELECT finding_id FROM retests WHERE retest_run_id=?",
                                                            (run_b,))}
    open_findings = []
    for f in store.conn.execute("SELECT * FROM findings WHERE run_id=? AND review_status IN ('validated','confirmed') "
                                "ORDER BY rowid", (run_a,)):
        if f["id"] in retested:
            continue
        for i in store.conn.execute("SELECT method,url FROM finding_instances WHERE finding_id=? AND status!="
                                    "'false_positive'", (f["id"],)):
            key = _key(i["method"] or "GET", urlsplit(i["url"] or "").path or "/")
            if key in b:
                open_findings.append({"finding_id": f["id"], "title": f["title"], "severity": f["severity"],
                                      "surface": key})
                break
    return {"run_a": run_a, "run_b": run_b, "client": ca,
            "surfaces": {"new_in_b": sorted(b - a), "gone_in_b": sorted(a - b), "in_both": sorted(a & b)},
            "counts": {"new_in_b": len(b - a), "gone_in_b": len(a - b), "in_both": len(a & b)},
            "coverage_differences": diffs, "findings_without_retest": open_findings,
            "note": "read-only: nothing was copied between the runs; surfaces seen in run A still need run B's "
                    "own manifest authorization"}


def _markdown(res: dict) -> str:
    def block(title, items):
        return [f"## {title}", ""] + ([f"- `{x}`" for x in items] if items else ["- none"]) + [""]
    out = [f"# Run comparison: {res['run_a']} vs {res['run_b']}", "", f"Client: {res['client']}", ""]
    out += block("New in B", res["surfaces"]["new_in_b"]) + block("Gone in B", res["surfaces"]["gone_in_b"])
    out += block("In both", res["surfaces"]["in_both"])
    out += block("Tested in A, not in B", [f"{x['surface']} / {x['vuln_class']} ({x['in_b']})"
                                          for x in res["coverage_differences"]])
    out += block("Findings from A whose surface still exists in B and have no retest",
                 [f"{x['finding_id']} {x['title']} ({x['severity']}) on {x['surface']}"
                  for x in res["findings_without_retest"]])
    return "\n".join(out).replace("|", "\\|") + "\n"


@op(("run_a", "run_b"), ("write_markdown",),
    "Read-only comparison of two runs of the same client (manifest `client`, else the engagement name prefix; "
    "different or unknown clients are refused). Surfaces are matched by method and path template (numeric and "
    "UUID-like segments become {id}): new in B, gone in B, in both; classes tested in A but not in B; findings "
    "from A whose surface still exists in B and have no retest. write_markdown=true also writes "
    "compare-<run_a>.md into run B's export folder. Copies no coverage, permission or scope.")
def compare_runs(run_a, run_b, write_markdown=False):
    store = Store(data_root())
    try:
        res = compare(store, str(run_a).strip(), str(run_b).strip())
        if _truthy(write_markdown):
            folder = store.data_root / "exports" / res["run_b"]
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / f"compare-{res['run_a']}.md"
            path.write_text(_markdown(res), encoding="utf-8")
            res["markdown"] = str(path)
        store.emit(res["run_b"], "runs.compared", {"run_a": res["run_a"], "counts": res["counts"]})
        return json.loads(json.dumps(res))
    finally:
        store.close()
