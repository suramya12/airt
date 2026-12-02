"""Adapter operations, registered on import via @op.

Passive adapter ops (spider, passive alerts, report/issue import) run autonomously. Active ops
(active scan, collection runs) are tagged exposure="active" and the op boundary enforces the
run's active-testing authorization before they execute. Findings are scope-checked and linked
to checklist rows by catalog/findings-map.yaml; unmapped findings stay visible for triage.
"""
from __future__ import annotations

from .. import findings
from ..common import OpError, data_root
from ..ops import op
from ..scope import load_manifest
from ..store import Store
from .burp import BurpAdapter
from .postman import PostmanAdapter
from .zap import ZapAdapter, normalize_alert


def _run_scope(store: Store, run_id: str):
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    scope = load_manifest(eng["manifest_path"])
    return run, eng, scope


def _record_alerts(store, run_id, adapter_name, mode, alerts, scope) -> dict:
    recorded, dropped, mapped = 0, 0, 0
    for a in alerts:
        na = normalize_alert(a)
        f = findings.record_finding(store, run_id, source="tool", adapter=adapter_name,
                                    live_or_fixture=mode, scope=scope, **na)
        if f.get("dropped"):
            dropped += 1
            continue
        recorded += 1
        if f.get("row_id"):
            mapped += 1
    return {"findings": recorded, "mapped_to_rows": mapped, "out_of_scope_dropped": dropped}


# ------------------------------------------------------------------ ZAP
@op(("run_id",), (), "Crawl the approved target with ZAP's spider (passive discovery).", exposure="passive")
def zap_spider(run_id):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        zap = ZapAdapter()
        mode = zap.mode()
        res = zap.spider(scope.origins[0], mode)
        urls = [u for u in res.get("urls", res.get("results", [])) if scope.check_url(u)[0]]
        store.emit(run_id, "zap.spider", {"mode": mode, "urls": len(urls)})
        return {"run_id": run_id, "adapter": "zap", "mode": mode, "in_scope_urls": len(urls)}
    finally:
        store.close()


@op(("run_id",), (), "Read ZAP's passive alerts for the target and record them as findings.",
    exposure="passive")
def zap_passive_read(run_id):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        zap = ZapAdapter()
        mode = zap.mode()
        alerts = zap.passive_alerts(scope.origins[0], mode).get("alerts", [])
        out = _record_alerts(store, run_id, "zap", mode, alerts, scope)
        return {"run_id": run_id, "adapter": "zap", "mode": mode, **out}
    finally:
        store.close()


@op(("run_id",), (), "Run a ZAP active scan against the approved target (sends attack traffic).",
    exposure="active")
def zap_active_scan(run_id):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        zap = ZapAdapter()
        mode = zap.mode()
        alerts = zap.active_alerts(scope.origins[0], mode).get("alerts", [])
        out = _record_alerts(store, run_id, "zap", mode, alerts, scope)
        store.emit(run_id, "zap.active_scan", {"mode": mode, **out})
        return {"run_id": run_id, "adapter": "zap", "mode": mode, **out}
    finally:
        store.close()


@op(("run_id", "report_path"), (), "Import a saved ZAP JSON report (offline) and record findings.",
    exposure="passive")
def zap_import_report(run_id, report_path):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        from pathlib import Path
        p = Path(report_path)
        if not p.is_file():
            raise OpError(f"report not found: {report_path}", "bad_input")
        alerts = ZapAdapter.parse_report(p.read_text(encoding="utf-8")).get("alerts", [])
        out = _record_alerts(store, run_id, "zap", "import", alerts, scope)
        store.emit(run_id, "zap.import_report", {"path": str(p), **out})
        return {"run_id": run_id, "adapter": "zap", "source": "report", **out}
    finally:
        store.close()


@op(("run_id",), (), "List findings recorded for a run, with provenance and row links.")
def list_findings(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        fs = findings.list_findings(store, run_id)
        return {"run_id": run_id, "count": len(fs),
                "findings": [{"finding_id": f["id"], "source": f["source"], "adapter": f["adapter"],
                              "live_or_fixture": f["live_or_fixture"], "title": f["title"],
                              "severity": f["severity"], "cwe": f["cwe"], "tool_ref": f["tool_ref"],
                              "row_id": f["row_id"], "url": f["url"]} for f in fs]}
    finally:
        store.close()


# ------------------------------------------------------------------ Burp / Postman
def _record_findings(store, run_id, adapter_name, mode, normalized, scope, source) -> dict:
    """Record already-normalized finding dicts (tool_ref/title/severity/cwe/url/confidence)."""
    recorded, dropped, mapped = 0, 0, 0
    for n in normalized:
        f = findings.record_finding(store, run_id, source=source, adapter=adapter_name,
                                    live_or_fixture=mode, scope=scope, **n)
        if f.get("dropped"):
            dropped += 1
            continue
        recorded += 1
        if f.get("row_id"):
            mapped += 1
    return {"findings": recorded, "mapped_to_rows": mapped, "out_of_scope_dropped": dropped}


@op(("run_id", "issues_path"), (), "Import a saved Burp issue-export XML (offline, no licence) and record findings.",
    exposure="passive")
def burp_import_issues(run_id, issues_path):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        from pathlib import Path
        p = Path(issues_path)
        if not p.is_file():
            raise OpError(f"issues file not found: {issues_path}", "bad_input")
        issues = BurpAdapter.parse_issues_xml(p.read_text(encoding="utf-8"))
        out = _record_findings(store, run_id, "burp", "import", issues, scope, "imported")
        store.emit(run_id, "burp.import_issues", {"path": str(p), **out})
        return {"run_id": run_id, "adapter": "burp", "mode": "import", **out}
    finally:
        store.close()


@op(("run_id",), (), "Run a Burp scan against the approved target (sends attack traffic).", exposure="active")
def burp_scan(run_id):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        burp = BurpAdapter()
        mode = burp.mode()
        issues = burp.scan(scope.origins[0], mode).get("issues", [])
        out = _record_findings(store, run_id, "burp", mode, issues, scope, "tool")
        store.emit(run_id, "burp.scan", {"mode": mode, **out})
        return {"run_id": run_id, "adapter": "burp", "mode": mode, **out}
    finally:
        store.close()


@op(("run_id", "collection_path"), (), "Run a Postman collection with newman and record failed assertions as findings.",
    exposure="active")
def newman_run(run_id, collection_path):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        pm = PostmanAdapter()
        mode = pm.mode()
        report = pm.run_collection(collection_path, mode)
        out = _record_findings(store, run_id, "postman", mode, PostmanAdapter.parse_report(report), scope, "tool")
        store.emit(run_id, "newman.run", {"mode": mode, **out})
        return {"run_id": run_id, "adapter": "postman", "mode": mode, **out}
    finally:
        store.close()
