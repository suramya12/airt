"""Adapter operations, registered on import via @op.

Passive adapter ops (spider, passive alerts, report/issue import) run autonomously. Active ops
(active scan, collection runs) are tagged exposure="active" and the op boundary enforces the
run's active-testing authorization before they execute. Findings are scope-checked and linked
to checklist rows by catalog/findings-map.yaml; unmapped findings stay visible for triage.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from .. import coverage, evidence, findings
from ..common import OpError, data_root, sha256_bytes
from ..handoff import hint_on_unavailable
from ..ops import op
from ..proxy import ScopeProxy
from ..scope import load_manifest
from ..store import Store
from . import har
from .burp import BurpAdapter, parse_items_xml
from .postman import PostmanAdapter
from .zap import ZapAdapter, normalize_alert


def _run_scope(store: Store, run_id: str):
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    scope = load_manifest(eng["manifest_path"])
    return run, eng, scope


def _record_scanner_alerts(store, run_id, adapter, mode, source, alerts, scope, normalize) -> dict:
    recorded = dropped = duplicates = mapped = mapped_alerts = 0
    with store.tx():
        for raw in alerts:
            digest = sha256_bytes(json.dumps(raw, sort_keys=True, separators=(",", ":")).encode())
            f = findings.record_scanner_alert(store, run_id, adapter, mode, source, scope, normalize(raw), digest)
            if f.get("dropped"):
                dropped += 1
                continue
            duplicates += int(f["merged"])
            recorded += int(not f["merged"])
            mapped_alerts += int(bool(f.get("row_id")))
            mapped += int(bool(f.get("row_id")) and not f["merged"])
    return {"source_alerts": len(alerts), "findings": recorded, "duplicates_merged": duplicates,
            "mapped_to_rows": mapped, "mapped_alerts": mapped_alerts, "out_of_scope_dropped": dropped}


def _record_alerts(store, run_id, adapter_name, mode, alerts, scope) -> dict:
    recorded, dropped, duplicates, mapped = 0, 0, 0, 0
    with store.tx():
        for a in alerts:
            na = normalize_alert(a)
            digest = sha256_bytes(json.dumps(a, sort_keys=True, separators=(",", ":")).encode())
            if scope.check_url(na["url"])[0] and store.conn.execute(
                    "SELECT 1 FROM zap_alert_keys WHERE run_id=? AND mode=? AND digest=?",
                    (run_id, mode, digest)).fetchone():
                duplicates += 1
                continue
            f = findings.record_finding(store, run_id, source="tool", adapter=adapter_name,
                                        live_or_fixture=mode, scope=scope, merge_duplicates=True, **na)
            if f.get("dropped"):
                dropped += 1
                continue
            if f.get("merged"):                       # same CWE/title + URL path + param as an earlier finding
                store.insert("zap_alert_keys", dict(run_id=run_id, mode=mode, digest=digest,
                                                    finding_id=f["duplicate_of"]), replace=True)
                duplicates += 1
                continue
            store.insert("zap_alert_keys", dict(run_id=run_id, mode=mode, digest=digest, finding_id=f["id"]))
            recorded += 1
            if f.get("row_id"):
                mapped += 1
    return {"source_alerts": len(alerts), "findings": recorded, "duplicates_merged": duplicates,
            "mapped_to_rows": mapped, "out_of_scope_dropped": dropped}


ZAP_TASK = ("In the ZAP desktop app, run the scan or spider the analyst asked for on the in-scope target only, then "
            "export the report (Report > Generate Report, JSON) into the drop folder.")
BURP_TASK = ("Burp Community has no scanner. In Burp, use Proxy history for in-scope pages only, select the items "
             "that matter, choose Save items and save the XML into the drop folder; or test one request in Repeater "
             "and save a screenshot there.")
NEWMAN_TASK = ("newman is not installed. In Postman, run the collection against the in-scope target only and export "
               "the run results (JSON) into the drop folder.")
DEFAULT_MAX_MINUTES = 30      # ZAP scan cap when the manifest sets no budgets.max_minutes


def _scan_guard(store: Store, run_id: str, scope):
    """Refuse to start while the run is not active or out of window; return a callable that gives the
    reason to stop a running ZAP scan (pause/stop, window, max_minutes) or None."""
    if store.run_status(run_id) in ("paused", "stopping", "stopped"):
        raise OpError(f"run {run_id} is {store.run_status(run_id)}; no scan starts until it is resumed",
                      "run_not_active")
    ok, why = scope.check_window()
    if not ok:
        raise OpError(why, "out_of_window")
    cap_s = float(scope.budgets.get("max_minutes") or DEFAULT_MAX_MINUTES) * 60
    t0 = time.monotonic()

    def should_stop():
        status = store.run_status(run_id)
        if status in ("paused", "stopping", "stopped"):
            return f"run {status}"
        ok, why = scope.check_window()
        if not ok:
            return why
        if time.monotonic() - t0 > cap_s:
            return "max_minutes budget exhausted"
        return None
    return should_stop


@op(("run_id",), ("allow_fixture",),
    "Start a ZAP spider on the approved target inside an AIRT-made ZAP context (manifest origins and "
    "paths), wait for it, and count the in-scope URLs it found. ZAP's own traffic does not pass AIRT's "
    "scope proxy or request budget; the context keeps it in scope.", exposure="passive")
def zap_spider(run_id, allow_fixture=False):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        zap = ZapAdapter()
        with hint_on_unavailable(run_id, "zap", ZAP_TASK):
            mode = zap.mode(allow_fixture)
        ctx = stopped = None
        if mode == "live":
            should_stop = _scan_guard(store, run_id, scope)
            ctx = zap.ensure_context(run_id, scope)
            store.emit(run_id, "zap.context", {"name": ctx["name"], "include": ctx["include"],
                                               "exclude": ctx["exclude"]})
        res = zap.spider(scope.primary_origin, mode, ctx, should_stop if mode == "live" else None)
        stopped = res.get("stopped")
        results = res.get("urls", res.get("results", []))
        urls = [u for u in results if scope.check_url(u)[0]]
        coverage.add_urls(store, scope, run_id, [("GET", u) for u in urls], "zap")
        store.emit(run_id, "zap.spider", {"mode": mode, "urls": len(urls), "stopped": stopped})
        return {"run_id": run_id, "adapter": "zap", "mode": mode, "in_scope_urls": len(urls),
                "scan_started": mode == "live", "stopped_reason": stopped,
                "context": ctx["name"] if ctx else None, "source_alerts": 0, "findings": 0,
                "duplicates_merged": 0, "out_of_scope_dropped": len(results) - len(urls)}
    finally:
        store.close()


@op(("run_id",), ("allow_fixture",), "Read ZAP's passive alerts for the target and record them as findings.",
    exposure="passive")
def zap_passive_read(run_id, allow_fixture=False):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        zap = ZapAdapter()
        with hint_on_unavailable(run_id, "zap", ZAP_TASK):
            mode = zap.mode(allow_fixture)
        alerts = zap.passive_alerts(scope.primary_origin, mode).get("alerts", [])
        out = _record_scanner_alerts(store, run_id, "zap", mode, "tool", alerts, scope, normalize_alert)
        store.emit(run_id, "zap.passive_read", {"mode": mode, **out})
        return {"run_id": run_id, "adapter": "zap", "mode": mode, **out}
    finally:
        store.close()


@op(("run_id",), ("allow_fixture",),
    "Start a ZAP active scan (sends attack traffic) on the approved target inside an AIRT-made ZAP "
    "context, wait for it, and import its alerts as findings. ZAP's own traffic does not pass AIRT's "
    "scope proxy or request budget; the context keeps it in scope.", exposure="active")
def zap_active_scan(run_id, allow_fixture=False):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        zap = ZapAdapter()
        with hint_on_unavailable(run_id, "zap", ZAP_TASK):
            mode = zap.mode(allow_fixture)
        ctx = should_stop = None
        if mode == "live":
            should_stop = _scan_guard(store, run_id, scope)
            ctx = zap.ensure_context(run_id, scope)
            store.emit(run_id, "zap.context", {"name": ctx["name"], "include": ctx["include"],
                                               "exclude": ctx["exclude"]})
        res = zap.active_alerts(scope.primary_origin, mode, ctx, should_stop)
        out = _record_alerts(store, run_id, "zap", mode, res.get("alerts", []), scope)
        store.emit(run_id, "zap.active_scan", {"mode": mode, "stopped": res.get("stopped"), **out})
        return {"run_id": run_id, "adapter": "zap", "mode": mode, "scan_started": mode == "live",
                "stopped_reason": res.get("stopped"), "context": ctx["name"] if ctx else None, **out}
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
        out = _record_scanner_alerts(store, run_id, "zap", "import", "tool", alerts, scope, normalize_alert)
        store.emit(run_id, "zap.import_report", {"path": str(p), **out})
        return {"run_id": run_id, "adapter": "zap", "source": "report", **out}
    finally:
        store.close()


@op(("run_id",), ("status", "severity", "source_kind", "finding_ids"),
    "List findings recorded for a run, with provenance, review status and row links. Filters: status "
    "(proposed, validated, model_false_positive, confirmed, false_positive, duplicate), severity, "
    "source_kind (tool, model, analyst), finding_ids (a list or comma-separated ids: only those findings). "
    "Duplicates are listed under the finding they repeat.")
def list_findings(run_id, status=None, severity=None, source_kind=None, finding_ids=None):
    from ..review import id_list
    only = set(id_list(finding_ids, "finding_ids"))
    store = Store(data_root())
    try:
        store.get_run(run_id)
        shown = findings.demonstrated_ids(store, run_id)
        views = [findings.finding_view(f, shown) for f in findings.list_findings(store, run_id)]
        from ..retest import remediation_status
        for v in views:
            v["remediation_status"] = remediation_status(store, v["finding_id"])
            v["instances"] = [{k: i[k] for k in ("instance_id", "method", "url", "param", "status")}
                              for i in findings.list_instances(store, v["finding_id"])]
            if v["source_kind"] == "tool":
                v["alerts_by_url"] = findings.scanner_counts(store, v["finding_id"])
        counts: dict = {}
        for v in views:
            counts[v["review_status"]] = counts.get(v["review_status"], 0) + 1
        want = {k: str(v).strip().lower() for k, v in (("review_status", status), ("severity", severity),
                                                       ("source_kind", source_kind)) if v not in (None, "")}
        keep = [v for v in views if all(str(v[k]).strip().lower() == w for k, w in want.items())
                and (not only or v["finding_id"] in only)]
        if "review_status" in want:                                   # asked for a status: flat list
            return {"run_id": run_id, "count": len(keep), "counts_by_status": counts, "findings": keep}
        originals = [v for v in keep if v["review_status"] != "duplicate"]
        by_id = {v["finding_id"]: v for v in originals}
        for v in originals:
            v["duplicates"] = []
        loose = []
        for v in keep:
            if v["review_status"] == "duplicate":
                (by_id[v["duplicate_of"]]["duplicates"] if v["duplicate_of"] in by_id else loose).append(v)
        return {"run_id": run_id, "count": len(originals) + len(loose), "counts_by_status": counts,
                "findings": originals + loose}
    finally:
        store.close()


# ------------------------------------------------------------------ Burp / Postman
def _record_findings(store, run_id, adapter_name, mode, normalized, scope, source) -> dict:
    """Record already-normalized finding dicts (tool_ref/title/severity/cwe/url/confidence)."""
    recorded, dropped, duplicates, mapped = 0, 0, 0, 0
    with store.tx():
        for n in normalized:
            f = findings.record_finding(store, run_id, source=source, adapter=adapter_name,
                                        live_or_fixture=mode, scope=scope, merge_duplicates=True, **n)
            if f.get("dropped"):
                dropped += 1
            elif f.get("merged"):
                duplicates += 1
            else:
                recorded += 1
                if f.get("row_id"):
                    mapped += 1
    return {"source_alerts": len(normalized), "findings": recorded, "duplicates_merged": duplicates,
            "mapped_to_rows": mapped, "out_of_scope_dropped": dropped}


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
        out = _record_scanner_alerts(store, run_id, "burp", "import", "imported", issues, scope, dict)
        store.emit(run_id, "burp.import_issues", {"path": str(p), **out})
        return {"run_id": run_id, "adapter": "burp", "mode": "import", **out}
    finally:
        store.close()


LIST_CAP = 200
MAX_ITEMS_FILE = 50 * 1024 * 1024


def import_items(store: Store, run, scope, data: bytes, source: str, session=None) -> dict:
    """Record the in-scope items of a Burp 'Save items' export as traffic evidence (one per item)."""
    from .. import capture
    run_id = run["run_id"]
    parsed, total = parse_items_xml(data)
    cap = capture.plan(store, run, scope, session)
    if cap and cap["enabled"]:
        capture.collect_items(cap, data, scope)
    listed, dropped = [], 0
    for it in parsed:
        if not it["url"] or not scope.check_url(it["url"])[0]:
            dropped += 1
            continue
        observation = {"source": "burp_items", "imported_via": source,
                       "request": {"method": it["method"], "url": it["url"], **it["request"]},
                       "response": {"status": it["status"], "length": it["length"], "mime": it["mime"],
                                    **it["response"]}}
        rec = evidence.store_json(store.data_root, observation, adapter="burp_items", run_id=run_id, row_id="",
                                  environment=scope.environment, build=run["build"], account_alias="anonymous",
                                  extra={"author": "imported"})
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                          "row_id", "ts_utc")}, replace=True)
        p = urlsplit(it["url"])
        try:                                   # imported traffic joins the coverage surface
            names = [x["name"] if isinstance(x, dict) else str(x) for x in (it["params"] or [])]
            coverage.register_surface(store, scope, run_id, it["method"], it["url"],
                                      [{"name": n, "location": "query" if it["method"] == "GET" else "body"}
                                       for n in names], "burp_items", rec["id"])
        except Exception:
            pass
        listed.append({"evidence_id": rec["id"], "method": it["method"], "path": p.path or "/",
                       "status": it["status"], "length": it["length"], "params": it["params"]})
    over = max(0, total - len(parsed))
    store.emit(run_id, "burp.import_items", {"via": source, "items": total, "imported": len(listed),
                                             "dropped_out_of_scope": dropped, "over_cap": over})
    out = {"run_id": run_id, "adapter": "burp", "mode": "import", "items_in_file": total,
           "imported": len(listed), "dropped_out_of_scope": dropped, "items_over_cap_ignored": over,
           "items": listed[:LIST_CAP], "list_truncated": len(listed) > LIST_CAP,
           "note": "imported traffic is evidence, not a verdict; build your own requests with send_request"}
    if cap:
        out.update(capture.commit(store, run_id, cap))
    return out


@op(("run_id", "items_path"), ("session",),
    "Import a Burp 'Save items' XML (Proxy > HTTP history or Target > Site map; base64 or plain; Community "
    "can export it). In-scope items become traffic evidence (headers and bodies up to 256 KB, cookie and "
    "Authorization values withheld); out-of-scope items are dropped and counted. Returns a compact list "
    "(evidence id, method, path, status, length, parameter names) to pick targets from. With session=<name> "
    "(only when the manifest sets autonomy.import_sessions and the run is approved) the in-scope cookies of the "
    "capture are kept in the host-side session jar captured:<name>; values are never shown. Otherwise the result "
    "says session_import: disabled and why.", exposure="passive")
def burp_import_items(run_id, items_path, session=None):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        from pathlib import Path
        p = Path(items_path)
        if not p.is_file():
            raise OpError(f"items file not found: {items_path}", "bad_input")
        if p.stat().st_size > MAX_ITEMS_FILE:
            raise OpError(f"items file is larger than {MAX_ITEMS_FILE} bytes", "bad_input")
        return import_items(store, run, scope, p.read_bytes(), "file", session)
    finally:
        store.close()


@op(("run_id",), ("allow_fixture",), "Run a Burp scan against the approved target (sends attack traffic).", exposure="active")
def burp_scan(run_id, allow_fixture=False):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        burp = BurpAdapter()
        with hint_on_unavailable(run_id, "burp", BURP_TASK):
            mode = burp.mode(allow_fixture)
        issues = burp.scan(scope.primary_origin, mode).get("issues", [])
        out = _record_findings(store, run_id, "burp", mode, issues, scope, "tool")
        store.emit(run_id, "burp.scan", {"mode": mode, **out})
        return {"run_id": run_id, "adapter": "burp", "mode": mode, **out}
    finally:
        store.close()


@op(("run_id", "path"), ("row_id", "session"),
    "Import a HAR 1.2 file exported from browser DevTools or another proxy (offline). In-scope exchanges become "
    "traffic evidence (adapter har) and join the coverage matrix with provenance traffic; out-of-scope ones are "
    "dropped and counted. Cookie, Authorization and other secret values are withheld before storing; duplicates "
    "(method, URL, request body) and malformed entries are counted. Imported exchanges are observations only: "
    "replay them with send_request. With session=<name> (only when the manifest sets autonomy.import_sessions and "
    "the run is approved) the in-scope cookies of the capture are kept in the host-side session jar "
    "captured:<name>; values are never shown. Otherwise the result says session_import: disabled and why. "
    "Returns accepted, out_of_scope, duplicates, malformed, evidence_ids (first 50) and surfaces_added.",
    exposure="passive")
def import_har(run_id, path, row_id=None, session=None):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        if row_id not in (None, ""):
            store.get_row(run_id, str(row_id))
        from pathlib import Path
        try:
            p = Path(str(path)).resolve(strict=True)
        except (OSError, RuntimeError):
            raise OpError(f"HAR file not found: {path}", "bad_input")
        root = store.data_root.resolve()
        if p == root or root in p.parents:
            raise OpError("the HAR file must not be inside the AIRT data directory", "bad_input")
        entries = har.read_har(p)["entries"]
        from .. import capture
        cap = capture.plan(store, run, scope, session)
        if cap and cap["enabled"]:
            capture.collect_har(cap, entries, scope)
        out = {"accepted": 0, "out_of_scope": 0, "duplicates": 0, "malformed": 0}
        ids, before = [], store.conn.execute("SELECT COUNT(*) FROM surface WHERE run_id=?", (run_id,)).fetchone()[0]
        imported = []
        for entry in entries:
            try:
                ex = har.parse_entry(entry)
            except (ValueError, TypeError, AttributeError, KeyError):
                out["malformed"] += 1
                continue
            if not scope.check_url(ex["url"])[0]:
                out["out_of_scope"] += 1
                continue
            key = har.digest(ex)
            if store.conn.execute("SELECT 1 FROM har_exchanges WHERE run_id=? AND digest=?", (run_id, key)).fetchone():
                out["duplicates"] += 1
                continue
            observation = {"source": "har", "imported_via": "file", "imported_from": p.name,
                           "request": {"method": ex["method"], "url": ex["url_masked"], **ex["request"]},
                           "response": ex["response"]}
            rec = evidence.store_json(store.data_root, observation, adapter="har", run_id=run_id,
                                      row_id=str(row_id or ""), environment=scope.environment, build=run["build"],
                                      account_alias="anonymous", extra={"author": "imported"})
            with store.tx():
                store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                              "row_id", "ts_utc")}, replace=True)
                store.conn.execute("INSERT INTO har_exchanges(run_id,digest,evidence_id) VALUES (?,?,?)",
                                   (run_id, key, rec["id"]))
            locate = "query" if ex["method"] in ("GET", "HEAD", "DELETE") else "body"
            coverage.register_surface(store, scope, run_id, ex["method"], ex["url_masked"],
                                      [{"name": n, "location": locate} for n in ex["params"]], "har",
                                      rec["id"], example=coverage.blank_query(ex["url_masked"]))
            out["accepted"] += 1
            ids.append(rec["id"])
            imported.append((ex["method"], ex["url_masked"], list(ex["params"])))
        after = store.conn.execute("SELECT COUNT(*) FROM surface WHERE run_id=?", (run_id,)).fetchone()[0]
        out = {"run_id": run_id, "adapter": "har", **out, "entries_in_file": len(entries),
               "evidence_ids": ids[:50], "surfaces_added": after - before,
               "note": "imported exchanges are observations, not verdicts; replay them with send_request"}
        if cap:
            out.update(capture.commit(store, run_id, cap))
        from .. import hints
        hints.attach(out, hints.observe_surfaces(store, run_id, imported))
        store.emit(run_id, "har.import", {"file": p.name, **{k: out[k] for k in (
            "accepted", "out_of_scope", "duplicates", "malformed", "surfaces_added")}})
        return out
    finally:
        store.close()


def _script_text(events) -> str:
    out = []
    for ev in events if isinstance(events, list) else []:
        script = ev.get("script") if isinstance(ev, dict) else None
        lines = script.get("exec") if isinstance(script, dict) else None
        out.append("\n".join(map(str, lines)) if isinstance(lines, list) else str(lines or ""))
    return "\n".join(out)


def vet_collection(collection_path: str, scope) -> None:
    """Refuse a live newman run whose collection would send a request this scope does not allow.

    Newman sends the collection as written, so every request URL is checked here first (after filling in the
    collection's own variables), and scripts that could send other requests (sendRequest) are refused."""
    p = Path(collection_path)
    if not p.is_file():
        raise OpError(f"collection not found: {collection_path}", "bad_input")
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        raise OpError(f"collection is not valid JSON ({type(e).__name__})", "bad_input") from e
    if not isinstance(doc, dict):
        raise OpError("collection must be a JSON object", "bad_input")
    variables = {}
    for v in doc.get("variable") or []:
        if isinstance(v, dict) and (v.get("key") or v.get("id")) is not None:
            variables[str(v.get("key") or v.get("id"))] = str(v.get("value", ""))
    bad = []

    def sub(m):
        return variables.get(m.group(1).strip(), m.group(0))

    stack = [(doc, str((doc.get("info") or {}).get("name") or "collection"))]
    while stack:
        node, name = stack.pop()
        if "sendRequest" in _script_text(node.get("event")):
            bad.append((name, "script uses sendRequest"))
        for child in node.get("item") or []:
            if isinstance(child, dict):
                stack.append((child, str(child.get("name") or "(unnamed)")))
        req = node.get("request")
        if req is None:
            continue
        url = req if isinstance(req, str) else (req.get("url") if isinstance(req, dict) else None)
        raw = url.get("raw") if isinstance(url, dict) else url
        if not isinstance(raw, str) or not raw.strip():
            bad.append((name, "request URL cannot be checked"))
            continue
        resolved = re.sub(r"\{\{([^{}]+)\}\}", sub, raw)
        if "{{" in resolved:
            bad.append((name, "URL has a variable that the collection does not define"))
            continue
        ok, why = scope.check_url(resolved)
        if not ok:
            bad.append((name, why))
    if bad:
        shown = "; ".join(f"{n}: {why}" for n, why in bad[:5])
        more = f" (and {len(bad) - 5} more)" if len(bad) > 5 else ""
        raise OpError(f"newman not started, the collection would send requests this scope does not allow: "
                      f"{shown}{more}", "out_of_scope")


def _newman_live(store, run_id, run, eng, pm, collection_path) -> dict:
    """Run newman behind the scope proxy: a request that a script builds at run time meets the same scope, window
    and budget checks as one written in the collection, and what was sent is charged to the run."""
    scope = load_manifest(eng["manifest_path"], run_started_at=run["created_at"])   # max_minutes from run creation
    def log(kind, data):
        if kind == "blocked":
            ev = Store(data_root())                    # the proxy calls this from its own threads
            try:
                ev.emit(run_id, "scope.blocked", {"via": "newman_proxy", "method": data["method"],
                                                  "target": urlsplit(data["target"])._replace(query="").geturl(),
                                                  "reason": data["reason"]})
            finally:
                ev.close()

    cap = scope.budgets.get("max_requests")
    left = None if cap is None else max(0, int(cap) - int(run["requests_used"]))
    with ScopeProxy(scope, on_event=log, max_requests=left) as px:
        try:
            return pm.run_collection(collection_path, "live", proxy_url=px.url)
        finally:
            store.charge_requests(run_id, px.count)


@op(("run_id", "collection_path"), ("allow_fixture",), "Run a Postman collection with newman and record failed assertions as findings.",
    exposure="active")
def newman_run(run_id, collection_path, allow_fixture=False):
    store = Store(data_root())
    try:
        run, eng, scope = _run_scope(store, run_id)
        pm = PostmanAdapter()
        with hint_on_unavailable(run_id, "other", NEWMAN_TASK):
            mode = pm.mode(allow_fixture)
        if mode == "fixture":
            report = pm.run_collection(collection_path, mode)
        else:
            vet_collection(collection_path, scope)
            report = _newman_live(store, run_id, run, eng, pm, collection_path)
        out = _record_findings(store, run_id, "postman", mode, PostmanAdapter.parse_report(report), scope, "tool")
        store.emit(run_id, "newman.run", {"mode": mode, **out})
        return {"run_id": run_id, "adapter": "postman", "mode": mode, **out}
    finally:
        store.close()
