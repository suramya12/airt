"""Findings: scanner/tool results, linked to checklist rows by provenance.

A finding records where it came from (observed by AIRT, imported from a tool report, a live
tool, or a specialist) and, when a mapping exists, which checklist row it supports. Unmapped
tool findings are kept as candidate findings for analyst triage, never dropped. URLs are
scope-checked and sanitized before storage.
"""
from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

import yaml

from .common import now_iso
from .redact import scrub
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog"


@lru_cache(maxsize=1)
def _map() -> dict:
    f = CATALOG / "findings-map.yaml"
    if not f.is_file():
        return {"by_tool_ref": {}, "by_cwe": {}}
    d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    return {"by_tool_ref": {str(k): v for k, v in (d.get("by_tool_ref") or {}).items()},
            "by_cwe": {str(k): v for k, v in (d.get("by_cwe") or {}).items()}}


def check_for(tool_ref: str | None, cwe: str | None) -> str | None:
    m = _map()
    if tool_ref and str(tool_ref) in m["by_tool_ref"]:
        return m["by_tool_ref"][str(tool_ref)]
    if cwe and str(cwe) in m["by_cwe"]:
        return m["by_cwe"][str(cwe)]
    return None


def row_for_check(store: Store, run_id: str, check_id: str) -> str | None:
    r = store.conn.execute("SELECT row_id FROM rows WHERE run_id=? AND check_id=? ORDER BY source_index LIMIT 1",
                           (run_id, check_id)).fetchone()
    return r["row_id"] if r else None


def record_finding(store: Store, run_id: str, *, source: str, adapter: str, live_or_fixture: str,
                   title: str, severity: str = "", cwe: str = "", url: str = "", tool_ref: str = "",
                   confidence: str = "", evidence_id: str | None = None,
                   scope=None) -> dict:
    """Store one finding. If `scope` is given, an out-of-scope URL is dropped (returns {'dropped': url})."""
    if scope is not None and url:
        allowed, _ = scope.check_url(url)
        if not allowed:
            store.emit(run_id, "finding.out_of_scope", {"adapter": adapter, "url_host": _host(url)})
            return {"dropped": True, "reason": "out_of_scope"}
    check_id = check_for(tool_ref, cwe)
    row_id = row_for_check(store, run_id, check_id) if check_id else None
    f = {
        "id": "F-" + secrets.token_hex(5), "run_id": run_id, "source": source, "adapter": adapter,
        "live_or_fixture": live_or_fixture, "tool_ref": str(tool_ref or ""),
        "title": scrub(str(title)), "severity": str(severity or ""), "cwe": str(cwe or ""),
        "url": scrub(str(url or "")), "evidence_id": evidence_id, "row_id": row_id,
        "confidence": str(confidence or ""), "created_at": now_iso(),
    }
    with store.tx():
        store.insert("findings", f)
        store.emit(run_id, "finding.recorded",
                   {"finding_id": f["id"], "adapter": adapter, "source": source,
                    "live_or_fixture": live_or_fixture, "tool_ref": f["tool_ref"], "row_id": row_id,
                    "mapped_check": check_id})
    return f


def list_findings(store: Store, run_id: str) -> list[dict]:
    return [dict(r) for r in store.conn.execute(
        "SELECT * FROM findings WHERE run_id=? ORDER BY rowid", (run_id,))]


def _host(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return urlparse(url).netloc
    except ValueError:
        return "?"
