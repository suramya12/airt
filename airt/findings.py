"""Findings: scanner/tool results, linked to checklist rows by provenance.

A finding records where it came from (observed by AIRT, imported from a tool report, a live
tool, or a specialist) and, when a mapping exists, which checklist row it supports. Unmapped
tool findings are kept as candidate findings for analyst triage, never dropped. URLs are
scope-checked and sanitized before storage.
"""
from __future__ import annotations

import json
import re
import secrets
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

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


def _norm_cwe(cwe) -> str:
    return re.sub(r"(?i)^\s*cwe[-: ]*", "", str(cwe or "")).strip()


def finding_key(title, cwe, url, param) -> tuple[str, str, str]:
    """Dedupe key: CWE (or the lowercased title), URL host + path without query, parameter name."""
    what = _norm_cwe(cwe) and "cwe-" + _norm_cwe(cwe) or re.sub(r"\s+", " ", str(title or "")).strip().casefold()
    try:
        p = urlsplit(str(url or ""))
        where = (p.netloc.lower() + (p.path.rstrip("/") or "/")) if p.netloc else ""
    except ValueError:
        where = ""
    return what, where, str(param or "").strip().casefold()


def find_duplicate(store: Store, run_id: str, *, title, cwe="", url="", param="", tool_ref="") -> str | None:
    """Id of an earlier, non-duplicate finding in the run with the same key. Two scanner findings with
    different plugin ids (tool_ref) are never merged, even when they share a CWE."""
    key = finding_key(title, cwe, url, param)
    for r in store.conn.execute("SELECT id,title,cwe,url,param,tool_ref FROM findings WHERE run_id=? "
                                "AND COALESCE(review_status,'proposed')!='duplicate' ORDER BY rowid", (run_id,)):
        if finding_key(r["title"], r["cwe"], r["url"], r["param"]) != key:
            continue
        if tool_ref and r["tool_ref"] and tool_ref != r["tool_ref"]:
            continue
        return r["id"]
    return None


def record_finding(store: Store, run_id: str, *, source: str, adapter: str, live_or_fixture: str,
                   title: str, severity: str = "", cwe: str = "", url: str = "", tool_ref: str = "",
                   confidence: str = "", evidence_id: str | None = None,
                   scope=None, param: str = "", merge_duplicates: bool = False,
                   extra: dict | None = None) -> dict:
    """Store one finding. If `scope` is given, an out-of-scope URL is dropped (returns {'dropped': url}).
    With merge_duplicates, a finding with the same dedupe key as an earlier one is not stored; the
    result is {'merged': True, 'duplicate_of': id}. `extra` sets the review columns (source_kind, ...)."""
    if scope is not None and url:
        allowed, _ = scope.check_url(url)
        if not allowed:
            store.emit(run_id, "finding.out_of_scope", {"adapter": adapter, "url_host": _host(url)})
            return {"dropped": True, "reason": "out_of_scope"}
    if merge_duplicates:
        dup = find_duplicate(store, run_id, title=title, cwe=cwe, url=url, param=param, tool_ref=str(tool_ref or ""))
        if dup:
            return {"merged": True, "duplicate_of": dup}
    check_id = check_for(tool_ref, cwe)
    row_id = row_for_check(store, run_id, check_id) if check_id else None
    f = {
        "id": "F-" + secrets.token_hex(5), "run_id": run_id, "source": source, "adapter": adapter,
        "live_or_fixture": live_or_fixture, "tool_ref": str(tool_ref or ""),
        "title": scrub(str(title)), "severity": str(severity or ""), "cwe": str(cwe or ""),
        "url": scrub(str(url or "")), "evidence_id": evidence_id, "row_id": row_id,
        "confidence": str(confidence or ""), "created_at": now_iso(), "param": scrub(str(param or "")),
        **(extra or {}),
    }
    if "row_id" in (extra or {}):
        row_id = f["row_id"]
    with store.tx():
        store.insert("findings", f)
        store.emit(run_id, "finding.recorded",
                   {"finding_id": f["id"], "adapter": adapter, "source": source,
                    "live_or_fixture": live_or_fixture, "tool_ref": f["tool_ref"], "row_id": row_id,
                    "mapped_check": check_id})
    return f


def finding_view(f: dict) -> dict:
    ids = json.loads(f.get("evidence_ids") or "[]") or ([f["evidence_id"]] if f.get("evidence_id") else [])
    return {"finding_id": f["id"], "source": f["source"], "source_kind": f.get("source_kind") or "tool",
            "review_status": f.get("review_status") or "proposed", "adapter": f["adapter"],
            "live_or_fixture": f["live_or_fixture"], "title": f["title"], "severity": f["severity"],
            "cwe": f["cwe"], "owasp": f.get("owasp"), "cvss_vector": f.get("cvss_vector"),
            "tool_ref": f["tool_ref"], "row_id": f["row_id"], "url": f["url"], "param": f.get("param") or "",
            "evidence_ids": ids, "validation_evidence": json.loads(f.get("validation_evidence") or "[]"),
            "duplicate_of": f.get("duplicate_of"), "likely_false_positive": f.get("likely_false_positive"),
            "triage_note": f.get("triage_note"), "reviewer": f.get("reviewer"), "reviewed_at": f.get("reviewed_at")}


def list_findings(store: Store, run_id: str) -> list[dict]:
    return [dict(r) for r in store.conn.execute(
        "SELECT * FROM findings WHERE run_id=? ORDER BY rowid", (run_id,))]


def _host(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return urlparse(url).netloc
    except ValueError:
        return "?"
