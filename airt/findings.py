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
from urllib.parse import parse_qsl, urlsplit

import yaml

from .common import OpError, now_iso
from .redact import scrub
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog"


@lru_cache(maxsize=1)
def _map() -> dict:
    f = CATALOG / "findings-map.yaml"
    if not f.is_file():
        return {"by_tool_ref": {}, "by_cwe": {}, "by_tool_wstg": {}}
    d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    return {key: {str(k): v for k, v in (d.get(key) or {}).items()}
            for key in ("by_tool_ref", "by_cwe", "by_tool_wstg")}


def check_for(tool_ref: str | None, cwe: str | None) -> str | None:
    m = _map()
    if tool_ref and str(tool_ref) in m["by_tool_ref"]:
        return m["by_tool_ref"][str(tool_ref)]
    if tool_ref and str(tool_ref) in m["by_tool_wstg"]:
        return None
    if cwe and str(cwe) in m["by_cwe"]:
        return m["by_cwe"][str(cwe)]
    return None


def row_for_check(store: Store, run_id: str, check_id: str) -> str | None:
    r = store.conn.execute("SELECT row_id FROM rows WHERE run_id=? AND check_id=? ORDER BY source_index LIMIT 1",
                           (run_id, check_id)).fetchone()
    return r["row_id"] if r else None


def _row_for_wstg(store: Store, run_id: str, wstg: str, tool_ref: str) -> str | None:
    from .coverage import wstg_id

    rows = [r for r in store.list_rows(run_id) if wstg_id(r) == wstg]
    flag = {"10010": "httponly", "10011": "secure", "10054": "samesite"}.get(tool_ref)
    if flag:
        match = next((r for r in rows if flag in r["title"].casefold()), None)
        if match:
            return match["row_id"]
    return rows[0]["row_id"] if rows else None


def _norm_cwe(cwe) -> str:
    return re.sub(r"(?i)^\s*cwe[-: ]*", "", str(cwe or "")).strip()


@lru_cache(maxsize=1)
def _owasp_by_cwe() -> dict:
    """{'89': 'A03:2021 - Injection'} from catalog/taxonomy (cwe-owasp-2021.yaml and owasp-top10-2021.yaml)."""
    tax = CATALOG / "taxonomy"
    try:
        names = (yaml.safe_load((tax / "owasp-top10-2021.yaml").read_text(encoding="utf-8")) or {}).get("items") or {}
        groups = (yaml.safe_load((tax / "cwe-owasp-2021.yaml").read_text(encoding="utf-8")) or {}).get("map") or {}
    except (OSError, yaml.YAMLError):
        return {}
    out: dict = {}
    for cat, cwes in groups.items():
        for n in cwes or []:
            out.setdefault(str(n), f"{cat}:2021 - {names.get(cat, '')}".rstrip(" -"))
    return out


def owasp_for_cwe(cwe) -> str:
    """The OWASP Top 10:2021 category of a CWE ('CWE-89' or '89'), or '' when the catalog has none."""
    return _owasp_by_cwe().get(_norm_cwe(cwe), "")


def endpoint_display(url: str, param: str = "") -> str:
    """An affected URL as the report shows it: the endpoint without query values. The tested parameter is named
    next to it by the caller. A query parameter's value (the payload) is dropped; path text is kept, because a
    payload in the path is the parameter. Query names other than the tested one stay, with empty values."""
    try:
        p = urlsplit(str(url or "").strip())
    except ValueError:
        return str(url or "")
    if not p.netloc:
        return str(url or "")
    keys = [k for k, _ in parse_qsl(p.query, keep_blank_values=True)]
    tested = str(param or "").strip().casefold()
    rest = [k for k in dict.fromkeys(keys) if k.casefold() != tested]
    q = ("?" + "&".join(f"{k}=" for k in rest)) if rest else ""
    return scrub(f"{p.scheme.lower()}://{p.netloc.lower()}{p.path or '/'}{q}")


def finding_key(title, cwe, url, param) -> tuple[str, str, str]:
    """Dedupe key: CWE (or the lowercased title), URL host + path without query, parameter name."""
    what = _norm_cwe(cwe) and "cwe-" + _norm_cwe(cwe) or re.sub(r"\s+", " ", str(title or "")).strip().casefold()
    try:
        p = urlsplit(str(url or ""))
        where = _loc(url) if p.netloc else ""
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


def record_scanner_alert(store: Store, run_id: str, adapter: str, mode: str, source: str,
                         scope, alert: dict, digest: str) -> dict:
    """Store a passive scanner alert under its issue and keep its endpoint count. Caller holds a transaction."""
    url = alert["url"]
    if url and not scope.check_url(url)[0]:
        store.emit(run_id, "finding.out_of_scope", {"adapter": adapter, "url_host": _host(url)})
        return {"dropped": True}
    digest = ("fixture:" if mode == "fixture" else "") + digest
    current = store.conn.execute(
        "SELECT 1 FROM scanner_alerts WHERE run_id=? AND adapter=? AND digest=?",
        (run_id, adapter, digest)).fetchone()
    if current:
        return {"merged": True}
    candidates = store.conn.execute(
        "SELECT * FROM findings WHERE run_id=? AND adapter=? AND tool_ref=? AND source_kind='tool' "
        "AND (live_or_fixture='fixture')=? AND review_status!='duplicate' ORDER BY rowid",
        (run_id, adapter, alert.get("tool_ref", ""), mode == "fixture"))
    rule, cwe = alert.get("tool_ref"), _norm_cwe(alert.get("cwe"))
    f = next((dict(r) for r in candidates if _norm_cwe(r["cwe"]) == cwe
              and (rule or r["title"] == scrub(alert["title"]))), None)
    merged = f is not None
    if not merged:
        f = record_finding(store, run_id, source=source, adapter=adapter, live_or_fixture=mode, **alert)
    elif url:
        instance, created = add_instance(store, f["id"], method=alert.get("method", "GET"), url=url,
                                         param=alert.get("param", ""))
        if created:
            store.emit(run_id, "finding.instance_added", {"finding_id": f["id"], "instance_id": instance})
    store.insert("scanner_alerts", {"run_id": run_id, "adapter": adapter, "digest": digest,
                                    "finding_id": f["id"], "endpoint": endpoint_display(url)})
    return {"merged": merged, "row_id": f["row_id"]}


def scanner_counts(store: Store, finding_id: str) -> dict:
    return {r["endpoint"]: r["n"] for r in store.conn.execute(
        "SELECT endpoint, COUNT(*) AS n FROM scanner_alerts WHERE finding_id=? GROUP BY endpoint ORDER BY endpoint",
        (finding_id,))}


def record_finding(store: Store, run_id: str, *, source: str, adapter: str, live_or_fixture: str,
                   title: str, severity: str = "", cwe: str = "", url: str = "", tool_ref: str = "",
                   confidence: str = "", evidence_id: str | None = None,
                   scope=None, param: str = "", merge_duplicates: bool = False,
                   extra: dict | None = None, method: str = "GET") -> dict:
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
    wstg = _map()["by_tool_wstg"].get(str(tool_ref))
    if row_id is None and wstg:
        row_id = _row_for_wstg(store, run_id, wstg, str(tool_ref))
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
        if f["url"] and f.get("review_status") != "duplicate":     # its own url/param is affected instance #1
            ev = json.loads(f.get("evidence_ids") or "[]") or ([evidence_id] if evidence_id else [])
            add_instance(store, f["id"], method=method, url=f["url"], param=f["param"], evidence_ids=ev)
        store.emit(run_id, "finding.recorded",
                   {"finding_id": f["id"], "adapter": adapter, "source": source,
                    "live_or_fixture": live_or_fixture, "tool_ref": f["tool_ref"], "row_id": row_id,
                    "mapped_check": check_id, "mapped_wstg": wstg})
    return f


def _loc(url: str) -> str:
    try:
        p = urlsplit(str(url or ""))
        return (f"{p.scheme.lower()}://{p.netloc.lower()}" + (p.path.rstrip("/") or "/")
                if p.netloc else str(url or ""))
    except ValueError:
        return str(url or "")


def evidence_request(store: Store, evidence_id: str) -> dict | None:
    """{adapter, method, url} of a send_request/run_shell evidence, else None (also for unreadable files)."""
    from . import evidence as evidence_store
    r = store.conn.execute("SELECT path,sha256,kind,adapter FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not r or r["kind"] != "json" or r["adapter"] == "attach_artifact":
        return None
    raw, state = evidence_store.checked_bytes(store.data_root, r)
    if state == "mismatch":
        raise OpError(f"evidence {evidence_id} is {state}", "evidence_tampered")
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:
        return None
    obs = doc.get("observation") or {}
    if doc.get("adapter") == "send_request" and isinstance(obs.get("request"), dict) and obs["request"].get("url"):
        q = obs["request"]
        return {"adapter": "send_request", "method": str(q.get("method") or "GET").upper(), "url": q["url"],
                "session": q.get("session")}
    if doc.get("adapter") == "run_shell":
        return {"adapter": "run_shell", "command": str(obs.get("command") or "")}
    return None


def add_instance(store: Store, finding_id: str, *, method: str = "GET", url: str, param: str = "",
                 evidence_ids=(), status: str = "proposed", validation_evidence=()) -> tuple[str, bool]:
    """Attach an affected URL to a finding. The same host+path and parameter is the same instance (evidence
    is merged, the stronger status wins). Returns (instance_id, created)."""
    url, param = scrub(str(url or "")), scrub(str(param or "")).strip()
    key = (_loc(url), param.casefold())
    rank = {"false_positive": 0, "proposed": 1, "validated": 2}
    for r in store.conn.execute("SELECT * FROM finding_instances WHERE finding_id=? ORDER BY created_at, rowid",
                                (finding_id,)):
        if (_loc(r["url"]), (r["param"] or "").casefold()) != key:
            continue
        ev = list(dict.fromkeys(json.loads(r["evidence_ids"] or "[]") + list(evidence_ids)))
        val = list(dict.fromkeys(json.loads(r["validation_evidence"] or "[]") + list(validation_evidence)))
        new = status if rank.get(status, 1) > rank.get(r["status"], 1) else r["status"]
        store.conn.execute("UPDATE finding_instances SET evidence_ids=?, validation_evidence=?, status=? WHERE id=?",
                           (json.dumps(ev), json.dumps(val), new, r["id"]))
        return r["id"], False
    iid = "I-" + secrets.token_hex(5)
    store.conn.execute(
        "INSERT INTO finding_instances(id,finding_id,method,url,param,evidence_ids,validation_evidence,status,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (iid, finding_id, str(method or "GET").upper(), url, param, json.dumps(list(evidence_ids)),
         json.dumps(list(validation_evidence)), status, now_iso()))
    return iid, True


def mark_instance_validated(store: Store, instance_id: str, validation_evidence=()) -> None:
    r = store.conn.execute("SELECT validation_evidence FROM finding_instances WHERE id=?", (instance_id,)).fetchone()
    if not r:
        return
    val = list(dict.fromkeys(json.loads(r["validation_evidence"] or "[]") + list(validation_evidence)))
    store.conn.execute("UPDATE finding_instances SET status='validated', validation_evidence=? WHERE id=?",
                       (json.dumps(val), instance_id))


def list_instances(store: Store, finding_id: str) -> list[dict]:
    out = []
    for r in store.conn.execute("SELECT * FROM finding_instances WHERE finding_id=? ORDER BY created_at, rowid",
                                (finding_id,)):
        d = dict(r)
        d["instance_id"] = d.pop("id")
        d["evidence_ids"] = json.loads(d["evidence_ids"] or "[]")
        d["validation_evidence"] = json.loads(d["validation_evidence"] or "[]")
        out.append(d)
    return out


CLAIM_LEVELS = ("discovered", "verified", "demonstrated")
VERIFIED_STATUSES = ("validated", "confirmed")


class Shown(set):
    """The demonstrated finding ids, carrying the ids of the findings validated with a control request, so that
    every caller that hands this set to claim_level also applies the control rule."""
    controlled: set[str] | None = None


def controlled_ids(store, run_id: str) -> set[str]:
    """Findings whose validation replayed the proof with a control request (a `finding.validated` event with a
    `control` check)."""
    out = set()
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='finding.validated'",
                                (run_id,)):
        try:
            p = json.loads(r["payload_json"])
        except ValueError:
            continue
        if "control" in (p.get("checks") or {}):
            out.add(str(p.get("finding_id")))
    return out


def demonstrated_ids(store, run_id: str) -> set[str]:
    """Findings whose effect was shown with a change the analyst approved one by one (a `state_change.sent` event
    whose response was not an error; a proof marker is one of these). A refused or failed change shows nothing."""
    out = Shown()
    out.controlled = controlled_ids(store, run_id)
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='state_change.sent'", (run_id,)):
        try:
            p = json.loads(r["payload_json"])
            if 200 <= int(p.get("status") or 0) < 400:
                out.add(str(p.get("finding_id") or ""))
        except (ValueError, TypeError):
            continue
    out.discard("")
    return out


def claim_level(f: dict, demonstrated=(), controlled=None) -> str:
    """How far a finding's claim goes. discovered: AIRT or a tool saw a sign of it. verified: AIRT replayed the proof
    with a control request, or the analyst confirmed it. demonstrated: its effect was shown with an approved change.
    A dead finding (duplicate, false positive) stays discovered, and so does a validated one with no control request
    on record (`controlled` is the ids that have one; None skips the check, except that the set from
    demonstrated_ids carries it). A confirmed finding stays verified."""
    status = f.get("review_status") or "proposed"
    if status not in VERIFIED_STATUSES:
        return "discovered"
    if controlled is None:
        controlled = getattr(demonstrated, "controlled", None)
    if status == "validated" and controlled is not None and f["id"] not in controlled and f["id"] not in demonstrated:
        return "discovered"
    return "demonstrated" if f["id"] in demonstrated else "verified"


def finding_view(f: dict, demonstrated=()) -> dict:
    ids = json.loads(f.get("evidence_ids") or "[]") or ([f["evidence_id"]] if f.get("evidence_id") else [])
    return {"finding_id": f["id"], "source": f["source"], "source_kind": f.get("source_kind") or "tool",
            "review_status": f.get("review_status") or "proposed", "claim_level": claim_level(f, demonstrated),
            "adapter": f["adapter"],
            "live_or_fixture": f["live_or_fixture"], "title": f["title"], "severity": f["severity"],
            "cwe": f["cwe"], "owasp": f.get("owasp") or owasp_for_cwe(f["cwe"]) or None, "cvss_vector": f.get("cvss_vector"),
            "tool_ref": f["tool_ref"], "row_id": f["row_id"], "url": f["url"], "param": f.get("param") or "",
            "evidence_ids": ids, "validation_evidence": json.loads(f.get("validation_evidence") or "[]"),
            "duplicate_of": f.get("duplicate_of"), "likely_false_positive": f.get("likely_false_positive"),
            "triage_note": f.get("triage_note"), "reviewer": f.get("reviewer"), "reviewed_at": f.get("reviewed_at"),
            "chained_from": _jl(f.get("chained_from")), "severity_note": f.get("severity_note") or "",
            "review_notes": _jl(f.get("review_notes")), "related": _jl(f.get("related")),
            "superseded_by": f.get("superseded_by"), "severity_override": f.get("severity_override"),
            "override_reason": f.get("override_reason"), "about_url": f.get("about_url") or "", **report_fields(f)}


def _jl(value) -> list:
    try:
        v = json.loads(value) if value else []
    except ValueError:
        return []
    return v if isinstance(v, list) else []


def report_fields(f: dict) -> dict:
    """The per-finding report fields (observation is the description column)."""
    return {"observation": f.get("description") or "", "impact": f.get("impact") or "",
            "scenario": _jl(f.get("scenario")), "remediation": _jl(f.get("remediation")),
            "references": _jl(f.get("references_json")), "screenshots": _jl(f.get("screenshots")),
            "cvss_score_stored": f.get("cvss_score")}


def missing_report_fields(f: dict) -> list[str]:
    r = report_fields(f)
    miss = [k for k in ("observation", "impact") if not str(r[k]).strip()]
    miss += [k for k in ("scenario", "remediation", "references") if not r[k]]
    if not r["screenshots"]:
        miss.append("screenshots")
    return miss


def list_findings(store: Store, run_id: str) -> list[dict]:
    return [dict(r) for r in store.conn.execute(
        "SELECT * FROM findings WHERE run_id=? ORDER BY rowid", (run_id,))]


def _host(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return urlparse(url).netloc
    except ValueError:
        return "?"
