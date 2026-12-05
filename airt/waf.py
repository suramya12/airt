"""Web application firewall blocks: notice them, never count them as a test.

classify() matches a response against airt/catalog/waf-signatures.yaml. send_request labels a match (waf_block),
emits a `waf.block` event, and coverage leaves the request out of a cell's depth. summary() reports the events.
This is detection and bookkeeping only: nothing here changes how a request is sent."""
from __future__ import annotations

import json
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

import yaml

CATALOG = Path(__file__).resolve().parent / "catalog" / "waf-signatures.yaml"
BODY_LIMIT = 16 * 1024
EVENT = "waf.block"


@lru_cache(maxsize=1)
def catalog() -> list:
    """The rows of the signature file; an unreadable file means no rows."""
    try:
        rows = (yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}).get("rows")
    except (OSError, yaml.YAMLError, AttributeError):
        return []
    return rows if isinstance(rows, list) else []


def _header_values(headers, name: str) -> list[str]:
    pairs = headers.items() if isinstance(headers, dict) else (headers or [])
    out = []
    for pair in pairs:
        try:
            k, v = pair[0], pair[1]
        except (TypeError, IndexError, KeyError):
            continue
        if str(k).lower() == name:
            out.append(str(v))
    return out


def _matches(row, status, headers, text: str) -> bool:
    wanted = row.get("status")
    if wanted and status not in wanted:
        return False
    pattern = re.compile(str(row["pattern"]))
    if row["where"] == "header":
        return any(pattern.search(v) for v in _header_values(headers, str(row["header"]).lower()))
    if row["where"] == "body":
        return bool(pattern.search(text))
    return False


def classify(status, headers, body) -> dict | None:
    """{"waf", "rule"} of the first catalog row the response matches, else None. headers is a list of
    [name, value] pairs or a dict; only the first 16 kB of the body is looked at. A broken row is skipped."""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    text = str(body or "")[:BODY_LIMIT]
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0
    for row in catalog():
        try:
            if isinstance(row, dict) and _matches(row, status, headers, text):
                return {"waf": str(row["waf"]), "rule": str(row["id"])}
        except Exception:
            continue
    return None


def observe(store, run_id: str, method: str, url: str, detail: dict, out: dict, test_class=None, test_param=None,
            test_family=None) -> dict | None:
    """send_request's hook: classify the stored response; on a block label the result and emit the event.
    Never raises: a failure here must not turn a sent request into an error."""
    try:
        hit = classify(detail.get("status"), detail.get("headers"), detail.get("text"))
        if not hit:
            return None
        from .coverage import blank_query
        clean = (lambda v: str(v).strip() if v not in (None, "") else None)
        out["waf_block"] = hit
        out["note"] = (f"the firewall ({hit['waf']}) blocked this request: it does not count as a test of the "
                       "application and not toward the depth of a cell. " + str(out.get("note") or "")).strip()
        store.emit(run_id, EVENT, {"url": blank_query(url), "method": str(method).upper().strip(), "waf": hit["waf"],
                                   "rule": hit["rule"], "test_class": clean(test_class), "test_param": clean(test_param),
                                   "test_family": clean(test_family), "evidence_id": detail.get("evidence_id")})
        return hit
    except Exception:
        return None


def _events(store, run_id: str) -> list[tuple[str, dict]]:
    out = []
    for r in store.conn.execute("SELECT ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id",
                                (run_id, EVENT)):
        try:
            out.append((r["ts_utc"], json.loads(r["payload_json"])))
        except ValueError:
            continue
    return out


def blocked_count(store, run_id: str, evidence_ids) -> int:
    """How many of these evidence ids were firewall blocks."""
    wanted = set(evidence_ids)
    return sum(1 for _, p in _events(store, run_id) if p.get("evidence_id") in wanted)


def summary(store, run_id: str) -> dict:
    """{"blocks", "by_waf", "by_class", "first_block"} from the run's waf.block events."""
    events = _events(store, run_id)
    return {"blocks": len(events), "by_waf": dict(Counter(p.get("waf") or "unknown" for _, p in events)),
            "by_class": dict(Counter(p.get("test_class") or "unclassified" for _, p in events)),
            "first_block": events[0][0] if events else None}
