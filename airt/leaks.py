"""Secrets in responses: notice them, mask them, never keep or use the value.

Every response send_request stores is scanned against airt/catalog/secret-patterns.yaml. A hit becomes a
`secret.seen` event with a masked form and a fingerprint, never the value; list_secrets lists the leads.
This is detection and bookkeeping only: nothing here uses a value it found. (airt/redact.py is another thing: it
withholds the run's own session values from output.)"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .common import data_root
from .ops import op
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "secret-patterns.yaml"
SCAN_LIMIT = 512_000                 # characters of a body that are scanned
MAX_EVENTS = 200                     # secret.seen events per run
EVENT = "secret.seen"
PLACEHOLDERS = ("example", "changeme", "your_", "xxxx", "<", "${")
TEXTUAL = ("html", "javascript", "ecmascript", "json", "xml", "yaml", "text/")
NOTE = ("These are leads, not findings. Confirm each by reading the place again, report it under information "
        "disclosure with the masked form, write what it opens as inferred and not performed, and never use the value.")


@lru_cache(maxsize=1)
def catalog() -> list:
    """The catalog rows; an unreadable file means no rows. Rows are checked when they are used."""
    try:
        rows = (yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}).get("rows")
    except (OSError, yaml.YAMLError, AttributeError):
        return []
    return rows if isinstance(rows, list) else []


def _entropy(value: str) -> float:
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values()) if n else 0.0


def _placeholder(value: str) -> bool:
    low = value.lower()
    return len(set(value)) <= 1 or any(p in low for p in PLACEHOLDERS)


def _mask(value: str) -> str:
    if value.startswith("-----BEGIN"):                      # a key block: the header line, nothing of the key
        return value.splitlines()[0].strip()
    return f"{value[:4]}…[{len(value)}]"


def scan(text, limit: int = SCAN_LIMIT, keep_placeholders: bool = False) -> list[dict]:
    """Each secret in the text as {kind, rule, masked, fingerprint, opens}; the value is not returned. The same value
    found by two rows is reported once, by the first. A broken row is skipped."""
    body = str(text or "")[:limit]
    hits, seen = [], set()
    for row in catalog():
        try:
            rx = re.compile(str(row["pattern"]))
            floor = row.get("min_entropy")
            for m in rx.finditer(body):
                value = m.group("value")
                if not value or (not keep_placeholders and _placeholder(value)):
                    continue
                if floor is not None and _entropy(value) < float(floor):
                    continue
                fp = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
                if fp in seen:
                    continue
                seen.add(fp)
                hits.append({"kind": str(row["kind"]), "rule": str(row["id"]), "masked": _mask(value),
                             "fingerprint": fp, "opens": str(row["opens"])})
        except Exception:
            continue
    return hits


def withhold(text: str) -> tuple[str, int]:
    """The text with each secret the catalog finds replaced by its masked form, and how many were replaced. For
    text that goes back to the model: it reads where the secret is and what kind, never the value."""
    body, spans = str(text or ""), []
    for row in catalog():
        try:
            floor = row.get("min_entropy")
            for m in re.finditer(str(row["pattern"]), body):
                value = m.group("value")
                if not value or _placeholder(value) or (floor is not None and _entropy(value) < float(floor)):
                    continue
                spans.append((m.start("value"), m.end("value"), _mask(value)))
        except Exception:
            continue
    out: list[str] = []
    end = n = 0
    for start, stop, masked in sorted(spans):
        if start < end:
            continue                                     # an overlap: the earlier match already covers it
        out.extend((body[end:start], masked))
        end, n = stop, n + 1
    return "".join([*out, body[end:]]), n


def _textual(headers) -> bool:
    for pair in (headers.items() if isinstance(headers, dict) else headers or []):
        try:
            if str(pair[0]).lower() == "content-type":
                kind = str(pair[1]).lower()
                return any(t in kind for t in TEXTUAL)
        except (TypeError, IndexError):
            continue
    return True                                          # no content type: look


def _address(url: str) -> str:
    p = urlsplit(str(url or "").strip())
    return f"{p.scheme.lower()}://{p.netloc.lower()}{p.path or '/'}"


def _recorded(store: Store, run_id: str) -> list[dict]:
    out = []
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, EVENT)):
        try:
            out.append(json.loads(r["payload_json"]))
        except ValueError:
            continue
    return out


def observe_response(store: Store, run_id: str, url: str, detail: dict) -> list[dict]:
    """After a response: scan a textual body and record each secret not yet seen at this address. Returns the new
    hits (kind, rule, masked, fingerprint, opens; never the value). Never raises."""
    try:
        if not _textual(detail.get("headers")):
            return []
        hits = scan(detail.get("text"))
        if not hits:
            return []
        from .coverage import blank_query
        known = _recorded(store, run_id)
        keys = {(e.get("fingerprint"), _address(str(e.get("url") or ""))) for e in known}
        new, here = [], blank_query(url)
        for h in hits:
            key = (h["fingerprint"], _address(url))
            if key in keys:
                continue
            if len(keys) >= MAX_EVENTS:
                break
            keys.add(key)
            store.emit(run_id, EVENT, {"url": here, "kind": h["kind"], "rule": h["rule"], "masked": h["masked"],
                                       "fingerprint": h["fingerprint"], "opens": h["opens"],
                                       "evidence_id": detail.get("evidence_id")})
            new.append(h)
            try:                                         # one question per secret; a failure never undoes the record
                from . import hints
                hints.secret_lead(store, run_id, h, here)
            except Exception:
                pass
        return new
    except Exception:
        return []


def leads(store: Store, run_id: str) -> list[dict]:
    """One entry per fingerprint: kind, rule, masked form, what it opens, the addresses and evidence ids."""
    out: dict[str, dict] = {}
    for e in _recorded(store, run_id):
        lead = out.setdefault(str(e.get("fingerprint")), {"kind": e.get("kind"), "rule": e.get("rule"),
                                                     "masked": e.get("masked"), "fingerprint": e.get("fingerprint"),
                                                     "opens": e.get("opens"), "seen": [], "evidence_ids": []})
        if e.get("url") and e["url"] not in lead["seen"]:
            lead["seen"].append(e["url"])
        if e.get("evidence_id") and e["evidence_id"] not in lead["evidence_ids"]:
            lead["evidence_ids"].append(e["evidence_id"])
    return list(out.values())


@op(("run_id",), (),
    "The secrets AIRT noticed in the responses it received (keys, tokens, passwords, private key blocks, web "
    "addresses and database addresses with a password): one lead per value, with its kind, the rule, a masked form "
    "(first four characters and the length; for a key block the header line only), a fingerprint, what holding it "
    "could open (a possibility, not something performed), the addresses it was seen at and the evidence ids. The "
    "value itself is never stored. A lead is not a finding. Reads only; sends nothing and uses nothing.",
    exposure="passive")
def list_secrets(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        found = leads(store, run_id)
        return {"run_id": run_id, "count": len(found), "leads": found, "note": NOTE}
    finally:
        store.close()
