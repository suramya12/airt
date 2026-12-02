"""Append-only, hash-chained event log. Appends run inside the caller's transaction."""
from __future__ import annotations

import hashlib
import json

from . import redact
from .common import now_iso

GENESIS = "0" * 64


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash(prev: str, ts: str, run_id, type_: str, payload) -> str:
    body = canonical({"ts_utc": ts, "run_id": run_id, "type": type_, "payload": payload})
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


def append(conn, run_id, type_: str, payload: dict | None = None) -> int:
    payload = redact.scrub(payload or {})
    ts = now_iso()
    last = conn.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
    prev = last[0] if last else GENESIS
    h = _hash(prev, ts, run_id, type_, payload)
    cur = conn.execute(
        "INSERT INTO events(ts_utc, run_id, type, payload_json, prev_hash, hash) VALUES (?,?,?,?,?,?)",
        (ts, run_id, type_, canonical(payload), prev, h),
    )
    return cur.lastrowid


def verify(conn) -> dict:
    prev = GENESIS
    n = 0
    for r in conn.execute("SELECT id, ts_utc, run_id, type, payload_json, prev_hash, hash FROM events ORDER BY id"):
        n += 1
        if r["prev_hash"] != prev:
            return {"ok": False, "first_bad_id": r["id"], "reason": "prev_hash does not match previous event"}
        try:
            payload = json.loads(r["payload_json"])
        except ValueError:
            return {"ok": False, "first_bad_id": r["id"], "reason": "payload is not valid JSON"}
        if _hash(prev, r["ts_utc"], r["run_id"], r["type"], payload) != r["hash"]:
            return {"ok": False, "first_bad_id": r["id"], "reason": "hash mismatch"}
        prev = r["hash"]
    return {"ok": True, "events": n, "head": prev}
