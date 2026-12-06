"""What ran just before the target went silent. Reads the run's own `probe.sent` events with the same rule
airt/probe.py uses for `target_unavailable` (HEALTH_ERROR_THRESHOLD failed requests in a row, with no answered request
between them; redirect hops without an answer neither count nor break the run). Sends nothing and never tries to get
around a block: AIRT cannot tell an outage from a block from where it runs."""
from __future__ import annotations

import json
import urllib.parse
from collections import Counter, deque
from datetime import datetime, timedelta

from .probe import HEALTH_ERROR_THRESHOLD
from .scorecard import KINDS
from .store import Store

KEEP_STREAKS = 3
BEFORE = 20
WINDOW = timedelta(minutes=5)
# event types of the run's other active work: what the scorecard counts as an action, plus the sweeps; the request
# events themselves are what the table already shows
ACTIVE = tuple(k for k in KINDS if k != "probe.sent") + ("sweep.surface", "sweep.param", "state_change.undo_sent")


def _path(url) -> str:
    return urllib.parse.urlsplit(str(url or "")).path or "/"


def _time(ts) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts))
    except ValueError:
        return None


def _attempts(store: Store, run_id: str, evidence: set[str]) -> dict[str, tuple]:
    out: dict[str, tuple] = {}
    ids = sorted(evidence)
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        for r in store.conn.execute("SELECT evidence_id, vuln_class, family FROM coverage_attempts "  # noqa: S608
                                    f"WHERE run_id=? AND evidence_id IN ({','.join('?' * len(part))}) ORDER BY id",
                                    (run_id, *part)):
            out.setdefault(r["evidence_id"], (r["vuln_class"], r["family"]))
    if evidence - out.keys():                   # a request sent with a class but no family is on its cell only
        for r in store.conn.execute("SELECT vuln_class, evidence_ids FROM coverage WHERE run_id=? ORDER BY rowid", (run_id,)):
            try:
                ids = json.loads(r["evidence_ids"] or "[]")
            except ValueError:
                continue
            for ev in ids if isinstance(ids, list) else ():
                if ev in evidence:
                    out.setdefault(ev, (r["vuln_class"], None))
    return out


def _other_activity(store: Store, run_id: str, event_id: int, began: str) -> dict[str, int]:
    start = _time(began)
    if start is None:
        return {}
    counts: Counter = Counter()
    for r in store.conn.execute("SELECT type, ts_utc FROM events WHERE run_id=? AND id<? "  # noqa: S608
                                f"AND type IN ({','.join('?' * len(ACTIVE))}) ORDER BY id DESC",
                                (run_id, event_id, *ACTIVE)):
        t = _time(r["ts_utc"])
        if t is not None and start - t <= WINDOW:
            counts[r["type"]] += 1
    return dict(sorted(counts.items()))


def streaks(store: Store, run_id: str) -> list[dict]:
    """The latest (at most KEEP_STREAKS) stretches in which requests stopped being answered, oldest first."""
    found: list[dict] = []
    answered: deque = deque(maxlen=BEFORE)
    cur: dict | None = None
    for row in store.conn.execute("SELECT id, ts_utc, payload_json FROM events WHERE run_id=? AND type='probe.sent' "
                                  "ORDER BY id", (run_id,)):
        try:
            p = json.loads(row["payload_json"])
        except ValueError:
            continue
        if not isinstance(p, dict):
            continue
        if p.get("error"):
            if cur is None:
                cur = {"began": row["ts_utc"], "event": row["id"], "unanswered": 0, "before": list(answered)}
            cur["unanswered"] += 1
        elif p.get("evidence"):
            if cur is not None and cur["unanswered"] >= HEALTH_ERROR_THRESHOLD:
                found.append({**cur, "ended": row["ts_utc"]})
            cur = None
            answered.append({"at": row["ts_utc"], "method": str(p.get("method") or ""), "path": _path(p.get("url")),
                             "status": p.get("status"), "session": p.get("session") or None,
                             "evidence_id": p["evidence"]})
    if cur is not None and cur["unanswered"] >= HEALTH_ERROR_THRESHOLD:
        found.append({**cur, "ended": None})
    found = found[-KEEP_STREAKS:]
    classes = _attempts(store, run_id, {r["evidence_id"] for s in found for r in s["before"]})
    out = []
    for s in found:
        before = [{"at": r["at"], "method": r["method"], "path": r["path"], "status": r["status"],
                   "test_class": classes.get(r["evidence_id"], (None, None))[0],
                   "test_family": classes.get(r["evidence_id"], (None, None))[1],
                   "session": r["session"], "evidence_id": r["evidence_id"]} for r in s["before"]]
        out.append({"began": s["began"], "ended": s["ended"], "unanswered": s["unanswered"], "before": before,
                    "classes_before": dict(Counter(r["test_class"] or "none" for r in before)),
                    "other_activity": _other_activity(store, run_id, s["event"], s["began"])})
    return out
