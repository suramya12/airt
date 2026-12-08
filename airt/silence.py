"""What ran just before the target went silent. Reads the run's own `probe.sent` events with the same rule
airt/probe.py uses for `target_unavailable` (HEALTH_ERROR_THRESHOLD failed requests in a row, with no answered request
between them; redirect hops without an answer neither count nor break the run). Sends nothing and never tries to get
around a block: AIRT cannot tell an outage from a block from where it runs."""
from __future__ import annotations

import json
import urllib.parse
from collections import Counter, deque
from datetime import datetime, timedelta

from . import branches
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
    mine, runs = branches.runs_sql(store, run_id)
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        for r in store.conn.execute("SELECT evidence_id, vuln_class, family FROM coverage_attempts "  # noqa: S608
                                    f"WHERE {mine} AND evidence_id IN ({','.join('?' * len(part))}) ORDER BY id",
                                    (*runs, *part)):
            out.setdefault(r["evidence_id"], (r["vuln_class"], r["family"]))
    if evidence - out.keys():                   # a request sent with a class but no family is on its cell only
        for r in store.conn.execute(f"SELECT vuln_class, evidence_ids FROM coverage WHERE {mine} "  # noqa: S608
                                    "ORDER BY rowid", runs):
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
    mine, runs = branches.runs_sql(store, run_id)
    for r in store.conn.execute(f"SELECT type, ts_utc FROM events WHERE {mine} AND id<? "  # noqa: S608
                                f"AND type IN ({','.join('?' * len(ACTIVE))}) ORDER BY id DESC",
                                (*runs, event_id, *ACTIVE)):
        t = _time(r["ts_utc"])
        if t is not None and start - t <= WINDOW:
            counts[r["type"]] += 1
    return dict(sorted(counts.items()))


MAX_UNANSWERED = 10          # unanswered requests listed per stretch in the report
KEEP_UNANSWERED = 200        # unanswered requests kept per stretch while reading the events


def _bare(url) -> str:
    """The URL without its query string and fragment."""
    p = urllib.parse.urlsplit(str(url or ""))
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def _unanswered(row, p: dict) -> dict:
    return {"fingerprint": p.get("fingerprint") or None, "method": str(p.get("method") or ""), "url": _bare(p.get("url")),
            "purpose": str(p.get("purpose") or "")[:200], "test_class": p.get("test_class") or None,
            "test_family": p.get("test_family") or None, "evidence_id": p.get("evidence_id") or None,
            "at": row["ts_utc"]}


def _stretches(store: Store, run_id: str) -> list[dict]:
    """Every stretch of the run in which requests stopped being answered, oldest first."""
    found: list[dict] = []
    answered: deque = deque(maxlen=BEFORE)
    cur: dict | None = None
    mine, runs = branches.runs_sql(store, run_id)           # the target is one: its silences are the family's
    for row in store.conn.execute(f"SELECT id, ts_utc, payload_json FROM events WHERE {mine} "  # noqa: S608
                                  "AND type='probe.sent' ORDER BY id", runs):
        try:
            p = json.loads(row["payload_json"])
        except ValueError:
            continue
        if not isinstance(p, dict):
            continue
        if p.get("error"):
            if cur is None:
                cur = {"began": row["ts_utc"], "event": row["id"], "unanswered": 0, "before": list(answered),
                       "requests": []}
            cur["unanswered"] += 1
            if len(cur["requests"]) < KEEP_UNANSWERED:
                cur["requests"].append(_unanswered(row, p))
        elif p.get("evidence"):
            if cur is not None and cur["unanswered"] >= HEALTH_ERROR_THRESHOLD:
                found.append({**cur, "ended": row["ts_utc"]})
            cur = None
            answered.append({"at": row["ts_utc"], "method": str(p.get("method") or ""), "path": _path(p.get("url")),
                             "status": p.get("status"), "session": p.get("session") or None,
                             "evidence_id": p["evidence"]})
    if cur is not None and cur["unanswered"] >= HEALTH_ERROR_THRESHOLD:
        found.append({**cur, "ended": None})
    return found


def suspects(store: Store, run_id: str) -> list[dict]:
    """The requests a stretch of silence may owe its start to: the first unanswered request of every stretch that
    reached HEALTH_ERROR_THRESHOLD when it was a test (it carries a class), and every other unanswered request of it
    whose class makes the server do work for the request (batch.SERVER_WORK_CLASSES). A plain request (a page load, a
    health canary) is never a suspect: a target that went down for its own reasons must not close the run's ordinary
    traffic. Several requests in flight at once make the first one a guess. A suspect that `lift` let go is left
    out, unless it began a second stretch of silence: then it is closed for the rest of the run."""
    from .batch import SERVER_WORK_CLASSES
    out: list[dict] = []
    for s in _stretches(store, run_id):
        out += [r for i, r in enumerate(s["requests"])
                if (i == 0 and r["test_class"]) or r["test_class"] in SERVER_WORK_CLASSES]
    let_go = _lifted(store, run_id)
    if let_go:
        times = Counter(r["fingerprint"] for r in out)
        out = [r for r in out if not (r["fingerprint"] in let_go and times[r["fingerprint"]] == 1)]
    return out


LIFTED = "outage.lifted"


def liftable(request: dict) -> bool:
    """A suspect that may go out once more when the target answers again: a GET that asks no work of the server
    (no class of batch.SERVER_WORK_CLASSES, no timing family)."""
    from .batch import SERVER_WORK_CLASSES
    return (str(request["method"]).upper() == "GET" and request["test_class"] not in SERVER_WORK_CLASSES
            and "time" not in str(request["test_family"] or "").lower())


def _lifted(store: Store, run_id: str) -> set[str]:
    out: set[str] = set()
    mine, runs = branches.runs_sql(store, run_id)
    for row in store.conn.execute(f"SELECT payload_json FROM events WHERE {mine} AND type=?",  # noqa: S608
                                  (*runs, LIFTED)):
        try:
            out |= {str(f) for f in json.loads(row["payload_json"])["fingerprints"]}
        except (ValueError, KeyError, TypeError):
            continue
    return out


def lift(store: Store, run_id: str) -> list[dict]:
    """Let the liftable suspects go, once each: `probe._refuse_repeat` no longer refuses them. The caller is
    `target_health`, and only when the latest request of the run was answered, so no stretch is still running.
    Returns the suspects lifted by this call."""
    done = _lifted(store, run_id)
    now = [r for r in suspects(store, run_id) if r["fingerprint"] and r["fingerprint"] not in done and liftable(r)]
    if now:
        store.emit(run_id, LIFTED, {
            "fingerprints": sorted({r["fingerprint"] for r in now}),
            "requests": [{k: r[k] for k in ("method", "url", "test_class", "test_family", "evidence_id")} for r in now]})
    return now


def streaks(store: Store, run_id: str) -> list[dict]:
    """The latest (at most KEEP_STREAKS) stretches in which requests stopped being answered, oldest first."""
    found = _stretches(store, run_id)[-KEEP_STREAKS:]
    classes = _attempts(store, run_id, {r["evidence_id"] for s in found for r in s["before"]})
    out = []
    for s in found:
        before = [{"at": r["at"], "method": r["method"], "path": r["path"], "status": r["status"],
                   "test_class": classes.get(r["evidence_id"], (None, None))[0],
                   "test_family": classes.get(r["evidence_id"], (None, None))[1],
                   "session": r["session"], "evidence_id": r["evidence_id"]} for r in s["before"]]
        out.append({"began": s["began"], "ended": s["ended"], "unanswered": s["unanswered"], "before": before,
                    "unanswered_requests": s["requests"][:MAX_UNANSWERED],
                    "classes_before": dict(Counter(r["test_class"] or "none" for r in before)),
                    "other_activity": _other_activity(store, run_id, s["event"], s["began"])})
    return out
