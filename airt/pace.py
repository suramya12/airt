"""How many requests a `send_requests` batch runs at once, and what the silence before an outage looked like.

A burst can silence a small target or trip a rate limit, and the back-off (airt/probe.py) only starts after five
requests in a row went unanswered. So a batch starts at START at once, whatever the manifest allows, and the limit
moves by plain rules after every batch:

- an unanswered request at N at once: the limit halves and N is not tried again in this run (the ceiling is N - 1);
- answers that slowed to three times the first batch's median, and to SLOW_FLOOR_MS or more: the limit halves;
- GROW_AFTER answered requests since the last change: one more at once, up to the ceiling and the manifest's
  `budgets.max_concurrency`.

The state is the latest `pace.changed` event of the run, or of any branch of it: branches of one run share the
target, so they share the limit (airt/branches.py), and airt/slots.py counts their requests in flight together. Requests that carry a session never run side by side
(airt/batch.py); this module only counts.
"""
from __future__ import annotations

import json
import statistics
from datetime import datetime

from . import branches
from .store import Store

START = 2                    # at once, until the target has shown it answers more
GROW_AFTER = 25              # answered requests since the last change before one more at once is tried
SLOW_FACTOR = 3              # answers this many times slower than the first batch ...
SLOW_FLOOR_MS = 1500         # ... and at least this slow, halve the limit
BASELINE_MIN = 5             # answers a batch needs before its median says anything
BURST_PER_SECOND = 1         # requests per second before a silence that make it look like a rate limit
EVENT = "pace.changed"


def current(store: Store, run_id: str, cap: int) -> dict:
    """{limit, ceiling (None until a request went unanswered), baseline_ms, event_id} within the manifest's cap."""
    mine, ids = branches.runs_sql(store, run_id)
    row = store.conn.execute(f"SELECT id, payload_json FROM events WHERE {mine} AND type=? "  # noqa: S608
                             "ORDER BY id DESC LIMIT 1", (*ids, EVENT)).fetchone()
    limit, ceiling, baseline, event_id = START, None, None, 0
    if row:
        try:
            p = json.loads(row["payload_json"])
            limit, ceiling = int(p["limit"]), int(p["ceiling"]) if p.get("ceiling") else None
            baseline, event_id = int(p["baseline_ms"]) if p.get("baseline_ms") else None, row["id"]
        except (ValueError, KeyError, TypeError):
            pass
    return {"limit": max(1, min(limit, ceiling or cap, cap)), "ceiling": ceiling, "baseline_ms": baseline,
            "event_id": event_id}


def answered_since(store: Store, run_id: str, event_id: int) -> int:
    """Requests that got an answer since the state was last written, and no unanswered one among them."""
    n = 0
    mine, ids = branches.runs_sql(store, run_id)
    for row in store.conn.execute(f"SELECT payload_json FROM events WHERE {mine} AND type='probe.sent' "  # noqa: S608
                                  "AND id>? ORDER BY id DESC", (*ids, int(event_id))):
        try:
            p = json.loads(row["payload_json"])
        except ValueError:
            continue
        if p.get("error"):
            break
        n += bool(p.get("evidence"))
    return n


def decide(state: dict, cap: int, used: int, answered_ms: list[int], unanswered: int, clean: int) -> dict | None:
    """The state after a batch that ran `used` at once, or None when nothing changes."""
    limit, ceiling, base = state["limit"], state["ceiling"], state["baseline_ms"]
    if unanswered:
        if used <= 1:
            return None                                   # one at a time already: the back-off is what is left
        return {"limit": max(1, used // 2), "ceiling": min(ceiling or cap, used - 1), "baseline_ms": base,
                "reason": "no_answer", "at": used}
    enough = len(answered_ms) >= BASELINE_MIN
    median = int(statistics.median(answered_ms)) if answered_ms else 0
    if base is None and enough:
        base = median
    elif base and enough and used > 1 and median >= max(SLOW_FLOOR_MS, SLOW_FACTOR * base):
        return {"limit": max(1, used // 2), "ceiling": ceiling, "baseline_ms": base, "reason": "slow", "at": used,
                "median_ms": median}
    if clean >= GROW_AFTER and limit < min(cap, ceiling or cap):
        return {"limit": limit + 1, "ceiling": ceiling, "baseline_ms": base, "reason": "steady"}
    if base != state["baseline_ms"]:
        return {"limit": limit, "ceiling": ceiling, "baseline_ms": base, "reason": "baseline"}
    return None


def why(new: dict, base_ms) -> str:
    if new["reason"] == "no_answer":
        return (f"a request got no answer at {new['at']} at once; {new['at']} at once is not tried again in this run")
    if new["reason"] == "slow":
        return f"answers slowed to {new['median_ms']} ms from {base_ms} ms at {new['at']} at once"
    return f"{GROW_AFTER} requests in a row were answered"


def after_batch(store: Store, run_id: str, cap: int, state: dict, used: int, answered_ms: list[int],
                unanswered: int) -> dict | None:
    """Write the new state when a batch changed it. Returns {concurrency, was, why} when the limit moved."""
    new = decide(state, cap, used, answered_ms, unanswered, answered_since(store, run_id, state["event_id"]))
    if new is None:
        return None
    store.emit(run_id, EVENT, new)
    if new["limit"] == state["limit"]:
        return None
    return {"concurrency": new["limit"], "was": state["limit"], "why": why(new, state["baseline_ms"])}


def block_note(store: Store, run_id: str, before: list[dict]) -> str | None:
    """Why a silence may be a rate limit or a block and not an outage, from the answered requests just before it:
    they came fast, or some carried a session. None when neither holds. AIRT cannot tell which it was."""
    if len(before) < BASELINE_MIN:
        return None
    signed = sum(1 for r in before if r.get("session"))
    try:
        seconds = max(1, round((datetime.fromisoformat(str(before[-1]["at"]))
                                - datetime.fromisoformat(str(before[0]["at"]))).total_seconds()))
    except (ValueError, TypeError):
        return None
    if not signed and len(before) / seconds < BURST_PER_SECOND:
        return None
    return (f"possible rate limit or block: the last {len(before)} answered requests before the silence went out "
            f"within {seconds} seconds, {signed} of them signed in. A block answers other clients: the analyst "
            "can check from another network or browser")
