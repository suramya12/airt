"""Requests in flight, counted across the branches of one run.

One run sends from one process: a `send_requests` batch runs at most the pace limit at once (airt/pace.py) and
everything else goes one request at a time. Branches (airt/branches.py) are separate processes on the same target,
so each request of a run that has branches first takes a slot in the `target_slots` table and gives it back when
the answer is in. There are as many slots as the family's pace limit allows, and one of them at most carries a
session: requests with a session never run side by side, across branches as inside a batch (airt/batch.py).

A run without branches takes no slot and writes nothing here. A request that finds no slot waits; after
MAX_WAIT_SECONDS it is refused unsent (`target_busy`). A slot older than LEASE_SECONDS belonged to a process that
died and is dropped.
"""
from __future__ import annotations

import secrets
import time
from contextlib import contextmanager

from . import branches, pace
from .common import OpError
from .store import Store

LEASE_SECONDS = 180          # longer than any single request (probe.TIMEOUT is 20 seconds)
MAX_WAIT_SECONDS = 120
POLL_SECONDS = 0.05
MAX_CONCURRENCY = 8          # the same ceiling as a batch (airt/batch.py)


def _cap(value) -> int:
    try:
        return max(1, min(MAX_CONCURRENCY, int(value or 1)))
    except (TypeError, ValueError):
        return 1


def in_flight(store: Store, run_id: str) -> int:
    """Slots the family of this run holds right now."""
    root = branches.family(store, run_id)[0]
    return store.conn.execute("SELECT COUNT(*) FROM target_slots WHERE family=? AND taken_at>=?",
                              (root, time.time() - LEASE_SECONDS)).fetchone()[0]


@contextmanager
def slot(store: Store, run_id: str, cap, signed: bool, wait: float = MAX_WAIT_SECONDS):
    """Hold one slot of the family for the length of one request. `cap` is the manifest's `budgets.max_concurrency`."""
    family = branches.family(store, run_id)
    if len(family) < 2:
        yield
        return
    root, holder, limit = family[0], secrets.token_hex(8), 1
    deadline = time.monotonic() + wait
    while True:
        limit = pace.current(store, run_id, _cap(cap))["limit"]
        with store.tx():
            now = time.time()
            store.conn.execute("DELETE FROM target_slots WHERE family=? AND taken_at<?", (root, now - LEASE_SECONDS))
            total, with_session = store.conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(signed), 0) FROM target_slots WHERE family=?", (root,)).fetchone()
            free = total < limit and not (signed and with_session)
            if free:
                store.conn.execute("INSERT INTO target_slots(family, holder, run_id, signed, taken_at) "
                                   "VALUES (?,?,?,?,?)", (root, holder, run_id, int(bool(signed)), now))
        if free:
            break
        if time.monotonic() >= deadline:
            what = ("a request with a session was in flight in another branch" if signed and with_session
                    else f"the {limit} request(s) this target takes at once were in flight in the other branches")
            raise OpError(f"not sent: for {int(wait)} seconds {what} of run {root}. Nothing went out; send it again. "
                          "branch_status lists the branches", "target_busy")
        time.sleep(POLL_SECONDS)
    try:
        yield
    finally:
        store.conn.execute("DELETE FROM target_slots WHERE holder=?", (holder,))
