"""Branches of one run: several runs that work one engagement at the same time.

`branch_run` puts a new run on the manifest of an open run. The first run of a family is its parent; every later
one carries the parent's ID in `runs.branch_of`, also a branch made from a branch. What a branch shares and what
it does not:

- It shares the manifest (the same digest, no new file) and the target: the pace, the hold after an outage and
  the requests in flight are the family's (airt/pace.py, airt/probe.py, airt/silence.py, airt/slots.py).
- It does not share the approval. A branch is a run in `created` and sends nothing until the analyst has approved
  it in its own popup.
- A checklist row belongs to one run of the family. A new branch takes an even share of the rows nobody has
  started on, and `reassign_rows` moves such rows later. A row is moved, not copied, so every rule that counts
  the rows of a run keeps working, and no row can have two owners.

A row is idle while it has no attempt, no evidence, no annotation and no request sent for it, and its state is one
it was created with. A row the run's worker still has queued is not idle while that worker runs.
"""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone

from . import auditlog
from .common import OpError, approval_command, data_root, now_iso
from .store import Store

CLOSED = ("finished", "stopped", "stopping")
OPEN_STATES = ("queued", "model_testing")           # work somebody still has to do
MOVABLE = OPEN_STATES + ("not_applicable",)         # the states a row is created with
WORKER_RUNS = ("running", "paused")


def root_of(store: Store, run_id: str) -> str:
    run = store.get_run(run_id)
    return run["branch_of"] or run["run_id"]


def family(store: Store, run_id: str) -> list[str]:
    """The parent first, then its branches in the order they were made. A run without branches is alone."""
    root = root_of(store, run_id)
    return [root] + [r[0] for r in store.conn.execute(
        "SELECT run_id FROM runs WHERE branch_of=? ORDER BY created_at, rowid", (root,))]


def runs_sql(store: Store, run_id: str) -> tuple[str, list[str]]:
    """A WHERE clause and its values for "this run and every run of its family"."""
    ids = family(store, run_id)
    return (f"run_id IN ({','.join('?' * len(ids))})" if len(ids) > 1 else "run_id=?"), ids


def busy_rows(store: Store, run_id: str) -> dict[str, str]:
    """Row ID -> why the row is not idle, for every row of the run that is not."""
    why: dict[str, str] = {}
    worker = store.get_run(run_id)["status"] in WORKER_RUNS
    for r in store.conn.execute("SELECT row_id, state, attempts_n, evidence_ids FROM rows WHERE run_id=?", (run_id,)):
        if r["attempts_n"]:
            why[r["row_id"]] = "a check has run on it"
        elif r["evidence_ids"] not in ("[]", "", None):
            why[r["row_id"]] = "it holds evidence"
        elif r["state"] not in MOVABLE:
            why[r["row_id"]] = f"its state is {r['state']}"
        elif worker and r["state"] == "queued":
            why[r["row_id"]] = "the worker of its run has it queued"
    for r in store.conn.execute("SELECT DISTINCT row_id FROM row_annotations WHERE run_id=?", (run_id,)):
        why.setdefault(r["row_id"], "it has an annotation")
    for r in store.conn.execute(
            "SELECT DISTINCT COALESCE(json_extract(payload_json,'$.row_id'), json_extract(payload_json,'$.row')) AS row "
            "FROM events WHERE run_id=? AND type IN ('probe.sent','row.started','row.annotated')", (run_id,)):
        if r["row"]:
            why.setdefault(str(r["row"]), "a request was sent for it")
    return why


def _idle(store: Store, run_id: str, states) -> list[str]:
    busy = busy_rows(store, run_id)
    return [r["row_id"] for r in store.conn.execute(
        f"SELECT row_id FROM rows WHERE run_id=? AND state IN ({','.join('?' * len(states))}) "  # noqa: S608
        "ORDER BY source_index", (run_id, *states)) if r["row_id"] not in busy]


def _move(store: Store, src: str, dst: str, row_ids: list[str], why: str) -> None:
    """Inside the caller's transaction."""
    if not row_ids:
        return
    ts = now_iso()
    for i in range(0, len(row_ids), 400):
        part = row_ids[i:i + 400]
        store.conn.execute(f"UPDATE rows SET run_id=?, updated_at=? WHERE run_id=? AND row_id IN "  # noqa: S608
                           f"({','.join('?' * len(part))})", (dst, ts, src, *part))
    auditlog.append(store.conn, src, "rows.moved", {"to": dst, "rows": row_ids, "why": why})
    auditlog.append(store.conn, dst, "rows.moved", {"from": src, "rows": row_ids, "why": why})


def _share(store: Store, new: str, members: list[str]) -> dict[str, int]:
    """Give the new branch its share of the idle rows: open work and the other rows are split separately, so a
    branch does not end up with only rows that need nothing done. A closed run gives all its idle rows."""
    taken: dict[str, int] = {}
    live = [m for m in members if m == new or store.get_run(m)["status"] not in CLOSED]
    for states in (OPEN_STATES, ("not_applicable",)):
        idle = {m: _idle(store, m, states) for m in members if m != new}
        target = sum(len(v) for m, v in idle.items() if m in live) // len(live)
        need = target
        for m in sorted(idle, key=lambda m: (m in live, -len(idle[m]))):       # closed runs first, then the fullest
            give = len(idle[m]) if m not in live else min(need, max(0, len(idle[m]) - target))
            if give:
                _move(store, m, new, idle[m][-give:], "branch_run: the new branch's share")
                taken[m] = taken.get(m, 0) + give
                need = max(0, need - give)
    return taken


def members(store: Store, run_id: str) -> list[dict]:
    from . import authz
    out = []
    root = root_of(store, run_id)
    for m in family(store, run_id):
        run = store.get_run(m)
        try:
            ok = bool(authz.is_authorized(store, run, "active")[0])
        except Exception:                                   # an approval that cannot be read holds nothing
            ok = False
        held = {r["row_id"]: r["state"] for r in store.conn.execute(
            "SELECT row_id, state FROM rows WHERE run_id=?", (m,))}
        busy = busy_rows(store, m)
        out.append({"run_id": m, "role": "parent" if m == root else "branch", "status": run["status"],
                    "authorized": ok,
                    "rows": {"total": len(held), "open": sum(s in OPEN_STATES for s in held.values()),
                             "idle": sum(r not in busy for r in held)}})
    return out


def create(run_id: str) -> dict:
    from . import guard, isolation
    from .scope import load_manifest

    harness = guard.check_start(op="branch_run")    # as for start_engagement: no run without the guard hook
    store = Store(data_root())
    try:
        parent = store.get_run(run_id)
        if parent["status"] in CLOSED:
            raise OpError(f"run {run_id} is {parent['status']}: a closed run takes no branch. Branch an open run of "
                          "the engagement (branch_status lists them), or start a new run", "run_closed")
        eng = store.get_engagement(parent["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        if scope.digest != parent["manifest_digest"]:
            raise OpError(f"the manifest changed since run {run_id} started{isolation.stale_text(store, parent)} "
                          "A branch shares its parent's manifest, so this run takes no branch", "stale_manifest")
        root = parent["branch_of"] or parent["run_id"]
        new = f"RUN-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
        ts = now_iso()
        with store.tx():
            store.insert("runs", dict(run_id=new, engagement_id=parent["engagement_id"], input_id=parent["input_id"],
                                      account_alias=parent["account_alias"],
                                      credential_profile=parent["credential_profile"],
                                      manifest_digest=parent["manifest_digest"], build=None, status="created",
                                      created_at=ts, updated_at=ts, branch_of=root))
            auditlog.append(store.conn, new, "run.created", {
                "engagement": scope.engagement_id, "scope_id": eng["scope_id"], "target": eng["target_url"],
                "account_alias": parent["account_alias"], "manifest_digest": parent["manifest_digest"],
                "branch_of": root, "made_from": run_id})
            auditlog.append(store.conn, new, "guard.checked", harness)
            auditlog.append(store.conn, root, "run.branched", {"branch": new, "made_from": run_id})
            taken = _share(store, new, family(store, new))
        listed = members(store, new)
    finally:
        store.close()
    moved = sum(taken.values())
    return {"run_id": new, "branch_of": root, "engagement": scope.engagement_id, "target": eng["target_url"],
            "rows": {"moved": moved, "from": taken},
            "shared": "the manifest, the pace, the hold after an outage and the requests in flight are those of the "
                      "whole family; the approval is not",
            "branches": listed,
            "next_action": f"Analyst approval: {approval_command(new)}. The approval of {root} does not cover this "
                           f"branch. Then work the {moved} row(s) it owns; reassign_rows moves idle rows between "
                           "branches"}


def _ids(row_ids) -> list[str]:
    if isinstance(row_ids, str):
        text = row_ids.strip()
        if text.startswith("["):
            try:
                row_ids = json.loads(text)
            except ValueError:
                raise OpError("row_ids must be a list of row IDs, or IDs separated by commas", "bad_input") from None
        else:
            row_ids = [p.strip() for p in text.split(",")]
    if not isinstance(row_ids, (list, tuple)):
        raise OpError("row_ids must be a list of row IDs, or IDs separated by commas", "bad_input")
    out = list(dict.fromkeys(str(r).strip() for r in row_ids if str(r).strip()))
    if not out:
        raise OpError("row_ids names no row", "bad_input")
    return out


def reassign(run_id: str, to_run_id: str, row_ids) -> dict:
    ids = _ids(row_ids)
    store = Store(data_root())
    try:
        store.get_run(run_id)
        dest = store.get_run(to_run_id)
        if run_id == to_run_id or root_of(store, run_id) != root_of(store, to_run_id):
            raise OpError(f"run {to_run_id} is no branch of the family of run {run_id}: rows move only between a run "
                          "and its branches (branch_status lists them)", "not_a_branch")
        if dest["status"] in CLOSED:
            raise OpError(f"run {to_run_id} is {dest['status']}: a closed run takes no rows", "run_closed")
        with store.tx():                                    # all or nothing, and no worker starts a row meanwhile
            have = {r["row_id"] for r in store.conn.execute("SELECT row_id FROM rows WHERE run_id=?", (run_id,))}
            missing = [r for r in ids if r not in have]
            if missing:
                raise OpError(f"run {run_id} has no row {', '.join(missing[:5])}"
                              + (f" (and {len(missing) - 5} more)" if len(missing) > 5 else "")
                              + ": a row can be moved only by naming the run that owns it", "bad_input")
            busy = busy_rows(store, run_id)
            stuck = [r for r in ids if r in busy]
            if stuck:
                raise OpError("not moved, because a row moves only while nobody has started on it: "
                              + "; ".join(f"{r}: {busy[r]}" for r in stuck[:5])
                              + (f" (and {len(stuck) - 5} more)" if len(stuck) > 5 else "")
                              + ". Nothing was moved; name idle rows only", "row_not_idle")
            _move(store, run_id, to_run_id, ids, "reassign_rows")
        return {"moved": len(ids), "from": run_id, "to": to_run_id, "rows": ids, "branches": members(store, run_id)}
    finally:
        store.close()


def status(run_id: str) -> dict:
    from . import pace, probe, slots
    from .scope import load_manifest
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        listed = members(store, run_id)
        try:
            cap = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"]).budgets.get(
                "max_concurrency")
        except (OpError, OSError):
            cap = 1
        health = probe._target_health(store, run_id)
        out = {"root": listed[0]["run_id"], "run_id": run_id, "branches": listed,
               "shared": {"requests_at_once": pace.current(store, run_id, slots._cap(cap))["limit"],
                          "in_flight": slots.in_flight(store, run_id) if len(listed) > 1 else 0,
                          "target": health["state"], "retry_after_seconds": health["retry_after_seconds"]}}
        stranded = [m for m in listed if m["status"] in CLOSED and m["rows"]["open"]]
        if stranded:
            out["note"] = ("closed with open rows nobody works: "
                           + ", ".join(f"{m['run_id']} ({m['rows']['open']})" for m in stranded)
                           + ". Move the idle ones with reassign_rows, or make a branch: it takes them")
        return out
    finally:
        store.close()
