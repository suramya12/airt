"""Parallel chat workers for the built-in chat.

When the coverage gate blocks the coordinator conversation and `chat.workers` is above 1, the open test cells are
split by vulnerability class: every class goes to exactly one worker, so no two workers own the same cell. Each
worker is its own provider conversation (own transcript, `parent` = the coordinator chat, in its own thread) with
the same system prompt, the same tool set and one extra rule: it owns only its classes and `record_coverage` for
any other class is refused before the op runs. Every limit that matters is enforced by the ops themselves and is
shared by all workers (request budget, shell budget, scope, pause/stop, approvals); the per-run model spend cap
counts all of their transcripts. A worker stops when its classes have no open cells, on a hard stop, on a budget,
after max steps, or when the coordinator's client goes away. A transcript that has no `worker_done` record was
interrupted (for example by a restart) and is resumed the next time the gate blocks; finished workers are not.
"""
from __future__ import annotations

import threading
import time
from contextlib import closing

from . import coverage, findings, optin, review_chat
from .common import OpError, data_root
from .providers.client import number
from .store import Store

MAX_WORKERS = 4


def worker_count(config) -> int:
    try:
        n = int((config or {}).get("workers", 1))
    except (TypeError, ValueError):
        return 1
    return max(1, min(n, MAX_WORKERS))


def sharing_enabled(run_id: str) -> bool:
    """Trace sharing is on for this run (manifest flag and a current approval)."""
    try:
        with closing(Store(data_root())) as store:
            run, scope = coverage._run_scope(store, run_id)
            return optin.check(store, run, scope, "share_traces")[0]
    except Exception:
        return False


def open_counts(run_id: str) -> dict:
    with closing(Store(data_root())) as store:
        return {r["vuln_class"]: r["n"] for r in store.conn.execute(
            "SELECT vuln_class, COUNT(*) n FROM coverage WHERE run_id=? AND status='open' GROUP BY vuln_class",
            (run_id,))}


def partition(counts: dict, n: int) -> list[list[str]]:
    """Split the classes that have open cells into at most n disjoint groups of similar size. Every class lands in
    exactly one group, so no cell has two owners."""
    order = {c: i for i, c in enumerate(coverage.class_order())}
    classes = sorted((c for c, k in counts.items() if k > 0), key=lambda c: (-counts[c], order.get(c, 99), c))
    groups: list[list[str]] = [[] for _ in range(min(max(1, n), len(classes)))]
    load = [0] * len(groups)
    for c in classes:
        i = load.index(min(load))
        groups[i].append(c)
        load[i] += counts[c]
    return [sorted(g, key=lambda c: order.get(c, 99)) for g in groups if g]


def owned_cells(run_id: str, owned, limit: int = 12) -> str:
    marks = ",".join("?" * len(owned))
    with closing(Store(data_root())) as store:
        rows = store.conn.execute(
            f"SELECT c.surface_id, c.param, c.vuln_class, s.method, s.path_template FROM coverage c JOIN surface s "  # noqa: S608
            f"ON s.run_id=c.run_id AND s.id=c.surface_id WHERE c.run_id=? AND c.status='open' AND "
            f"c.vuln_class IN ({marks}) ORDER BY s.first_seen, c.surface_id, c.param LIMIT ?",
            [run_id, *owned, limit]).fetchall()
    return "\n".join(f"- {r['surface_id']} {r['method']} {r['path_template']} param {r['param']} {r['vuln_class']}"
                     for r in rows)


def worker_text(run_id: str, owned, resumed: bool = False) -> str:
    return (("Continue as a worker. " if resumed else "You are a worker on this run. ")
            + f"You own only these vulnerability classes: {', '.join(owned)}; record_coverage only for them. "
            "Work their open cells (coverage_status lists them; ignore the others), then stop. Some of them:\n"
            + owned_cells(run_id, owned))


def worker_nudge(run_id: str, owned) -> str:
    return (f"Your classes ({', '.join(owned)}) still have open cells. Keep testing them, or close them with "
            "record_coverage (not_applicable after one request of the class showed it has nothing to work on "
            "there, blocked with the refusal). Some of them:\n"
            + owned_cells(run_id, owned))


def max_continue(run_id: str) -> int:
    try:
        with closing(Store(data_root())) as store:
            return int(coverage._run_scope(store, run_id)[1].autonomy.get("max_auto_continue", 30))
    except Exception:
        return 0


def worker_stop(run_id: str, owned, worker) -> str:
    """Why a worker has to stop now, or "" to go on."""
    event = worker.get("stop")
    if event is not None and event.is_set():
        return "stopped by the coordinator"
    with closing(Store(data_root())) as store:
        run, scope = coverage._run_scope(store, run_id)
        why = coverage.hard_stop(store, run, scope)        # paused/stopped run, window, budgets, approval
        if why:
            return f"hard stop: {why}"
        marks = ",".join("?" * len(owned))
        n = store.conn.execute(f"SELECT COUNT(*) FROM coverage WHERE run_id=? AND status='open' AND "  # noqa: S608
                               f"vuln_class IN ({marks})", [run_id, *owned]).fetchone()[0]
    return "" if n else "no open cells left"


def children(parent_id: str, role: str | None = None) -> list[tuple[str, list]]:
    """[(chat_id, records)] of the worker transcripts of one coordinator chat, oldest first. The reviewer
    transcript (role "reviewer") is a child too but is only listed when asked for."""
    out = []
    for path in sorted(review_chat.chat_dir().glob("*.jsonl")):
        if review_chat.CHAT_ID.fullmatch(path.stem) and path.resolve() == path:
            records = review_chat._read_records(path)
            if records and records[0].get("parent") == parent_id and \
                    records[0].get("worker", {}).get("role") == role:
                out.append((path.stem, records))
    return sorted(out, key=lambda c: c[1][0]["created"])


def _done(records):
    return next((r["worker_done"] for r in reversed(records) if "worker_done" in r), None)


def worker_view(chat_id: str, records: list, running: bool | None = None) -> dict:
    """One worker's status line: classes, steps, last tool, spend, state."""
    done = _done(records)
    last = None
    for r in reversed(records):
        names = [e["name"] for e in r.get("events", []) if e.get("type") == "tool"]
        if names:
            last = names[-1]
            break
    usage = [r["usage"] for r in records if "usage" in r]
    amounts = {k: [number(u.get(k)) for u in usage] for k in ("total_tokens", "cost")}
    live = (not review_chat.lock_free(chat_id)) if running is None else running
    return {"id": chat_id, "classes": records[0].get("worker", {}).get("classes", []),
            "state": done if done else ("running" if live else "interrupted"),
            "steps": sum(1 for r in records if "end" in r), "last_tool": last,
            "tokens": None if None in amounts["total_tokens"] else round(sum(amounts["total_tokens"])),
            "cost": None if None in amounts["cost"] else round(sum(amounts["cost"]), 6)}


def workers_view(parent_id: str) -> list[dict]:
    return [worker_view(cid, recs) for cid, recs in children(parent_id)]


def reviewer_stop(run_id: str, worker) -> str:
    """Why the reviewer has to stop now, or "" to go on (a hard stop or the coordinator going away)."""
    event = worker.get("stop")
    if event is not None and event.is_set():
        return "stopped by the coordinator"
    with closing(Store(data_root())) as store:
        run, scope = coverage._run_scope(store, run_id)
        why = coverage.hard_stop(store, run, scope)
    return f"hard stop: {why}" if why else ""


REVIEWER_TEXT = ("The workers have finished. Review the findings of this run: run critique_findings, then write a "
                 "review_note (update_finding) for every finding with a FAIL, naming what is weak and the one action "
                 "that fixes it. Stop with a two-line summary.")


def run_reviewer(parent_id, run_id, config, record, cancelled):
    """After the workers: one reviewer conversation (config chat.reviewer_model, default the chat model) with
    read-only tools, critique_findings, update_finding and an escalation-only propose_finding. It cannot validate
    or confirm anything. Returns {"summary": text} or None when there is nothing to review."""
    with closing(Store(data_root())) as store:
        live = [f for f in findings.list_findings(store, run_id) if (f.get("source_kind") or "tool") == "model"
                and (f.get("review_status") or "proposed") in ("proposed", "validated")]
    if not live or cancelled():
        return None
    cid = review_chat.new_chat(run_id, parent=parent_id, classes=[], role="reviewer")
    reason = "error"
    try:
        reason = review_chat.send(cid, REVIEWER_TEXT, lambda event: None, False,
                                  worker={"classes": [], "role": "reviewer", "stop": threading.Event()}) or "end"
    except OpError as exc:
        reason = f"error: {exc.code}"
    except Exception:
        reason = "error"
    finally:
        review_chat._append(cid, {"worker_done": reason})
    summary = f"Reviewer finished ({len(live)} findings reviewed): {reason}."
    record({"events": [{"type": "system", "text": summary}]})
    return {"summary": summary, "reason": reason}


def run_workers(parent_id, run_id, config, publish, record, cancelled):
    """Partition the open cells and run the workers to the end. Returns {"summary": text, "workers": [...]} or None
    when there is nothing worth splitting (the coordinator then carries on alone)."""
    n = worker_count(config)
    counts = open_counts(run_id)
    taken, resume = set(), []
    for cid, recs in children(parent_id):
        classes = recs[0].get("worker", {}).get("classes", [])
        if _done(recs):
            continue
        if not review_chat.lock_free(cid):
            taken |= set(classes)                          # still running in another process: leave it alone
        elif any(counts.get(c) for c in classes) and len(resume) < n:
            resume.append((cid, classes, True))
            taken |= set(classes)
        else:
            review_chat._append(cid, {"worker_done": "no open cells left"})
    fresh = partition({c: k for c, k in counts.items() if c not in taken}, n - len(resume)) if n > len(resume) else []
    plan = resume + [(review_chat.new_chat(run_id, parent=parent_id, classes=g), g, False) for g in fresh]
    if not plan or (not resume and len(plan) < 2):
        return None
    stop = threading.Event()

    def body(cid, classes, resumed):
        reason = "error"
        try:
            reason = review_chat.send(cid, worker_text(run_id, classes, resumed), lambda event: None, False,
                                      worker={"classes": classes, "stop": stop}) or "end"
        except OpError as exc:
            reason = f"error: {exc.code}"
        except Exception:
            reason = "error"
        finally:
            review_chat._append(cid, {"worker_done": reason})

    threads = [threading.Thread(target=body, args=item, daemon=True, name=f"airt-worker-{i}")
               for i, item in enumerate(plan)]
    for t in threads:
        t.start()
    ids = [item[0] for item in plan]

    def view(live):
        return [worker_view(cid, review_chat._read_records(review_chat.chat_path(cid)),
                            running=(t.is_alive() if live else False)) for cid, t in zip(ids, threads)]
    last = None
    while any(t.is_alive() for t in threads):
        if cancelled():
            stop.set()
        shown = view(True)
        if shown != last:
            publish({"type": "workers", "workers": shown})
            last = shown
        time.sleep(0.4)
    for t in threads:
        t.join()
    final = view(False)
    summary = ("Parallel workers finished: "
               + "; ".join(f"{', '.join(w['classes'])} ({w['steps']} steps): {w['state']}" for w in final) + ".")
    record({"events": [{"type": "workers", "workers": final}]})
    return {"summary": summary, "workers": final}
