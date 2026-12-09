"""send_requests: a batch of send_request items (P12d G5).

Every item goes through the registered `send_request` op, so each one gets the same checks as a single request
(model requests approved, run authorization, scope, methods, headers, budget, pause, back-off, state-changing
approval). Items without a session run side by side: the batch starts at pace.START at once and the limit adapts
(airt/pace.py), never above the manifest's budgets.max_concurrency (default 1). Items that carry a session run one at
a time, in input order, whichever session: signed-in requests side by side are what a rate limit or a per-client
block answers first. The result has one short line per item, in input order; the bodies stay in the stored evidence
(get_evidence).
"""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor

from . import ops as _ops
from . import pace, redact
from .common import OpError, data_root, truthy
from .ops import op
from .probe import HEALTH_ERROR_THRESHOLD, MAX_HOPS, _sent_count, _target_health
from .scope import load_manifest
from .store import Store

# classes whose test makes the server do work for the request (fetch a page, parse a document, run a command, store
# a file, rebuild an object): such a request can hold a small server, so a batch holding one goes one at a time.
SERVER_WORK_CLASSES = frozenset(("ssrf", "xxe", "command_injection", "file_upload", "deserialization"))
UNANSWERED = ("network_error", "target_unavailable")
MAX_ITEMS = 100
MAX_CONCURRENCY = 8
ITEM_KEYS = ("method", "url", "headers", "body", "row_id", "purpose", "match", "body_offset", "body_length",
             "follow_redirects", "session",
             "test_class", "test_param", "test_family", "capture_token", "prime_url", "state_changing", "finding_id",
             "before_evidence_id", "excerpt_chars")
BODY_EXCERPT = 600


def _items(store: Store, run_id: str, items, args_file) -> list:
    if (items in (None, "")) == (args_file in (None, "")):
        raise OpError("give exactly one of items or args_file", "bad_input")
    if args_file not in (None, ""):
        root = (store.data_root / "workspace" / run_id).resolve()
        target = (root / str(args_file)).resolve()
        if root not in target.parents or not target.is_file() or target.stat().st_size > 1024 * 1024:
            raise OpError("args_file must be a file (at most 1 MiB) inside this run's workspace folder", "bad_input")
        try:
            items = json.loads(target.read_text(encoding="utf-8-sig"))
        except ValueError as exc:
            raise OpError(f"args_file is not valid JSON: {exc}", "bad_input") from exc
        if isinstance(items, dict):
            items = items.get("items")
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except ValueError as exc:
            raise OpError("items must be a JSON array", "bad_input") from exc
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ITEMS:
        raise OpError(f"items must be an array of 1 to {MAX_ITEMS} entries", "bad_input")
    return items


def _server_work(item) -> bool:
    """Whether the request asks the server to do work: one of SERVER_WORK_CLASSES, a timing family (its id holds
    `time`), or a multipart body."""
    if not isinstance(item, dict):
        return False
    headers = item.get("headers")
    ctype = next((str(v) for k, v in headers.items() if str(k).lower() == "content-type"), "")         if isinstance(headers, dict) else ""
    return (str(item.get("test_class") or "").strip() in SERVER_WORK_CLASSES
            or "time" in str(item.get("test_family") or "").lower() or "multipart" in ctype.lower()
            or "content-disposition: form-data" in str(item.get("body") or "").lower())


def _one(run_id: str, index: int, item, bodies: bool = False) -> dict:
    try:
        if not isinstance(item, dict) or not all(isinstance(k, str) for k in item):
            raise OpError("item must be an object with string keys", "bad_input")
        unknown = sorted(set(item) - set(ITEM_KEYS))
        if unknown:
            raise OpError(f"item input(s) {unknown} are not accepted; use {list(ITEM_KEYS)}", "bad_input")
        out = _ops.call("send_request", {"run_id": run_id, **item})
        line = f"{str(item.get('method') or '').upper()} {redact.scrub(str(item.get('url') or ''))[:120]} -> " \
               f"{out['status']} {out['body_bytes']}B {out['elapsed_ms']}ms {out['evidence_id']}"
        res = {"index": index, "ok": True, "line": line, "status": out["status"], "evidence_id": out["evidence_id"],
               "body_bytes": out["body_bytes"], "_ms": int(out.get("elapsed_ms") or 0)}
        if out.get("matches") is not None:
            res["matches"] = len(out["matches"])
        if out.get("hint"):
            res["hint"] = out["hint"]
        if bodies:
            from . import leaks
            try:                                    # a secret the target leaked reaches the model masked
                res["body_excerpt"], n_masked = leaks.withhold(str(out.get("body_excerpt") or "")[:BODY_EXCERPT])
                if n_masked:
                    res["secrets_masked"] = n_masked
            except Exception:
                res["body_excerpt"] = ""
                res["body_excerpt_note"] = "withheld: the excerpt could not be checked for leaked secrets; use get_evidence"
        return res
    except OpError as exc:
        return {"index": index, "ok": False, "code": exc.code, "error": redact.scrub(str(exc))[:300],
                "line": f"{str((item or {}).get('method') or '') if isinstance(item, dict) else ''} refused: {exc.code}"}
    except Exception as exc:                                   # one bad item never loses the others
        return {"index": index, "ok": False, "code": "error", "error": type(exc).__name__, "line": "failed"}


@op(("run_id",), ("items", "args_file", "bodies"),
    "Send up to 100 send_request items in one call. items is an array of send_request inputs without run_id "
    "(method, url, headers, body, session, test_class, test_param, test_family, match, ...); args_file is the "
    "alternative, a JSON file (an array or {items: [...]}) inside this run's workspace folder. Every item gets the "
    "checks of a single send_request (approvals, scope, budget, back-off) and its own result line, in input order. "
    "Items without a session run side by side: a run starts at 2 at once and the limit adapts, never above the "
    "manifest's budgets.max_concurrency (default 1). It halves when a request gets no answer or the answers slow "
    "down, and grows by one after 25 answered requests; `pace` in the result says when it moved and why. Items that "
    "carry a session run one at a time, in input order, whichever session. A batch holding an item that makes the server work (an ssrf, xxe, command_injection, file_upload or "
    "deserialization item, a timing family, a multipart body) runs one at a time (`sequential: server_work`). Once an "
    "item gets no answer (network_error or target_unavailable) the items not yet started are not sent "
    "(code not_sent) and `stopped_at` names the first unanswered item. Bodies are in the evidence; read them with get_evidence. bodies (true, default false) adds a "
    "body_excerpt of at most 600 characters to every result line, with leaked secrets masked.", exposure="active")
def send_requests(run_id, items=None, args_file=None, bodies=False):
    want_bodies = truthy(bodies)
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        todo = _items(store, run_id, items, args_file)
        cap = 1
        try:
            cap = max(1, min(MAX_CONCURRENCY, int(scope.budgets.get("max_concurrency") or 1)))
        except (TypeError, ValueError):
            pass
        left = scope.model_requests["max_requests"] - _sent_count(store, run_id)
        run_cap = scope.budgets.get("max_requests")
        if run_cap is not None:
            left = min(left, int(run_cap) - int(run["requests_used"] or 0))
        state = pace.current(store, run_id, cap)
        sequential = any(_server_work(i) for i in todo)
    finally:
        store.close()
    groups: dict[str, list] = {}
    for index, item in enumerate(todo, 1):          # every item with a session shares one lane: one at a time
        signed = isinstance(item, dict) and str(item.get("session") or "").strip()
        groups.setdefault("session" if signed else f"#{index}", []).append((index, item))
    workers = 1 if sequential else max(1, min(state["limit"], left, len(groups)))
    results: dict[int, dict] = {}
    lock, reserved = threading.Lock(), [0]
    silent = threading.Event()                  # set when an item got no answer: nothing else is started
    first_silent: list[int] = []

    def cost(item) -> int:
        """The most requests one item can send: itself, its redirect hops, one priming GET, and for a write in a
        session one read of the anti-CSRF value (airt/anticsrf.py)."""
        if not isinstance(item, dict):
            return 1
        follow = str(item.get("follow_redirects")).lower() in ("true", "1")
        method, signed = str(item.get("method") or "").upper(), item.get("session") not in (None, "")
        return (1 + (MAX_HOPS if follow else 0) + (1 if method == "POST" and signed else 0)
                + (1 if signed and method not in ("", "GET", "HEAD", "OPTIONS", "TRACE") else 0))

    def work(group):
        for index, item in group:
            if silent.is_set():
                results[index] = {"index": index, "ok": False, "code": "not_sent",
                                  "line": "not sent: an earlier request of this batch got no answer",
                                  "error": "not sent: an earlier request of this batch got no answer; call "
                                           "target_health before anything else"}
                continue
            with lock:                  # parallel items reserve their share first, so a batch never overruns the budget
                fits = reserved[0] + cost(item) <= left
                if fits:
                    reserved[0] += cost(item)
            if fits:
                results[index] = _one(run_id, index, item, want_bodies)
                if results[index].get("code") in UNANSWERED:
                    with lock:
                        first_silent.append(index)
                    silent.set()
            else:
                results[index] = {"index": index, "ok": False, "code": "budget_exhausted", "line": "refused: budget_exhausted",
                                  "error": "not sent: the batch would exceed the request budget (send it singly if "
                                           "budget remains)"}

    if workers <= 1:
        for group in groups.values():
            work(group)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(work, groups.values()))
    ordered = [results[i] for i in sorted(results)]
    timings = [r.pop("_ms") for r in ordered if "_ms" in r]
    store = Store(data_root())
    try:
        health = _target_health(store, run_id)
        moved = None if sequential else pace.after_batch(
            store, run_id, cap, state, workers, timings, sum(1 for r in ordered if r.get("code") in UNANSWERED))
    finally:
        store.close()
    out = {"run_id": run_id, "concurrency": workers, **({"sequential": "server_work"} if sequential else {}),
           **({"pace": moved} if moved else {}),
           **({"stopped_at": min(first_silent)} if first_silent else {}), "sent": sum(1 for r in ordered if r["ok"]),
           "refused": sum(1 for r in ordered if not r["ok"]), "results": ordered}
    if health["consecutive_network_errors"] >= HEALTH_ERROR_THRESHOLD:
        out["target_health"] = health["state"]
    return out
