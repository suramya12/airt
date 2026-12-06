"""Live progress notes. The analyst reads the chat of the client that drives AIRT; for long stretches that chat can hold
only tool calls. AIRT composes a short note from its own data (never from a model call) and hands it to the model
inside a tool result when one is due: at every new task and at least every `autonomy.progress_seconds` (default 120,
0 turns it off). `progress(run_id)` gives the same lines at any time.

The three lines:
  <name> · <target> | now: <class> on <path>
  Done: <validated> validated, <proposed> proposed; <tested> of <applies> cells tested, <open> open; <n> requests
        [; <n> ideas open, when the hypothesis ledger has active ideas]
  Next: 1) <class> on <path>  2) <class> on <path>
"""
from __future__ import annotations

import contextvars
import json
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from . import auditlog, findings, redact
from .common import data_root
from .ops import op
from .scope import load_manifest
from .store import Store

EVENT = "progress.noted"
LINE_MAX = 160
RECENT = 12                         # the newest requests read to find the latest one that carried a class
TITLE_MAX = 60
DONE_ITEMS = 3
FINISHED = ("finished", "stopped")
RULE = ("Write these lines in the chat now, before your next tool call, as plain text of at most four lines. Change "
        "the 'now' part to what you are actually doing; add nothing else. Then continue: this does not end your turn.")
BLOCK_MAX = 600                     # what a result may grow by
SKIP_PREFIX = ("request_",)         # approval operations: their result is about the approval
SKIP_OPS = {"progress", "authz_status", "authorize_active", "decide", "decide_retest", "review_finding"}


# The console reads through the same operations as the model. A read of the console never takes the note that is
# due for the model, and never writes an event: the console sets this for its own requests.
QUIET: contextvars.ContextVar[bool] = contextvars.ContextVar("airt_progress_quiet", default=False)


def attaches_to(name: str) -> bool:
    return name not in SKIP_OPS and not name.startswith(SKIP_PREFIX)


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def _time(ts) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts))
    except ValueError:
        return None


def _run_scope(store: Store, run_id: str):
    run = store.get_run(run_id)
    eng = store.get_engagement(run["engagement_id"])
    return run, eng, load_manifest(eng["manifest_path"], run_started_at=run["created_at"])


def interval(scope) -> int:
    """Seconds between notes; 0 means none."""
    return int((getattr(scope, "autonomy", None) or {}).get("progress_seconds", 120))


def _last(store: Store, run_id: str) -> dict | None:
    r = store.conn.execute("SELECT id, ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id DESC "
                           "LIMIT 1", (run_id, EVENT)).fetchone()
    if not r:
        return None
    try:
        payload = json.loads(r["payload_json"])
    except ValueError:
        payload = {}
    return {"id": r["id"], "ts": r["ts_utc"], "payload": payload if isinstance(payload, dict) else {}}


def _latest_class(store: Store, run_id: str) -> tuple[str | None, str | None]:
    """(class, path without its query) of the newest request that carried a test class."""
    from . import silence
    sent = []
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='probe.sent' "
                                "ORDER BY id DESC LIMIT ?", (run_id, RECENT)):
        try:
            p = json.loads(r["payload_json"])
        except ValueError:
            continue
        if isinstance(p, dict):
            sent.append(p)
    ids = {str(p["evidence"]) for p in sent if p.get("evidence")}
    tried = silence._attempts(store, run_id, ids) if ids else {}
    for p in sent:
        cls = p.get("test_class") or (tried.get(str(p.get("evidence"))) or (None,))[0]
        if cls:
            return str(cls), urlsplit(str(p.get("url") or "")).path or "/"
    return None, None


def due(store: Store, run_id: str) -> bool:
    """The run is open, notes are on, and the last note is older than the interval or named another class."""
    run, _, scope = _run_scope(store, run_id)
    seconds = interval(scope)
    if seconds <= 0 or run["status"] in FINISHED:
        return False
    last = _last(store, run_id)
    if last is None:
        return True
    then, now = _time(last["ts"]), _time(auditlog.now_iso())
    if then is None or now is None or (now - then).total_seconds() >= seconds:
        return True
    return _latest_class(store, run_id)[0] != last["payload"].get("now_class")


def _state(store: Store, run_id: str) -> dict:
    """What a note records so that the next one can say what finished in between."""
    tested = {r["vuln_class"]: r["n"] for r in store.conn.execute(
        "SELECT vuln_class, COUNT(*) n FROM coverage WHERE run_id=? AND status IN ('tested_clean','vulnerable') "
        "GROUP BY vuln_class", (run_id,))}
    rows = findings.list_findings(store, run_id)
    ok = ("validated", "confirmed")
    return {"tested": tested,
            "validated": [f["id"] for f in rows if (f.get("review_status") or "proposed") in ok][:300],
            "known": [f["id"] for f in rows][:300]}


def _done_since(store: Store, run_id: str, last: dict | None) -> list[str]:
    if last is None:
        return []
    before = last["payload"].get("state") or {}
    now = _state(store, run_id)
    titles = {f["id"]: f for f in findings.list_findings(store, run_id)}

    def named(ids) -> list[str]:
        return [f'"{_clip(redact.scrub(str(titles[i].get("title") or i)), TITLE_MAX)}"' for i in ids if i in titles]
    items = [f"validated {t}" for t in named([i for i in now["validated"] if i not in set(before.get("validated") or [])])]
    items += [f"proposed {t}" for t in named([i for i in now["known"] if i not in set(before.get("known") or [])
                                                if i not in now["validated"]])]
    old = before.get("tested") or {}
    items += [f"{cls} +{n - int(old.get(cls, 0))} cells" for cls, n in sorted(now["tested"].items())
              if n > int(old.get(cls, 0))]
    sweeps = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND id>? AND type IN "
                                "('sweep.param','sweep.surface')", (run_id, last["id"])).fetchone()[0]
    if sweeps:
        items.append(f"{sweeps} sweep{'s' if sweeps != 1 else ''} run")
    return items[:DONE_ITEMS]


def _next(store: Store, run_id: str) -> list[str]:
    """The first two entries coverage_status would offer, as class plus path."""
    try:
        from . import coverage
        groups = coverage.status_data(store, run_id, 2)["next"]
    except Exception:
        return []
    out: list[str] = []
    for g in groups:
        for c in g["cells"]:
            out.append(f"{c['vuln_class']} on {g['path_template']}")
    return out[:2]


def _ideas_open(store: Store, run_id: str) -> int:
    """Hypotheses the model wrote down and has not closed."""
    from . import hypothesis
    return hypothesis.open_count(store, run_id)


def snapshot(store: Store, run_id: str) -> dict:
    run, eng, scope = _run_scope(store, run_id)
    try:
        from . import coverage
        cells = coverage.honest_counts({s: n for s, n in store.conn.execute(
            "SELECT status, COUNT(*) FROM coverage WHERE run_id=? GROUP BY status", (run_id,))})
    except Exception:
        cells = {"tested": 0, "open": 0, "not_tested": 0, "not_applicable": 0, "applies": 0}
    counts: dict[str, int] = {"validated": 0, "proposed": 0, "confirmed": 0}
    for f in findings.list_findings(store, run_id):
        status = f.get("review_status") or "proposed"
        if status in counts:
            counts[status] += 1
    start, now = _time(run["created_at"]), _time(auditlog.now_iso())
    cls, path = _latest_class(store, run_id)
    last = _last(store, run_id)
    origin = next(iter(scope.origins), "")
    return {"name": scope.engagement_id or eng["scope_id"], "target": urlsplit(str(origin)).netloc or str(origin),
            "elapsed_minutes": int((now - start).total_seconds() // 60) if start and now else 0,
            "requests": int(run["requests_used"] or 0),
            "cells": {k: cells[k] for k in ("tested", "open", "not_tested", "not_applicable", "applies")},
            "findings": counts, "run_status": run["status"], "finished": run["status"] in FINISHED,
            "ideas_open": _ideas_open(store, run_id),
            "now": {"class": cls, "path": path} if cls else None,
            "done_since": _done_since(store, run_id, last), "next": _next(store, run_id)}


def lines(snap: dict) -> list[str]:
    """Exactly three plain lines of at most LINE_MAX characters; nothing a registered secret could be in."""
    now = ("run finished" if snap.get("finished") else
           f"{snap['now']['class']} on {snap['now']['path']}" if snap.get("now") else "starting")
    c, f = snap["cells"], snap["findings"]
    done = (f"Done: {f['validated'] + f['confirmed']} validated, {f['proposed']} proposed; {c['tested']} of "
            f"{c['applies']} cells tested, {c['open']} open; {snap['requests']} requests")
    if snap.get("ideas_open"):
        done += f"; {snap['ideas_open']} ideas open"
    if snap.get("done_since"):
        done += "; since last note: " + ", ".join(snap["done_since"])
    steps = [f"{i}) {s}" for i, s in enumerate(snap.get("next") or [], 1)]
    nxt = "Next: " + ("  ".join(steps) if steps else "nothing left to offer")
    return [_clip(redact.scrub(text), LINE_MAX)
            for text in (f"{snap['name']} · {snap['target']} | now: {now}", done, nxt)]


def note(store: Store, run_id: str) -> dict | None:
    """The block for a result when a note is due (and the event that says it was handed over), else None."""
    if not due(store, run_id):
        return None
    snap = snapshot(store, run_id)
    say = lines(snap)
    store.emit(run_id, EVENT, {"now_class": (snap["now"] or {}).get("class"), "say": say,
                               "state": _state(store, run_id)})
    return {"say": say, "rule": RULE}


def fit(block: dict, limit: int = BLOCK_MAX) -> dict:
    """The block cut so that it adds at most `limit` characters to a result: the longest line gives way first."""
    say = list(block["say"])
    for _ in range(200):
        size = len(json.dumps({"progress_due": {"say": say, "rule": block["rule"]}}, ensure_ascii=False))
        if size <= limit:
            break
        i = max(range(len(say)), key=lambda k: len(say[k]))
        say[i] = _clip(say[i], max(20, len(say[i]) - max(8, size - limit)))
    return {"say": say, "rule": block["rule"]}


def attach(name: str, args: dict, result: Any) -> Any:
    """Put the note on an operation's result when one is due. Never fails the operation."""
    run_id = str((args or {}).get("run_id") or "").strip()
    if QUIET.get() or not run_id or not isinstance(result, dict) or not attaches_to(name):
        return result
    try:
        store = Store(data_root())
        try:
            block = note(store, run_id)
        finally:
            store.close()
        if block:
            return {**result, "progress_due": fit(block)}
    except Exception:
        pass
    return result


@op(("run_id",), (),
    "The three-line progress note for a run, at any time: what it is doing now and where, what is done (findings, "
    "cells tested and open, requests) and the next two steps, composed from AIRT's own records. Sends nothing; works "
    "on a finished run. Write the lines in the chat when asked for a status or when a result carries `progress_due`.")
def progress(run_id):
    store = Store(data_root())
    try:
        snap = snapshot(store, run_id)
        return {"run_id": run_id, "say": lines(snap), "snapshot": snap}
    finally:
        store.close()
