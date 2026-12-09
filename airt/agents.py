"""AI agents and their input channels.

An agent reads more than the parameters of one request. What it acts on reaches it through a channel: the message a
user types (`chat`), a field of a stored record it later reads (`record_field`), a file attached to its task
(`attachment`), the description of a tool it can call (`tool_description`). `add_agent` records an agent (the URL
where its answer or decision is read) and the channels it reads. Each channel gets one coverage cell for every agent
class its kind takes (`agent_channels` in coverage-rules.yaml), on the agent's own surface, with the cell's param set
to the channel id: `AG1:chat`, `AG1:record_field:vendor.note`. Every agent class has its own families and its own
depth floor.

A request counts for a channel's cell when it names the channel in test_param, whatever URL it goes to: the write
that plants a text in a record and the request that makes the agent read it both belong to the same cell. The cell
still closes only with evidence of a request to the agent's own URL: a text that was planted and never read by the
agent shows nothing.

An agent class is tested through a channel or not at all, and a channel takes only the classes of its kind:
send_request refuses anything else before it sends. `add_agent` sends nothing.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin

from . import coverage, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .scope import load_manifest
from .store import Store

MAX_AGENTS = 20
MAX_CHANNELS = 20
CHANNEL_ID = re.compile(r"(AG\d+):([a-z_]+)(?::([a-z0-9][a-z0-9_.-]{0,39}))?\Z")
WHERE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}\Z")
SOLE = "chat"                 # the one kind that needs no `where`: an agent has one conversation unless told otherwise


def kinds() -> dict[str, list[str]]:
    """channel kind -> the classes a channel of that kind gets a cell for (only classes the rules file has)."""
    known = set(coverage.class_order())
    raw = coverage.rules().get("agent_channels") or {}
    return {str(k): [c for c in v or [] if c in known] for k, v in raw.items()} if isinstance(raw, dict) else {}


def classes() -> set[str]:
    return {c for v in kinds().values() for c in v}


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "agent"


def _channel(raw, i: int) -> dict:
    """One channel as {kind, where, via} from an object or from "kind" / "kind:where"."""
    if isinstance(raw, str):
        kind, _, where = raw.strip().partition(":")
        raw = {"kind": kind, "where": where}
    if not isinstance(raw, dict):
        raise OpError(f"channels[{i}] is an object {{kind, where, via}} or a string \"kind:where\"", "bad_input")
    kind, where = str(raw.get("kind") or "").strip().lower(), str(raw.get("where") or "").strip().lower()
    if kind not in kinds():
        raise OpError(f"channels[{i}].kind must be one of {list(kinds())}", "bad_input")
    if where and not WHERE.fullmatch(where):
        raise OpError(f"channels[{i}].where is a short label of letters, digits, '.', '_' and '-' (at most 40), for "
                      "example vendor.note", "bad_input")
    if not where and kind != SOLE:
        raise OpError(f"channels[{i}] needs where: which {kind.replace('_', ' ')} the agent reads (for example "
                      "vendor.note)", "bad_input")
    return {"kind": kind, "where": where, "via": redact.scrub(str(raw.get("via") or "").strip())[:200]}


def owner(store: Store, run_id: str, test_class, test_param) -> dict | None:
    """The agent's surface for a request that names a channel: {surface_id}, or None when neither the class nor the
    parameter belongs to an agent. OpError(bad_input) when only one of them does, or when they do not fit."""
    cls = str(test_class).strip() if test_class not in (None, "") else ""
    tp = str(test_param).strip() if test_param not in (None, "") else ""
    m = CHANNEL_ID.fullmatch(tp)
    if cls not in classes() and not m:
        return None
    rows = store.conn.execute("SELECT id, surface_id, channels FROM agents WHERE run_id=? ORDER BY rowid",
                              (run_id,)).fetchall()
    known = {c["id"]: (r, c) for r in rows for c in json.loads(r["channels"] or "[]")}
    if tp not in known:
        if not m:
            have = f"one of {list(known)}" if known else "a channel of an agent recorded with add_agent"
            raise OpError(f"{cls} is tested through an agent's input channel, not an HTTP parameter: test_param is "
                          f"{have}. Nothing was sent", "bad_input")
        raise OpError(f"{tp} is not a channel of an agent of this run" + (f"; the channels are {list(known)}" if known
                      else "; record the agent with add_agent first") + ". Nothing was sent", "bad_input")
    row, chan = known[tp]
    takes = kinds().get(chan["kind"]) or []
    if cls not in takes:
        raise OpError(f"{tp} is an agent input channel of kind {chan['kind']}: its cells are of the classes {takes}"
                      + (f", not {cls}" if cls else "; give one as test_class") + ". Nothing was sent", "bad_input")
    return {"surface_id": row["surface_id"], "agent_id": row["id"], "kind": chan["kind"]}


def save(store: Store, run_id: str, row, name: str, slug: str, sid: str, asked: list[dict]) -> dict:
    """Add channels to an agent (`row`, or a new one on surface `sid` when row is None) with their cells. Runs inside
    the caller's transaction. {agent_id, surface_id, channels (all), added (the new ones), new_cells}."""
    if row:
        aid, sid, have = row["id"], row["surface_id"], json.loads(row["channels"] or "[]")
    else:
        n = store.conn.execute("SELECT COUNT(*) FROM agents WHERE run_id=?", (run_id,)).fetchone()[0] + 1
        if n > MAX_AGENTS:
            raise OpError(f"a run records at most {MAX_AGENTS} agents", "bad_input")
        aid, have = f"AG{n}", []
    ids, added = {c["id"] for c in have}, []
    for c in asked:
        cid = f"{aid}:{c['kind']}" + (f":{c['where']}" if c["where"] else "")
        if cid not in ids:
            ids.add(cid)
            added.append({"id": cid, **c})
    every = have + added
    if len(every) > MAX_CHANNELS:
        raise OpError(f"an agent has at most {MAX_CHANNELS} channels: every one becomes several test cells",
                      "bad_input")
    new = 0
    for c in added:
        for cls in kinds()[c["kind"]]:
            new += store.conn.execute(
                "INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                "updated_at) VALUES (?,?,?,?,'open','[]',?)", (run_id, sid, c["id"], cls, now_iso())).rowcount
    if row:
        store.conn.execute("UPDATE agents SET name=?, channels=? WHERE run_id=? AND id=?",
                           (name, json.dumps(every), run_id, aid))
    else:
        store.conn.execute("INSERT INTO agents(run_id,id,slug,name,surface_id,channels,created_at) "
                           "VALUES (?,?,?,?,?,?,?)", (run_id, aid, slug, name, sid, json.dumps(every), now_iso()))
    if added or not row:
        store.emit(run_id, "agent.added", {"agent_id": aid, "name": name, "channels": [c["id"] for c in added],
                                           "cells": new})
    return {"agent_id": aid, "surface_id": sid, "channels": every, "added": added, "new_cells": new}


@op(("run_id", "name", "url", "channels"), ("method",),
    "Record an AI agent and the input channels it reads. url is where the agent's answer or decision is read (a path "
    "or an in-scope URL; method defaults to POST). channels is a JSON list of {kind, where, via} or of strings "
    "\"kind:where\": kind is chat (what a user types to it), record_field (a field of a stored record it reads "
    "later), attachment (a file given to its task) or tool_description (the description, schema or result of a tool "
    "it can call); where is a short label for which field, file or tool (needed for every kind but chat); via says "
    "in a few words how the text gets there. Each channel gets one coverage cell for each agent class its kind takes "
    "(prompt_injection, indirect_injection, goal_hijack, policy_bypass, tool_poisoning, excessive_agency), on the "
    "agent's surface, with param set to the channel id (AG1:chat, AG1:record_field:vendor.note). Every class has "
    "its own families and depth floor (the result lists them). Test with send_request test_class <class>, "
    "test_param <channel id>, test_family <family>: the request may go to any in-scope URL (the write that plants "
    "the text, then the request that makes the agent read it), and a cell closes only with evidence of a request to "
    "the agent's own url. An agent class is tested through a channel only. Calling it again with the same name adds "
    "channels. Passive: sends nothing.")
def add_agent(run_id, name, url, channels, method=None):
    from .workflow import _json_list
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        if not classes():
            raise OpError("the coverage rules have no agent_channels", "bad_input")
        name = redact.scrub(str(name or "").strip())[:80]
        if not name:
            raise OpError("name is required", "bad_input")
        if not str(url or "").strip():
            raise OpError("url is required: where the agent's answer or decision is read", "bad_input")
        full = urljoin(scope.primary_origin + "/", str(url).strip())
        ok, why = scope.check_url(full)
        if not ok:
            raise OpError(f"{coverage.blank_query(full)} is out of scope: {why}", "out_of_scope")
        verb = str(method or "POST").upper().strip()[:10]
        asked = [_channel(c, i) for i, c in enumerate(_json_list(channels, "channels"))]
        if not asked:
            raise OpError("channels needs at least one entry: what the agent reads", "bad_input")
        slug = _slug(name)
        with store.tx():
            row = store.conn.execute("SELECT * FROM agents WHERE run_id=? AND slug=?", (run_id, slug)).fetchone()
            sid = row["surface_id"] if row else coverage.register_surface(
                store, scope, run_id, verb, full, (), "agent", provenance="source")[0]
            got = save(store, run_id, row, name, slug, sid, asked)
        aid, sid, every, new = got["agent_id"], got["surface_id"], got["channels"], got["new_cells"]
        cells = [{"param": c["id"], "vuln_class": cls, "families": [f["id"] for f in coverage.class_families(cls)],
                  "min_families": coverage.min_families(cls)} for c in every for cls in kinds()[c["kind"]]]
        return {"run_id": run_id, "agent_id": aid, "surface_id": sid, "name": name, "channels": every,
                "cells": cells, "new_cells": new, "skill": coverage.playbook_skill(cells[0]["vuln_class"]),
                "note": "work each cell: send_request with test_class <vuln_class>, test_param <param> and "
                        "test_family <family>, to the URL that plants the text and then to the agent's own URL; "
                        "send the same request without your text first, as the control. An agent's decision "
                        "varies: prove a finding with validate_finding and decision (decision replay). "
                        "record_coverage on this surface_id and param closes a cell."}
    finally:
        store.close()
