"""Business-logic workflows and the access-control matrix.

`add_workflow` records a multi-step flow (sign-up, checkout, refund, invite, reset) as a surface of kind `workflow`.
Every assumption the flow relies on becomes a coverage cell of class business_logic (param WF1.A1, WF1.A2, ...)
with the class's families (step_skip, step_reorder, replay, parallel, parameter_tamper, identity_swap,
state_rollback, time_shift) and a depth floor. `access_matrix` lists every authenticated surface against every
session of the run (and anonymous) and creates the access_control_matrix cells that record_coverage closes only
with one request per session and an expected versus observed outcome. Neither op sends traffic.
"""
from __future__ import annotations

import json
import re
import secrets
from urllib.parse import urljoin, urlsplit

from . import coverage, findings, graphql_import, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .scope import load_manifest
from .store import Store

MAX_STEPS = 20
MAX_ASSUMPTIONS = 20
MAX_PAIRS = 400


def _json_list(value, name: str) -> list:
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("["):
            try:
                value = json.loads(v)
            except ValueError as e:
                raise OpError(f"{name} must be a JSON list: {e}", "bad_input")
        else:
            value = [x.strip() for x in v.splitlines() if x.strip()]
    if not isinstance(value, list):
        raise OpError(f"{name} must be a list", "bad_input")
    return value


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "flow"


@op(("run_id", "name", "steps", "assumptions"), (),
    "Record a multi-step business flow (signup, checkout, refund, invite, password reset) as a workflow surface. "
    "steps is a JSON list of {method, url (a path or an in-scope URL), purpose}; assumptions is a JSON list of short "
    "sentences the flow relies on (for example 'the price is fixed server side', 'a coupon applies once', 'step 3 "
    "needs step 2'). Each assumption becomes a coverage cell of class business_logic (param WF1.A1, ...) with the "
    "families step_skip, step_reorder, replay, parallel (race, at most 20 requests), parameter_tamper, identity_swap, "
    "state_rollback and time_shift, and needs at least min_families of them before tested_clean. Test with "
    "send_request test_class business_logic, test_param WF1.A1, test_family <family>, always on your own test "
    "accounts and never on other users' data. Passive: sends nothing.")
def add_workflow(run_id, name, steps, assumptions):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        if "business_logic" not in coverage.class_order():
            raise OpError("the coverage rules have no business_logic class", "bad_input")
        name = redact.scrub(str(name or "").strip())[:80]
        if not name:
            raise OpError("name is required", "bad_input")
        raw_steps, raw_ass = _json_list(steps, "steps"), _json_list(assumptions, "assumptions")
        if not raw_steps or len(raw_steps) > MAX_STEPS:
            raise OpError(f"steps needs 1 to {MAX_STEPS} entries", "bad_input")
        if not raw_ass or len(raw_ass) > MAX_ASSUMPTIONS:
            raise OpError(f"assumptions needs 1 to {MAX_ASSUMPTIONS} entries: every one becomes a test cell", "bad_input")
        clean_steps = []
        for i, st in enumerate(raw_steps):
            if not isinstance(st, dict) or not str(st.get("url") or "").strip():
                raise OpError(f"steps[{i}] needs a url", "bad_input")
            url = urljoin(scope.primary_origin + "/", str(st["url"]).strip())
            ok, why = scope.check_url(url)
            if not ok:
                raise OpError(f"steps[{i}] {coverage.blank_query(url)} is out of scope: {why}", "out_of_scope")
            method = str(st.get("method") or "GET").upper().strip()[:10]
            clean_steps.append({"n": i + 1, "method": method, "url": coverage.normalize_url(url),
                                "purpose": redact.scrub(str(st.get("purpose") or ""))[:200]})
        texts = []
        for i, a in enumerate(raw_ass):
            a = a.get("text") if isinstance(a, dict) else a
            a = redact.scrub(str(a or "").strip())
            if len(a) < 5 or len(a) > 300:
                raise OpError(f"assumptions[{i}] must be a sentence of 5 to 300 characters", "bad_input")
            texts.append(a)
        slug = _slug(name)
        with store.tx():
            existing = store.conn.execute("SELECT w.*, s.id sid FROM workflows w JOIN surface s ON s.run_id=w.run_id "
                                          "AND s.id=w.surface_id WHERE w.run_id=? AND s.path_template=?",
                                          (run_id, "workflow:" + slug)).fetchone()
            if existing:
                wid, sid = existing["id"], existing["surface_id"]
                old = json.loads(existing["assumptions"] or "[]")
            else:
                n = store.conn.execute("SELECT COUNT(*) FROM workflows WHERE run_id=?", (run_id,)).fetchone()[0] + 1
                wid, sid, old = f"WF{n}", "S-" + secrets.token_hex(4), []
                store.conn.execute(
                    "INSERT INTO surface(run_id,id,method,path_template,params,source,page_evidence_id,first_seen,"
                    "example_url,provenance) VALUES (?,?,?,?,?,?,NULL,?,?,?)",
                    (run_id, sid, "WORKFLOW", "workflow:" + slug, "[]", "workflow", now_iso(),
                     clean_steps[0]["url"], json.dumps(["source"])))
            known = {a["text"].casefold() for a in old}
            added = []
            for t in texts:
                if t.casefold() in known:
                    continue
                aid = f"{wid}.A{len(old) + len(added) + 1}"
                added.append({"id": aid, "text": t})
                store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,"
                                   "evidence_ids,updated_at) VALUES (?,?,?,'business_logic','open','[]',?)",
                                   (run_id, sid, aid, now_iso()))
            allass = old + added
            if existing:
                store.conn.execute("UPDATE workflows SET name=?, steps=?, assumptions=? WHERE run_id=? AND id=?",
                                   (name, json.dumps(clean_steps), json.dumps(allass), run_id, wid))
            else:
                store.conn.execute("INSERT INTO workflows(run_id,id,name,surface_id,steps,assumptions,created_at) "
                                   "VALUES (?,?,?,?,?,?,?)",
                                   (run_id, wid, name, sid, json.dumps(clean_steps), json.dumps(allass), now_iso()))
            for st in clean_steps:        # each step is an ordinary endpoint too: it gets its normal test cells
                coverage.register_surface(store, scope, run_id, st["method"], st["url"], (), "workflow",
                                          provenance="source")
            store.emit(run_id, "workflow.added", {"workflow_id": wid, "name": name, "steps": len(clean_steps),
                                                  "assumptions": len(added)})
        fams = coverage.class_families("business_logic")
        return {"run_id": run_id, "workflow_id": wid, "surface_id": sid, "name": name, "steps": clean_steps,
                "cells": [{"param": a["id"], "vuln_class": "business_logic", "assumption": a["text"]} for a in allass],
                "new_cells": len(added), "families": [f["id"] for f in fams],
                "min_families": coverage.min_families("business_logic"),
                "skill": coverage.playbook_skill("business_logic"),
                "note": "break each assumption: send_request with test_class business_logic, test_param <cell param>, "
                        "test_family <family>; prove with the state before and after; record_coverage on this "
                        "surface_id and param. Use only your own test accounts."}
    finally:
        store.close()


def _authenticated_surfaces(store: Store, run_id: str, names: list[str]) -> list:
    """Surfaces the run reached while signed in (a probe.sent event with a session), as surface rows."""
    want = set()
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='probe.sent'", (run_id,)):
        try:
            p = json.loads(r["payload_json"])
        except ValueError:
            continue
        if p.get("session") in names and p.get("url") and p.get("method"):
            try:
                want.add((str(p["method"]).upper(), coverage.path_template(urlsplit(str(p["url"])).path)))
                named = graphql_import.probe_key(store, run_id, p)
                if named:
                    want.add(named)
            except ValueError:
                continue
    rows = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND method!='WORKFLOW' ORDER BY first_seen, id",
                              (run_id,)).fetchall()
    return [r for r in rows if (r["method"], r["path_template"]) in want]


@op(("run_id",), (),
    "Access-control matrix. For a run with at least two sessions (session_from_account, request_browser_login, "
    "captured jars) lists every authenticated surface against every session and anonymous, and creates the "
    "access_control_matrix cell of each surface (param '*'). Close a cell with record_coverage only after one "
    "send_request per session and anonymous (test_class access_control_matrix, test_param '*', session=<name>): "
    "cells[].matrix is [{session, expected, observed, evidence_id}] for each of them; tested_clean needs observed to "
    "equal expected everywhere, vulnerable needs a difference. With fewer than two sessions the result says "
    "applicable false. Sends nothing: call access_replay first, it sends the pairs for you.")
def access_matrix(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        names = coverage.session_names(store, run_id)
        if len(names) < 2:
            return {"run_id": run_id, "applicable": False, "sessions": names,
                    "note": "the matrix needs at least two sessions (for example two accounts): call "
                            "session_from_account for each, or ask the analyst for request_browser_login"}
        surfaces = _authenticated_surfaces(store, run_id, names)
        who = ["anonymous", *names]
        pairs, created = [], 0
        with store.tx():
            for s in surfaces:
                created += store.conn.execute(
                    "INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,updated_at) "
                    "VALUES (?,?,'*','access_control_matrix','open','[]',?)", (run_id, s["id"], now_iso())).rowcount
            if created:
                store.emit(run_id, "coverage.matrix_cells", {"cells": created, "sessions": len(names)})
        for s in surfaces:
            cell = store.conn.execute("SELECT * FROM coverage WHERE run_id=? AND surface_id=? AND param='*' "
                                      "AND vuln_class='access_control_matrix'", (run_id, s["id"])).fetchone()
            by_session = {}
            for ev in json.loads(cell["evidence_ids"] or "[]"):
                info = findings.evidence_request(store, ev)
                if info and info.get("adapter") == "send_request":
                    by_session.setdefault(info.get("session") or "anonymous", ev)
            recorded = {m["session"]: m for m in json.loads(cell["matrix_json"] or "[]")}
            for w in who:
                m = recorded.get(w) or {}
                pairs.append({"surface_id": s["id"], "method": s["method"], "path_template": s["path_template"],
                              "session": w, "requested": w in by_session, "evidence_id": by_session.get(w),
                              "expected": m.get("expected"), "observed": m.get("observed"),
                              "cell_status": cell["status"]})
        missing = sum(1 for p in pairs if not p["requested"])
        return {"run_id": run_id, "applicable": True, "sessions": names, "anonymous": True,
                "surfaces": len(surfaces), "new_cells": created, "pairs": pairs[:MAX_PAIRS],
                "pairs_total": len(pairs), "pairs_without_request": missing,
                "skill": coverage.playbook_skill("access_control_matrix"),
                "note": "call access_replay first: it replays one request of each surface as anonymous and under "
                        "every other session and records the pairs. Send by hand only the pairs it leaves "
                        "(send_request with test_class access_control_matrix, test_param '*', session=<name>, none "
                        "for anonymous), then record_coverage with cells[].matrix"}
    finally:
        store.close()
