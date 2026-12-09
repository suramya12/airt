"""access_replay: AIRT replays one request of every signed-in surface under every other session and as anonymous,
and records the grid. The owner's request is the first plain request the run sent to that surface in a session and
saw answered 2xx (never a state-changing request, never a payload probe). Every replay goes through
`probe.perform`, which applies the session: this module never writes a Cookie or Authorization header, and it
returns no body text, only status, length, a similarity verdict and the evidence id.

The safe part of verb drift is here too: one OPTIONS request as the owner (the Allow list the server gives), and for
a surface whose method is not GET one GET under anonymous and each other session. PUT, PATCH, DELETE and POST
variants are never sent here.

Each answered replay is recorded as the family it tried (coverage_attempts, source `access_replay`), so the grid
counts toward the cell's depth floor: `anonymous_replay` for the request with no session, `per_session_replay` for
the request under another session, `verb_drift` for the GET variant. The OPTIONS request asks and tries nothing,
a pair the firewall blocked shows nothing, and a request of the model's that stands in for a pair keeps whatever
family the model gave it."""
from __future__ import annotations

import difflib
import json
from urllib.parse import urlsplit

from . import coverage, evidence as evidence_store, findings, graphql_import, probe, review, waf
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store
from .workflow import _authenticated_surfaces

EVENT = "access.replay"
COMPARE_CHARS = 20000
SIMILAR = 0.9
CLASS = "access_control_matrix"
RUN_LEVEL = {"budget_exhausted", "out_of_window", "run_not_active", "active_not_authorized",
             "model_requests_disabled", "target_unavailable"}
NOT_OWNER_PURPOSE = ("AIRT ", "sweep ", "access_replay", "session_reopen", "validate_finding", "recheck",
                     "retest_replay", "import_openapi", "target_health")
STATE_CHANGING = ("POST", "PUT", "PATCH", "DELETE")
NO_SENDERS = {"cookie", "authorization", "proxy-authorization"}
STATE_NOTE = ("access_replay never sends a state-changing variant; one goes through request_state_change, with "
              "its undo, and the analyst's approval.")


def _surface_key(method, url) -> tuple[str, str] | None:
    try:
        return str(method).upper(), coverage.path_template(urlsplit(str(url)).path)
    except ValueError:
        return None


def _owner_requests(store: Store, run_id: str, names: list[str]) -> tuple[dict, set]:
    """(key -> first usable probe.sent payload, keys that saw a request in a session at all)."""
    state = {str(p.get("evidence_id")) for kind in ("state_change.sent", "state_change.undo_sent")
             for _, p in store.events(run_id, kind)}
    probes = {r[0] for r in store.conn.execute(
        "SELECT DISTINCT evidence_id FROM coverage_attempts WHERE run_id=? AND vuln_class!=?", (run_id, CLASS))}
    found: dict = {}
    seen: set = set()
    for _, p in store.events(run_id, "probe.sent"):
        key = _surface_key(p.get("method"), p.get("url")) if p.get("session") in names and p.get("url") else None
        if not key:
            continue
        keys = [key, *([named] if (named := graphql_import.probe_key(store, run_id, p)) else [])]
        seen.update(keys)
        ev, status = p.get("evidence"), p.get("status")
        if (not ev or not isinstance(status, int) or not 200 <= status < 300 or ev in state
                or ev in probes or str(p.get("purpose") or "").startswith(NOT_OWNER_PURPOSE)):
            continue
        for each in keys:
            found.setdefault(each, p)
    return found, seen


def _summary(store: Store, evidence_id: str) -> dict:
    """status, length, hash, text (scrubbed, as stored) and headers of a stored send_request answer."""
    row = store.conn.execute("SELECT path FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    try:
        resp = (evidence_store.read_json(store.data_root, row["path"]).get("observation") or {}).get("response") or {}
    except (OSError, ValueError, TypeError):
        resp = {}
    return {"status": resp.get("status"), "length": int(resp.get("body_bytes") or 0),
            "sha": str(resp.get("body_sha256") or ""), "text": str(resp.get("body_full") or "")[:COMPARE_CHARS],
            "headers": resp.get("headers") or []}


def _similar(a: dict, b: dict) -> bool:
    if a["sha"] and a["sha"] == b["sha"]:
        return True
    m = difflib.SequenceMatcher(None, a["text"], b["text"])
    return m.quick_ratio() >= SIMILAR and m.ratio() >= SIMILAR


def _pair(who: str, method: str, evidence_id: str, got: dict, owner: dict, variant: str | None = None) -> dict:
    status = got["status"]
    blocked = waf.classify(status, got["headers"], got["text"]) is not None
    same = (not blocked and status == owner["status"] and _similar(got, owner))
    denied = isinstance(status, int) and (status in (401, 403) or 300 <= status < 400)
    out = {"session": who, "method": method, "status": status, "length": got["length"], "same_as_owner": same,
           "denied": denied, "observed": "same_as_owner" if same else "denied" if denied else "different",
           "evidence_id": evidence_id}
    if variant:
        out["method_variant"] = variant
    if blocked:
        out.update(waf_block=True, observed="blocked")
    return out


def _allow(headers) -> list[str] | None:
    for k, v in headers:
        if str(k).lower() == "allow":
            return [m.strip().upper() for m in str(v).split(",") if m.strip()] or None
    return None


def _cell_evidence(store: Store, run_id: str, sid: str) -> dict[tuple[str, str], str]:
    """(session or anonymous, method) -> evidence id, for the requests already on the surface's matrix cell."""
    cell = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param='*' "
                              "AND vuln_class=?", (run_id, sid, CLASS)).fetchone()
    out: dict = {}
    for ev in json.loads((cell["evidence_ids"] if cell else None) or "[]"):
        try:
            info = findings.evidence_request(store, ev)
        except OpError:
            continue
        if info and info.get("adapter") == "send_request":
            out.setdefault((info.get("session") or "anonymous", info["method"]), ev)
    return out


def _family(who: str, variant: str | None) -> str:
    """The family of the class a replay tried (ids of the class's families in the coverage rules)."""
    return "verb_drift" if variant else "anonymous_replay" if who == "anonymous" else "per_session_replay"


def _own(store: Store, run_id: str) -> set[str]:
    """Evidence ids of the answered requests access_replay sent in this run."""
    return {r[0] for r in store.conn.execute(
        "SELECT json_extract(payload_json,'$.evidence') FROM events WHERE run_id=? AND type='probe.sent' AND "
        "json_extract(payload_json,'$.purpose') LIKE 'access_replay %'", (run_id,)) if r[0]}


def _record(store: Store, run_id: str, sid: str, evidence_ids: list[str], observed: dict[str, tuple[str, str]],
            tried: list[tuple[str, str, str | None]] | tuple = ()) -> None:
    """Add the evidence to the surface's cell and the observed outcome of each session to its matrix. An entry the
    model already filled in with an expected outcome stays as it is. `tried` is (family, evidence id, session) of
    each replay that counts toward the cell's depth floor."""
    with store.tx():
        store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                           "updated_at) VALUES (?,?,'*',?,'open','[]',?)", (run_id, sid, CLASS, now_iso()))
        cell = store.conn.execute("SELECT evidence_ids, matrix_json FROM coverage WHERE run_id=? AND surface_id=? "
                                  "AND param='*' AND vuln_class=?", (run_id, sid, CLASS)).fetchone()
        merged = list(dict.fromkeys(json.loads(cell["evidence_ids"] or "[]") + evidence_ids))
        entries = {m["session"]: m for m in json.loads(cell["matrix_json"] or "[]")}
        for who, (obs, ev) in observed.items():
            if not (entries.get(who) or {}).get("expected"):
                entries[who] = {"session": who, "expected": None, "observed": obs, "evidence_id": ev}
        store.conn.execute("UPDATE coverage SET evidence_ids=?, matrix_json=?, updated_at=? WHERE run_id=? AND "
                           "surface_id=? AND param='*' AND vuln_class=?",
                           (json.dumps(merged), json.dumps(list(entries.values())), now_iso(), run_id, sid, CLASS))
        for family, ev, session in tried:
            store.conn.execute(
                "INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,evidence_id,"
                "session,source,ts) VALUES (?,?,'*',?,?,?,?,'access_replay',?)",
                (run_id, sid, CLASS, family, ev, session, now_iso()))


def _lead(s, owner_session: str, owner_ev: str, p: dict, anonymous_same: bool) -> dict:
    """A pair that got the owner's answer. `strength` is `strong` when anonymous did not get it and another session
    did (the page is not public, and one user reads what was asked for as another), `check` otherwise."""
    strong = p["session"] != "anonymous" and not anonymous_same
    how = (f"the same {p['method']} request" if not p.get("method_variant")
           else f"a {p['method_variant']} variant of the request")
    return {"surface_id": s["id"], "method": s["method"], "path_template": s["path_template"], "session": p["session"],
            "strength": "strong" if strong else "check",
            "evidence_id": p["evidence_id"], "owner_evidence_id": owner_ev,
            "question": f"{p['session']} got the same status and a near-identical body as {owner_session} for {how} "
                        f"on {s['method']} {s['path_template']}. Is this page meant for everyone (a public page "
                        f"answers everyone alike) or only for {owner_session}? Compare the two answers "
                        "(get_evidence), confirm with one more request if you need to, and judge."}


@op(("run_id",), ("surface_ids", "max_requests"),
    "Replay one request of every signed-in surface as anonymous and under every other session of the run, and record "
    "the grid in the surface's access_control_matrix cell (param '*'). The owner's request is the first plain "
    "request the run sent to the surface in a session and saw answered 2xx; a state-changing request or a payload "
    "probe is never replayed (the surface is listed under skipped). Each pair returns status, length, "
    "same_as_owner (same status and a body at least 90 percent similar), denied (401, 403 or a redirect) and the "
    "evidence id, never a body. An answered pair also carries test_family, the family of the class it tried "
    "(anonymous_replay, per_session_replay, or verb_drift for the GET variant), and counts toward the cell's depth "
    "floor; the OPTIONS request and a pair the firewall blocked count for nothing. leads are the pairs where anonymous or another session got the owner's answer: "
    "questions for you to judge, not findings (a public page answers everyone alike). A lead is `strong` when "
    "anonymous did not get the owner's answer and another session did; judge those first. grid and leads list "
    "only the surfaces that got a new answer in this call (surfaces_done_before counts the rest; name a surface "
    "in surface_ids to see its whole row again). It also sends one OPTIONS "
    "request as the owner (the Allow list) and, for a surface whose method is not GET, one GET under anonymous and "
    "each other session; it sends no POST, PUT, PATCH or DELETE variant (methods_not_tried; a state-changing "
    "variant goes through request_state_change). Resumable: a pair already on the cell is not sent again. "
    "surface_ids limits it to those surfaces; max_requests (default 60) caps what it sends, pairs_left says what "
    "remains. Works with one session (that session against anonymous). Then judge each lead and call "
    "record_coverage with cells[].matrix.", exposure="active")
def access_replay(run_id, surface_ids=None, max_requests=60):
    cap = probe._int(max_requests, "max_requests", 60, 1, 400)
    wanted = None
    if surface_ids not in (None, "", []):
        raw = json.loads(surface_ids) if isinstance(surface_ids, str) and surface_ids.strip().startswith("[") \
            else surface_ids
        wanted = [str(x).strip() for x in ([raw] if isinstance(raw, str) else raw) if str(x).strip()]
        if not wanted:
            raise OpError("surface_ids must name surfaces (see coverage_status)", "bad_input")
    store = Store(data_root())
    try:
        store.get_run(run_id)
        names = coverage.session_names(store, run_id)
        if not names:
            return {"run_id": run_id, "applicable": False, "sessions": [], "sent": 0,
                    "note": "the run holds no session: sign in first (session_from_account, request_browser_login)"}
        owners, seen = _owner_requests(store, run_id, names)
        own = _own(store, run_id)
        skipped: list[dict] = []
        surfaces: list = []
        if wanted is None:
            surfaces = list(_authenticated_surfaces(store, run_id, names))
        else:
            for sid in wanted:
                row = store.conn.execute("SELECT * FROM surface WHERE run_id=? AND id=? AND method!='WORKFLOW'",
                                         (run_id, sid)).fetchone()
                if row:
                    surfaces.append(row)
                else:
                    skipped.append({"surface_id": sid, "reason": "no such surface in this run"})
        sent, left, done_before = 0, 0, 0
        grid: list[dict] = []
        leads: list[dict] = []
        stopped: dict | None = None
        plans = []
        for s in surfaces:
            key = (s["method"], s["path_template"])
            p = owners.get(key)
            if not p:
                reason = ("no request was sent to it in a session: send one with send_request and a session first"
                          if key not in seen else
                          "no plain request in a session was answered 2xx (a state-changing request or a payload "
                          "probe is never replayed): send one with send_request and a session first")
                skipped.append({"surface_id": s["id"], "method": s["method"], "path_template": s["path_template"],
                                "reason": reason})
                continue
            try:
                req = review._stored_request(store, run_id, str(p["evidence"]), "the owner's request")[0]
            except OpError:
                skipped.append({"surface_id": s["id"], "method": s["method"], "path_template": s["path_template"],
                                "reason": "the owner's stored request could not be read"})
                continue
            plans.append((s, p, req))
        for s, p, req in plans:
            owner_session, owner_ev = str(p["session"]), str(p["evidence"])
            others = [n for n in names if n != owner_session]
            method = str(req.get("method") or s["method"]).upper()
            url = str(req["url"])
            headers = {str(k): str(v) for k, v in (req.get("headers") or {}).items()
                       if str(k).lower() not in NO_SENDERS}
            body = req.get("body") or None
            have = _cell_evidence(store, run_id, s["id"])
            owner = _summary(store, owner_ev)
            tasks = [("pair", w, method, None) for w in ["anonymous", *others]]
            tasks.append(("options", owner_session, "OPTIONS", None))
            if method != "GET":
                tasks += [("pair", w, "GET", "GET") for w in ["anonymous", *others]]
            results: dict[tuple, str | dict] = {}
            fresh = 0
            for kind, who, m, _variant in tasks:
                done = have.get((who, m))
                if done:
                    results[(kind, who, m)] = done
                    continue
                if stopped or sent >= cap:
                    left += 1
                    continue
                purpose = f"access_replay {s['method']} {s['path_template']} as {who}"
                try:
                    out, _ = probe.perform(store, run_id, m, url, headers or None, body if m == method else None,
                                           None, purpose, session=None if who == "anonymous" else who,
                                           prime_url=False)
                except OpError as e:
                    if e.code in RUN_LEVEL:
                        if not sent and not any(r for r in results.values()):
                            raise
                        stopped = {"code": e.code, "message": str(e)[:200]}
                        left += 1
                    else:
                        results[(kind, who, m)] = {"refused": e.code}
                    continue
                sent += 1
                fresh += 1
                results[(kind, who, m)] = out["evidence_id"]
                own.add(out["evidence_id"])
            pairs, observed, new_ids = [], {owner_session: ("same_as_owner", owner_ev)}, [owner_ev]
            tried: list[tuple[str, str, str | None]] = []
            options = None
            for (kind, who, m), got in results.items():
                variant = "GET" if kind == "pair" and m != method else None
                if isinstance(got, dict):
                    entry = {"session": who, "method": m, "refused": got["refused"]}
                    if kind == "options":
                        options = entry
                    else:
                        pairs.append(entry)
                    continue
                new_ids.append(got)
                if kind == "options":
                    sm = _summary(store, got)
                    options = {"evidence_id": got, "status": sm["status"], "allow": _allow(sm["headers"])}
                    continue
                pr = _pair(who, m, got, _summary(store, got), owner, variant)
                if got in own and not pr.get("waf_block"):
                    pr["test_family"] = _family(who, variant)
                    tried.append((pr["test_family"], got, None if who == "anonymous" else who))
                pairs.append(pr)
                if not variant:
                    observed[who] = (pr["observed"], got)
            _record(store, run_id, s["id"], new_ids, observed, tried)
            if wanted is None and not fresh and not any(isinstance(g, dict) for g in results.values()):
                done_before += 1                 # nothing new on this surface: it was listed by the earlier call
                continue
            anonymous_same = any(q.get("same_as_owner") and q["session"] == "anonymous" and not q.get("method_variant")
                                 for q in pairs)
            leads += [_lead(s, owner_session, owner_ev, q, anonymous_same) for q in pairs if q.get("same_as_owner")]
            allow = (options or {}).get("allow")
            untried = [m for m in STATE_CHANGING if m != method and (allow is None or m in allow)]
            grid.append({"surface_id": s["id"], "method": s["method"], "path_template": s["path_template"],
                         "owner_session": owner_session, "owner_evidence_id": owner_ev, "pairs": pairs,
                         "options": options, "methods_not_tried": untried})
        if sent or grid:
            store.emit(run_id, EVENT, {"surfaces": len(grid), "sent": sent, "pairs_left": left, "leads": len(leads),
                                       "stopped": (stopped or {}).get("code")})
        leads.sort(key=lambda x: x["strength"] != "strong")
        out = {"run_id": run_id, "applicable": True, "sessions": names, "surfaces": len(grid),
               "surfaces_done_before": done_before, "sent": sent, "pairs_left": left, "grid": grid, "leads": leads,
               "skipped": skipped, "methods_note": STATE_NOTE}
        if stopped:
            out["stopped"] = stopped
        out["next"] = ((f"{left} pair(s) are left: call access_replay again (it sends only what is missing). "
                        if left else "")
                       + "Judge each lead from the two answers (get_evidence), confirm with one more send_request "
                         "(test_class access_control_matrix, test_param '*', session=<name>) if you need to, then "
                         "record_coverage with cells[].matrix: [{session, expected, observed, evidence_id}] for "
                         "anonymous and every session. A skipped surface needs a plain signed-in request first.")
        return out
    finally:
        store.close()
