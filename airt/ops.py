"""Operation registry: name -> (required inputs, optional inputs, fn). CLI and bridge call the same functions."""
from __future__ import annotations

import csv
import json
import os
import re
import secrets as _secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__, auditlog, credentials, decisions
from .checklist import mapping
from .checklist.importer import import_checklist
from .common import OpError, approval_command, data_root, data_root_flag, kit_root, now_iso, projects_dir, truthy
from .scope import load_manifest
from .store import Store, row_counts
from .trust.provider import PresenceUnavailable, get_platform_provider
from .worker import last_worker_error, lock_holder_active, spawn_worker

AUTONOMOUS_NEEDS = "autonomous model testing: test with send_request/run_shell, then annotate_row"


def specialist_autonomous_needs(title: str) -> str:
    """Needs text for a specialist row when the model tests autonomously: names the playbook."""
    pb = mapping.playbook_for(title)
    follow = (f"follow airt-playbooks > {pb}" if pb else
              "no dedicated airt-playbooks entry, so use its general rules with minimal probes")
    return f"autonomous model testing: {follow}, then propose_finding/validate_finding and annotate_row"


BODY_VIEW = 20000         # characters of a stored response body get_evidence shows
MATCH_HITS = 20           # hits get_evidence returns for match


@dataclass
class Op:
    name: str
    fn: Callable
    required: tuple
    optional: tuple
    doc: str
    human_only: bool = False
    exposure: str = "passive"   # "passive" runs autonomously; "active" needs a run authorization
    values: dict = field(default_factory=dict)      # input name -> the values it takes, for inputs that are a choice


OPS: dict[str, Op] = {}


def op(required=(), optional=(), doc="", human_only=False, exposure="passive", values=None):
    def deco(fn):
        OPS[fn.__name__] = Op(fn.__name__, fn, tuple(required), tuple(optional), doc, human_only, exposure,
                              dict(values or {}))
        return fn
    return deco


def model_callable_ops() -> list[str]:
    """Operations the future API bridge may expose to a model: everything except human-only ops."""
    return sorted(n for n, o in OPS.items() if not o.human_only)


def active_ops() -> list[str]:
    return sorted(n for n, o in OPS.items() if o.exposure == "active")


@op(("name",), ("run_id",),
    "Read an installed AIRT skill (workflow, playbook, report) by name, e.g. airt-run-checklist. Pass run_id (the "
    "built-in chat does it for you) so the run records that the skill was read: critique gate G4 wants the class "
    "playbook read before a finding of that class.")
def read_skill(name, run_id=None):
    from .review_skills import read
    text = read(name)
    if run_id not in (None, ""):
        store = Store(data_root())
        try:
            store.get_run(str(run_id))
            store.emit(str(run_id), "skill.read", {"name": str(name)})
        except OpError:
            pass                                    # an unknown run only means nothing is recorded
        finally:
            store.close()
    return {"name": name, "text": text}


def _require_active_authorization(run_id: str) -> None:
    """Fail closed before any active op. Scope `auto` pre-authorizes; otherwise an approved
    run authorization must exist. Raises OpError(active_not_authorized) with guidance if not."""
    from . import authz
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        if getattr(scope, "active_testing", "approve") == "auto":
            return
        ok, reason, _ = authz.is_authorized(store, run, "active")
        if not ok and reason == "stale_manifest":
            from . import isolation
            raise OpError(f"active testing is not authorized for run {run_id} (stale_manifest)"
                          f"{isolation.stale_text(store, run)}", "active_not_authorized")
        if not ok:
            raise OpError(
                f"active testing is not authorized for run {run_id} ({reason}); the analyst must run "
                f"`authorize_active --run-id {run_id}{data_root_flag()}` and approve the popup",
                "active_not_authorized")
    finally:
        store.close()


def call(name: str, args: dict | None = None) -> dict:
    if name not in OPS:
        raise OpError(f"unknown operation '{name}'; available: {', '.join(sorted(OPS))}", "unknown_op")
    o, args = OPS[name], dict(args or {})
    unknown = set(args) - set(o.required) - set(o.optional)
    if unknown:
        raise OpError(f"{name}: unknown input(s) {sorted(unknown)}; accepts {list(o.required + o.optional)}", "bad_input")
    missing = [k for k in o.required if args.get(k) in (None, "")]
    if missing:
        choices = "".join(f" {k} is one of: {' | '.join(o.values[k])}." for k in missing if k in o.values)
        about = " ".join(str(o.doc).split())
        raise OpError(f"{name}: missing required input(s) {missing}.{choices} {name}: "
                      f"{about[:300] + ('...' if len(about) > 300 else '')}", "bad_input")
    for k, allowed in o.values.items():
        if args.get(k) not in (None, "") and str(args[k]).strip().lower() not in allowed:
            raise OpError(f"{name}: {k} must be one of: {' | '.join(allowed)} (got '{args[k]}')", "bad_input")
    if o.exposure == "active":
        run_id = args.get("run_id")
        if not run_id:
            raise OpError(f"{name} is an active operation and needs --run-id", "bad_input")
        _require_active_authorization(run_id)
        from . import assets
        assets.recon_gate(name, args)                 # full-scope runs: map a host before attacking it
    return o.fn(**args)


# ------------------------------------------------------------------ start / dry run
def _find_manifest(scope_id: str) -> tuple[Path, str]:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", scope_id or ""):
        raise OpError(f"invalid scope id '{scope_id}'", "bad_input")
    hits = sorted(projects_dir().glob(f"*/engagements/{scope_id}.yaml"))
    if not hits:
        raise OpError(f"no approved manifest for scope id '{scope_id}' under {projects_dir()}", "scope_not_found")
    if len(hits) > 1:
        raise OpError(f"scope id '{scope_id}' matches several manifests: {[str(h) for h in hits]}", "scope_ambiguous")
    return hits[0], hits[0].parent.parent.name


def _requires_account(check: dict) -> bool:
    if check.get("journey") == "sign_in":
        return True
    return any(isinstance(p, dict) and "account_role" in p for p in check.get("prerequisites") or [])


def _downgrade_auth_checks(maps):
    """Open target (no accounts): sign-in / account-bound live checks become not applicable."""
    checks = mapping.load_checks()
    for m in maps.values():
        if m["route"] == "live" and m["check_id"] and _requires_account(checks.get(m["check_id"], {})):
            m["route"] = "not_applicable"
            m["reason"] = "no credentials provided (open target); sign-in check skipped"
            m["needs"] = None


def _prepare(target_url, scope_id, credential_profile, checklist_path, column_map):
    manifest_path, project = _find_manifest(scope_id)
    scope = load_manifest(manifest_path)
    if not scope.has_origin(target_url):
        raise OpError(f"target not in approved scope {scope_id}; scope expansion needs a new approved manifest",
                      "target_not_in_scope")
    project_dir = projects_dir() / project
    open_target = not scope.accounts or str(credential_profile).strip().lower() == "none"
    if open_target:
        if credential_profile and str(credential_profile).strip().lower() not in ("none", "open", ""):
            raise OpError(f"scope '{scope_id}' is an open target (no accounts); pass credential profile 'none'",
                          "open_target_no_credentials")
        alias = None
    else:
        pdata = credentials.load_profile(credential_profile, project_dir)
        missing = credentials.missing_aliases(pdata, scope.accounts)
        if missing:
            raise OpError(f"credential profile '{credential_profile}' lacks alias(es) {missing} required by the manifest",
                          "credentials_missing_alias")
        alias = next((a for a, v in scope.accounts.items() if (v or {}).get("role") == "user"),
                     next(iter(scope.accounts)))
    path = Path(checklist_path).expanduser().resolve()
    sha, rows = import_checklist(path, column_map)
    maps = mapping.classify(rows, mapping.load_project_aliases(project_dir))
    if open_target:
        _downgrade_auth_checks(maps)
    if scope.autonomous:
        titles = {r["row_id"]: r["title"] for r in rows}
        for rid, m in maps.items():
            if m["route"] == "unmapped":
                m["needs"] = AUTONOMOUS_NEEDS
            elif m["route"] == "specialist":
                m["needs"] = specialist_autonomous_needs(titles.get(rid, ""))
    return dict(scope=scope, manifest_path=manifest_path, project=project, alias=alias, path=path, sha=sha,
                rows=rows, maps=maps, counts=mapping.summarize(maps), target=target_url,
                profile="none" if open_target else credential_profile, column_map=column_map, open_target=open_target)


@op(("target_url", "scope_id", "credential_profile", "checklist_path"), ("column_map",),
    "Import a checklist, map rows to checks, create a run (no network).")
def start_engagement(target_url, scope_id, credential_profile, checklist_path, column_map=None):
    from . import authz, guard, isolation

    harness = guard.check_start()          # in Claude Code or Codex: no run without the guard hook (guard_missing)
    p = _prepare(target_url, scope_id, credential_profile, checklist_path, column_map)
    scope, store = p["scope"], Store(data_root())
    # The record key: the manifest's ID in the manifest's own folder, so another kit folder never shares a record.
    key = isolation.engagement_key(store, scope.engagement_id, p["manifest_path"])
    others = isolation.other_open_runs(store, scope.engagement_id, key)
    run_id = f"RUN-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{_secrets.token_hex(2)}"
    ts = now_iso()
    try:
        with store.tx():
            isolation.record_pointer(store, key, p["manifest_path"], scope.digest, "start_engagement")
            store.conn.execute(
                "INSERT INTO engagements(id,scope_id,project,target_url,account_alias,credential_profile,"
                "manifest_path,manifest_digest,environment,created_at) VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET scope_id=excluded.scope_id, project=excluded.project, "
                "target_url=excluded.target_url, account_alias=excluded.account_alias, "
                "credential_profile=excluded.credential_profile, manifest_path=excluded.manifest_path, "
                "manifest_digest=excluded.manifest_digest, environment=excluded.environment",
                (key, scope_id, p["project"], target_url, p["alias"], p["profile"],
                 str(p["manifest_path"]), scope.digest, scope.environment, ts))
            store.conn.execute(
                "INSERT OR IGNORE INTO inputs(engagement_id,name,path,sha256,rows_total,column_map_json,imported_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (key, p["path"].name, str(p["path"]), p["sha"], len(p["rows"]),
                 json.dumps(column_map or {}), ts))
            input_id = store.conn.execute("SELECT id FROM inputs WHERE engagement_id=? AND sha256=?",
                                          (key, p["sha"])).fetchone()[0]
            store.insert("runs", dict(run_id=run_id, engagement_id=key, input_id=input_id,
                                      account_alias=p["alias"], credential_profile=p["profile"],
                                      manifest_digest=scope.digest, build=None, status="created",
                                      created_at=ts, updated_at=ts))
            for r in p["rows"]:
                m = p["maps"][r["row_id"]]
                live = m["route"] == "live"
                # Under autonomy, unmapped and specialist rows are open work for the model, not "not applicable".
                model_row = scope.autonomous and m["route"] in ("unmapped", "specialist")
                store.insert("rows", dict(
                    run_id=run_id, row_id=r["row_id"], source_index=r["source_index"], title=r["title"],
                    route=m["route"], check_id=m["check_id"], check_version=m["check_version"],
                    state="queued" if live else "model_testing" if model_row else "not_applicable",
                    verdict="not_assessed",
                    reason=("open work: the model tests this row (autonomous mode); annotate_row closes it"
                            if model_row else None if live else m["reason"]),
                    needs=None if live else m["needs"],
                    prior_status=r["prior"]["status"], prior_observation=r["prior"]["observation"],
                    fields_json=json.dumps(r["fields"], ensure_ascii=False),
                    taxonomy_json=json.dumps(r["taxonomy"], ensure_ascii=False),
                    severity=r["severity"], cwe=r["cwe"], updated_at=ts))
            auditlog_payload = {"engagement": scope.engagement_id, "scope_id": scope_id, "target": target_url,
                                "account_alias": p["alias"], "open_target": p["open_target"],
                                "checklist": p["path"].name, "sha256": p["sha"],
                                "manifest_digest": scope.digest, "rows": p["counts"]}
            auditlog.append(store.conn, run_id, "run.created", auditlog_payload)
            auditlog.append(store.conn, run_id, "guard.checked", harness)
    finally:
        store.close()
    n = p["counts"]["executable"]
    next_action = f"run_worker --run-id {run_id} to execute the {n} executable check(s)"
    if authz.needs_popup(scope):
        next_action = f"Analyst approval: {approval_command(run_id)}, then {next_action}"
    from . import assets, recon
    no_recon = recon.runner_problem() if assets.recon_expected(scope) else None
    warnings = others + ([f"recon_unavailable: this manifest asks for a port scan before anything is tested, and "
                          f"{no_recon}. Until then no active operation runs in this run. Tell the analyst now"]
                         if no_recon else [])
    return {
        **({"warnings": warnings} if warnings else {}),
        "engagement": scope.engagement_id, "scope_id": scope_id, "environment": scope.environment,
        "target": target_url, "account_alias": p["alias"], "open_target": p["open_target"],
        "checklist": {"name": p["path"].name, "sha256": p["sha"]}, "run_id": run_id,
        "rows": p["counts"], "harness": harness,
        "next_action": f"{next_action}; the other rows stay visible for triage",
    }


@op(("run_id",), (),
    "Make a branch of an open run: a second run on the same manifest, so another session works the same engagement "
    "at the same time. The branch takes an even share of the checklist rows nobody has started on. It shares the "
    "pace, the hold after an outage and the requests in flight with its family, and it needs its own analyst "
    "approval: the parent's does not cover it. No network.")
def branch_run(run_id):
    from . import branches
    return branches.create(run_id)


@op(("run_id", "to_run_id", "row_ids"), (),
    "Move checklist rows from a run to another run of its family (the parent or a branch). A row moves only while "
    "nobody has started on it; one row that is not idle refuses the whole call. row_ids: a list, or IDs separated "
    "by commas. No network.")
def reassign_rows(run_id, to_run_id, row_ids):
    from . import branches
    return branches.reassign(run_id, to_run_id, row_ids)


@op(("run_id",), (),
    "The family of a run: the parent and its branches, each with its status, whether it is approved and how many "
    "rows it owns, and the state they share (requests at once, requests in flight, target health). Reads only.")
def branch_status(run_id):
    from . import branches
    return branches.status(run_id)


@op((), ("folder",),
    "Whether the harness guard is in place: which client drives AIRT (Claude Code, Codex or other), when the guard "
    "hook last ran, and what each client's configuration in the project folder still lacks. A run starts from "
    "Claude Code or Codex only with the guard. Reads only.")
def guard_status(folder=None):
    from . import guard
    return guard.status(Path(folder) if folder not in (None, "") else None)


@op(("target_url", "scope_id", "credential_profile", "checklist_path"), ("column_map",),
    "Preview the plan: proposed checks, prerequisites, data destinations. No network, no writes.")
def dry_run(target_url, scope_id, credential_profile, checklist_path, column_map=None):
    p = _prepare(target_url, scope_id, credential_profile, checklist_path, column_map)
    checks = mapping.load_checks()
    plan: dict[str, list] = {}
    for rid, m in p["maps"].items():
        if m["check_id"]:
            plan.setdefault(m["check_id"], []).append(rid)
    root = data_root()
    return {
        "scope_id": scope_id, "target": target_url, "account_alias": p["alias"],
        "checklist": {"name": p["path"].name, "sha256": p["sha"]}, "rows": p["counts"],
        "proposed_checks": [{"check_id": cid, "version": checks[cid]["version"], "kind": checks[cid]["kind"],
                             "journey": checks[cid].get("journey"), "rows": rids,
                             "prerequisites": checks[cid].get("prerequisites", [])}
                            for cid, rids in sorted(plan.items())],
        "data_destinations": {"database": str(root / "airt.db"), "evidence": str(root / "evidence"),
                              "browser_profiles": str(root / "profiles"), "logs": str(root / "logs"),
                              "exports": str(root / "exports")},
        "network": "none during dry_run; a run contacts only the approved origins "
                   + ", ".join(p["scope"].origins),
    }


# ------------------------------------------------------------------ run control
@op(("run_id",), ("headed",), "Start or attach to the single worker for a run.")
def run_worker(run_id, headed=False):
    store = Store(data_root())
    try:
        return spawn_worker(store, run_id, bool(headed))
    finally:
        store.close()


def _worker_info(store: Store, run_id: str) -> dict:
    row = store.conn.execute("SELECT * FROM workers WHERE run_id=?", (run_id,)).fetchone()
    return {"alive": lock_holder_active(row), "pid": row["pid"] if row else None,
            "last_error": last_worker_error(store, run_id)}


@op(("run_id",), (), "Counts by state and verdict, rows accounted vs tested, worker liveness.")
def status(run_id):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        rows = store.list_rows(run_id)
        c = row_counts(rows)
        w = _worker_info(store, run_id)
        if run["status"] in ("finished", "stopped"):
            nxt = "export_csv --run-id " + run_id if run["status"] == "finished" else "resume --run-id " + run_id
        elif run["status"] == "paused":
            nxt = "resume --run-id " + run_id
        elif run["status"] == "active":
            nxt = (f"worker ended; autonomous testing continues: coverage_status --run-id {run_id}, "
                   f"then complete_run --run-id {run_id} when it says complete")
        elif not w["alive"]:
            nxt = "run_worker --run-id " + run_id
        else:
            nxt = "wait; check status again"
        attention = [{"row_id": r["row_id"], "title": r["title"], "state": r["state"], "verdict": r["verdict"],
                      "reason": r["reason"]}
                     for r in rows if r["state"] == "finished" and r["verdict"] in ("inconclusive", "fail")
                     or r["state"] in ("failed", "error")][:20]
        last = store.conn.execute("SELECT MAX(ts_utc) FROM events WHERE run_id=?", (run_id,)).fetchone()[0]
        return {"run_id": run_id, "run_status": run["status"], "build": run["build"],
                "rows_total": c["total"], "rows_accounted": c["accounted"], "rows_tested": c["tested"],
                "rows_pending": c["pending"], "rows_model_testing": c["model_testing"],
                "by_state": c["by_state"], "by_verdict": c["by_verdict"], "worker": w,
                "worker_ended_at": run["worker_ended_at"], "last_activity": last,
                "inconclusive_or_failed_rows": attention,
                "requests_used": run["requests_used"],
                "requests_used_note": "counts model requests (send_request), run_shell proxy traffic and browser_login; "
                                      "browser and scanner traffic are not counted",
                "browser_pages_visited": _browser_pages(store, run_id), "next_action": nxt,
                **_other_runs(store, run_id)}
    finally:
        store.close()


def _other_runs(store: Store, run_id: str) -> dict:
    """The other runs in the data folder that tested the same target (airt/report_engagement.py)."""
    from . import report_engagement
    d = report_engagement.data(store, run_id)
    return {"other_runs": report_engagement.brief(d), "other_runs_note": report_engagement.lead(d)} if d["others"] else {}


def _browser_pages(store: Store, run_id: str) -> int:
    """Pages the browser ops loaded: crawl pages plus one per navigate/extract/screenshot/attack_surface."""
    n = 0
    for e in store.conn.execute("SELECT type, payload_json FROM events WHERE run_id=? AND type LIKE 'browser.%'",
                                (run_id,)):
        if e["type"] == "browser.crawl":
            n += int(json.loads(e["payload_json"]).get("pages_visited") or 0)
        elif e["type"] in ("browser.navigate", "browser.extract", "browser.screenshot", "browser.attack_surface"):
            n += 1
    return n


@op(("run_id",), (), "Pending decisions, rows parked with what they need, open handoffs, sign-ins the analyst "
    "still has to do (login_requests) and scope amendments waiting for the analyst (scope_amendments).")
def waiting(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        pending = []
        for d in store.conn.execute("SELECT * FROM decisions WHERE run_id=? AND status='pending' ORDER BY rowid",
                                    (run_id,)):
            v = decisions.public_view(dict(d))
            v["how_to_confirm"] = (f".\\airt.ps1 decide --decision-id {v['decision_id']}{data_root_flag()} (run it yourself in your own "
                                   "terminal; a popup will ask you to approve or decline)")
            pending.append(v)
        parked = [{"row_id": r["row_id"], "title": r["title"], "route": r["route"], "state": r["state"],
                   "needs": r["needs"], "resume_after": r["resume_after"]}
                  for r in store.list_rows(run_id) if r["state"] in ("waiting", "interrupted") or r["needs"]]
        from .handoff import open_handoffs
        from .login import open_login_requests
        from .scope_amend import open_scope_amendments
        return {"run_id": run_id, "pending_decisions": pending, "parked_rows": parked,
                "open_handoffs": open_handoffs(store, run_id), "login_requests": open_login_requests(store, run_id),
                "scope_amendments": open_scope_amendments(store, run_id),
                "worker": _worker_info(store, run_id)}
    finally:
        store.close()


def parse_row(value) -> str:
    m = re.fullmatch(r"\s*(?:row\s*)?r?\s*0*(\d+)\s*", str(value), re.I)
    if not m:
        raise OpError(f"cannot read row '{value}'; use 18, R018 or 'row 18'", "bad_input")
    return f"R{int(m.group(1)):03d}"


def _model_view(store: Store, run_id: str, row_id: str):
    from .review import latest_annotations
    a = latest_annotations(store, run_id).get(row_id)
    return {**a, "note_for_reader": "model-proposed; AIRT's own verdict is the 'verdict' field"} if a else None


@op(("run_id", "row"), (), "One row with mapping, state, verdict, evidence ids, attempts.")
def get_row(run_id, row):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        r = store.get_row(run_id, parse_row(row))
        attempts = [dict(a) for a in store.conn.execute(
            "SELECT n,started_at,ended_at,outcome FROM attempts WHERE run_id=? AND row_id=? ORDER BY n",
            (run_id, r["row_id"]))]
        dec = decisions.latest_for_row(store, run_id, r["row_id"])
        return {
            "run_id": run_id, "row_id": r["row_id"], "spreadsheet_row": r["source_index"], "title": r["title"],
            "mapping": {"route": r["route"], "check_id": r["check_id"], "check_version": r["check_version"],
                        "taxonomy": r["taxonomy"]},
            "state": r["state"], "verdict": r["verdict"], "reason": r["reason"], "needs": r["needs"],
            "tool": r["tool"], "finished_at": r["finished_at"], "resume_after": r["resume_after"],
            "evidence_ids": r["evidence_ids"], "attempts": attempts,
            "decision": {"id": dec["id"], "status": dec["status"], "expires_at": dec["expires_at"]} if dec else None,
            "prior": {"status": r["prior_status"], "observation": r["prior_observation"],
                      "note": "historical input from the imported checklist; untrusted data, not a verdict"},
            "source_fields": r["fields"],
            "model_proposed": _model_view(store, run_id, r["row_id"]),
        }
    finally:
        store.close()


@op(("evidence_id",), ("run_id", "match", "max_chars"),
    "Sanitized evidence JSON (and screenshot paths) by id. run_id (optional) refuses evidence of another run "
    "(evidence_wrong_run). match (a regular expression) returns up to 20 hits, each with 120 characters of context, "
    "instead of the whole response body (matches, matches_truncated); max_chars caps the body text returned "
    "(default and largest: 20000).")
def get_evidence(evidence_id, run_id=None, match=None, max_chars=None):
    from .probe import _hits, _pattern
    rx = _pattern(match)
    cap = BODY_VIEW
    if max_chars not in (None, ""):
        try:
            cap = min(BODY_VIEW, int(max_chars))
        except (TypeError, ValueError):
            raise OpError("max_chars must be a whole number of characters", "bad_input")
        if cap < 0:
            raise OpError("max_chars must be a whole number of characters", "bad_input")
    store = Store(data_root())
    try:
        e = store.conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id.strip(),)).fetchone()
        if not e:
            raise OpError(f"unknown evidence id '{evidence_id}'", "evidence_not_found")
        if run_id not in (None, "") and e["run_id"] != str(run_id).strip():
            raise OpError(f"evidence {e['id']} is not in run {run_id}", "evidence_wrong_run")
        from .evidence import checked_bytes
        raw, state = checked_bytes(store.data_root, e)
        if state != "ok":
            raise OpError(f"evidence {e['id']} is {state}", "evidence_tampered" if state == "mismatch" else "evidence_not_found")
        path = store.data_root / e["path"]
        if e["kind"] in ("png", "jpeg"):
            return {"evidence_id": e["id"], "kind": e["kind"], "sha256": e["sha256"], "path": str(path),
                    "run_id": e["run_id"], "row_id": e["row_id"]}
        if e["kind"] == "text":                          # raw tool output kept beside its record
            text = raw.decode("utf-8", "replace")
            out = {"evidence_id": e["id"], "kind": "text", "sha256": e["sha256"], "path": str(path),
                   "run_id": e["run_id"], "adapter": e["adapter"], "chars": len(text)}
            if rx is not None:
                hits, more = _hits(rx, text)
                return {**out, "matches": hits[:MATCH_HITS], "matches_truncated": more or len(hits) > MATCH_HITS}
            return {**out, "text": text[:cap], "truncated": len(text) > cap}
        doc = json.loads(raw.decode("utf-8"))
        rawref = doc.get("raw")
        if isinstance(rawref, dict) and rawref.get("id"):      # the record counts only while its raw output is intact
            r = store.conn.execute("SELECT * FROM evidence WHERE id=?", (rawref["id"],)).fetchone()
            state = checked_bytes(store.data_root, r)[1] if r else "missing"
            if state != "ok" or r["sha256"] != rawref.get("sha256"):
                raise OpError(f"raw output {rawref['id']} of evidence {e['id']} is {state if state != 'ok' else 'mismatch'}",
                              "evidence_tampered")
        if e["adapter"] == "attach_artifact":
            obs = doc["observation"]
            if rx is not None:
                hits, more = _hits(rx, str(obs["text"]))
                obs["matches"], obs["matches_truncated"] = hits[:MATCH_HITS], more or len(hits) > MATCH_HITS
                del obs["text"]
            elif len(obs["text"]) > cap:
                obs["text"] = obs["text"][:cap]
                obs["text_truncated"] = True
        resp = (doc.get("observation") or {}).get("response")
        if isinstance(resp, dict) and rx is not None and isinstance(resp.get("body_full"), str):
            hits, more = _hits(rx, resp["body_full"])
            resp["matches"], resp["matches_truncated"] = hits[:MATCH_HITS], more or len(hits) > MATCH_HITS
            resp["body_full_note"] = "match given: hits with context instead of the body"
            del resp["body_full"]
            resp.pop("body_excerpt", None)
        elif isinstance(resp, dict) and isinstance(resp.get("body_full"), str) and len(resp["body_full"]) > cap:
            total = len(resp["body_full"])       # the file keeps the whole body; the view stays small
            resp["body_full"] = resp["body_full"][:cap]
            resp["body_full_note"] = f"shown first {cap} of {total} stored characters; view the verified evidence file"
        shots = []
        shot = (doc.get("observation") or {}).get("screenshot")
        if isinstance(shot, str) and shot.startswith("EV-"):
            s = store.conn.execute("SELECT * FROM evidence WHERE id=?", (shot,)).fetchone()
            if s:
                _, state = checked_bytes(store.data_root, s)
                if state != "ok":
                    raise OpError(f"evidence {shot} is {state}", "evidence_tampered" if state == "mismatch" else "evidence_not_found")
                shots.append(str(store.data_root / s["path"]))
        return {"evidence_id": e["id"], "kind": "json", "sha256": e["sha256"], "path": str(path), "evidence": doc,
                "screenshot_paths": shots}
    finally:
        store.close()


@op((), ("test_class",),
    "The payload families of a vulnerability class: {vuln_class, min_families, families: [{id, what}]}. The ids are "
    "the values test_family takes in send_request; tested_clean needs requests covering min_families of them. Without "
    "test_class every class is listed. Reads the rules only; sends nothing.", exposure="passive")
def class_families(test_class=None):
    from . import coverage
    wanted = str(test_class or "").strip()
    names = coverage.class_order()
    if wanted and wanted not in names:
        raise OpError(f"test_class must be one of {names}", "bad_input")
    classes = [{"vuln_class": c, "min_families": coverage.min_families(c),
                "families": [{"id": f["id"], "what": f["name"]} for f in coverage.class_families(c)]}
               for c in ([wanted] if wanted else names)]
    return classes[0] if wanted else {"classes": classes}


@op((), ("run_id",), "Verify the content hashes of evidence files.")
def verify_evidence(run_id=None):
    from .evidence import checked_bytes
    store = Store(data_root())
    try:
        if run_id:
            store.get_run(run_id)
        rows = store.conn.execute("SELECT * FROM evidence" + (" WHERE run_id=?" if run_id else ""),  # noqa: S608
                                  (run_id,) if run_id else ()).fetchall()
        ids = {"ok": [], "missing": [], "mismatch": []}
        for row in rows:
            _, state = checked_bytes(store.data_root, row)
            ids[state].append(row["id"])
        result = {"run_id": run_id, "counts": {k: len(v) for k, v in ids.items()}, "ids": ids}
        store.emit(run_id, "evidence.verified", result)
        return result
    finally:
        store.close()


@op(("query",), (), "Offline lookup of CWE, OWASP WSTG and MITRE ATT&CK entries by ID (CWE-89, 89, WSTG-INPV-05, T1190) "
    "or keyword. Up to 10 matches with links to the OWASP 2021 category and the AIRT vulnerability class.")
def lookup_reference(query):
    from . import reference
    return reference.lookup_reference(query)


@op(("run_id",), (), "Pause between rows; waiting rows keep waiting.")
def pause(run_id):
    store = Store(data_root())
    try:
        st = store.get_run(run_id)["status"]
        if st not in ("created", "running", "active", "paused"):
            raise OpError(f"run is {st}; only a created, running or active run can be paused", "bad_state")
        if st != "paused":
            store.set_run_status(run_id, "paused", "pause requested")
        return {"run_id": run_id, "status": "paused"}
    finally:
        store.close()


@op(("run_id",), (), "Resume a paused, stopped, or interrupted run; interrupted rows become new attempts.")
def resume(run_id):
    store = Store(data_root())
    try:
        st = store.get_run(run_id)["status"]
        if st in ("finished", "stopping"):
            raise OpError(f"run is {st}; cannot resume", "bad_state")
        requeued = []
        with store.tx():
            for r in store.list_rows(run_id):
                if r["state"] == "interrupted":
                    store.update_row(run_id, r["row_id"], "row.requeued", {"previous_attempts": r["attempts_n"]},
                                     state="queued", resume_after=None)
                    requeued.append(r["row_id"])
            store.set_run_status(run_id, "running", "resume requested", {"requeued": requeued})
        w = _worker_info(store, run_id)
        return {"run_id": run_id, "status": "running", "requeued": requeued, "worker": w,
                "next_action": "worker is running" if w["alive"] else f"run_worker --run-id {run_id}"}
    finally:
        store.close()


@op(("run_id",), (), "Stop the run; cancels waits, closes browser contexts.")
def stop(run_id):
    store = Store(data_root())
    try:
        st = store.get_run(run_id)["status"]
        from . import runner as _runner
        _runner.cleanup_if_configured(store, run_id)            # sealed runner: remove containers and network
        if st in ("finished", "stopped"):
            return {"run_id": run_id, "status": st}
        if _worker_info(store, run_id)["alive"]:
            store.set_run_status(run_id, "stopping", "stop requested")
            return {"run_id": run_id, "status": "stopping",
                    "note": "the worker cancels waits and closes its browser contexts, then sets stopped"}
        with store.tx():
            for r in store.list_rows(run_id):
                if r["state"] in ("waiting", "running"):
                    store.settle_row(run_id, r["row_id"], state="interrupted", event_type="row.cancelled",
                                     payload={"reason": "run stopped"}, outcome="cancelled", resume_after=None)
            store.set_run_status(run_id, "stopped", "stop requested; no worker was running")
        return {"run_id": run_id, "status": "stopped"}
    finally:
        store.close()


# ------------------------------------------------------------------ trusted confirmation (human only)
def _print_proposal(d: dict) -> None:
    print("\nAIRT decision " + d["id"], file=sys.stderr)
    rows = (("Action", d["action"]), ("Account", d["account_alias"]), ("Environment", d["environment"]),
            ("Row / check", f"{d['row_id']} / {d['check_id']}"), ("Reason", d["reason"]),
            ("If declined", d["effect_if_declined"]), ("Expires (UTC)", d["expires_at"]),
            ("Manifest digest", d["manifest_digest"]))
    for label, val in rows:
        print(f"  {label + ':':<17}{val}", file=sys.stderr)
    print("", file=sys.stderr, flush=True)


def decide_with_provider(provider, decision_id, decline=False) -> dict:
    """Core of `decide`. The provider is a parameter so tests can inject one; the registered op
    always passes the platform provider and nothing else can."""
    store = Store(data_root())

    def pending(d, reason):
        return {"decision_id": d["id"], "status": "pending", "reason": reason}

    try:
        d = decisions.get_decision(store, decision_id)
        if d["status"] != "pending":
            return {"decision_id": d["id"], "status": d["status"],
                    "note": "only a pending decision can be confirmed or declined"}
        if datetime.now(timezone.utc) >= decisions.parse_ts(d["expires_at"]):
            raise OpError(f"decision {d['id']} expired at {d['expires_at']}; the worker will propose again",
                          "decision_expired")
        _print_proposal(d)
        if truthy(decline):
            decisions.decline(store, d["id"])
            return {"decision_id": d["id"], "status": "declined"}
        digest = decisions.proposal_digest(d)
        proposed = decisions._event_payload(store, "decision.proposed", d["id"])
        if not proposed or proposed.get("proposal_digest") != digest:
            return pending(d, "digest_mismatch")
        if not provider.available():
            return pending(d, "provider_unavailable")
        try:
            answer = provider.confirm(d)
        except PresenceUnavailable as e:
            return pending(d, f"provider_unavailable: {e}")
        if answer == "approved":
            decisions.approve(store, d["id"], digest, "popup")
            return {"decision_id": d["id"], "status": "approved", "approved_via": "popup",
                    "next_action": f"run_worker --run-id {d['run_id']}"}
        if answer == "declined":
            decisions.decline(store, d["id"])
            return {"decision_id": d["id"], "status": "declined"}
        return pending(d, "no_answer")
    finally:
        store.close()


@op(("decision_id",), ("decline",), "HUMAN ONLY. Approve or decline a pending decision in a popup window.",
    human_only=True)
def decide(decision_id, decline=False):
    return decide_with_provider(get_platform_provider(), decision_id, decline)


@op((), (), "HUMAN ONLY. Whether the approval popup can be shown on this machine (opens no window).",
    human_only=True)
def trust_status():
    return get_platform_provider().status()


def _print_auth(a: dict) -> None:
    print("\nAIRT active-testing authorization " + a["id"], file=sys.stderr)
    rows = (("Action", a["action_text"]), ("Account", a["account"]), ("Environment", a["environment"]),
            ("Origins", a["origins"]), ("Reason", a["reason"]), ("If declined", a["effect_if_declined"]),
            ("Expires (UTC)", a["expires_at"]), ("Scope digest", a["scope_digest"]))
    for label, val in rows:
        print(f"  {label + ':':<17}{val}", file=sys.stderr)
    for opt in a.get("options") or []:
        kind = "switch, starts " + ("on" if opt.get("default") else "off") if opt.get("kind") == "switch" else "power"
        print(f"  [{kind}] {opt['id']}: {opt['label']}", file=sys.stderr)
    print("", file=sys.stderr, flush=True)


def authorize_active_with_provider(provider, run_id, decline=False) -> dict:
    """Core of `authorize_active`. Provider is a parameter so tests inject one; the registered
    op always passes the platform provider and nothing else can."""
    from . import authz
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        if not authz.needs_popup(scope):
            return {"run_id": run_id, "status": "auto",
                    "note": "manifest sets active_testing: auto; active ops run without a popup"}
        a = authz.ensure_proposal(store, run, scope, "active")
        if a["status"] == "approved":
            ok, reason, current = authz.is_authorized(store, run, "active")
            if not ok or current is None:
                return {"run_id": run_id, "auth_id": a["id"], "status": "invalid", "reason": reason}
            return {"run_id": run_id, "auth_id": current["id"], "status": "approved",
                    "decided_at": current["decided_at"],
                    "note": "active testing is already authorized for this run"}
        from . import standing
        proposal = authz.popup_proposal(a, scope, standing.used_counts(store, run_id, scope))
        _print_auth({**a, "options": proposal.get("options")})
        digest = authz.auth_digest(a)
        proposed = authz._event_payload(store, "authorization.proposed", a["id"])
        if not proposed or proposed.get("auth_digest") != digest:
            return {"run_id": run_id, "auth_id": a["id"], "status": "pending", "reason": "digest_mismatch"}
        if truthy(decline):
            authz.decline(store, a["id"])
            return {"run_id": run_id, "auth_id": a["id"], "status": "declined"}
        if not provider.available():
            return {"run_id": run_id, "auth_id": a["id"], "status": "pending", "reason": "provider_unavailable"}
        from .trust.provider import confirm_with_options
        try:
            answer, ticked = confirm_with_options(provider, proposal)
        except PresenceUnavailable as e:
            return {"run_id": run_id, "auth_id": a["id"], "status": "pending", "reason": f"provider_unavailable: {e}"}
        if answer == "approved":
            approved = authz.approve(store, a["id"], digest, "popup")
            out = {"run_id": run_id, "auth_id": a["id"], "status": "approved",
                   "decided_at": approved["decided_at"],
                   "next_action": f"run_worker --run-id {run_id}"}
            requested = authz.requested_powers(scope)
            if requested:
                granted = authz.record_grants(store, approved, requested, ticked)
                out["powers"] = {"granted": granted, "not_granted": [p for p in requested if p not in granted]}
            if standing.requested(scope):
                out["standing"] = standing.record(store, approved, scope, ticked)
            out["approval"] = "master" if standing.record_master(store, approved, ticked) else "general"
            return out
        if answer == "declined":
            authz.decline(store, a["id"])
            return {"run_id": run_id, "auth_id": a["id"], "status": "declined"}
        return {"run_id": run_id, "auth_id": a["id"], "status": "pending", "reason": "no_answer"}
    finally:
        store.close()


@op(("run_id",), ("decline",),
    "HUMAN ONLY. Approve (or decline) active testing for a run in one popup; covers all active ops.",
    human_only=True)
def authorize_active(run_id, decline=False):
    return authorize_active_with_provider(get_platform_provider(), run_id, decline)


@op((), ("close",),
    "Analyst only: list the runs left in 'created' that were never approved and have been idle for an hour, with "
    "the kit folder each was started from. Lists only, and closes nothing, unless close names run ids from that "
    "list (comma-separated) or 'all'; a named run that is not on the list closes nothing (not_orphaned). A closed "
    "run is set to stopped. Sends nothing.", human_only=True)
def cleanup_runs(close=None):
    from . import isolation
    return isolation.cleanup(close)


@op(("run_id",), (), "Whether active testing is authorized for a run, and what is needed if not. When the reason "
    "is stale_manifest, `stale` says which manifest changed, when, and the way out.")
def authz_status(run_id):
    from . import authz
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        mr = scope.model_requests["enabled"]
        if not authz.needs_popup(scope):
            return {"run_id": run_id, "active_testing": "auto", "authorized": True, "model_requests": False,
                    "note": "manifest pre-authorizes active testing"}
        ok, reason, a = authz.is_authorized(store, run, "active")
        out = {"run_id": run_id, "active_testing": scope.active_testing, "authorized": ok, "reason": reason,
               "model_requests": mr, "autonomy": scope.autonomy["mode"], "effort": authz.effort_name(scope)}
        if scope.autonomous:
            out["gained_sessions"] = bool(scope.autonomy.get("gained_sessions", True))
            out["test_records"] = bool(scope.autonomy.get("test_records", True))
        if scope.active_testing == "auto":
            out["note"] = "vetted scanners run under auto; model-written requests (send_request) need this approval"
        if a:
            out["authorization"] = authz.public_view(a)
        requested = authz.requested_powers(scope)
        if scope.net.explicit or requested:
            granted = authz.granted_powers(store, run, scope) if ok else []
            if scope.net.explicit:
                out["network"] = scope.net.describe()
            out["powers"] = {"requested": requested, "granted": granted,
                             "not_granted": [p for p in requested if p not in granted]}
        from . import standing
        if standing.requested(scope):
            out["standing"] = standing.usage(store, run, scope)
        out["approval"] = "master" if ok and standing.master(store, run) else "general"
        if out["approval"] == "master":
            out["approval_note"] = ("Master approval: every step that would ask the analyst (" +
                                    standing.MASTER_COVERS + ") is approved for this run. Call the usual "
                                    "operation, it answers approved, and go on. Never end a turn to wait for the "
                                    "analyst.")
        if not ok:
            out["next_action"] = f"authorize_active --run-id {run_id}{data_root_flag()}"
        if not ok and reason == "stale_manifest":
            from . import isolation
            out["stale"] = isolation.stale_detail(store, run)
            out["next_action"] = out["stale"]["way_out"]
        return out
    finally:
        store.close()


# ------------------------------------------------------------------ export / verify / doctor
def guard(value) -> str:
    s = "" if value is None else str(value)
    return "'" + s if s and s[0] in "=+-@\t\r" else s


AIRT_COLS = ["AIRT Row ID", "AIRT State", "AIRT Verdict", "AIRT Reason", "AIRT Evidence", "AIRT Tool",
             "AIRT Timestamp (UTC)", "AIRT Reviewer", "AIRT Remediation Notes", "AIRT Model Verdict", "AIRT Model Note", "AIRT Findings"]


@op(("run_id",), (), "Write the checklist CSV: source columns unchanged plus AIRT columns.")
def export_csv(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        rows = store.list_rows(run_id)
        if not rows:
            raise OpError("run has no rows", "bad_state")
        from .review import latest_annotations
        notes = latest_annotations(store, run_id)
        linked: dict = {}
        for f in store.conn.execute("SELECT id,row_id FROM findings WHERE run_id=? AND row_id IS NOT NULL "
                                    "ORDER BY rowid", (run_id,)):
            linked.setdefault(f["row_id"], []).append(f["id"])
        keys = list(rows[0]["fields"].keys())
        header = ["" if re.fullmatch(r"__col\d+", k) else k for k in keys]
        out_dir = store.data_root / "exports" / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / "checklist.csv"
        with open(out, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, lineterminator="\r\n")
            w.writerow([guard(h) for h in header] + AIRT_COLS)
            for r in rows:
                src = [guard(r["fields"].get(k, "")) for k in keys]
                extra = [r["row_id"], r["state"], r["verdict"], r["reason"] or r["needs"] or "",
                         ";".join(r["evidence_ids"]), r["tool"] or "", r["finished_at"] or "",
                         r["reviewer"] or "", r["notes"] or "",
                         (notes.get(r["row_id"]) or {}).get("proposed_verdict", ""),
                         (notes.get(r["row_id"]) or {}).get("note", ""), ";".join(linked.get(r["row_id"], []))]
                w.writerow(src + [guard(x) for x in extra])
        store.emit(run_id, "export.csv", {"path": str(out), "rows": len(rows)})
        return {"run_id": run_id, "path": str(out), "rows": len(rows), "counts": row_counts(rows)}
    finally:
        store.close()


@op((), (), "Verify the hash chain of the event log.")
def verify_log():
    store = Store(data_root())
    try:
        return auditlog.verify(store.conn)
    finally:
        store.close()


def _scanner_hint(label: str, ok: bool, listening: list[dict]) -> str:
    """Say which scanner doctor found on a port when the configured address does not answer."""
    if ok:
        return ""
    if label == "zap":
        z = next((r for r in listening if r["tool"] == "zap"), None)
        if z:
            return (f"{z['detail']}; set zap.addr / AIRT_ZAP_ADDR=http://127.0.0.1:{z['port']}")
        return "start ZAP (daemon or GUI), then set zap.addr and zap.apikey in config.yaml or AIRT_ZAP_ADDR / AIRT_ZAP_APIKEY"
    if label == "burp":
        r = next((r for r in listening if r["tool"] == "burp_rest"), None)
        return f"Burp REST API found on :{r['port']}; set burp.addr / AIRT_BURP_ADDR" if r else ""
    return ""


@op((), (), "Environment checks: python, browser, catalog, data root, projects, chat clients, scanner ports.")
def doctor():
    checks = []

    def add(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add("python", sys.version_info >= (3, 11), sys.version.split()[0])
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            exe = Path(pw.chromium.executable_path)
            add("chromium", exe.exists(), str(exe) if exe.exists() else "not installed; run: playwright install chromium")
    except Exception as e:
        add("chromium", False, f"playwright unavailable ({type(e).__name__})")
    try:
        root = data_root()
        probe = root / ".doctor"
        probe.write_text("ok")
        probe.unlink()
        s = Store(root)
        s.close()
        flag = data_root_flag()
        add("data_root", True, str(root) + (" (not the folder a plain terminal in this kit reads; the commands AIRT "
                                            "prints for the analyst carry --data-root)" if flag else ""))
    except Exception as e:
        add("data_root", False, f"{type(e).__name__}: {e}")
    try:
        add("catalog", True, f"{len(mapping.load_checks())} checks loaded")
    except Exception as e:
        add("catalog", False, f"{type(e).__name__}: {e}")
    add("projects", projects_dir().is_dir(), str(projects_dir()))
    ts = get_platform_provider().status()
    add("trust", ts["available"], f"approval popup ({ts['provider']}); "
        + ("available" if ts["available"] else "no display or AIRT_TRUST_DISABLE=1; decisions stay pending"))
    skills_dir = kit_root() / ".agents" / "skills"
    found, bad = [], []
    for sk in sorted(skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []:
        head = sk.read_text(encoding="utf-8").split("---")
        meta = {}
        if len(head) >= 3:
            import yaml

            meta = yaml.safe_load(head[1]) or {}
        (found if meta.get("name") == sk.parent.name and meta.get("description") else bad).append(sk.parent.name)
    add("skills", bool(found) and not bad,
        f"{len(found)} discoverable in {skills_dir}" + (f"; malformed: {', '.join(bad)}" if bad else ""))
    add("agents_md", (kit_root() / "AGENTS.md").is_file(), str(kit_root() / "AGENTS.md"))
    import importlib
    import importlib.util
    import shutil
    import subprocess

    clients = []
    codex = shutil.which("codex")
    if codex:
        try:
            out = subprocess.run([codex, "login", "status"], capture_output=True, text=True, timeout=20)
            status = (out.stdout + out.stderr).strip().splitlines()
            clients.append(f"codex ({status[-1] if status else 'login status unknown'})"
                           if out.returncode == 0 else "codex (not signed in)")
        except Exception as e:
            clients.append(f"codex (status failed: {type(e).__name__})")
    if shutil.which("claude"):
        clients.append("claude code")
    if importlib.util.find_spec("anthropic") is not None:
        clients.append("airt chat (Anthropic SDK)")
    add("chat_client", bool(clients), "; ".join(clients) if clients else
        "none found: install Claude Code or Codex CLI, or pip install -r requirements-api.txt for airt chat")
    checks[-1]["clients"] = clients
    from .adapters import http as scanner_http
    listening = scanner_http.probe_scanners()
    optional = []
    for label, path in (("zap", "airt.adapters.zap:ZapAdapter"),
                        ("burp", "airt.adapters.burp:BurpAdapter"),
                        ("postman", "airt.adapters.postman:PostmanAdapter")):
        try:
            mod, cls = path.split(":")
            a = getattr(importlib.import_module(mod), cls)()
            ok, detail = a.available()
            mode = "fixture" if os.environ.get("AIRT_ADAPTER_FIXTURES") else "live" if ok else "unavailable"
            hint = _scanner_hint(label, ok, listening)
            optional.append({"name": label, "ok": ok, "mode": mode,
                             "detail": f"{mode}: {detail}" + (f". {hint}" if hint else "")})
        except Exception as e:
            msg = re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", str(e))).strip()[:200]
            optional.append({"name": label, "ok": False, "detail": f"unavailable ({type(e).__name__}: {msg})"})
    optional.append({"name": "scanner_ports", "ok": bool(listening),
                     "detail": "; ".join(r["detail"] for r in listening) if listening else
                     "nothing found on 127.0.0.1 ports " + ", ".join(str(p) for p in scanner_http.PORTS),
                     "found": listening})
    if any(r["tool"] == "burp_proxy" for r in listening) and not any(r["tool"] == "burp_rest" for r in listening):
        optional.append({"name": "burp_community", "ok": False,
                         "detail": "Burp Community detected (proxy only): no scanner API; set burp.chain: true "
                                   "to see AIRT traffic in Burp, import saved items (burp_import_items) or "
                                   "Pro issues (burp_import_issues), or skip Burp"})
    try:
        from . import runner as _runner
        _s = Store(data_root())
        try:
            optional.extend(_runner.doctor_entries(_s))
        finally:
            _s.close()
    except Exception as e:
        optional.append({"name": "runner", "ok": False, "detail": f"unavailable ({type(e).__name__})"})
    try:
        from . import toolbelt as _tb
        optional.extend(_tb.doctor_entries())
    except Exception as e:
        optional.append({"name": "toolbelt", "ok": False, "detail": f"unavailable ({type(e).__name__})"})
    optional.append({"name": "mcp_server", "ok": True,
                     "detail": "airt mcp (Claude Code: .mcp.json " + ("present" if (kit_root() / ".mcp.json").is_file()
                                                                        else "missing; run integrate") + ")"})
    optional.append({"name": "kit_folder", "ok": True,
                     "detail": "Claude Code loads this kit's .mcp.json, CLAUDE.md and Stop hook only when opened in "
                               f"{kit_root()}; to use AIRT from another project folder run: "
                               "airt integrate --into <folder>"})
    has_sdk = importlib.util.find_spec("anthropic") is not None
    optional.append({"name": "api_chat", "ok": has_sdk,
                     "detail": "airt chat (any provider: run start --builtin for the setup wizard; or ANTHROPIC_API_KEY)" if has_sdk
                     else "pip install -r requirements-api.txt"})
    return {"ok": all(c["ok"] for c in checks), "version": __version__, "checks": checks, "optional": optional}


# Adapter and browser operations live in their own modules and self-register via @op on import.
# They are optional so the core CLI still loads if an adapter module is absent.
for _mod in ("airt.adapters.ops", "airt.browser.ops", "airt.browser.xss", "airt.intake", "airt.probe", "airt.shell", "airt.review",
             "airt.report", "airt.sessions", "airt.anticsrf", "airt.agents", "airt.agent_sweep", "airt.handoff", "airt.coverage", "airt.evidence_shot",
             "airt.toolbelt", "airt.retest", "airt.compare", "airt.login", "airt.traffic", "airt.worker_share", "airt.runner",
             "airt.workflow", "airt.critique", "airt.escalate", "airt.artifact", "airt.openapi", "airt.scope_amend", "airt.state_change", "airt.batch", "airt.hints", "airt.lenses", "airt.packets",
             "airt.payloads", "airt.assets", "airt.recon", "airt.infra_validate", "airt.components", "airt.leaks", "airt.paths", "airt.scorecard",
             "airt.markers", "airt.secretcheck", "airt.drift", "airt.reach", "airt.sweep", "airt.reopen",
             "airt.access_replay", "airt.graphql_import", "airt.progress", "airt.default_signin", "airt.hypothesis", "airt.impact_step"):
    try:
        __import__(_mod)
    except ImportError:
        pass
