"""Scope amendment during a run (P12d G3).

`request_scope_amendment` is the model's side: it records a waiting item (new origins and/or path prefixes, a reason,
an authorization reference it was told about) and returns the command the analyst runs. It changes nothing.
`amend_scope` is human-only: the analyst runs it in their own terminal, a popup names the new origins, the new paths
and the authorization reference, and only an approval writes a new manifest version (the old file stays on disk),
points the run at it, and re-binds the run's active-testing approval to the new digest. The audit log records both
digests. Pending per-row decisions were bound to the old digest and must be proposed again.
"""
from __future__ import annotations

import json
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import redact
from .common import OpError, data_root, launcher, now_iso, sha256_bytes
from .ops import op
from .scope import load_manifest, origin_of
from .store import Store
from .trust.provider import PresenceUnavailable, get_platform_provider

ID_RE = re.compile(r"AM-[0-9a-f]{8}")
MAX_ITEMS = 20
POPUP_MINUTES = 10


def _list(value, name: str) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("["):
            try:
                value = json.loads(text)
            except ValueError:
                raise OpError(f"{name} must be a list", "bad_input")
        else:
            value = [x for x in re.split(r"[,\s]+", text) if x]
    if not isinstance(value, (list, tuple)):
        raise OpError(f"{name} must be a list", "bad_input")
    out = [str(x).strip() for x in value if str(x).strip()]
    if len(out) > MAX_ITEMS:
        raise OpError(f"{name} takes at most {MAX_ITEMS} entries", "bad_input")
    return out


def _origin(value: str) -> str:
    p = urlsplit(value)
    origin = origin_of(value)
    if not origin or p.username or p.password or (p.path not in ("", "/")) or p.query or p.fragment:
        raise OpError(f"'{value[:80]}' is not a plain http(s) origin (scheme://host[:port])", "bad_input")
    return origin


def _path(value: str) -> str:
    if not value.startswith("/") or len(value) > 200 or re.search(r"[\s\x00-\x1f]", value) or ".." in value:
        raise OpError(f"'{value[:80]}' is not a path prefix (start with /, no spaces, no ..)", "bad_input")
    return value


def _command(run_id: str, amendment_id: str) -> str:
    return f"{launcher()} amend_scope --run-id {run_id} --amendment-id {amendment_id}"


def _events(store: Store, run_id: str, types: tuple) -> list[tuple[str, dict]]:
    marks = ",".join("?" for _ in types)
    return [(r["type"], json.loads(r["payload_json"])) for r in store.conn.execute(
        f"SELECT type, payload_json FROM events WHERE run_id=? AND type IN ({marks}) ORDER BY id", (run_id, *types))]


def open_scope_amendments(store: Store, run_id: str) -> list[dict]:
    """Requested amendments the analyst has neither approved nor declined."""
    pending: dict[str, dict] = {}
    for kind, data in _events(store, run_id, ("scope.amendment_requested", "scope.amended", "scope.amendment_declined")):
        if kind == "scope.amendment_requested":
            pending[data["id"]] = {k: data.get(k) for k in ("id", "origins", "paths", "reason", "authorization_ref",
                                                            "command", "requested_at")}
        else:
            pending.pop(data.get("id") or data.get("amendment_id"), None)
    return list(pending.values())


@op(("run_id", "reason"), ("origins", "paths", "authorization_ref"),
    "Ask the analyst to widen the scope for this run: new origins (scheme://host[:port]) and/or path prefixes "
    "(each starting with /), the reason, and the authorization reference you were given for them (the analyst "
    "confirms it). This only records a waiting item (see `waiting`, scope_amendments) and returns the exact command "
    "for the analyst; the scope does not change until they approve the popup. Nothing outside the current scope "
    "may be tested before that.")
def request_scope_amendment(run_id, reason, origins=None, paths=None, authorization_ref=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        new_origins = [o for o in dict.fromkeys(_origin(x) for x in _list(origins, "origins")) if o not in scope.origins]
        new_paths = [p for p in dict.fromkeys(_path(x) for x in _list(paths, "paths")) if p not in scope.path_allow]
        if not new_origins and not new_paths:
            raise OpError("give at least one origin or path prefix that the scope does not already allow", "bad_input")
        reason = str(reason or "").strip()
        ref = str(authorization_ref or "").strip()
        if not reason or len(reason) > 300 or len(ref) > 200:
            raise OpError("reason must be 1 to 300 characters and authorization_ref at most 200", "bad_input")
        if redact.contains(reason) or redact.contains(ref):
            raise OpError("reason or authorization_ref contains a registered secret", "secret_in_request")
        amendment_id = "AM-" + secrets.token_hex(4)
        command = _command(run_id, amendment_id)
        store.emit(run_id, "scope.amendment_requested", {
            "id": amendment_id, "origins": new_origins, "paths": new_paths, "reason": reason,
            "authorization_ref": ref or None, "command": command, "requested_at": now_iso()})
        return {"run_id": run_id, "amendment_id": amendment_id, "origins": new_origins, "paths": new_paths,
                "waiting_for": "the analyst", "command": command,
                "note": "Ask the analyst to run this command in their own terminal and approve the popup. You cannot "
                        "run it. Until then the new origins and paths stay out of scope."}
    finally:
        store.close()


def _apply(store: Store, run, eng, request: dict, ref: str) -> dict:
    from . import authz
    old_path = Path(eng["manifest_path"])
    raw = old_path.read_bytes()
    old_digest = sha256_bytes(raw)
    if old_digest != run["manifest_digest"]:
        raise OpError("the manifest changed since this run started; start a new run", "stale_manifest")
    data = yaml.safe_load(raw)
    data["origins"] = list(data["origins"]) + [o for o in request["origins"] if o not in data["origins"]]
    data["path_allow"] = list(data["path_allow"]) + [p for p in request["paths"] if p not in data["path_allow"]]
    data["scope_amendments"] = list(data.get("scope_amendments") or []) + [{
        "id": request["id"], "added_origins": request["origins"], "added_paths": request["paths"],
        "authorization_ref": ref, "previous_digest": old_digest, "approved_at": now_iso()}]
    new_raw = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False).encode("utf-8")
    new_path = old_path.with_name(f"{old_path.stem}.{request['id']}{old_path.suffix}")
    new_path.write_bytes(new_raw)
    try:
        new_scope = load_manifest(new_path)
    except OpError:
        new_path.unlink(missing_ok=True)
        raise
    new_digest = new_scope.digest
    was_authorized = authz.is_authorized(store, run, "active")[0]
    old_auth = authz.latest_for_class(store, run["run_id"], "active")
    rebound = None
    with store.tx():
        store.conn.execute("UPDATE engagements SET manifest_path=?, manifest_digest=? WHERE id=?",
                           (str(new_path), new_digest, eng["id"]))
        store.conn.execute("UPDATE runs SET manifest_digest=? WHERE run_id=?", (new_digest, run["run_id"]))
        if was_authorized and old_auth:
            authz.revoke(store, old_auth["id"], "scope amended")
            fresh = authz.create_authorization(store, store.get_run(run["run_id"]), new_scope, "active")
            rebound = authz.approve(store, fresh["id"], authz.auth_digest(fresh), via="amend_scope")["id"]
        store.emit(run["run_id"], "scope.amended", {
            "id": request["id"], "old_digest": old_digest, "new_digest": new_digest,
            "added_origins": request["origins"], "added_paths": request["paths"], "authorization_ref": ref,
            "manifest": new_path.name, "rebound_authorization": rebound,
            "revoked_authorization": old_auth["id"] if rebound and old_auth else None})
    return {"old_digest": old_digest, "new_digest": new_digest, "manifest": str(new_path),
            "rebound_authorization": rebound}


def amend_scope_with_provider(provider, run_id, amendment_id, authorization_ref=None, decline=False) -> dict:
    """Core of `amend_scope`. The provider is a parameter so tests inject one; the registered op always passes the
    platform provider and nothing else can."""
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        amendment_id = str(amendment_id or "").strip()
        if not ID_RE.fullmatch(amendment_id):
            raise OpError("amendment_id looks like AM-1a2b3c4d (see `waiting`)", "bad_input")
        request = next((r for r in open_scope_amendments(store, run_id) if r["id"] == amendment_id), None)
        if not request:
            raise OpError(f"no open scope amendment {amendment_id} for this run", "not_found")
        scope = load_manifest(eng["manifest_path"])
        ref = str(authorization_ref or request.get("authorization_ref") or scope.authorization_ref).strip()
        if not ref or len(ref) > 200 or redact.contains(ref):
            raise OpError("authorization_ref must be 1 to 200 characters", "bad_input")
        action = ("Widen the scope of run " + run_id + ". ADD origins: "
                  + (", ".join(request["origins"]) or "none") + ". ADD path prefixes: "
                  + (", ".join(request["paths"]) or "none") + f". Authorization reference: {ref}. The run's "
                  "active-testing approval is re-issued for the new scope.")
        print(f"\nAIRT scope amendment {amendment_id}", file=sys.stderr)
        for label, val in (("Action", action), ("Reason", request["reason"]), ("Environment", scope.environment),
                           ("Current digest", run["manifest_digest"])):
            print(f"  {label + ':':<17}{val}", file=sys.stderr)
        print("", file=sys.stderr, flush=True)
        if decline in (True, "true", "True", "1", 1):
            store.emit(run_id, "scope.amendment_declined", {"id": amendment_id, "via": "flag"})
            return {"run_id": run_id, "amendment_id": amendment_id, "status": "declined"}
        if not provider.available():
            return {"run_id": run_id, "amendment_id": amendment_id, "status": "pending",
                    "reason": "provider_unavailable"}
        proposal = {"id": amendment_id, "action": action, "account_alias": run["account_alias"] or "anonymous",
                    "environment": scope.environment, "row_id": "(run-level)", "check_id": "scope-amendment",
                    "reason": request["reason"],
                    "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=POPUP_MINUTES)).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"),
                    "effect_if_declined": "The scope stays as it is; the requested origins and paths remain out of scope."}
        try:
            answer = provider.confirm(proposal)
        except PresenceUnavailable as e:
            return {"run_id": run_id, "amendment_id": amendment_id, "status": "pending",
                    "reason": f"provider_unavailable: {e}"}
        if answer == "approved":
            done = _apply(store, run, eng, request, ref)
            return {"run_id": run_id, "amendment_id": amendment_id, "status": "approved", **done}
        if answer == "declined":
            store.emit(run_id, "scope.amendment_declined", {"id": amendment_id, "via": "popup"})
            return {"run_id": run_id, "amendment_id": amendment_id, "status": "declined"}
        return {"run_id": run_id, "amendment_id": amendment_id, "status": "pending", "reason": "no_answer"}
    finally:
        store.close()


@op(("run_id", "amendment_id"), ("authorization_ref", "decline"),
    "HUMAN ONLY. Approve (or decline) a scope amendment the model requested with request_scope_amendment: one popup "
    "names the new origins, the new paths and the authorization reference. Approval writes a new manifest version, "
    "points the run at it and re-binds the run's active-testing approval to the new digest.", human_only=True)
def amend_scope(run_id, amendment_id, authorization_ref=None, decline=False):
    return amend_scope_with_provider(get_platform_provider(), run_id, amendment_id, authorization_ref, decline)
