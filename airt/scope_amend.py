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
NET_KEYS = ("hosts", "addresses", "ports")


def _network_items(scope, hosts, addresses, ports) -> dict:
    """New hosts (names or *.wildcards), addresses or CIDR ranges, and ports for the manifest's `network` block.
    Entries the scope already covers are dropped; an entry the manifest excludes is refused (exclusions win)."""
    from .netscope import IN_SCOPE, OUT_OF_SCOPE, NetScope
    asked = {"hosts": _list(hosts, "hosts"), "addresses": _list(addresses, "addresses"), "ports": _list(ports, "ports")}
    try:
        probe = NetScope({k: v for k, v in asked.items() if v}, [])
    except OpError as e:
        raise OpError(str(e).replace("manifest network", "scope amendment"), "bad_input")
    out: dict[str, list[str]] = {"hosts": [], "addresses": [], "ports": []}
    for rule in probe.hosts:
        state, why = scope.net.host_state(rule.name)
        if state == OUT_OF_SCOPE:
            raise OpError(f"{why}; an exclusion always wins, so the analyst changes the manifest instead", "out_of_scope")
        if rule.wildcard or state != IN_SCOPE:
            if rule.text not in [r.text for r in scope.net.hosts]:
                out["hosts"].append(rule.text)
    for net in probe.nets:
        if any(net.version == x.version and net.subnet_of(x) for x in scope.net.ex_nets):
            raise OpError(f"{net} is excluded by the manifest; an exclusion always wins, so the analyst changes the "
                          "manifest instead", "out_of_scope")
        if not any(net.version == n.version and net.subnet_of(n) for n in scope.net.nets):
            out["addresses"].append(str(net))
    for lo, hi in probe.ports:
        if any(x_lo <= lo and hi <= x_hi for x_lo, x_hi in scope.net.ex_ports):
            raise OpError(f"port {lo if lo == hi else f'{lo}-{hi}'} is excluded by the manifest; an exclusion always "
                          "wins, so the analyst changes the manifest instead", "out_of_scope")
        if not all(scope.net.port_allowed(p)[0] for p in (lo, hi)) or not scope.net.explicit:
            out["ports"].append(str(lo) if lo == hi else f"{lo}-{hi}")
    return {k: list(dict.fromkeys(v)) for k, v in out.items()}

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


def _net_action(request: dict) -> str:
    """The hosts, address ranges (with their size) and ports of an amendment, for the popup."""
    import ipaddress
    text = ""
    if request.get("hosts"):
        text += ". ADD hosts: " + ", ".join(request["hosts"])
    if request.get("addresses"):
        total = sum(ipaddress.ip_network(a, strict=False).num_addresses for a in request["addresses"])
        text += f". ADD address ranges: {', '.join(request['addresses'])} ({total} addresses)"
    if request.get("ports"):
        text += ". ADD ports: " + ", ".join(request["ports"])
    return text


def _command(run_id: str, amendment_id: str) -> str:
    from .common import analyst_op
    return f"{launcher()} " + analyst_op(f"amend_scope --run-id {run_id} --amendment-id {amendment_id}")


def _events(store: Store, run_id: str, types: tuple) -> list[tuple[str, dict]]:
    marks = ",".join("?" for _ in types)
    return [(r["type"], json.loads(r["payload_json"])) for r in store.conn.execute(
        f"SELECT type, payload_json FROM events WHERE run_id=? AND type IN ({marks}) ORDER BY id", (run_id, *types))]  # noqa: S608


def open_scope_amendments(store: Store, run_id: str) -> list[dict]:
    """Requested amendments the analyst has neither approved nor declined."""
    pending: dict[str, dict] = {}
    for kind, data in _events(store, run_id, ("scope.amendment_requested", "scope.amended", "scope.amendment_declined")):
        if kind == "scope.amendment_requested":
            pending[data["id"]] = {**{k: data.get(k) for k in ("id", "origins", "paths", "reason",
                                                               "authorization_ref", "command", "requested_at")},
                                   **{k: data.get(k) or [] for k in NET_KEYS}}
        else:
            pending.pop(str(data.get("id") or data.get("amendment_id") or ""), None)
    return list(pending.values())


@op(("run_id", "reason"), ("origins", "paths", "authorization_ref", "hosts", "addresses", "ports"),
    "Ask the analyst to widen the scope for this run: new origins (scheme://host[:port]) and/or path prefixes "
    "(each starting with /), and for recon new hosts (a name or *.domain), addresses or CIDR ranges, and ports; "
    "plus the reason and the authorization reference you were given for them (the analyst confirms it). A host "
    "that recon found (discovered_unapproved in `inventory`) becomes testable only this way. This only records a "
    "waiting item (see `waiting`, scope_amendments) and returns the exact command for the analyst; the scope does "
    "not change until they approve the popup. Nothing outside the current scope may be tested before that.")
def request_scope_amendment(run_id, reason, origins=None, paths=None, authorization_ref=None, hosts=None,
                            addresses=None, ports=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        new_origins = [o for o in dict.fromkeys(_origin(x) for x in _list(origins, "origins")) if o not in scope.origins]
        new_paths = [p for p in dict.fromkeys(_path(x) for x in _list(paths, "paths")) if p not in scope.path_allow]
        net = _network_items(scope, hosts, addresses, ports)
        if not new_origins and not new_paths and not any(net.values()):
            raise OpError("give at least one origin, path prefix, host, address or port that the scope does not "
                          "already allow", "bad_input")
        reason = str(reason or "").strip()
        ref = str(authorization_ref or "").strip()
        if not reason or len(reason) > 300 or len(ref) > 200:
            raise OpError("reason must be 1 to 300 characters and authorization_ref at most 200", "bad_input")
        if redact.contains(reason) or redact.contains(ref):
            raise OpError("reason or authorization_ref contains a registered secret", "secret_in_request")
        amendment_id = "AM-" + secrets.token_hex(4)
        command = _command(run_id, amendment_id)
        store.emit(run_id, "scope.amendment_requested", {
            "id": amendment_id, "origins": new_origins, "paths": new_paths, **net, "reason": reason,
            "authorization_ref": ref or None, "command": command, "requested_at": now_iso()})
        return {"run_id": run_id, "amendment_id": amendment_id, "origins": new_origins, "paths": new_paths, **net,
                "waiting_for": "the analyst", "command": command,
                "note": "Ask the analyst to run this command in their own terminal and approve the popup. You cannot "
                        "run it. Until then the new origins and paths stay out of scope."}
    finally:
        store.close()


def _apply(store: Store, run, eng, request: dict, ref: str) -> dict:
    from . import authz, standing
    old_path = Path(eng["manifest_path"])
    raw = old_path.read_bytes()
    old_digest = sha256_bytes(raw)
    if old_digest != run["manifest_digest"]:
        raise OpError("the manifest changed since this run started; start a new run", "stale_manifest")
    data = yaml.safe_load(raw)
    data["origins"] = list(data["origins"]) + [o for o in request["origins"] if o not in data["origins"]]
    data["path_allow"] = list(data["path_allow"]) + [p for p in request["paths"] if p not in data["path_allow"]]
    added_net = {k: list(request.get(k) or []) for k in NET_KEYS}
    if any(added_net.values()):
        block = dict(data.get("network") or {})
        for key, values in added_net.items():
            if values:
                block[key] = list(block.get(key) or []) + [v for v in values if v not in (block.get(key) or [])]
        data["network"] = block
    data["scope_amendments"] = list(data.get("scope_amendments") or []) + [{
        "id": request["id"], "added_origins": request["origins"], "added_paths": request["paths"],
        **{"added_" + k: v for k, v in added_net.items() if v},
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
    old_powers = authz.granted_powers(store, run, load_manifest(old_path)) if was_authorized else []
    rebound = None
    with store.tx():
        from . import isolation
        isolation.record_pointer(store, eng["id"], new_path, new_digest, "amend_scope")
        store.conn.execute("UPDATE engagements SET manifest_path=?, manifest_digest=? WHERE id=?",
                           (str(new_path), new_digest, eng["id"]))
        store.conn.execute("UPDATE runs SET manifest_digest=? WHERE run_id=?", (new_digest, run["run_id"]))
        if was_authorized and old_auth:
            authz.revoke(store, old_auth["id"], "scope amended")
            fresh = authz.create_authorization(store, store.get_run(run["run_id"]), new_scope, "active")
            again = authz.approve(store, fresh["id"], authz.auth_digest(fresh), via="amend_scope")
            rebound = again["id"]
            if authz.requested_powers(new_scope):        # the ticks carry over: an amendment grants no new power
                authz.record_grants(store, again, authz.requested_powers(new_scope), old_powers, via="amend_scope")
            # so do the steps approved up front, with their count, and the approval switch
            standing.carry(store, old_auth["id"], again, new_scope)
        store.emit(run["run_id"], "scope.amended", {
            "id": request["id"], "old_digest": old_digest, "new_digest": new_digest,
            "added_origins": request["origins"], "added_paths": request["paths"],
            **{"added_" + k: v for k, v in added_net.items() if v}, "authorization_ref": ref,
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
                  + (", ".join(request["paths"]) or "none") + _net_action(request)
                  + f". Authorization reference: {ref}. The run's "
                  "active-testing approval is re-issued for the new scope."
                  + (" The steps you approved up front keep their numbers and what is used of them, and apply to "
                     "the added scope too." if getattr(scope, "standing", None) else ""))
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
