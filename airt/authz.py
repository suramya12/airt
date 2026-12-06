"""Run-level active-testing authorization.

One approval authorizes a whole class of active operations (ZAP/Burp active scan, API
collection runs, payload checks) for one run against the current scope, until it expires or
is revoked. It mirrors airt/decisions.py but is reusable within the run (not single use):
the gate for routine active work, so the analyst approves once instead of per request.

Like decisions, `status` is informational; an approval counts only if `approved_digest`
equals the digest of the proposal as it stands now and as recorded in the hash-chained
`authorization.proposed` event. Fail closed.
"""
from __future__ import annotations

import getpass
import json
import secrets
from datetime import datetime, timedelta, timezone

from typing import Any

from .common import OpError, sha256_bytes
from .decisions import iso, parse_ts
from .store import Store

DEFAULT_TTL_MINUTES = 480
PAYLOAD_KEYS = ("auth_id", "run_id", "exposure_class", "scope_digest", "origins", "account",
                "expires_at", "nonce")


def canonical_payload(auth) -> bytes:
    d = dict(auth)
    aid = d.get("auth_id") or d["id"]
    body: dict[str, Any] = {"v": 1}
    for k in PAYLOAD_KEYS:
        body[k] = aid if k == "auth_id" else d.get(k)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def auth_digest(auth) -> str:
    return sha256_bytes(canonical_payload(auth))


# ------------------------------------------------------------------ reads
def get_authorization(store: Store, auth_id: str) -> dict:
    r = store.conn.execute("SELECT * FROM authorizations WHERE id=?", ((auth_id or "").strip(),)).fetchone()
    if not r:
        raise OpError(f"unknown authorization '{auth_id}'", "authorization_not_found")
    return dict(r)


def latest_for_class(store: Store, run_id: str, exposure_class: str, active_only: bool = False) -> dict | None:
    q = "SELECT * FROM authorizations WHERE run_id=? AND exposure_class=?"
    if active_only:
        q += " AND status IN ('pending','approved','declined')"
    r = store.conn.execute(q + " ORDER BY rowid DESC LIMIT 1", (run_id, exposure_class)).fetchone()
    return dict(r) if r else None


def _event_payload(store: Store, type_: str, auth_id: str) -> dict | None:
    r = store.conn.execute(
        "SELECT payload_json FROM events WHERE type=? AND json_extract(payload_json,'$.auth_id')=? "
        "ORDER BY id LIMIT 1", (type_, auth_id)).fetchone()
    return json.loads(r[0]) if r else None


def public_view(a: dict) -> dict:
    """Authorization fields safe to show a model: never approval internals."""
    keys = ("id", "run_id", "exposure_class", "scope_digest", "origins", "account", "reason",
            "effect_if_declined", "created_at", "decided_at", "expires_at", "nonce", "status")
    out = {k: a.get(k) for k in keys}
    out["auth_id"] = out.pop("id")
    return out


def popup_proposal(a: dict, scope=None, standing_used: dict | None = None) -> dict:
    """Shape the authorization for the approval popup (same keys the provider renders). With a scope, the recon
    powers the manifest asks for are listed as `options`: the analyst ticks each one separately."""
    out = {"id": a["id"], "action": a["action_text"], "account_alias": a["account"],
           "environment": a["environment"], "row_id": "(run-level)", "check_id": a["exposure_class"] + "-testing",
           "reason": a["reason"], "expires_at": a["expires_at"], "effect_if_declined": a["effect_if_declined"]}
    options = power_options(scope) if scope is not None else []
    title = "Recon powers (untick any you do not grant)"
    if scope is not None:
        from . import standing                  # steps the analyst may approve up front, each with its number
        upfront = standing.options(scope, standing_used)
        if upfront:
            title = ("Recon powers and steps approved up front (untick any you do not grant)" if options
                     else "Steps approved up front (untick any you do not grant)")
            options = options + upfront
        options = options + [standing.master_option(scope)]     # the approval switch (the popup shows it first)
    if options:
        out["options"] = options
        out["options_title"] = title
    return out


def vantage_text(scope) -> str:
    """The positions this run measures reach from, for the popup. Empty when AIRT measures from this computer only
    (the default), because the network scope above already says what it may touch."""
    from . import vantage as vantages
    listed = list(getattr(scope, "vantages", ()) or ())
    agents = [v for v in listed if not v.is_local]
    if not agents:
        return ""
    block = vantages.popup_block(listed)
    return ". MEASURES REACH FROM: " + "; ".join(block["lines"]) + ". " + block["note"]


def network_text(scope) -> str:
    """The network scope in plain numbers, for the popup. Empty for a manifest without a `network` block."""
    net = getattr(scope, "net", None)
    if net is None or not net.explicit:
        return ""
    d = net.describe()
    parts = []
    if d["hosts"]:
        parts.append("hosts " + ", ".join(d["hosts"]))
    if d["addresses"]:
        parts.append(f"address ranges {', '.join(d['addresses'])} ({d['address_count']} addresses in all)")
    parts.append("ports " + (", ".join(d["ports"]) or "none"))
    parts.append("protocols " + ", ".join(d["protocols"]))
    text = ". NETWORK SCOPE: " + "; ".join(parts)
    ex = d["excluded"]
    never = [f"{label} {', '.join(ex[key])}" for key, label in (("hosts", "hosts"), ("addresses", "addresses"),
                                                                 ("ports", "ports")) if ex[key]]
    if never:
        text += ". NEVER touched: " + "; ".join(never)
    if d["shared_addresses"]:
        text += ". Shared (CDN or hosting) addresses that may be scanned: " + ", ".join(d["shared_addresses"])
    text += (f". Noise limit: {d['noise']['per_host_rate']} packets per second and "
             f"{d['noise']['per_host_requests']} probes per host")
    if d["powers"]:
        text += f". {len(d['powers'])} RECON POWERS are requested; each is listed below with its own tick box"
    return text


WEB_POWERS = ("default_sign_ins",)     # powers of the web test itself: no network block needed, ticked like the rest


def web_powers(scope) -> list[str]:
    """Web-test powers this manifest offers: its autonomy flag is on and the model may send its own requests."""
    au = getattr(scope, "autonomy", None) or {}
    if not (getattr(scope, "model_requests", None) or {}).get("enabled"):
        return []
    return [p for p in WEB_POWERS if au.get(p, True)]


def requested_powers(scope) -> list[str]:
    """Every power the popup lists for this manifest: the network recon powers, then the web-test powers."""
    net = getattr(scope, "net", None)
    return (net.requested_powers() if net is not None else []) + web_powers(scope)


def power_options(scope) -> list[dict]:
    """[{id, label}] for each power the manifest asks for, with the numbers that power means."""
    net = getattr(scope, "net", None)
    asked = requested_powers(scope)
    if not asked:
        return []
    from . import assets, recon
    cat = assets.recon_catalog()
    d, out = (net.describe() if net is not None else {}), []
    for power in asked:
        if power == "default_sign_ins":
            dc = cat.get("default_credentials") or {}
            out.append({"id": power, "label":
                        f"Default sign-ins on forms: try at most {dc.get('form_max_attempts', 5)} vendor default "
                        f"user and password pairs on each sign-in form, at most {dc.get('per_user_max', 2)} per user "
                        "name, with a pause between tries; stops at a lockout sign"})
            continue
        if net is None:                                 # every other power is a network recon power: net is set
            continue
        if power == "passive_discovery":
            services = [str(s.get("service") or sid) for sid, s in (cat.get("passive_sources") or {}).items()]
            label = ("Passive host discovery: look up host names of the in-scope domains in public certificate "
                     f"logs and passive DNS records ({', '.join(services)}). The domain names go to those "
                     "services; nothing is sent to the target")
        elif power == "dns":
            label = (f"DNS: ask resolver {net.resolver or cat.get('default_resolver')} for the records of in-scope "
                     "names, and try a zone transfer against in-scope name servers")
            setting = net.recon["dns"]
            if isinstance(setting, dict) and setting.get("guess_names"):
                label += (f". Name guessing: ask that resolver for up to {setting['guess_names']} common host names "
                          "under the in-scope wildcard domains, from AIRT's fixed list")
        elif power == "port_scan":
            ps = net.recon["port_scan"]
            label = (f"Port scanning: TCP connect scan, profile {ps['profile']} "
                     f"({len(recon.profile_ports(ps['profile']))} ports, cut down to the port list above), at most "
                     f"{min(ps['rate'], d['noise']['per_host_rate'])} packets per second per host, on the listed "
                     f"hosts and {d['address_count']} listed addresses")
        elif power == "tls_audit":
            label = ("TLS audit: about 150 TLS handshakes per address (protocol versions, ciphers, the certificate, "
                     "known TLS flaws) against in-scope hosts and addresses, sent by sslscan from the gated "
                     "container")
        elif power == "web_probe":
            label = ("Web probing: one GET request for the front page over HTTPS and over HTTP on each open, "
                     "allowed port of an in-scope host (at most 60 ports per call), plus one per virtual host "
                     "name asked for, sent from the gated container")
        elif power == "content_discovery":
            label = (f"Content discovery: request {len(cat.get('content') or [])} fixed paths (backups, "
                     "source-control folders, configuration files, management pages) on each in-scope web service")
        elif power == "default_credentials":
            n = (cat.get("default_credentials") or {}).get("max_attempts", 5)
            label = (f"Default sign-ins: try at most {n} vendor default user and password pairs on each HTTP Basic "
                     "sign-in page; stops at a lockout signal")
        elif power == "template_scan":
            from . import templates
            rows = templates.index().get("templates") or []
            label = (f"Template scan: run the pinned scanner (nuclei) from the gated container with {len(rows)} "
                     f"known-version templates of AIRT's allow list and no others: at most "
                     f"{sum(len(r['paths']) for r in rows)} GET requests for fixed paths on each in-scope web "
                     "service asked for. Each reads a version and compares it; no payload is sent")
        else:
            n = (cat.get("cloud") or {}).get("max_candidates", 30)
            label = (f"Cloud storage: ask AWS, Azure and Google whether up to {n} storage names built from the "
                     "in-scope host names are publicly listable. Requests go to the cloud providers, read only")
        out.append({"id": power, "label": label})
    return out


def record_grants(store: Store, a: dict, requested: list[str], granted, via: str = "popup") -> list[str]:
    """Write which recon powers the analyst ticked for this authorization (append-only, hash-chained)."""
    keep = [p for p in requested if p in set(granted or [])]
    store.emit(a["run_id"], "authorization.powers",
               {"auth_id": a["id"], "requested": list(requested), "granted": keep,
                "not_granted": [p for p in requested if p not in keep], "via": via})
    return keep


def granted_powers(store: Store, run, scope) -> list[str]:
    """Recon powers in force for this run: asked for by the manifest and ticked in the popup of the current
    approved authorization. Fail closed: no approval or no record of the ticks means none."""
    requested = requested_powers(scope)
    if not requested:
        return []
    a = latest_for_class(store, run["run_id"], "active")
    if not a or a["status"] != "approved":
        return []
    r = store.conn.execute("SELECT payload_json FROM events WHERE type='authorization.powers' AND "
                           "json_extract(payload_json,'$.auth_id')=? ORDER BY id DESC LIMIT 1", (a["id"],)).fetchone()
    if not r:
        return []
    return [p for p in (json.loads(r[0]).get("granted") or []) if p in requested]


def _model_requests_text(scope) -> str:
    mr = getattr(scope, "model_requests", None) or {}
    if not mr.get("enabled"):
        return ""
    text = (f". ALSO lets the AI model write and send its own requests and payloads (up to "
            f"{mr['max_requests']}, methods {', '.join(mr['methods'])}) to in-scope URLs")
    au = getattr(scope, "autonomy", None) or {}
    if au.get("mode") == "full":
        text += (f", and run shell commands and pentest tools on this computer (up to "
                 f"{au['max_shell_commands']}) with their web traffic forced through AIRT's scope proxy. "
                 f"AUTONOMOUS MODE: it will not ask again this run")
    else:
        text += " without asking again"
    return text


def _optin_text(scope) -> str:
    """Opt-in capabilities of autonomous mode, each named in the popup (and so part of what is approved)."""
    au = getattr(scope, "autonomy", None) or {}
    if au.get("mode") != "full":
        return ""
    text = ""
    if au.get("gained_sessions", True):
        text += (". ALSO lets the AI model keep a session the application gives it through a sign-in flaw it "
                 "proved, and test the pages behind that sign-in inside this scope")
    if au.get("test_records", True):
        text += (". ALSO lets the AI model add test records of its own where the application lets a user add "
                 "content (a post, a comment, an upload, a sign-up with a made-up name), marked as AIRT's. It does "
                 "not change or delete what others own, move money, or change a password, an e-mail address or a "
                 "role without asking")
    if au.get("import_sessions"):
        text += (". ALSO lets the AI model import cookies from HAR or Burp captures into session jars kept on this "
                 "computer (it never sees the values) and then send requests as that session")
    if au.get("share_traces"):
        text += (". ALSO lets the AI model's parallel chat workers read each other's tool calls and results "
                 "(secrets removed) and post notes to one another")
    return text


def _standing_text(scope) -> str:
    """Standing approvals the manifest asks for, named in the popup (and so part of what is approved)."""
    from . import standing
    return standing.popup_text(scope) + standing.master_text(scope)


def needs_popup(scope) -> bool:
    """`auto` pre-authorizes vetted scanners only. Model-written requests, autonomous mode and recon powers
    always need the popup."""
    net = getattr(scope, "net", None)
    return (scope.active_testing != "auto" or bool((getattr(scope, "model_requests", None) or {}).get("enabled"))
            or getattr(scope, "autonomous", False) or bool(net is not None and net.requested_powers())
            or bool(getattr(scope, "standing", None)) or getattr(scope, "approval", "general") == "master")


BUDGET_KEYS = (("max_requests", "requests"), ("max_minutes", "minutes"), ("max_concurrency", "concurrency"))


def effort_name(scope) -> str:
    """The console's effort level whose run budgets these are (Minimal, Medium, Maximum), or Custom."""
    from .intake import BUDGET_PRESETS, EFFORTS
    mine = {key: scope.budgets.get(key) for key, _ in BUDGET_KEYS}
    for name, preset in EFFORTS.items():
        if BUDGET_PRESETS[preset]["budgets"] == mine:
            return name.capitalize()
    return "Custom"


def _budget_text(scope) -> str:
    limits = [f"{label}: {scope.budgets[key]}" for key, label in BUDGET_KEYS if key in scope.budgets]
    return f". Effort: {effort_name(scope)}. Run budgets: " + ", ".join(limits) if limits else ""


# ------------------------------------------------------------------ state changes (each with its event)
def create_authorization(store: Store, run, scope, exposure_class: str = "active",
                         now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    account = run["account_alias"] or "anonymous"
    origins = ", ".join(scope.origins)
    ttl = float(((scope.data.get("decisions") or {}).get("ttl_minutes")) or DEFAULT_TTL_MINUTES)
    expires = now + timedelta(minutes=ttl)
    if scope.window:
        expires = min(expires, scope.window[1])
    a = {
        "id": "AUTH-" + secrets.token_hex(5), "run_id": run["run_id"], "exposure_class": exposure_class,
        "status": "pending", "created_at": iso(now), "scope_digest": run["manifest_digest"],
        "origins": origins, "account": account, "environment": scope.environment,
        "action_text": (f"Run active security tests ({exposure_class} scans, API collection runs, "
                        f"payload checks) against {origins} as {account}" + _model_requests_text(scope)
                        + _optin_text(scope) + network_text(scope) + vantage_text(scope) + _standing_text(scope)
                        + _budget_text(scope)),
        "reason": "Active testing sends crafted traffic to the target; it needs the analyst's go-ahead once per run.",
        "effect_if_declined": "All active rows become not assessed ('active testing declined'); passive results still delivered.",
        "expires_at": iso(expires), "nonce": secrets.token_hex(16),
    }
    digest = auth_digest(a)
    cols = {k: a[k] for k in ("id", "run_id", "exposure_class", "status", "created_at", "scope_digest",
                              "origins", "account", "environment", "action_text", "reason",
                              "effect_if_declined", "expires_at", "nonce")}
    with store.tx():
        store.insert("authorizations", cols)
        store.emit(run["run_id"], "authorization.proposed",
                   {"auth_id": a["id"], "exposure_class": exposure_class, "auth_digest": digest,
                    "origins": origins, "expires_at": a["expires_at"]})
    return get_authorization(store, a["id"])


def approve(store: Store, auth_id: str, approved_digest: str, via: str = "popup",
            now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    with store.tx():
        a = get_authorization(store, auth_id)
        if a["status"] != "pending":
            raise OpError(f"authorization {auth_id} is {a['status']}, not pending", "bad_state")
        user = getpass.getuser()
        store.conn.execute(
            "UPDATE authorizations SET status='approved', approved_digest=?, approved_via=?, "
            "approver_os_user=?, decided_at=? WHERE id=?", (approved_digest, via, user, iso(now), auth_id))
        store.emit(a["run_id"], "authorization.approved",
                   {"auth_id": auth_id, "exposure_class": a["exposure_class"], "approved_digest": approved_digest,
                    "approved_via": via, "approver_os_user": user})
    return get_authorization(store, auth_id)


def decline(store: Store, auth_id: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    with store.tx():
        a = get_authorization(store, auth_id)
        if a["status"] != "pending":
            raise OpError(f"authorization {auth_id} is {a['status']}, not pending", "bad_state")
        user = getpass.getuser()
        store.conn.execute("UPDATE authorizations SET status='declined', approver_os_user=?, decided_at=? WHERE id=?",
                           (user, iso(now), auth_id))
        store.emit(a["run_id"], "authorization.declined", {"auth_id": auth_id, "approver_os_user": user})
    return get_authorization(store, auth_id)


def revoke(store: Store, auth_id: str, reason: str = "revoked") -> None:
    with store.tx():
        a = get_authorization(store, auth_id)
        if a["status"] in ("approved", "pending"):
            store.conn.execute("UPDATE authorizations SET status='revoked' WHERE id=?", (auth_id,))
            store.emit(a["run_id"], "authorization.revoked", {"auth_id": auth_id, "reason": reason})


def revoke_active(store: Store, run_id: str, reason: str) -> None:
    """Revoke every live authorization for a run (used by stop/pause)."""
    rows = store.conn.execute(
        "SELECT id FROM authorizations WHERE run_id=? AND status IN ('approved','pending')", (run_id,)).fetchall()
    for r in rows:
        revoke(store, r["id"], reason)


# ------------------------------------------------------------------ verification
def verify(auth, run, now: datetime, *, store: Store) -> tuple[bool, str]:
    """Fail closed. (True, "ok") only for a live, unrevoked approval of the proposal as it stands."""
    a = dict(auth)
    if a.get("status") == "declined":
        return False, "declined"
    if a.get("status") == "revoked":
        return False, "revoked"
    if a.get("status") != "approved" or not a.get("approved_digest"):
        return False, "not_approved"
    proposed = _event_payload(store, "authorization.proposed", a.get("auth_id") or a["id"])
    current = auth_digest(a)
    if not proposed or a["approved_digest"] != current or proposed.get("auth_digest") != current:
        return False, "digest_mismatch"
    try:
        if now >= parse_ts(a["expires_at"]):
            return False, "expired"
    except (ValueError, TypeError):
        return False, "expired"
    if a["run_id"] != run["run_id"]:
        return False, "stale_run"
    eng = store.get_engagement(run["engagement_id"])
    try:
        on_disk = sha256_bytes(open(eng["manifest_path"], "rb").read())
    except (OSError, TypeError):
        on_disk = None
    if a["scope_digest"] != run["manifest_digest"] or on_disk != a["scope_digest"]:
        return False, "stale_manifest"
    return True, "ok"


def is_authorized(store: Store, run, exposure_class: str = "active",
                  now: datetime | None = None) -> tuple[bool, str, dict | None]:
    """True only if a current approved authorization covers this class for this run. Creates nothing."""
    now = now or datetime.now(timezone.utc)
    a = latest_for_class(store, run["run_id"], exposure_class)
    if a is None:
        return False, "no_authorization", None
    if a["status"] != "approved":
        return False, a["status"], a
    ok, reason = verify(a, run, now, store=store)
    return (ok, reason, a) if ok else (False, reason, a)


def ensure_proposal(store: Store, run, scope, exposure_class: str = "active",
                    now: datetime | None = None) -> dict:
    """Return the live pending/approved authorization for the class, creating a pending one if none."""
    now = now or datetime.now(timezone.utc)
    with store.tx():
        a = latest_for_class(store, run["run_id"], exposure_class)
        if a and a["status"] in ("pending", "approved"):
            if a["status"] == "pending":
                try:
                    if now >= parse_ts(a["expires_at"]):
                        revoke(store, a["id"], "expired")
                        return create_authorization(store, run, scope, exposure_class, now)
                except (ValueError, TypeError):
                    pass
            elif _lapsed(a, scope, now):                # an approval that ran out is renewed by a new popup
                revoke(store, a["id"], "expired")
                return create_authorization(store, run, scope, exposure_class, now)
            return a
        return create_authorization(store, run, scope, exposure_class, now)


def _lapsed(a: dict, scope, now: datetime) -> bool:
    """An approved authorization whose time ran out while the engagement window is still open. Only then may a new
    one be proposed: the analyst approves it again in the popup."""
    try:
        if now < parse_ts(a["expires_at"]):
            return False
    except (ValueError, TypeError):
        return False
    window = getattr(scope, "window", None)
    return not window or now < window[1]
