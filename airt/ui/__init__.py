"""Loopback HTTP UI. The fragment unlocks the page; APIs accept only an Authorization header."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import unicodedata
import webbrowser
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import yaml

from .. import bridge, chat_workers, credentials, pilot, progress, recon_stage, redact, review_chat as chat, scorecard, secretcheck, standing
from ..common import OpError, approval_command, data_root, kit_root, load_config, projects_dir, time_display
from ..providers import PRESETS, _backend, remove_key, save_settings, update_section
from ..intake import BUDGET_PRESETS, EFFORTS, RECON_PRESETS, add_up_front
from ..netscope import HostRule, normalize_host
from ..providers.client import Provider
from ..scope import load_manifest, origin_of
from ..store import Store

BOOT_SCRIPT = """(async () => {
  const token = location.hash.slice(1) || sessionStorage.getItem('airt-token');
  if (!token) return;
  const res = await fetch('/app', {headers: {Authorization: 'Bearer ' + token}});
  if (!res.ok) return;
  sessionStorage.setItem('airt-token', token);
  history.replaceState(null, '', '/');
  const html = await res.text();
  document.open(); document.write(html); document.close();
})()"""
BOOT = ('<!doctype html><meta charset="utf-8"><title>AIRT</title>'
        '<p>Open the local chat link printed in the AIRT terminal.</p><script>' + BOOT_SCRIPT + '</script>')
MAX_BODY = 128 * 1024
MODES = ("pilot", "agent")
MAX_PILOT_EVENTS = 1000
INTAKE_BUDGETS = {"max_requests": 5000, "max_minutes": 240, "max_concurrency": 2}
# The only operations the run controls can reach. A path picks its operation from this table, never from the body.
TICKET_TTL, MAX_TICKETS = 60, 20                  # report view tickets: seconds to live, how many are kept
TICKET_PATH = re.compile(r"/report/view/[A-Za-z0-9_-]{43}")
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"
SCOPE_REASON = "Hosts selected by the analyst in the console."
SCOPE_HOSTS_MAX = 50
RUN_CONTROLS = {"/run/pause": "pause", "/run/resume": "resume", "/run/stop": "stop"}
# The two exports the Command view offers. A path picks its operation from this table, never from the body.
EXPORTS = {"/export/activity": ("export_activity", {"format": "jsonl"}),
           "/export/pack": ("export_session_pack", {}),
           "/export/secrets": ("export_secret_queue", {"format": "csv"})}
LIVE_ACTIONS, DRIFT_ROWS, NEEDS_ROWS, REACH_ROWS = 40, 50, 20, 40
PROOF_IDS = 3                        # correlation ids and markers shown per asset in the Reach panel
UP_FRONT_LABELS = {"consequential_actions": "Consequential actions", "state_changes": "State-changing proofs",
                   "proof_markers": "Proof markers", "identity_checks": "Credential identity checks"}
UP_FRONT_KEYS = {*UP_FRONT_LABELS, "approval", "hop_limit", "marker_prefix", "marker_approver", "check_providers", "check_approver"}
MARKER_DESTINATION, MARKER_TTL_HOURS = "console", 24
RUN_HOURS_MAX, APPROVAL_GRACE_MINUTES = 24, 30          # run length in hours; the approval outlasts the run by this long
COMMAND_VERDICTS = ("not_reviewed", "detected", "detected_late", "not_detected", "telemetry_unavailable")
COMMAND_LIMITS = {"techniques": 30, "paths": 30, "leads": 50, "markers": 50}
COMMAND_TEXT = 300
BRAND_NAME, BRAND_NAME_MAX, BRAND_ORG_MAX, LOGO_MAX = "TSUBA", 24, 60, 512 * 1024
EVENTS_DEFAULT, EVENTS_MAX = 100, 500
# Payload keys the activity viewer may show, and the event types whose payload it summarises. Anything else shows
# the type only; payload_json, hashes and every other key stay on the server.
EVENT_KEYS = ("method", "url", "status", "code", "reason", "kind", "verdict", "finding_id", "test_class", "row_id",
              "returned", "total")
EVENT_BARE_KEYS = ("method", "url", "status")      # shown as plain values, so a request reads "GET <url> 200"
EVENT_SUMMARY_TYPES = ("probe.", "scope.", "finding.", "coverage.", "authorization.", "decision.", "run.", "row.",
                       "shell.", "browser.", "recon.", "worker.", "state_change.", "report.", "zap.", "burp.", "newman.")


def _now():
    return time.monotonic()


def _hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def _public_settings():
    cfg = load_config().get("chat") or {}
    out = {k: cfg[k] for k in ("provider", "base_url", "model", "max_usd", "max_tokens_per_session",
                               "max_usd_per_run", "max_tokens_per_run", "workers") if k in cfg}
    out["mode"] = _mode(cfg)
    return out


def _brand_text(value, limit, default):
    """A brand text from config.yaml: one line of at most `limit` characters, else the default."""
    if not isinstance(value, str):
        return default
    text = " ".join(value.split())
    return text if text and len(text) <= limit and text.isprintable() else default


def _brand_section():
    try:
        section = load_config().get("brand")
    except (OpError, OSError, yaml.YAMLError, AttributeError):
        return {}
    return section if isinstance(section, dict) else {}


def _logo_type(head):
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    return None


def _brand_logo():
    """(bytes, content type) of the configured logo, or None when it is unset, missing, too big or not PNG, JPEG or WebP.
    The type comes from the file's first bytes, not its name."""
    value = _brand_section().get("logo")
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        path = Path(os.path.expandvars(os.path.expanduser(value.strip())))
        path = path if path.is_absolute() else kit_root() / path
        if not path.is_file() or path.stat().st_size > LOGO_MAX:
            return None
        data = path.read_bytes()[:LOGO_MAX + 1]
    except (OSError, ValueError):
        return None
    kind = _logo_type(data[:12])
    return (data, kind) if kind and len(data) <= LOGO_MAX else None


def _brand():
    section = _brand_section()
    minutes, label = time_display()
    return {"name": _brand_text(section.get("name"), BRAND_NAME_MAX, BRAND_NAME),
            "org": _brand_text(section.get("org"), BRAND_ORG_MAX, ""), "logo": _brand_logo() is not None,
            "time": {"offset_minutes": minutes, "label": label}}


def _mode(cfg=None):
    """chat.mode: pilot (default) or agent. Anything else reads as pilot."""
    mode = ((cfg if cfg is not None else load_config().get("chat") or {}).get("mode") or "pilot")
    return mode if mode in MODES else "pilot"


def _intake_origins(origins):
    if not isinstance(origins, list) or not origins:
        raise OpError("Enter at least one target origin.", "bad_input")
    for url in origins:
        if isinstance(url, str) and origin_of(url) and not re.search(r"[\s\\?#]", url):
            parts = urlsplit(url)
            if parts.username is None and parts.path in ("", "/"):
                continue
        raise OpError("Enter HTTP or HTTPS origins without credentials, paths, or query parameters.", "bad_input")
    return origins


def _efforts():
    return {name: {"preset": preset, **BUDGET_PRESETS[preset]["budgets"]} for name, preset in EFFORTS.items()}


def _recon_presets():
    """For each effort name: the recon powers and ports its attack-path manifest asks for."""
    return {name: {"powers": list(RECON_PRESETS[preset]["recon"]), "ports": list(RECON_PRESETS[preset]["ports"])}
            for name, preset in EFFORTS.items()}


def _intake_attack_path(body, effort):
    """The attack-path fields of an intake body: the domain, the default origins and the create_manifest arguments."""
    domain = body.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise OpError("Enter the domain to find hosts under.", "bad_input")
    try:
        name = normalize_host(domain)
    except ValueError:
        raise OpError("Enter the domain as a DNS name such as example.com, without a wildcard.", "bad_input")
    if effort not in EFFORTS:
        raise OpError("Attack path mode uses an effort preset: choose minimal, medium or maximum.", "bad_input")
    flags = {}
    for key in ("recon_default_credentials", "recon_cloud_checks"):
        if type(body.get(key, False)) is not bool:
            raise OpError("The extra checks are check boxes.", "bad_input")
        flags[key] = body.get(key, False)
    return name, {"recon_domain": name, "recon_preset": EFFORTS[effort], **flags}


def _up_front(raw, autonomy_full, assessor):
    """The sections of the manifest the start dialog's "Approve up front" card asks for, from the analyst's numbers:
    {standing, markers, secret_checks, hop_limit}, each only when the analyst set it (a 0 or an empty chain depth
    writes nothing). The manifest checks every value again when it is loaded."""
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict) or raw.keys() - UP_FRONT_KEYS:
        raise OpError("Unexpected up-front field.", "bad_input")
    if raw.get("approval", "general") not in ("general", "master"):
        raise OpError("Approval is general or master.", "bad_input")
    numbers = {}
    for key, label in UP_FRONT_LABELS.items():
        value = raw.get(key, 0)
        if type(value) is not int or not 0 <= value <= standing.MAX_EACH:
            raise OpError(f"{label} is a whole number from 0 to {standing.MAX_EACH}.", "bad_input")
        if value:
            numbers[key] = value
    hop = raw.get("hop_limit")
    if hop is not None and (type(hop) is not int or not 0 <= hop <= 12):
        raise OpError("Chain depth is a whole number from 0 to 12, or empty for no limit.", "bad_input")
    for key in ("marker_prefix", "marker_approver", "check_approver"):
        if not isinstance(raw.get(key, ""), str):
            raise OpError("The up-front text fields must be strings.", "bad_input")
    providers = raw.get("check_providers", [])
    if not isinstance(providers, list) or not all(isinstance(p, str) for p in providers):
        raise OpError("Credential identity checks take a list of providers.", "bad_input")
    for key, what in (("state_changes", "State-changing proofs"), ("proof_markers", "Proof markers")):
        if key in numbers and not autonomy_full:
            raise OpError(f"{what} need model requests, which Autonomy full turns on. Tick Autonomy full under More "
                          f"options, or set {what} to 0.", "bad_input")
    out = {}
    if raw.get("approval") == "master":                 # where the popup's approval switch starts; the popup decides
        out["approval"] = "master"
    if numbers:
        out["standing"] = numbers
    if "proof_markers" in numbers:
        prefix, approver = raw.get("marker_prefix", "").strip(), raw.get("marker_approver", "").strip()
        if not prefix or not approver:
            raise OpError("Proof markers need a destination URL prefix and the name of the person at the client who "
                          "approved that destination.", "bad_input")
        owner = " ".join(str(assessor or "").split())[:100]
        out["markers"] = {"enabled": True, "owner": owner if len(owner) >= 2 else "AIRT", "ttl_hours": MARKER_TTL_HOURS,
                          "destinations": [{"name": MARKER_DESTINATION, "url_prefix": prefix, "approved_by": approver}]}
    if "identity_checks" in numbers:
        approver = raw.get("check_approver", "").strip()
        if not providers or not approver:
            raise OpError("Credential identity checks need at least one provider and the name of the person at the "
                          "client who agreed to them.", "bad_input")
        out["secret_checks"] = {"enabled": True, "providers": providers, "approved_by": approver}
    if hop is not None:
        out["hop_limit"] = hop
    return out


def _intake(body):
    text_fields = {"authorization_ref", "environment", "project", "credential_profile", "account_alias",
                   "checklist_path", "active_testing", "assessor", "effort", "mode", "domain"}
    flag_fields = {"recon_default_credentials", "recon_cloud_checks"}
    if body.keys() - (text_fields | flag_fields | {"origins", "autonomy_full", "up_front", "run_hours", *INTAKE_BUDGETS}):
        raise OpError("Unexpected engagement field.", "bad_input")
    if any(not isinstance(body[key], str) for key in text_fields & body.keys()):
        raise OpError("Engagement text fields must be strings.", "bad_input")
    mode = body.get("mode", "assessment") or "assessment"
    if mode not in ("assessment", "attack_path"):
        raise OpError("Mode is assessment or attack_path.", "bad_input")
    if mode == "assessment" and body.keys() & ({"domain"} | flag_fields):
        raise OpError("A domain and the extra checks belong to attack path mode.", "bad_input")
    active = body.get("active_testing", "approve") or "approve"
    if active not in ("approve", "auto"):
        raise OpError("Active testing is approve or auto.", "bad_input")
    autonomy_full = body.get("autonomy_full", False)
    if type(autonomy_full) is not bool:
        raise OpError("Autonomy full is a checkbox.", "bad_input")
    reference = body.get("authorization_ref", "")
    # create_manifest also writes the reference into a single-line YAML comment.
    if not reference.strip() or reference.splitlines() != [reference]:
        raise OpError("Enter a single-line authorization reference.", "bad_input")
    environment = body.get("environment", "").strip()
    if not environment:
        raise OpError("Enter the environment.", "bad_input")
    effort = body.get("effort", "") or "custom"
    if effort != "custom" and effort not in EFFORTS:
        raise OpError("Effort is minimal, medium, maximum, or custom.", "bad_input")
    recon_args = {}
    if mode == "attack_path":
        domain, recon_args = _intake_attack_path(body, effort)
        origins = _intake_origins(body.get("origins") or ["https://" + domain])
    else:
        origins = _intake_origins(body.get("origins"))
    if effort in EFFORTS and body.keys() & INTAKE_BUDGETS.keys():
        raise OpError("An effort preset sets the budgets. Choose custom to enter your own numbers.", "bad_input")
    run_hours = body.get("run_hours")
    if run_hours is not None:
        if type(run_hours) is not int or not 1 <= run_hours <= RUN_HOURS_MAX:
            raise OpError(f"Run length is a whole number of hours from 1 to {RUN_HOURS_MAX}.", "bad_input")
        if effort == "custom":
            raise OpError("Run length goes with an effort preset. Choose a preset, or set the minutes by hand.", "bad_input")
    budgets = {key: body.get(key, default) for key, default in INTAKE_BUDGETS.items()}
    if effort == "custom" and any(type(value) is not int or value <= 0 for value in budgets.values()):
        raise OpError("Request, minute, and concurrency budgets must be positive integers.", "bad_input")
    project = body.get("project", "").strip() or "local"
    profile = body.get("credential_profile", "").strip() or "none"
    alias = body.get("account_alias", "").strip()
    if not all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", name) for name in (project, profile)):
        raise OpError("Enter a project name and credential profile name without path separators.", "bad_input")
    accounts = {}
    if profile.lower() != "none":
        if not alias or alias not in credentials.load_profile(profile, projects_dir() / project):
            raise OpError("Enter an account alias from the selected credential profile.", "bad_credentials")
        accounts[alias] = {"role": "user"}
    elif alias:
        raise OpError("Select a credential profile for the account alias.", "bad_credentials")

    checklist = body.get("checklist_path", "").strip() or str(kit_root() / "examples" / "checklist-wstg-blackbox.csv")
    if not Path(checklist).expanduser().is_file():
        raise OpError("Checklist file not found.", "checklist_not_found")
    scope_id = "local-" + secrets.token_hex(8)
    args = {"project": project, "scope_id": scope_id, "origins": origins, "authorization_ref": reference,
            "environment": environment, "accounts": accounts, "credential_profile": profile,
            "active_testing": active, "autonomy": "full" if autonomy_full else "off", "model_requests": "off",
            **recon_args}
    if effort in EFFORTS:
        args["budget_preset"] = EFFORTS[effort]
    else:
        args["budgets"] = budgets
    if body.get("assessor"):
        args["assessor"] = body["assessor"]
    up_front = _up_front(body.get("up_front"), autonomy_full, body.get("assessor"))
    if run_hours:           # the same minutes key the effort preset writes; the approval outlasts the run by half an hour
        up_front = {**up_front, "budgets": {"max_minutes": run_hours * 60},
                    "decisions": {"ttl_minutes": run_hours * 60 + APPROVAL_GRACE_MINUTES}}
    ok, manifest = bridge.invoke("create_manifest", args)
    if not ok:
        raise OpError(manifest["error"], manifest["code"])
    if up_front:
        try:
            add_up_front(manifest["path"], up_front)
        except OpError:
            Path(manifest["path"]).unlink(missing_ok=True)        # nothing started: take the new manifest back
            raise
    ok, run = bridge.invoke("start_engagement", {
        "target_url": origins[0], "scope_id": scope_id, "credential_profile": profile, "checklist_path": checklist,
    })
    if not ok:
        raise OpError(f"Scope {scope_id} was created. The run could not start. {run['error']}", run["code"])
    return {**run, "approval_command": approval_command(run["run_id"])}


def png(chat_id, evidence_id):
    run_id = chat.transcript(chat_id)[0]["run_id"]
    row = chat.evidence_record(run_id, evidence_id)
    digest = row["sha256"]
    if row["kind"] == "png" and re.fullmatch(r"[a-f0-9]{64}", digest):
        root = data_root().resolve()
        path = root / "evidence" / digest[:2] / (digest + ".png")
        if (path == path.resolve() == (root / row["path"]).resolve() and path.is_file()
                and path.stat().st_size <= 32 * 1024 * 1024):
            data = path.read_bytes()
            if data.startswith(b"\x89PNG\r\n\x1a\n") and hashlib.sha256(data).hexdigest() == digest:
                return data
    raise OpError("PNG unavailable in this run.", "not_found")


def _open_folder(run_id):
    root = data_root().resolve()
    folder = root / "exports" / run_id
    if not chat.RUN_ID.fullmatch(run_id) or folder != folder.resolve() or not folder.is_dir():
        raise OpError("Build the report first.", "not_found")
    if os.name == "nt":
        os.startfile(str(folder))  # noqa: S606
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(folder)])
    return {"message": "Opened report folder."}


class PilotJob:
    """One pilot engine running in a background thread for one run. Progress is polled, never pushed."""

    def __init__(self, run_id):
        self.run_id, self.events, self.summary = run_id, [], None
        self.cancel, self.lock, self.thread, self.counters = threading.Event(), threading.Lock(), None, None
        self.dropped = 0

    def add(self, event):
        with self.lock:
            if event.get("stage") == "counters":
                self.counters = {k: event.get(k) for k in ("cells_done", "cells_open", "findings", "requests",
                                                           "model_calls", "spend")}
            self.events.append(event)
            if len(self.events) > MAX_PILOT_EVENTS:
                self.dropped += len(self.events) - MAX_PILOT_EVENTS
                del self.events[:len(self.events) - MAX_PILOT_EVENTS]

    @property
    def running(self):
        return self.thread is not None and self.thread.is_alive()

    def view(self, after):
        with self.lock:
            start = max(0, after - self.dropped)
            return {"running": self.running, "events": self.events[start:start + 200],
                    "next": self.dropped + min(len(self.events), start + 200), "counters": self.counters,
                    "summary": self.summary}


def _run_status(run_id):
    store = Store(data_root())
    try:
        return store.get_run(run_id)["status"]
    finally:
        store.close()


def _report_path(run_id):
    """The built report of a run. The run id was matched against RUN_ID, so it cannot leave the exports folder."""
    return data_root() / "exports" / run_id / "report.html"


def _pilot_run_id(body):
    run_id = body.get("run_id")
    if not isinstance(run_id, str) or not chat.RUN_ID.fullmatch(run_id) or run_id not in chat.runs():
        raise OpError("Select an existing run.", "bad_input")
    return run_id


def _query_run(query):
    run_id = (query.get("run_id") or [""])[0]
    if not chat.RUN_ID.fullmatch(run_id):
        raise OpError("Select an existing run.", "bad_input")
    return run_id


def _query_int(query, name, default, low, high):
    try:
        value = int((query.get(name) or [str(default)])[0])
    except ValueError:
        raise OpError(f"{name} is a number.", "bad_input")
    return max(low, min(high, value))


def _event_text(value):
    text = " ".join(str(value).split())
    return text[:160]


def _event_url(url):
    """A URL without its query string or fragment: those are where tokens travel."""
    text = str(url)
    cut = min((i for i in (text.find("?"), text.find("#")) if i >= 0), default=-1)
    return text[:cut] + "?..." if cut >= 0 else text


def _event_summary(type_, payload_json):
    """One line for the activity viewer, from allowlisted payload keys only."""
    if not type_.startswith(EVENT_SUMMARY_TYPES):
        return type_
    try:
        payload = json.loads(payload_json)
    except ValueError:
        return type_
    if not isinstance(payload, dict):
        return type_
    parts = []
    for key in EVENT_KEYS:
        value = payload.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool) and value != "":
            text = _event_text(_event_url(value) if key == "url" else value)
            parts.append(text if key in EVENT_BARE_KEYS else f"{key}={text}")
    return " ".join(parts) or type_


_NAMES: dict = {}


def _scope_label(path, scope_id):
    """(name, target) of a manifest: its optional name, else its engagement id, else the scope id; the target is the
    first in-scope origin (scheme, host and port only). Read-only; cached until the file changes."""
    try:
        stamp = Path(path).stat().st_mtime_ns
        if _NAMES.get(path, (None,))[0] == stamp:
            return _NAMES[path][1]
        scope = load_manifest(path)
        name = scope.data.get("name")
        label = (" ".join(name.split()) if isinstance(name, str) and name.strip() else scope.engagement_id,
                 scope.origins[0] if scope.origins else "")
        _NAMES[path] = (stamp, label)
        return label
    except (OpError, OSError, TypeError):
        return scope_id or "", ""


def run_details():
    """One entry per run, newest first: id, the engagement's name, the first in-scope origin, status and start time.
    Read-only; the console shows which assessment a tab is on."""
    with closing(Store(data_root())) as store:
        rows = store.conn.execute(
            "SELECT r.run_id, r.status, r.created_at, e.scope_id, e.manifest_path FROM runs r "
            "LEFT JOIN engagements e ON e.id=r.engagement_id ORDER BY r.rowid DESC").fetchall()
    out = []
    for run_id, status, started, scope_id, path in rows:
        name, target = _scope_label(path, scope_id) if path else (scope_id or "", "")
        out.append({"run_id": run_id, "engagement_name": name or scope_id or run_id, "target": target,
                    "status": status, "started_at": started})
    return out


def run_events(run_id, after, limit):
    """Read-only view of a run's event log for the activity viewer. Never returns payload_json or hashes."""
    uri = (data_root() / "airt.db").resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error:
        raise OpError("Run data is unavailable.", "not_found")
    try:
        run = conn.execute("SELECT status, requests_used, engagement_id FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not run:
            raise OpError("Select an existing run.", "bad_input")
        rows = conn.execute("SELECT id, ts_utc, type, payload_json FROM events WHERE run_id=? AND id>? "
                            "ORDER BY id LIMIT ?", (run_id, after, limit)).fetchall()
        manifest = conn.execute("SELECT manifest_path FROM engagements WHERE id=?", (run[2],)).fetchone()
    except sqlite3.Error:
        raise OpError("Run data is unavailable.", "not_found")
    finally:
        conn.close()
    max_requests = None
    try:
        value = load_manifest(manifest[0]).budgets.get("max_requests") if manifest else None
        max_requests = value if type(value) is int else None
    except (OpError, OSError, TypeError):
        pass
    return {"events": [{"id": r[0], "ts_utc": r[1], "type": r[2], "summary": _event_summary(r[2], r[3])}
                       for r in rows],
            "last_id": rows[-1][0] if rows else after,
            "budget": {"requests_used": run[1], "max_requests": max_requests}, "run_status": run[0]}


def _run_recon(run_id):
    """The domains a run's manifest names under network.hosts (a wildcard as its base name, at most 5), whether its
    recon block asks for passive_discovery, and whether it asks for any mapping power (dns, port_scan, tls_audit,
    web_probe). Read-only; ([], False, False) when the manifest cannot be read."""
    try:
        path = recon_stage.manifest_path(run_id)
        if not path:
            return [], False, False
        scope = load_manifest(path)
        network = (yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}).get("network") or {}
        names = list(dict.fromkeys(HostRule(h).name for h in network.get("hosts") or []))
        # A host below another named one is covered by that one's lookup (hosts added by a scope amendment).
        domains = [d for d in names if not any(d.endswith("." + other) for other in names)][:5]
        mapping = bool(domains) and any(scope.net.recon.get(power) for power in recon_stage.MAPPING_POWERS)
        return domains, bool(domains) and bool(scope.net.recon.get("passive_discovery")), mapping
    except (sqlite3.Error, OSError, OpError, AttributeError, TypeError, yaml.YAMLError):
        return [], False, False


def run_inventory(run_id):
    """The discovered hosts of a run, reduced to what the console shows. Ports, detail and evidence bodies stay
    on the server."""
    ok, result = bridge.invoke("inventory", {"run_id": run_id})
    if not ok:
        raise OpError(result["error"], result["code"])
    hosts = []
    for h in result["hosts"]:
        addresses = h.get("addresses") or []
        providers = [_event_text(a["third_party"]) for a in addresses if a.get("third_party")]
        hosts.append({"host": _event_text(h.get("host") or ""), "state": _event_text(h["state"]),
                      "reason": _event_text(h.get("reason") or ""), "source": _event_text(h.get("source") or ""),
                      "evidence": [_event_text(e) for e in h.get("evidence") or []],
                      "addresses": [_event_text(a["address"]) for a in addresses],
                      "third_party": list(dict.fromkeys(providers))})
    domains, can_discover, can_map = _run_recon(run_id)
    return {"run_id": run_id, "counts": {k: v for k, v in result["counts"].items()
                                         if k in ("in_scope", "discovered_unapproved", "out_of_scope")},
            "hosts_total": result["hosts_total"], "recon_complete": result["recon_complete"], "hosts": hosts,
            "can_discover": can_discover, "can_map": can_map, "domains": domains}


def _scope_request_fields(body):
    if body.keys() - {"run_id", "hosts", "authorization_ref"}:
        raise OpError("Unexpected scope request field.", "bad_input")
    hosts, ref = body.get("hosts"), body.get("authorization_ref")
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= SCOPE_HOSTS_MAX or not all(isinstance(h, str) for h in hosts):
        raise OpError(f"Choose 1 to {SCOPE_HOSTS_MAX} hosts.", "bad_input")
    for host in hosts:
        if hosts.count(host) > 1:
            raise OpError(f"{_event_text(host)} is listed twice.", "bad_input")
    ref = ref.strip() if isinstance(ref, str) else ""
    if not ref or len(ref) > 200 or any(unicodedata.category(c).startswith("C") for c in ref):
        raise OpError("Enter the authorization reference: 1 to 200 characters of plain text.", "bad_input")
    return hosts, ref


def run_findings(run_id):
    """The run's findings as the list_findings operation returns them, reduced to what the list shows."""
    ok, result = bridge.invoke("list_findings", {"run_id": run_id, "view": "full"})
    if not ok:
        raise OpError(result["error"], result["code"])
    return {"run_id": run_id, "findings": [
        {"id": f["finding_id"], "title": f["title"], "severity": f["severity"], "status": f["review_status"],
         "urls": len(f["instances"]), "claim": f.get("claim_level")} for f in result["findings"]]}


def _clip(value):
    return None if value is None else " ".join(str(value).split())[:COMMAND_TEXT]


def _counts(source, names):
    source = source if isinstance(source, dict) else {}
    return {name: int(source.get(name) or 0) for name in names}


def _command_scorecard(r):
    return {"actions": int(r.get("actions") or 0), "reviewed": int(r.get("reviewed") or 0),
            "by_verdict": _counts(r.get("by_verdict"), COMMAND_VERDICTS),
            "techniques": [{"technique": _clip(t.get("technique")), "attack": _clip(t.get("attack_id")),
                            "actions": int(t.get("actions") or 0),
                            "blocked_by_control": int(t.get("blocked_by_control") or 0),
                            "verdicts": _counts(t.get("verdicts"), COMMAND_VERDICTS)}
                           for t in (r.get("by_technique") or [])[:COMMAND_LIMITS["techniques"]]]}


def _command_paths(r):
    out = []
    for p in (r.get("paths") or [])[:COMMAND_LIMITS["paths"]]:
        steps = [{"finding_id": _clip(s.get("finding_id")), "title": _clip(s.get("title")),
                  "severity": _clip(s.get("severity")), "claim_level": _clip(s.get("claim_level"))}
                 for s in p.get("steps") or []]
        stops = [{"asset": _clip(s.get("asset")), "next_step": _clip(s.get("next_step")), "tier": _clip(s.get("tier")),
                  "establishes": _clip(s.get("establishes")), "why_stopped": _clip(s.get("why_stopped"))}
                 for s in p.get("stop_lines") or []]
        out.append({"title": steps[0]["title"] if steps else None, "steps": steps, "stop_lines": stops})
    return out


def _command_secrets(r):
    leads = []
    for x in (r.get("leads") or [])[:COMMAND_LIMITS["leads"]]:
        check = x.get("identity_check")
        leads.append({"kind": _clip(x.get("kind")), "masked": _clip(x.get("masked")), "seen": len(x.get("seen") or []),
                      "validation": _clip(x.get("validation")),
                      "identity_check": {"outcome": _clip(check.get("outcome")), "provider": _clip(check.get("provider"))}
                      if isinstance(check, dict) else None})
    by = r.get("by_validation") if isinstance(r.get("by_validation"), dict) else {}
    return {"count": int(r.get("count") or 0), "by_validation": {str(k): int(v or 0) for k, v in by.items()},
            "leads": leads}


def _command_markers(r):
    return {"count": int(r.get("count") or 0), "open": int(r.get("open") or 0),
            "markers": [{"marker_id": _clip(m.get("marker_id")), "finding_id": _clip(m.get("finding_id")),
                         "destination": _clip(m.get("destination")), "status": _clip(m.get("status")),
                         "placed_at": _clip(m.get("placed_at")), "expires_at": _clip(m.get("expires_at"))}
                        for m in (r.get("markers") or [])[:COMMAND_LIMITS["markers"]]]}


def _no_query(url):
    """A target address without its query string or fragment: those are where tokens travel."""
    text = " ".join(str(url or "").split())
    cut = min((i for i in (text.find("?"), text.find("#")) if i >= 0), default=len(text))
    return redact.scrub(text[:cut])[:COMMAND_TEXT]


def _command_live(run_id):
    """The latest actions AIRT sent, newest first, from the same record the activity export reads."""
    store = Store(data_root())
    try:
        store.get_run(run_id)
        found = scorecard.actions(store, run_id)[-LIVE_ACTIONS:]
    finally:
        store.close()
    return [{"action_id": a["action_id"], "ts_utc": a["ts_utc"], "method": _clip(a.get("method")),
             "technique": _clip(a.get("technique")), "attack": _clip(a.get("attack_id")), "target": _no_query(a.get("target")),
             "status": a.get("status") if type(a.get("status")) is int else None,
             "outcome": "blocked" if a.get("outcome") == "blocked_by_control" else _clip(a.get("outcome"))}
            for a in reversed(found)]


def _command_drift(r):
    counts = r.get("counts") if isinstance(r.get("counts"), dict) else {}
    found = {"findings_changed": int(counts["findings_changed"])} if type(counts.get("findings_changed")) is int else {}
    return {"counts": {"holding": int(counts.get("holding") or 0), "changed": int(counts.get("changed") or 0), **found},
            "unchecked": int(r.get("unchecked") or 0),
            "failed": [{"finding_id": _clip(f.get("finding_id")), "code": _clip(f.get("code")), "at": _clip(f.get("at"))}
                       for f in (r.get("failed") or [])[:DRIFT_ROWS] if isinstance(f, dict)],
            "findings": [{"finding_id": _clip(f.get("finding_id")), "title": _clip(f.get("title")),
                          "severity": _clip(f.get("severity")), "state": "changed" if f.get("state") == "changed" else "holding",
                          "target": _no_query(f.get("target")),
                          "changed_at": _clip(f.get("changed_at")), "last_checked_at": _clip(f.get("last_checked_at")),
                          "blocked": bool(f.get("blocked"))}
                         for f in (r.get("findings") or [])[:DRIFT_ROWS]]}


def _command_sweeps(r):
    """One line about the measured sweeps, with the caveat when one of them had no sound control pair."""
    listed = [s for s in (r.get("sweeps") or []) if isinstance(s, dict)]
    if not listed:
        return None
    probes = sum(int(s.get("probes_sent") or 0) for s in listed)
    none = [s for s in listed if s.get("baseline") == "none"]
    failed = [s for s in listed if s.get("baseline") == "failed"]
    out = f"{len(listed)} measured sweep(s), {probes} probe(s) sent"
    if none:
        out += (f". {len(none)} ran without a control pair ({_clip(none[0].get('baseline_reason'))}), so silence in "
                "them establishes nothing")
    if failed:
        out += f". {len(failed)} did not get a control pair answered and published no edge"
    return out[:COMMAND_TEXT]


def _command_reach(r):
    """The reach map reduced to what the Reach panel shows: per asset, whether each claim is shown and its label."""
    counts = r.get("counts") if isinstance(r.get("counts"), dict) else {}
    assets = [a for a in (r.get("assets") or []) if isinstance(a, dict)]

    def claim(a, key):
        c = a.get(key) if isinstance(a.get(key), dict) else {}
        return c, bool(c.get("shown")), len(c.get("evidence_ids") or [])

    def proof(a):
        """What the client can look up: the probe correlation ids, and each marker with its removal."""
        p = a.get("proof") if isinstance(a.get("proof"), dict) else {}
        ids = [_clip(i) or "" for i in (p.get("actions") or [])][:PROOF_IDS]
        bits = [", ".join(i for i in ids if i)] if ids else []
        for m in [m for m in (p.get("markers") or []) if isinstance(m, dict)][:PROOF_IDS]:
            bits.append(f"marker {_clip(m.get('marker_id')) or ''} "
                        + ("removed" if m.get("removed_at") else _clip(m.get("status")) or ""))
        return " · ".join(b for b in bits if b.strip())[:COMMAND_TEXT]

    rows = []
    for a in assets[:REACH_ROWS]:
        reach, reach_shown, reach_n = claim(a, "reach")
        access, access_shown, access_n = claim(a, "access")
        perm, perm_shown, perm_n = claim(a, "permission")
        found = a.get("findings") if isinstance(a.get("findings"), dict) else {}
        rows.append({"asset": _clip(a.get("asset")), "likely_decoy": a.get("verdict") == "likely_decoy",
                     "reach": {"shown": reach_shown, "evidence": reach_n},
                     "access": {"shown": access_shown, "evidence": access_n, "account": _clip(access.get("account"))},
                     "permission": {"shown": perm_shown, "evidence": perm_n,
                                    "operations": ", ".join(_clip(o) or "" for o in (perm.get("operations") or [])[:REACH_ROWS])[:COMMAND_TEXT]},
                     "findings": int(found.get("total") or 0), "proof": proof(a)})
    return {"vantage": _clip(r.get("vantage")), "assets": rows, "more": max(0, len(assets) - REACH_ROWS),
            "sweeps": _command_sweeps(r),
            "counts": {k: int(counts.get(k) or 0) for k in ("reach", "access", "permission", "not_reached", "onward",
                                                            "onward_out_of_scope", "proved")}}


def _next_command(next_action, run_id):
    """The command that approves the run, from the status operation's own next_action text, with this machine's
    launcher. The same command renews an approval that ran out."""
    if isinstance(next_action, str) and next_action.strip():
        launcher = ".\\airt.cmd" if os.name == "nt" else "./airt.sh"
        return f"{launcher} {_clip(next_action)}"
    return approval_command(run_id)


def _decision_command(d):
    """The command the waiting operation gives for a pending decision, with this machine's launcher. The text before
    the explanation in brackets is the command; the console shows it and never runs it."""
    launcher = ".\\airt.cmd" if os.name == "nt" else "./airt.sh"
    return str(d.get("how_to_confirm") or "").split(" (")[0].replace(".\\airt.ps1", launcher, 1)[:200]


def _command_needs(run_id, errors):
    """What waits for the analyst: the run approval, pending decisions and scope requests, each with the command to
    run in a terminal. The console shows these commands and never runs them. Also what is left of each number the
    analyst approved up front."""
    out = {"authorized": None, "expired": False, "standing": None, "approval": "general", "items": []}
    ok, auth = bridge.invoke("authz_status", {"run_id": run_id})
    if ok:
        out["authorized"] = bool(auth.get("authorized"))
        out["approval"] = "master" if auth.get("approval") == "master" else "general"
        if isinstance(auth.get("standing"), dict):
            out["standing"] = {str(k): {n: int(v.get(n) or 0) for n in ("asked", "limit", "used")}
                               for k, v in auth["standing"].items() if isinstance(v, dict)}
        if not out["authorized"]:
            made = auth.get("authorization") if isinstance(auth.get("authorization"), dict) else {}
            out["expired"] = auth.get("reason") == "expired"
            out["items"].append({"kind": "approval", "what": "Renew the run approval" if out["expired"] else "Approve the run",
                                 "since": _clip(made.get("created_at")), "command": _next_command(auth.get("next_action"), run_id)})
    else:
        errors["approval"] = auth["code"]
    ok, wait = bridge.invoke("waiting", {"run_id": run_id})
    if ok:
        for d in (wait.get("pending_decisions") or [])[:NEEDS_ROWS]:
            out["items"].append({"kind": "decision", "what": _clip(d.get("action") or d.get("reason") or "A decision"),
                                 "since": _clip(d.get("created_at")),
                                 "command": _decision_command(d)})
        for a in (wait.get("scope_amendments") or [])[:NEEDS_ROWS]:
            out["items"].append({"kind": "scope", "what": "Scope change: " + (_clip(a.get("reason")) or "requested"),
                                 "since": _clip(a.get("requested_at")), "command": _clip(a.get("command")) or ""})
    else:
        errors["waiting"] = wait["code"]
    return out


def run_command_view(run_id):
    """The Command view of a run: read-only operations reduced to the fields the page shows. An operation that
    fails gives null for its key and its error code under errors. Fingerprints, evidence ids and what a secret opens
    stay on the server."""
    reads = (("scorecard", "detection_scorecard", _command_scorecard), ("paths", "list_paths", _command_paths),
             ("secrets", "list_secrets", _command_secrets), ("markers", "list_markers", _command_markers),
             ("drift", "list_drift", _command_drift))
    out, errors = {"run_id": run_id}, {}
    for key, op_name, reduce in reads:
        ok, result = bridge.invoke(op_name, {"run_id": run_id})
        out[key] = reduce(result) if ok else None
        if not ok:
            errors[key] = result["code"]
    try:
        out["live"] = _command_live(run_id)
    except (OpError, sqlite3.Error) as exc:
        out["live"], errors["live"] = None, getattr(exc, "code", "unavailable")
    ok, result = bridge.invoke("reach_map", {"run_id": run_id})      # read-only; a missing or failing op hides the panel
    out["reach"] = _command_reach(result) if ok else None
    out["needs"] = _command_needs(run_id, errors)
    return {**out, "errors": errors}


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.token = secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.discovering = threading.Lock()
        self.pilots = {}
        self.maps = {}                         # run id -> the Map hosts job (a PilotJob that holds recon steps)
        self.tickets = {}                      # report view ticket -> (run id, expiry); oldest first
        self.page = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
        js = re.search(r"<script>(.*?)</script>", self.page, re.S)[1]
        css = re.search(r"<style>(.*?)</style>", self.page, re.S)[1]
        self.csp = ("default-src 'none'; connect-src 'self'; img-src blob:; "
                    f"style-src {_hash(css)}; script-src {_hash(BOOT_SCRIPT)} {_hash(js)}; "
                    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        super().__init__(("127.0.0.1", 0), Handler)
        self.host = f"127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def headers_for(self, code, mime, size=None):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", self.server.csp)
        if size is not None:
            self.send_header("Content-Length", str(size))
        self.end_headers()

    def respond(self, code, payload, mime="application/json"):
        if mime == "application/json":
            payload = json.dumps(redact.scrub(payload), allow_nan=False)
        data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
        self.headers_for(code, mime, len(data))
        self.wfile.write(data)

    def permitted(self):
        origins = self.headers.get_all("Origin", [])
        if (self.headers.get_all("Host", []) != [self.server.host]
                or origins not in ([], ["http://" + self.server.host])):
            self.respond(403, {"error": "Local origin required."})
            return False
        if self.command == "GET" and TICKET_PATH.fullmatch(self.path):
            return True                              # a new tab cannot send the Bearer header: the ticket is the credential
        auth = self.headers.get_all("Authorization", [])
        if len(auth) == 1 and hmac.compare_digest(auth[0].encode(), ("Bearer " + self.server.token).encode()):
            return True
        if self.command == "GET" and self.path == "/":
            self.respond(401, BOOT, "text/html; charset=utf-8")
        else:
            self.respond(401, {"error": "Local chat token required."})
        return False

    def drain(self):
        """Read the body of a request that was refused (bounded). Closing with it unread resets the connection on
        Windows, and the sender may never see the refusal."""
        length = self.headers.get("Content-Length", "")
        if self.command == "POST" and length.isdigit():
            self.rfile.read(min(int(length), MAX_BODY))

    def do_GET(self):
        self.handle_api(False)

    def do_POST(self):
        self.handle_api(True)

    def handle_api(self, post):
        progress.QUIET.set(True)            # a console read never takes the model's progress note
        if not self.permitted():
            self.drain()
            return
        try:
            if not post:
                if TICKET_PATH.fullmatch(self.path):
                    self.serve_report(self.path.rsplit("/", 1)[1])
                    return
                if self.path in ("/app", "/"):
                    self.respond(200, self.server.page, "text/html; charset=utf-8")
                    return
                if self.path == "/state":
                    with self.server.lock:
                        self.respond(200, {"chat": _public_settings(), "presets": PRESETS, "runs": chat.runs(),
                                           "run_details": run_details(), "chats": chat.list_chats(), "keychain": _backend() is not None,
                                           "efforts": _efforts(), "recon_presets": _recon_presets(),
                                           "check_providers": secretcheck.provider_ids()})
                    return
                if urlsplit(self.path).path == "/recon/progress":
                    self.respond(200, self.recon_progress(parse_qs(urlsplit(self.path).query)))
                    return
                if urlsplit(self.path).path == "/pilot/progress":
                    self.respond(200, self.pilot_progress(parse_qs(urlsplit(self.path).query)))
                    return
                route = urlsplit(self.path)
                if route.path == "/findings":
                    self.respond(200, run_findings(_query_run(parse_qs(route.query))))
                    return
                if route.path == "/brand":
                    self.respond(200, _brand())
                    return
                if route.path == "/brand/logo":
                    logo = _brand_logo()
                    if logo is None:
                        raise OpError("No logo is set.", "not_found")
                    self.respond(200, logo[0], logo[1])
                    return
                if route.path == "/command":
                    self.respond(200, run_command_view(_query_run(parse_qs(route.query))))
                    return
                if route.path == "/inventory":
                    self.respond(200, run_inventory(_query_run(parse_qs(route.query))))
                    return
                if route.path == "/events":
                    query = parse_qs(route.query)
                    run_id = _query_run(query)
                    self.respond(200, run_events(run_id, _query_int(query, "after", 0, 0, 2**62),
                                                 _query_int(query, "limit", EVENTS_DEFAULT, 1, EVENTS_MAX)))
                    return
                parts = self.path.split("/")
                if len(parts) == 3 and parts[1] == "sessions":
                    with self.server.lock:
                        self.respond(200, chat.transcript(parts[2]))
                    return
                if len(parts) == 3 and parts[1] == "spend":
                    with self.server.lock:
                        run_id = chat.transcript(parts[2])[0]["run_id"]
                        self.respond(200, {"spend": chat.run_spend_view(run_id),
                                           "workers": chat_workers.workers_view(parts[2])})
                    return
                if len(parts) == 4 and parts[1] == "evidence":
                    self.respond(200, png(parts[2], parts[3]), "image/png")
                    return
                raise OpError("Unknown route.", "not_found")
            if self.headers.get_content_type() != "application/json":
                self.respond(415, {"error": "JSON required."})
                return
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or self.headers.get("Transfer-Encoding") or not lengths[0].isdigit():
                self.respond(400, {"error": "Invalid request length."})
                return
            size = int(lengths[0])
            if size > MAX_BODY:
                self.respond(413, {"error": "Request too large."})
                return
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError
            if self.path == "/recon/discover":      # outside the server lock: a slow lookup must not hold up Stop
                self.respond(200, self.recon_discover(body))
                return
            if self.path in EXPORTS:                # likewise: the session pack builds a report and takes a while
                self.respond(200, self.export_file(body))
                return
            with self.server.lock:
                if self.path == "/chat":
                    self.stream_chat(body)
                else:
                    self.respond(200, self.action(body))
        except OpError as exc:
            self.respond(404 if exc.code == "not_found" else 400, {"error": str(exc), "code": exc.code})
        except (ValueError, TypeError, KeyError, RecursionError):
            self.respond(400, {"error": "Invalid request."})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self.respond(500, {"error": "Local operation failed."})

    def action(self, body):
        if self.path in ("/settings", "/models"):
            key = body.get("key", "")
            if not isinstance(key, str):
                raise ValueError
            redact.register(key)
            config = {k: body.get(k, "") for k in ("provider", "base_url", "model")}
            if self.path == "/models":
                return {"models": Provider(config, key).models(test_key=True)}
            return save_settings(**config, key=key)
        if self.path == "/remove-key":
            return remove_key(body["provider"])
        if self.path == "/sessions":
            return {"id": chat.new_chat(body.get("run_id", ""))}
        if self.path == "/intake":
            return _intake(body)
        if self.path == "/mode":
            if body.get("mode") not in MODES:
                raise OpError("Mode is pilot or agent.", "bad_input")
            update_section("chat", {"mode": body["mode"]})
            return {"mode": body["mode"]}
        if self.path in ("/pilot/start", "/pilot/pause", "/pilot/stop"):
            return self.pilot_action(self.path.rsplit("/", 1)[1], body)
        if self.path in RUN_CONTROLS:
            run_id = _pilot_run_id(body)
            ok, result = bridge.invoke(RUN_CONTROLS[self.path], {"run_id": run_id})
            if not ok:
                raise OpError(result["error"], result["code"])
            if self.path == "/run/stop":
                self.pilot_action("stop", body)      # a pilot running in this server stops with the run
                job = self.server.maps.get(run_id)
                if job is not None and job.running:
                    job.cancel.set()                 # and so does a host mapping
            return result
        if self.path == "/scope/request":
            return self.scope_request(body)
        if self.path == "/recon/map":
            return self.recon_map(body)
        if self.path == "/report/ticket":
            return self.report_ticket(_pilot_run_id(body))
        if self.path == "/panel":
            run_id = chat.transcript(body["id"])[0]["run_id"]
            action = body.get("action", "status")
            if not run_id:
                raise OpError("Choose a run for this chat.", "wrong_run")
            if action == "open_folder":
                return _open_folder(run_id)
            if action == "build_report":
                ok, result = bridge.invoke("build_report", {"run_id": run_id})
            elif action in {"status", "waiting", "list_findings", "coverage_status", "authz_status"}:
                ok, result = chat.review_op(run_id, action, {"view": "full"})
            else:
                raise OpError("Unknown panel action.", "not_found")
            if not ok:
                raise OpError(result["error"], result["code"])
            if action == "authz_status" and not result["authorized"]:
                return {**result, "approval_command": approval_command(run_id)}
            return result
        raise OpError("Unknown route.", "not_found")

    def export_file(self, body):
        """Write one of the export files. The operation comes from EXPORTS, never from the body. Only the file path and
        a count go back, plus the pack's note when it left a file out."""
        run_id = _pilot_run_id(body)
        op_name, args = EXPORTS[self.path]
        ok, result = bridge.invoke(op_name, {"run_id": run_id, **args})
        if not ok:
            raise OpError(result["error"], result["code"])
        count = len(result["files"]) if isinstance(result.get("files"), list) else result.get("records", result.get("rows"))
        out = {"run_id": run_id, "path": result["path"], "count": count if type(count) is int else 0}
        if result.get("note"):
            out["note"] = _clip(result["note"])
        return out

    def scope_request(self, body):
        """File a scope amendment request for hosts recon found. It records a waiting item and returns the command the
        analyst runs in their own terminal; nothing is approved here."""
        hosts, ref = _scope_request_fields(body)
        run_id = _pilot_run_id(body)
        ok, inv = bridge.invoke("inventory", {"run_id": run_id, "state": "discovered_unapproved"})
        if not ok:
            raise OpError(inv["error"], inv["code"])
        waiting = {h["host"] for h in inv["hosts"] if h.get("host") and h["state"] == "discovered_unapproved"}
        bad = next((h for h in hosts if h not in waiting), None)
        if bad is not None:
            raise OpError(f"{_event_text(bad)} is not a discovered host that awaits approval in this run.", "bad_input")
        ok, res = bridge.invoke("request_scope_amendment", {"run_id": run_id, "reason": SCOPE_REASON, "hosts": hosts,
                                                           "authorization_ref": ref})
        if not ok:
            raise OpError(res["error"], res["code"])
        return {"amendment_id": res["amendment_id"], "command": res["command"]}

    def recon_discover(self, body):
        """Passive host discovery for the domains the run's manifest names. The only recon operation the console can
        reach: it sends nothing to the target, and the op itself refuses an unauthorized run or an ungranted power.
        Only counts go back; the names stay in the inventory."""
        if body.keys() - {"run_id"}:
            raise OpError("Unexpected discovery field.", "bad_input")
        run_id = _pilot_run_id(body)
        domains = _run_recon(run_id)[0]
        if not domains:
            raise OpError("This run's scope names no host to look up.", "bad_input")
        if not self.server.discovering.acquire(blocking=False):
            raise OpError("A host lookup is already running.", "busy")
        try:
            names = 0
            for domain in domains:
                ok, res = bridge.invoke("discover_hosts", {"run_id": run_id, "domain": domain})
                if not ok:
                    raise OpError(res["error"], res["code"])
                names += res["found"]
        finally:
            self.server.discovering.release()
        return {"domains": domains, "names": names}

    def recon_map(self, body):
        """Start the Map hosts stage for a run in a background thread and return at once. The stage only calls AIRT's
        recon operations, each of which checks approval, power, scope and budget itself; nothing is approved here."""
        if body.keys() - {"run_id"}:
            raise OpError("Unexpected mapping field.", "bad_input")
        run_id = _pilot_run_id(body)
        pilot_job = self.server.pilots.get(run_id)
        if pilot_job is not None and pilot_job.running:
            raise OpError("A pilot is running for this run.", "pilot_running")
        old = self.server.maps.get(run_id)
        if old is not None and old.running:
            raise OpError("Mapping is already running for this run.", "busy")
        job = PilotJob(run_id)

        def work():
            try:
                job.summary = recon_stage.map_hosts(run_id, job.add, job.cancel.is_set)
            except Exception as exc:                # say what failed; never a traceback with possible secrets
                detail = redact.scrub(f"{type(exc).__name__}: {exc}")[:300]
                job.summary = {"run_id": run_id, "hosts": 0, "steps_run": 0, "refused": 0, "stopped": "error",
                               "detail": detail}
            finally:
                job.add({"type": "map", "stage": "finished"})

        job.thread = threading.Thread(target=work, daemon=True, name=f"airt-map-{run_id}")
        self.server.maps[run_id] = job
        job.thread.start()
        return {"running": True}

    def recon_progress(self, query):
        run_id = _query_run(query)
        try:
            after = max(0, int((query.get("after") or ["0"])[0]))
        except ValueError:
            raise OpError("after is a number.", "bad_input")
        job = self.server.maps.get(run_id)
        if job is None:
            return {"running": False, "events": [], "next": 0, "counters": None, "summary": None}
        return job.view(after)

    def report_ticket(self, run_id):
        if not _report_path(run_id).is_file():
            raise OpError("Build the report first.", "not_found")
        tickets, now = self.server.tickets, _now()
        for old in [t for t, (_, expires) in tickets.items() if expires <= now]:
            del tickets[old]
        while len(tickets) >= MAX_TICKETS:
            del tickets[next(iter(tickets))]
        ticket = secrets.token_urlsafe(32)
        tickets[ticket] = (run_id, now + TICKET_TTL)
        return {"ticket": ticket}

    def serve_report(self, ticket):
        """The one route without the Bearer header. The ticket is single use, short lived and tied to one run."""
        with self.server.lock:
            run_id, expires = self.server.tickets.pop(ticket, (None, 0))
        data = None
        if run_id and expires > _now():
            try:
                data = _report_path(run_id).read_bytes()
            except OSError:
                pass
        if data is None:
            self.respond(404, "This report link is not valid. Open the report again from the console.",
                         "text/plain; charset=utf-8")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", REPORT_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def pilot_progress(self, query):
        run_id = (query.get("run_id") or [""])[0]
        if not chat.RUN_ID.fullmatch(run_id):
            raise OpError("Select an existing run.", "bad_input")
        try:
            after = max(0, int((query.get("after") or ["0"])[0]))
        except ValueError:
            raise OpError("after is a number.", "bad_input")
        job = self.server.pilots.get(run_id)
        if job is None:
            return {"running": False, "events": [], "next": 0, "counters": None, "summary": None}
        return job.view(after)

    def pilot_action(self, action, body):
        run_id = _pilot_run_id(body)
        job = self.server.pilots.get(run_id)
        live = job is not None and job.running
        if action == "pause":
            ok, res = bridge.invoke("pause", {"run_id": run_id})       # the engine stops before its next call
            if not ok:
                raise OpError(res["error"], res["code"])
            return {"running": live, "run_status": "paused"}
        if action == "stop":
            if live:
                job.cancel.set()
            return {"running": live, "stopping": live}
        # start
        if _mode() != "pilot":
            raise OpError("Pilot mode is off: choose Pilot in Settings.", "wrong_mode")
        if live:
            raise OpError("A pilot is already running for this run.", "pilot_running")
        config = load_config().get("chat") or {}
        if not config.get("model") or not config.get("provider"):
            raise OpError("Choose a provider and model in Settings.", "setup_required")
        provider = Provider(config)
        if _run_status(run_id) == "paused":                        # the analyst pressing Start resumes it
            ok, res = bridge.invoke("resume", {"run_id": run_id})
            if not ok:
                raise OpError(res["error"], res["code"])
        job = PilotJob(run_id)
        engine = pilot.PilotEngine(run_id, provider, config, job.add, job.cancel.is_set)

        def work():
            try:
                job.summary = engine.run()
            except Exception as exc:                # say what failed; never a traceback with possible secrets
                detail = redact.scrub(f"{type(exc).__name__}: {exc}")[:300]
                job.add({"type": "pilot", "stage": "error", "detail": detail})
                job.summary = {"run_id": run_id, "stopped": "error", "detail": detail}
            finally:
                job.add({"type": "pilot", "stage": "finished"})

        job.thread = threading.Thread(target=work, daemon=True, name=f"airt-pilot-{run_id}")
        self.server.pilots[run_id] = job
        job.thread.start()
        return {"running": True}

    def stream_chat(self, body):
        chat_id, text = body["id"], body["text"]
        chat.chat_path(chat_id)
        self.headers_for(200, "application/x-ndjson; charset=utf-8")
        connected = True

        def emit(event):
            nonlocal connected
            if connected:
                try:
                    self.wfile.write((json.dumps(redact.scrub(event)) + "\n").encode())
                    self.wfile.flush()
                except OSError:
                    connected = False
            return connected

        try:
            chat.send(chat_id, text, emit)
        except OpError as exc:
            emit({"type": "error", "text": str(exc)})
        except Exception:
            emit({"type": "error", "text": "Chat interrupted. Reopen the session to review saved messages."})


def serve():
    with LocalServer() as server:
        link = f"http://{server.host}/#{server.token}"
        print(f"Local AIRT chat (Ctrl+C to close)\n{link}", flush=True)
        webbrowser.open(link)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
