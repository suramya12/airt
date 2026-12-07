"""Conversational intake: create and inspect engagement manifests.

The model runs a structured intake in chat (target, authorization reference, environment,
credentials or none, window, tools, active-testing mode) and calls create_manifest to write an
approved-scope file. A URL alone never creates scope: an authorization_ref is required and
recorded verbatim. Open targets simply have no accounts.
"""
from __future__ import annotations

import copy
import json
import unicodedata
from typing import Any

import yaml

from .common import OpError, projects_dir, truthy
from .netscope import normalize_host
from .ops import op
from .scope import load_manifest

WIDE_WINDOW = {"start": "2026-01-01T00:00:00Z", "end": "2035-12-31T23:59:59Z"}
DEFAULT_BUDGETS = {"max_requests": 2000, "max_concurrency": 2, "max_minutes": 480}
# create_manifest budget_preset: run budgets, plus the shell and model-request limits of `deep`.
BUDGET_PRESETS: dict[str, dict[str, Any]] = {
    "light": {"budgets": {"max_requests": 500, "max_minutes": 30, "max_concurrency": 1}},
    "standard": {"budgets": {"max_requests": 3000, "max_minutes": 240, "max_concurrency": 2}},
    "deep": {"budgets": {"max_requests": 20000, "max_minutes": 720, "max_concurrency": 4},
             "max_shell_commands": 2000, "model_requests": 15000},
}
EFFORTS = {"minimal": "light", "medium": "standard", "maximum": "deep"}        # console effort level -> preset
# create_manifest recon_preset: the network block an attack-path engagement asks for. Each power still needs the
# analyst's approval in the popup; the manifest only asks.
RECON_PRESETS: dict[str, dict[str, Any]] = {
    "light": {"protocols": ["http", "tls", "dns"], "ports": [],
              "recon": {"passive_discovery": True, "dns": {"guess_names": 0}}},
    "standard": {"protocols": ["http", "tls", "dns", "tcp"], "ports": ["1-1024", "8000-8100", "8443"],
                 "recon": {"passive_discovery": True, "dns": {"guess_names": 100},
                           "port_scan": {"profile": "top100", "rate": 50}, "tls_audit": True, "web_probe": True}},
    "deep": {"protocols": ["http", "tls", "dns", "tcp"], "ports": ["1-65535"],
             "recon": {"passive_discovery": True, "dns": {"guess_names": 500},
                       "port_scan": {"profile": "top1000", "rate": 100}, "tls_audit": True, "web_probe": True,
                       "content_discovery": True, "template_scan": True}},
}


def _assessor(v) -> str:
    """The assessor name: plain text, trimmed, at most 120 characters, no control characters. Empty means none."""
    if v is None:
        return ""
    if not isinstance(v, str):
        raise OpError("assessor must be text", "bad_input")
    v = v.strip()
    if len(v) > 120 or any(unicodedata.category(c).startswith("C") for c in v):
        raise OpError("assessor must be at most 120 characters of plain text, with no control characters", "bad_input")
    return v


def _network_block(domain, preset, default_credentials, cloud_checks) -> dict | None:
    """The manifest's network block for an attack-path engagement: exactly one named host, never a wildcard or an
    address, and the recon powers of the chosen preset. None when no recon_* argument was given."""
    blank = (None, "")
    wants_credentials, wants_cloud = truthy(default_credentials), truthy(cloud_checks)
    if domain in blank:
        if preset not in blank or wants_credentials or wants_cloud:
            raise OpError("recon_preset, recon_default_credentials and recon_cloud_checks need recon_domain", "bad_input")
        return None
    if not isinstance(domain, str):
        raise OpError("recon_domain must be a DNS name such as example.com", "bad_input")
    if "*" in domain:
        raise OpError("recon_domain cannot hold a wildcard", "bad_input")
    try:
        name = normalize_host(domain)
    except ValueError as e:
        raise OpError(f"recon_domain: {e}", "bad_input")
    if "." not in name:
        raise OpError("recon_domain must be a DNS name with at least one dot, such as example.com", "bad_input")
    key = str(preset).strip().lower() if preset not in blank else ""
    if key not in RECON_PRESETS:
        raise OpError(f"recon_preset is required with recon_domain and must be one of {sorted(RECON_PRESETS)}",
                      "bad_input")
    if wants_credentials and key == "light":
        raise OpError("recon_default_credentials needs web_probe, which the light preset does not ask for", "bad_input")
    chosen = copy.deepcopy(RECON_PRESETS[key])
    if wants_credentials:
        chosen["recon"]["default_credentials"] = True
    if wants_cloud:
        chosen["recon"]["cloud_checks"] = True
    return {"hosts": [name], "ports": chosen["ports"], "protocols": chosen["protocols"], "recon": chosen["recon"]}


def _as_list(v, default=None):
    if v in (None, "", "none"):
        return list(default or [])
    if isinstance(v, list):
        return v
    s = str(v).strip()
    if s.startswith("["):
        return json.loads(s)
    return [x.strip() for x in s.split(",") if x.strip()]


def _as_dict(v, default=None):
    if v in (None, "", "none"):
        return dict(default or {})
    if isinstance(v, dict):
        return v
    return json.loads(str(v))


@op(("project", "scope_id", "origins", "authorization_ref", "environment"),
    ("path_allow", "path_deny", "identity_providers", "accounts", "credential_profile",
     "window_start", "window_end", "budgets", "journeys_allowed", "policies", "tls_verify",
     "active_testing", "build_source", "overwrite", "model_requests", "autonomy", "login_hosts",
     "budget_preset", "assessor", "recon_domain", "recon_preset", "recon_default_credentials",
     "recon_cloud_checks"),
    "Write an approved engagement manifest from intake fields. authorization_ref is required. "
    "assessor (optional) names the person running the assessment, up to 120 characters; the report shows it. "
    "autonomy=full (the analyst's choice, off by default) lets the model send its own payloads and run "
    "shell/pentest tools through AIRT's scope proxy after one run-level popup approval. "
    "model_requests=on allows only the payloads. budget_preset light (500 requests, 30 minutes, concurrency 1), "
    "standard (3000, 240, 2) or deep (20000, 720, 4; shell 2000 and model requests 15000 when those are on) "
    "sets the budgets; an explicit budgets object overrides the preset's matching keys. "
    "recon_domain (one DNS name such as example.com) with recon_preset light, standard or deep adds a network block "
    "that asks for recon powers on that one host; the analyst still approves each power in the popup. "
    "recon_default_credentials and recon_cloud_checks (off by default) also ask for those two powers; "
    "recon_default_credentials is refused with the light preset.")
def create_manifest(project, scope_id, origins, authorization_ref, environment,
                    path_allow=None, path_deny=None, identity_providers=None, accounts=None,
                    credential_profile=None, window_start=None, window_end=None, budgets=None,
                    journeys_allowed=None, policies=None, tls_verify=True, active_testing="approve",
                    build_source="header", overwrite=False, model_requests="off", autonomy="off",
                    login_hosts=None, budget_preset=None, assessor=None, recon_domain=None, recon_preset=None,
                    recon_default_credentials=False, recon_cloud_checks=False):
    assessor = _assessor(assessor)
    network = _network_block(recon_domain, recon_preset, recon_default_credentials, recon_cloud_checks)
    preset = None
    if budget_preset not in (None, ""):
        preset = str(budget_preset).strip().lower()
        if preset not in BUDGET_PRESETS:
            raise OpError(f"budget_preset must be one of {sorted(BUDGET_PRESETS)}", "bad_input")
    origins = _as_list(origins)
    if not origins:
        raise OpError("origins is required (one or more https://host[:port])", "bad_input")
    if not str(authorization_ref).strip():
        raise OpError("authorization_ref is required; a URL alone does not authorize testing", "bad_input")
    at = str(active_testing).lower()
    if at not in ("approve", "auto"):
        raise OpError("active_testing must be 'approve' or 'auto'", "bad_input")
    accounts_d = _as_dict(accounts)
    window = {"start": window_start or WIDE_WINDOW["start"], "end": window_end or WIDE_WINDOW["end"]}
    manifest = {
        "engagement_id": scope_id,
        "authorization_ref": str(authorization_ref),
        "environment": str(environment),
        "build_source": build_source,
        "origins": origins,
        "path_allow": _as_list(path_allow, ["/"]),
        "path_deny": _as_list(path_deny, []),
        "identity_providers": _as_list(identity_providers, []),
        "accounts": accounts_d,
        "window": window,
        "budgets": ({**BUDGET_PRESETS[preset]["budgets"], **_as_dict(budgets)} if preset
                    else _as_dict(budgets, DEFAULT_BUDGETS)),
        "journeys_allowed": _as_list(journeys_allowed, []),
        "policies": _as_dict(policies, {}),
        "tls": {"verify": truthy(tls_verify)},
        "active_testing": at,
    }
    if assessor:
        manifest["assessor"] = assessor
    if network:
        manifest["network"] = network
    if _as_list(login_hosts, []):
        manifest["login_hosts"] = _as_list(login_hosts, [])
    if str(model_requests).lower() in ("on", "true", "yes", "1"):
        manifest["model_requests"] = {"enabled": True, "max_requests": 200,
                                      "methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]}
    au = str(autonomy).lower()
    if au not in ("off", "full"):
        raise OpError("autonomy must be 'off' or 'full'", "bad_input")
    if au == "full":
        manifest["autonomy"] = {"mode": "full", "max_shell_commands": 300, "shell_timeout_s": 600,
                                "stop_gate": True, "max_auto_continue": 30, "order": "impact"}
        mr = manifest.get("model_requests") or {"enabled": True, "methods": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]}
        manifest["model_requests"] = {**mr, "max_requests": 3000}      # full coverage needs more than 200
    if preset == "deep":
        if "autonomy" in manifest:
            manifest["autonomy"]["max_shell_commands"] = BUDGET_PRESETS["deep"]["max_shell_commands"]
        if "model_requests" in manifest:
            manifest["model_requests"]["max_requests"] = BUDGET_PRESETS["deep"]["model_requests"]
    dest = projects_dir() / project / "engagements" / f"{scope_id}.yaml"
    if dest.exists() and not truthy(overwrite):
        raise OpError(f"manifest already exists: {dest} (pass overwrite to replace)", "exists")
    from . import isolation
    isolation.guard_manifest_write(str(scope_id), dest)     # never under an open approved run of this engagement
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".yaml.tmp")
    header = (f"# Engagement manifest written by AIRT intake. Authorization: {authorization_ref}\n"
              f"# Only test systems you are explicitly authorized to test.\n")
    tmp.write_text(header + yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True), encoding="utf-8")
    try:
        load_manifest(tmp)                              # validate by loading
    except OpError:
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(dest)
    open_target = not accounts_d
    cred = credential_profile or ("none" if open_target else scope_id)
    return {
        "project": project, "scope_id": scope_id, "path": str(dest), "origins": origins,
        "environment": environment, "open_target": open_target, "active_testing": at,
        "model_requests": "model_requests" in manifest or au == "full", "autonomy": au,
        "accounts": sorted(accounts_d.keys()), "validated": True, "budgets": manifest["budgets"],
        "budget_preset": preset,
        "next_action": (f"start_engagement --target-url {origins[0]} --scope-id {scope_id} "
                        f"--credential-profile {cred} --checklist-path <checklist>"),
        "note": ("Open target: no credentials; sign-in checks will be marked not applicable." if open_target
                 else "Add a credential profile under projects/%s/credentials/ for the accounts." % project),
    }


def add_up_front(path, sections: dict) -> None:
    """Add what the analyst approves up front (standing, markers, secret_checks, hop_limit) and the run length (budgets,
    decisions) to a manifest that create_manifest just wrote. The budgets and decisions mappings merge into the ones
    the manifest has; the other sections replace. Not an operation: only the console's start dialog calls it, with the analyst's own
    numbers. The manifest is loaded and checked before it replaces the file; on a refusal the file stays as it was and
    the manifest's own error is raised."""
    from pathlib import Path
    dest = Path(path)
    text = dest.read_text(encoding="utf-8")
    manifest = yaml.safe_load(text)
    for key, value in sections.items():
        manifest[key] = {**(manifest.get(key) or {}), **value} if key in ("budgets", "decisions") else value
    header = "".join(line for line in text.splitlines(keepends=True) if line.startswith("#"))
    tmp = dest.with_suffix(".yaml.tmp")
    tmp.write_text(header + yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True), encoding="utf-8")
    try:
        load_manifest(tmp)
    except OpError:
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(dest)


@op((), (), "List the approved engagement manifests available to start from.")
def list_scopes():
    out = []
    for mf in sorted(projects_dir().glob("*/engagements/*.yaml")):
        try:
            s = load_manifest(mf)
        except OpError:
            continue
        out.append({"project": mf.parent.parent.name, "scope_id": mf.stem, "origins": s.origins,
                    "environment": s.environment, "authorization_ref": s.authorization_ref,
                    "accounts": sorted(s.accounts.keys()), "active_testing": s.active_testing,
                    "open_target": not s.accounts})
    return {"count": len(out), "scopes": out}


@op(("scope_id",), ("project",), "Show an engagement manifest (no secrets): scope, accounts, policies, window.")
def describe_scope(scope_id, project=None):
    pattern = f"{project}/engagements/{scope_id}.yaml" if project else f"*/engagements/{scope_id}.yaml"
    hits = sorted(projects_dir().glob(pattern))
    if not hits:
        raise OpError(f"no manifest for scope '{scope_id}'", "scope_not_found")
    s = load_manifest(hits[0])
    return {"scope_id": scope_id, "project": hits[0].parent.parent.name, "origins": s.origins,
            "path_allow": s.path_allow, "path_deny": s.path_deny, "identity_providers": s.idps,
            "login_hosts": s.login_hosts,
            "environment": s.environment, "authorization_ref": s.authorization_ref,
            "accounts": {a: (v or {}).get("role", "user") for a, v in s.accounts.items()},
            "open_target": not s.accounts, "window": [s.window[0].isoformat(), s.window[1].isoformat()] if s.window else None,
            "journeys_allowed": s.journeys_allowed, "active_testing": s.active_testing,
            "tls_verify": s.tls_verify, "policies": s.policies, "budgets": s.budgets}


