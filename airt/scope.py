"""Engagement manifest: load, validate, and gate URLs, time window, and request budget."""
from __future__ import annotations

import posixpath
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from .common import OpError, sha256_bytes
from .netscope import NetScope

REQUIRED = ["engagement_id", "authorization_ref", "environment", "origins", "path_allow",
            "accounts", "journeys_allowed", "policies"]
_DEFAULT_PORTS = {"http": 80, "https": 443}
ALL_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"}
MODEL_REQUEST_METHODS = ["GET", "HEAD", "OPTIONS", "TRACE", "POST", "PUT", "PATCH"]   # DELETE only if listed


def origin_of(url: str) -> str | None:
    """Normalized scheme://host:port, or None if the URL is not an http(s) URL."""
    try:
        p = urlsplit(url)
        if p.scheme not in _DEFAULT_PORTS or not p.hostname:
            return None
        port = p.port or _DEFAULT_PORTS[p.scheme]
    except ValueError:
        return None
    return f"{p.scheme}://{p.hostname.lower()}:{port}"


def _flag(v) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() not in ("0", "false", "no", "off")


def _seconds(v) -> int:
    """`autonomy.progress_seconds`: a whole number of seconds from 0 (no notes) to 3600."""
    if isinstance(v, bool) or not str(v).strip().lstrip("-").isdigit():
        raise OpError("manifest autonomy.progress_seconds must be a whole number of seconds (0 turns the notes off)",
                      "bad_manifest")
    return max(0, min(int(str(v).strip()), 3600))


def _ts(v) -> datetime:
    if isinstance(v, datetime):
        dt = v
    else:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _path_matches(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


class ExcludedAddress(OSError):
    """The name resolved to an address the manifest excludes; nothing was sent."""


def checked_connect(scope):
    """A replacement for socket.create_connection: resolve, refuse an excluded address, then connect to an address
    that passed. The name is looked up once, so an answer that changes after the check cannot be used."""
    def connect(address, timeout=20, source_address=None, **_kw):
        host, port = address
        addresses = scope.host_addresses(host)
        bad = scope.net.excluded_among(addresses)
        if bad:
            raise ExcludedAddress(f"{host} resolves to {bad}, which the manifest excludes")
        if not addresses:
            raise OSError(f"{host} does not resolve")
        last: OSError | None = None
        for a in addresses:
            try:
                return socket.create_connection((a, port), timeout, source_address)
            except OSError as e:
                last = e
        raise last or OSError(f"{host} is unreachable")
    return connect


class Scope:
    def __init__(self, data: dict, digest: str, path: Path, *, run_started_at: str | None = None):
        if not isinstance(data, dict):
            raise OpError("manifest must be a YAML mapping", "bad_manifest")
        missing = [k for k in REQUIRED if k not in data]
        if missing:
            raise OpError(f"manifest {path.name} is missing required keys: {', '.join(missing)}", "bad_manifest")
        self.data, self.digest, self.path = data, digest, Path(path)
        self.engagement_id = str(data["engagement_id"])
        self.environment = str(data["environment"])
        self.authorization_ref = str(data["authorization_ref"])
        self.assessor = str(data["assessor"]).strip() if data.get("assessor") else ""     # optional; shown in the report
        self.origins = self._origins(data["origins"], "origins")
        self.idps = self._origins(data.get("identity_providers") or [], "identity_providers")
        # Identity-provider origins the analyst authorized for browser_login only (never for testing traffic).
        self.login_hosts = self._origins(data.get("login_hosts") or [], "login_hosts")
        self.path_allow = [str(x) for x in data["path_allow"]]
        self.path_deny = [str(x) for x in data.get("path_deny") or []]
        if not self.origins or not self.path_allow:
            raise OpError("manifest needs at least one origin and one path_allow entry", "bad_manifest")
        self.accounts = data["accounts"] or {}
        self.journeys_allowed = list(data["journeys_allowed"] or [])
        self.policies = data["policies"] or {}
        self.tls_verify = bool((data.get("tls") or {}).get("verify", True))
        at = str(data.get("active_testing", "approve")).lower()
        if at not in ("approve", "auto"):
            raise OpError("manifest active_testing must be 'approve' or 'auto'", "bad_manifest")
        self.active_testing = at
        mr = data.get("model_requests") or {}
        if isinstance(mr, bool):
            mr = {"enabled": mr}
        if not isinstance(mr, dict):
            raise OpError("manifest model_requests must be a mapping (enabled, max_requests, methods)", "bad_manifest")
        methods = [str(m).upper() for m in (mr.get("methods") or MODEL_REQUEST_METHODS)]
        if not set(methods) <= ALL_METHODS:
            raise OpError(f"manifest model_requests.methods must be from {sorted(ALL_METHODS)}", "bad_manifest")
        au = data.get("autonomy") or "off"
        au = {"mode": au} if isinstance(au, str) else au
        if not isinstance(au, dict) or str(au.get("mode", "off")).lower() not in ("off", "full"):
            raise OpError("manifest autonomy must be 'off' or 'full' (or a mapping with mode)", "bad_manifest")
        iso = au.get("isolation") or "off"
        if str(iso).lower() not in ("off", "required"):
            raise OpError("manifest autonomy.isolation must be 'required' (or omitted)", "bad_manifest")
        self.autonomy = {"mode": str(au.get("mode", "off")).lower(),
                         "max_shell_commands": int(au.get("max_shell_commands", 100)),
                         "shell_timeout_s": min(int(au.get("shell_timeout_s", 600)), 3600),
                         "stop_gate": _flag(au.get("stop_gate", True)),
                         "max_auto_continue": max(0, int(au.get("max_auto_continue", 30))),
                         "tool_rate_max": max(1, int(au.get("tool_rate_max", 20))),
                         # opt-in extras of autonomous mode: named in the approval popup, inert until approved
                         "import_sessions": _flag(au.get("import_sessions", False)),
                         "share_traces": _flag(au.get("share_traces", False)),
                         # a sign-in flaw the run proved may be used to test what that sign-in protects (the
                         # jar `gained:<name>`); `gained_sessions: false` stops the run at the proof
                         "gained_sessions": _flag(au.get("gained_sessions", True)),
                         # seconds between the progress notes AIRT hands the model to write in the chat (airt/progress.py);
                         # a new task brings one at once; 0 turns them off
                         "progress_seconds": _seconds(au.get("progress_seconds", 120)),
                         # try a short capped list of vendor default sign-ins on sign-in forms; a power the approval
                         # popup lists and the analyst ticks (airt/default_signin.py); false removes it
                         "default_sign_ins": _flag(au.get("default_sign_ins", True)),
                         # the run may add records of its own where the application lets a user add content
                         # (a post, an upload, a sign-up); `test_records: false` makes every write ask first
                         "test_records": _flag(au.get("test_records", True)),
                         # the order of open test cells: by surface (default) or impact first (airt/impact.py)
                         "order": "impact" if str(au.get("order") or "").lower() == "impact" else "surface",
                         # `required`: run_shell runs only in the sealed container runner (config runner.mode: docker)
                         "isolation": str(iso).lower(),
                         # the run is complete only when the work a reviewer checks is done too: every hint
                         # answered, every hypothesis closed, every class that applies tested once, the pages
                         # behind a sign-in mapped (airt/coverage.py work_reasons); false keeps the cell-only gate
                         "work_gate": _flag(au.get("work_gate", True)),
                         # hypotheses a run records before it may complete (AGENTS.md: three per page group)
                         "min_hypotheses": max(0, int(au.get("min_hypotheses", 3)))}
        full = self.autonomy["mode"] == "full"
        self.model_requests: dict[str, Any] = {"enabled": bool(mr.get("enabled", full)),
                               "max_requests": int(mr.get("max_requests", 200)), "methods": methods}
        self.markers = self._markers(data.get("markers"))
        self.secret_checks = self._secret_checks(data.get("secret_checks"))
        hop = data.get("hop_limit")                 # how many findings deep a chain may go before the analyst is asked
        if hop is not None and (isinstance(hop, bool) or not isinstance(hop, int) or not 0 <= hop <= 12):
            raise OpError("manifest hop_limit must be a whole number from 0 to 12 (how many steps a chain of findings "
                          "may take past its first finding)", "bad_manifest")
        self.hop_limit: int | None = hop
        ap = str(data.get("approval") or "general").strip().lower()
        if ap not in ("general", "master"):
            raise OpError("manifest approval must be 'general' or 'master' (where the popup's approval switch "
                          "starts; the analyst sets it in the popup)", "bad_manifest")
        self.approval = ap
        from .standing import parse as _standing            # what the analyst approves once, with a number each
        self.standing: dict[str, int] = _standing(data.get("standing"), {
            "model_requests": self.model_requests["enabled"], "markers": self.markers["enabled"],
            "secret_checks": self.secret_checks["enabled"]})
        self.budgets = data.get("budgets") or {}
        w = data.get("window") or {}
        try:
            self.window = (_ts(w["start"]), _ts(w["end"])) if w else None
        except (KeyError, ValueError) as e:
            raise OpError(f"manifest window is invalid: {e}", "bad_manifest")
        self.net = NetScope(data.get("network"), self.origins)     # hosts, addresses, ports, recon powers
        from .vantage import parse as _vantages      # the positions AIRT may measure reach from
        self.vantages = _vantages(data.get("vantages"), self.net)
        self.requests_used = 0
        self._run_started_at = _ts(run_started_at) if run_started_at else None
        self._t0: float | None = None
        self._resolved: dict[str, tuple[float, str | None]] = {}

    @property
    def autonomous(self) -> bool:
        return self.autonomy["mode"] == "full"

    @staticmethod
    def _origins(values, key) -> list[str]:
        out = []
        for v in values:
            o = origin_of(str(v))
            if not o:
                raise OpError(f"manifest {key} entry '{v}' is not an http(s) origin", "bad_manifest")
            out.append(o)
        return out

    def _markers(self, raw) -> dict[str, Any]:
        """The optional `markers` section: proof markers AIRT may write, only to the destinations the client approved
        (airt/markers.py). Off unless enabled is true."""
        mk: Any = raw or {}
        if not isinstance(mk, dict):
            raise OpError("manifest markers must be a mapping (enabled, owner, ttl_hours, destinations)", "bad_manifest")
        enabled = _flag(mk.get("enabled", False))
        owner = " ".join(str(mk.get("owner") or "").split())
        if enabled and not 2 <= len(owner) <= 100:
            raise OpError("manifest markers.owner (who owns the markers, 2 to 100 characters) is required when markers "
                          "are enabled", "bad_manifest")
        try:
            ttl = int(mk.get("ttl_hours", 72))
        except (TypeError, ValueError):
            raise OpError("manifest markers.ttl_hours must be a whole number from 1 to 720", "bad_manifest")
        if isinstance(mk.get("ttl_hours"), bool) or not 1 <= ttl <= 720:
            raise OpError("manifest markers.ttl_hours must be a whole number from 1 to 720", "bad_manifest")
        dests = mk.get("destinations") or []
        if not isinstance(dests, list) or len(dests) > 10:
            raise OpError("manifest markers.destinations must be a list of at most 10 entries", "bad_manifest")
        out, names = [], set()
        for d in dests:
            if not isinstance(d, dict):
                raise OpError("manifest markers.destinations entries must be mappings (name, url_prefix, approved_by)",
                              "bad_manifest")
            name = " ".join(str(d.get("name") or "").split())
            prefix = str(d.get("url_prefix") or "").strip()
            by = " ".join(str(d.get("approved_by") or "").split())
            if not 1 <= len(name) <= 40 or name in names:
                raise OpError("manifest markers.destinations name must be 1 to 40 characters and unique", "bad_manifest")
            if not 2 <= len(by) <= 100:
                raise OpError(f"manifest markers destination '{name}' needs approved_by (who at the client approved it, "
                              "2 to 100 characters)", "bad_manifest")
            ok, why = self.check_url(prefix) if prefix else (False, "empty")
            if not ok:
                raise OpError(f"manifest markers destination '{name}' url_prefix is not in scope: {why}", "bad_manifest")
            names.add(name)
            out.append({"name": name, "url_prefix": prefix, "approved_by": by})
        return {"enabled": enabled, "owner": owner, "ttl_hours": ttl, "destinations": out}

    @staticmethod
    def _secret_checks(raw) -> dict[str, Any]:
        """The optional `secret_checks` section: identity-only checks of leaked credentials with the provider that
        issued them (airt/secretcheck.py). Off unless enabled is true; each check still needs its own approval."""
        sc: Any = raw or {}
        if not isinstance(sc, dict):
            raise OpError("manifest secret_checks must be a mapping (enabled, providers, approved_by)", "bad_manifest")
        enabled = _flag(sc.get("enabled", False))
        by = " ".join(str(sc.get("approved_by") or "").split())
        if enabled and not 2 <= len(by) <= 100:
            raise OpError("manifest secret_checks.approved_by (who at the client agreed to identity checks of leaked "
                          "credentials, 2 to 100 characters) is required when they are enabled", "bad_manifest")
        providers = sc.get("providers") or []
        from .secretcheck import provider_ids
        known = provider_ids()
        if not isinstance(providers, list) or any(str(p).strip().lower() not in known for p in providers):
            raise OpError(f"manifest secret_checks.providers must be a list drawn from {known}", "bad_manifest")
        if enabled and not providers:
            raise OpError(f"manifest secret_checks.providers must name at least one of {known}", "bad_manifest")
        return {"enabled": enabled, "providers": [str(p).strip().lower() for p in providers], "approved_by": by}

    @property
    def primary_origin(self) -> str:
        o = self.origins[0]
        scheme, rest = o.split("://", 1)
        host, port = rest.rsplit(":", 1)
        return f"{scheme}://{host}" if int(port) == _DEFAULT_PORTS[scheme] else o

    def has_origin(self, url: str) -> bool:
        return origin_of(url) in self.origins

    def check_url(self, url: str) -> tuple[bool, str]:
        if url == "about:blank" or url.startswith("data:"):
            return True, "inert URL"
        try:
            p = urlsplit(url)
        except ValueError:
            return False, "unparseable URL"
        if p.username or p.password:
            return False, "credentials in URL"
        origin = origin_of(url)
        if origin is None:
            return False, f"scheme '{p.scheme}' not allowed"
        if origin in self.idps:
            return True, "identity provider origin"
        if origin not in self.origins:
            return False, f"origin {origin} not in approved scope"
        path = posixpath.normpath(unquote(p.path or "/"))
        if path.startswith("//"):
            path = "/" + path.lstrip("/")
        if not path.startswith("/"):
            path = "/" + path
        for d in self.path_deny:                           # a deny errs wide (plain prefix), an allow errs narrow
            if path.startswith(d.rstrip("/") or "/"):
                return False, f"path {path} is denied by manifest"
        if not any(_path_matches(path, a) for a in self.path_allow):
            return False, f"path {path} is not in path_allow"
        return True, "in scope"

    def host_addresses(self, host: str) -> list[str]:
        """The addresses a host name resolves to now (an address is returned as it is)."""
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            return []                                      # a name with no answer fails at the send, as before
        return list(dict.fromkeys(str(i[4][0]) for i in infos))

    def excluded_address(self, url: str) -> str | None:
        """A reason when the URL's host resolves to an address the manifest excludes, else None. Names are looked
        up only when the manifest excludes addresses; an answer is kept for 30 seconds."""
        if not self.net.ex_nets:
            return None
        host = urlsplit(url).hostname or ""
        hit = self._resolved.get(host)
        if hit is None or time.monotonic() - hit[0] > 30:
            hit = self._resolved[host] = (time.monotonic(), self.net.excluded_among(self.host_addresses(host)))
        return f"{host} resolves to {hit[1]}, which the manifest excludes" if hit[1] else None

    def check_window(self, now: datetime | None = None) -> tuple[bool, str]:
        if self.window:
            now = now or datetime.now(timezone.utc)
            if now < self.window[0]:
                return False, "engagement window has not started"
            if now > self.window[1]:
                return False, "engagement window has ended"
        mm = self.budgets.get("max_minutes")
        if mm:
            if self._run_started_at is not None:
                elapsed = ((now or datetime.now(timezone.utc)) - self._run_started_at).total_seconds()
                if elapsed >= float(mm) * 60:
                    return False, "max_minutes budget exhausted"
            elif self._t0 is not None and (time.monotonic() - self._t0) / 60 > float(mm):
                return False, "max_minutes budget exhausted"
        return True, "within window"

    def gate(self, url: str) -> tuple[bool, str]:
        """URL rules + window + request budget. Counts the request when allowed."""
        ok, reason = self.check_url(url)
        if not ok or url == "about:blank" or url.startswith("data:"):
            return ok, reason
        excluded = self.excluded_address(url)
        if excluded:
            return False, excluded
        return self._charge_request()

    def _charge_request(self) -> tuple[bool, str]:
        ok, reason = self.check_window()
        if not ok:
            return False, reason
        mr = self.budgets.get("max_requests")
        if mr is not None and self.requests_used >= int(mr):
            return False, "max_requests budget exhausted"
        if self._t0 is None:
            self._t0 = time.monotonic()
        self.requests_used += 1
        return True, "in scope"


def load_manifest(path, *, run_started_at: str | None = None) -> Scope:
    p = Path(path)
    try:
        raw = p.read_bytes()
        data = yaml.safe_load(raw)
    except (OSError, yaml.YAMLError) as e:
        raise OpError(f"cannot read manifest {p}: {e}", "bad_manifest")
    return Scope(data, sha256_bytes(raw), p, run_started_at=run_started_at)
