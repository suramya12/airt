"""Recon and infrastructure operations.

The model picks an operation and a target from a fixed schema. AIRT checks the target against the network scope
(airt/netscope.py), builds the command line itself from the catalog (airt/catalog/recon.yaml), runs network tools
in the gated container (airt/netgate.py), stores the raw output under its hash and returns parsed records. The
model never writes a flag, a port list entry AIRT did not check, or a wordlist.
"""
from __future__ import annotations

import http.client
import json
import re
import secrets
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit

from . import assets, evidence, netgate, recon_parse, redact, runner
from .common import OpError, data_root, now_iso, sha256_bytes
from .netscope import IN_SCOPE, PROFILES, normalize_host, parse_address
from .ops import op
from .scope import load_manifest
from .store import Store

USER_AGENT = "AIRT/recon"
MAX_BODY = 262_144
MAX_NAMES = 500
MAX_PORTS_PER_ID = 100
HTTP_TIMEOUT = 8
EXCERPT = 4000


# ----------------------------------------------------------------------------- shared plumbing
class Ctx:
    def __init__(self, run_id: str):
        self.store = Store(data_root())
        try:
            self.run_id = run_id
            self.run = self.store.get_run(run_id)
            self.eng = self.store.get_engagement(self.run["engagement_id"])
            self.scope = load_manifest(self.eng["manifest_path"])
            if self.run["status"] in ("paused", "stopping", "stopped"):
                raise OpError(f"run {run_id} is {self.run['status']}; nothing runs until it is resumed",
                              "run_not_active")
            ok, why = self.scope.check_window()
            if not ok:
                raise OpError(why, "out_of_window")
        except BaseException:
            self.store.close()
            raise

    def __enter__(self) -> "Ctx":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.store.close()

    def power(self, name: str) -> Any:
        return netgate.require_power(self.store, self.run, self.scope, name)

    def spend(self, requests: int) -> None:
        """Count requests AIRT itself sends against the run's request budget."""
        used = int(self.store.get_run(self.run_id)["requests_used"])
        limit = self.scope.budgets.get("max_requests")
        if limit is not None and used + requests > int(limit):
            raise netgate.refuse(self.store, self.run_id, f"request budget exhausted ({used} used, {requests} more "
                                 f"needed, limit {limit})", "budget_exhausted")
        self.store.add_requests_used(self.run_id, used + requests)

    def save(self, adapter: str, observation: dict, raw: str | None, covers: list[str],
             tool: dict | None = None) -> dict:
        """Store one evidence record. The raw tool output is kept as its own file under its hash and named in the
        record; registered secrets are removed from both first."""
        values = set()
        try:
            from . import sessions
            values = sessions.redaction_values(self.store, self.run_id)
        except Exception:
            pass
        extra: dict[str, Any] = {"author": "airt", "covers": list(dict.fromkeys(covers))}
        if raw is not None:
            text, withheld = redact.output(raw, values)
            stored = evidence.store_raw(self.store.data_root, text.encode("utf-8"))
            extra["raw"] = {**stored, "secrets_withheld": withheld}
            self.store.insert("evidence", {"id": stored["id"], "sha256": stored["sha256"], "path": stored["path"],
                                           "kind": "text", "adapter": adapter + ".raw", "run_id": self.run_id,
                                           "row_id": "", "ts_utc": now_iso()}, replace=True)
            observation = {**observation, "output_excerpt": text[:EXCERPT], "output_chars": len(text)}
        if tool:
            extra["tool"] = tool
        rec = evidence.store_json(self.store.data_root, observation, adapter=adapter, run_id=self.run_id, row_id="",
                                  environment=self.scope.environment, build=self.run["build"],
                                  account_alias="anonymous", extra=extra)
        self.store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                           "row_id", "ts_utc")}, replace=True)
        return rec


def source_address(address: str) -> str:
    """The local address packets to `address` leave from (no packet is sent: a UDP socket is only connected)."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((address, 9))
            return str(s.getsockname()[0])
    except OSError:
        return "unknown"


def tool_version(store: Store, rt: runner.Runtime, tool: str) -> str:
    """The tool's own version line, asked once per image and kept in the audit log."""
    row = store.conn.execute("SELECT payload_json FROM events WHERE type='tool.version' ORDER BY id DESC LIMIT 200")
    for r in row:
        p = json.loads(r["payload_json"])
        if p.get("image_id") == rt.image_id and p.get("tool") == tool:
            return str(p.get("version") or "")
    spec = (assets.recon_catalog().get("tools") or {}).get(tool) or {}
    p = runner.docker(rt.binary, ["run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL",
                                  "--user", "1000:1000", rt.image, spec.get("path") or tool,
                                  *(spec.get("version_args") or ["--version"])], timeout=30)
    text = ((p.stdout or "") + (p.stderr or "")).strip()
    version = next((line.strip() for line in text.splitlines() if re.search(r"\d", line)), "")[:120]
    return version


def gated(ctx: Ctx, tool: str, args: list[str], egress: netgate.Egress, timeout: int) -> tuple[dict, dict]:
    """Run one catalog tool behind the firewall. Returns (result, tool facts for the evidence record)."""
    spec = (assets.recon_catalog().get("tools") or {}).get(tool)
    if not spec:
        raise OpError(f"{tool} is not in the recon tool catalog", "internal_error")
    rt = netgate.runtime()
    command = [spec["path"], *args]
    version = tool_version(ctx.store, rt, tool)
    if version:
        ctx.store.emit(ctx.run_id, "tool.version", {"image_id": rt.image_id, "tool": tool, "version": version})
    result = netgate.run_gated(ctx.store, ctx.run_id, egress, command, timeout, rt=rt)
    first = egress.rules[0][0] if egress.rules else ""
    facts = {"name": tool, "version": version, "command": command, "exit_code": result["exit_code"],
             "timed_out": result["timed_out"],
             "allowed": result["allowed"], "rate": result["rate"], "firewall": result["firewall"],
             "source_address": source_address(first) if first else "unknown",
             "container": result["container"], "ts_utc": now_iso()}
    ctx.store.emit(ctx.run_id, "recon.tool", {"tool": tool, "exit_code": result["exit_code"],
                                              "allowed": result["allowed"][:20], "firewall": result["firewall"]})
    return result, facts


def _port_list(text: Any) -> list[int]:
    out: set[int] = set()
    for part in re.split(r"[,\s]+", str(text or "").strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m:
            raise OpError(f"ports: '{part[:20]}' is not a port or a range like 8000-8100", "bad_input")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= lo <= hi <= 65535:
            raise OpError(f"ports: '{part[:20]}' is outside 1-65535", "bad_input")
        out.update(range(lo, hi + 1))
    return sorted(out)


def _spec(ports: list[int]) -> str:
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in netgate.spans(ports))


def profile_ports(profile: str) -> list[int]:
    P = assets.recon_catalog().get("profiles") or {}
    if profile == "top100":
        return sorted(set(int(p) for p in P["top100"]))
    if profile == "top1000":
        lo, hi = P["top1000_low"]
        return sorted(set(range(int(lo), int(hi) + 1)) | {int(p) for p in P["top1000_high"]})
    lo, hi = P["full"]
    return list(range(int(lo), int(hi) + 1))


def _host_key(target: netgate.Target) -> str:
    return target.host or target.address


def _only_targets(parsed: dict, found: list, ports: list[int]) -> dict:
    """Tool output is data: an entry for an address or a port that this call did not ask about is dropped."""
    wanted, asked = {t.address for t in found}, set(ports)
    return {**parsed, "hosts": [{**h, "ports": [p for p in h["ports"] if p["port"] in asked]}
                                for h in parsed["hosts"] if h["address"] in wanted]}


def _state_lists(scope, names: list[str]) -> dict:
    out: dict[str, list[str]] = {IN_SCOPE: [], "discovered_unapproved": [], "out_of_scope": []}
    for n in names:
        out[scope.net.state(n)[0]].append(n)
    return out


def _note_host(ctx: Ctx, name: str, source: str, evidence_id: str | None, detail: dict | None = None) -> str:
    """Record a host name (or an address) that recon found. In-scope ones get their HOST surface and cells."""
    is_address = parse_address(name) is not None
    assets.record(ctx.store, ctx.run_id, "address" if is_address else "host", name, "", source, evidence_id, detail)
    state = ctx.scope.net.state(name)[0]
    if state == IN_SCOPE:
        assets.host_surface(ctx.store, ctx.run_id, name, evidence_id)
    return state


# ----------------------------------------------------------------------------- AIRT's own small HTTP client
def fetch(url: str, timeout: int = 30, limit: int = 5_000_000) -> tuple[int, str]:
    """GET a fixed third-party URL (a passive source or a cloud provider endpoint). Never the target."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:      # noqa: S310 (https URL built from the catalog)
            return int(r.status), r.read(limit).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return int(e.code), e.read(limit).decode("utf-8", "replace")
    except (OSError, ValueError) as e:
        raise OpError(f"cannot reach {urlsplit(url).hostname} ({type(e).__name__})", "tool_unavailable")


def http_probe(address: str, port: int, host: str | None, scheme: str, path: str = "/",
               headers: dict | None = None, timeout: int = HTTP_TIMEOUT) -> dict | None:
    """One GET to an already checked address and port, with the given Host. None when nothing HTTP answers."""
    name = host or address
    shown = f"[{name}]" if ":" in name else name
    default = 443 if scheme == "https" else 80
    hdrs = {"Host": shown if port == default else f"{shown}:{port}", "User-Agent": USER_AGENT, "Accept": "*/*",
            "Connection": "close", **(headers or {})}
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
    except OSError:
        return None
    try:
        conn: http.client.HTTPConnection
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE      # fingerprinting; audit_tls judges TLS
            sock = ctx.wrap_socket(sock, server_hostname=host if host and parse_address(host) is None else None)
            conn = http.client.HTTPSConnection(address, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(address, port, timeout=timeout)
        conn.sock = sock
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        text = body.decode("utf-8", "replace")
        return {"scheme": scheme, "status": resp.status, "server": (resp.getheader("Server") or "")[:120],
                "powered_by": (resp.getheader("X-Powered-By") or "")[:120],
                "location": (resp.getheader("Location") or "")[:300], "title": recon_parse.html_title(text),
                "length": len(body), "body_sha256": sha256_bytes(body), "www_authenticate":
                    (resp.getheader("WWW-Authenticate") or "")[:120],
                "headers": {k.lower(): v[:200] for k, v in resp.getheaders()
                            if k.lower() in HARDENING_HEADERS or k.lower() in ("via", "x-cache", "cf-ray")},
                "_body": text}
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


HARDENING_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                     "x-frame-options", "referrer-policy", "permissions-policy")
PROBE: Callable[..., dict | None] = http_probe
FETCH: Callable[..., tuple[int, str]] = fetch


def _public(result: dict) -> dict:
    return {k: v for k, v in result.items() if not k.startswith("_")}


# ----------------------------------------------------------------------------- 1. discover_hosts
@op(("run_id", "domain"), (),
    "Passive host discovery: list the host names under an in-scope domain from certificate transparency logs. "
    "Nothing is sent to the target; the domain name goes to the passive source. Each name is recorded in the "
    "inventory with its scope state: in_scope names can be tested, discovered_unapproved ones get no traffic until "
    "the analyst approves a scope amendment. Needs the passive_discovery power.")
def discover_hosts(run_id, domain):
    with Ctx(run_id) as ctx:
        ctx.power("passive_discovery")
        try:
            name = normalize_host(domain)
        except ValueError as e:
            raise OpError(str(e), "bad_input")
        covered = ctx.scope.net.host_state(name)[0] == IN_SCOPE or any(
            r.wildcard and r.name == name for r in ctx.scope.net.hosts)
        if not covered:
            raise netgate.refuse(ctx.store, run_id, f"{name} is not an in-scope host or the base of an in-scope "
                                 "wildcard, so AIRT will not look up its subdomains", host=name, kind="passive")
        found: set[str] = set()
        used, raw_parts = [], []
        for sid, src in (assets.recon_catalog().get("passive_sources") or {}).items():
            url = src["url"].format(domain=name)
            status, text = FETCH(url)
            used.append({"source": sid, "what": src["what"], "url": url, "status": status})
            raw_parts.append(text)
            if status == 200:
                found.update(recon_parse.crtsh(text, name))
        names = sorted(found)[:MAX_NAMES]
        by_state = _state_lists(ctx.scope, names)
        observation = {"operation": "discover_hosts", "domain": name, "sources": used, "names_total": len(found),
                       "by_state": {k: len(v) for k, v in by_state.items()}, "names": names}
        with ctx.store.tx():
            rec = ctx.save("discover_hosts", observation, "\n".join(raw_parts),
                           [assets.host_template(n) for n in by_state[IN_SCOPE]])
            for n in names:
                _note_host(ctx, n, "certificate_transparency", rec["id"])
            if ctx.scope.net.host_state(name)[0] == IN_SCOPE:
                assets.note_families(ctx.store, run_id, assets.host_surface(ctx.store, run_id, name, rec["id"]),
                                     "forgotten_hosts", ["certificate_log_review"], rec["id"])
            ctx.store.emit(run_id, "recon.discover_hosts", {"domain": name, "found": len(found),
                                                            "evidence": rec["id"], **observation["by_state"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "domain": name, "found": len(found),
                "in_scope": by_state[IN_SCOPE][:100], "discovered_unapproved": by_state["discovered_unapproved"][:100],
                "out_of_scope": by_state["out_of_scope"][:50],
                "next": "resolve_dns and scan_ports the in_scope hosts. A discovered_unapproved host needs "
                        "request_scope_amendment (hosts) and the analyst's popup before any traffic."}


# ----------------------------------------------------------------------------- 2. resolve_dns
@op(("run_id", "name"), (),
    "DNS records of an in-scope name (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and the DMARC record), asked of the "
    "resolver the manifest names, plus a zone-transfer check against each name server that is itself in scope. "
    "Records the addresses and names it finds in the inventory and reports mail-spoofing gaps and dangling CNAME "
    "records. Needs the dns power.", exposure="active")
def resolve_dns(run_id, name):
    with Ctx(run_id) as ctx:
        ctx.power("dns")
        try:
            host = normalize_host(name)
        except ValueError as e:
            raise OpError(str(e), "bad_input")
        state, why = ctx.scope.net.host_state(host)
        if state != IN_SCOPE and not any(r.wildcard and r.name == host for r in ctx.scope.net.hosts):
            raise netgate.refuse(ctx.store, run_id, why, host=host, kind="dns")
        cat = assets.recon_catalog()
        resolver = ctx.scope.net.resolver or str(cat.get("default_resolver"))
        rate = netgate.rate_for(ctx.scope)
        egress = netgate.Egress(rate=rate)
        egress.allow(resolver, 53, protocol="udp")
        egress.allow(resolver, 53, protocol="tcp")
        queries: list[str] = []
        for rtype in cat.get("dns_types") or ["A"]:
            queries += [host, str(rtype)]
        queries += ["_dmarc." + host, "TXT"]
        netgate.charge(ctx.store, run_id, ctx.scope, host, len(queries) // 2)
        result, facts = gated(ctx, "dig", [f"@{resolver}", "+noall", "+answer", "+time=3", "+tries=2", *queries],
                              egress, 120)
        records = recon_parse.dig(result["stdout"])
        raw = result["stdout"]
        transfers = []
        for ns in sorted({r["data"] for r in records if r["type"] == "NS" and r["name"] == host}):
            if ctx.scope.net.host_state(ns)[0] != IN_SCOPE:
                transfers.append({"name_server": ns, "attempted": False, "reason": "the name server is not in scope"})
                continue
            try:
                found = netgate.targets(ctx.store, run_id, ctx.scope, "dns", ns)
            except OpError as e:
                transfers.append({"name_server": ns, "attempted": False, "reason": str(e)[:160]})
                continue
            eg = netgate.Egress(rate=rate)
            eg.allow(found[0].address, 53, protocol="tcp")
            netgate.charge(ctx.store, run_id, ctx.scope, ns, 1)
            res, _ = gated(ctx, "dig", [f"@{found[0].address}", host, "AXFR", "+noall", "+answer", "+time=5",
                                        "+tries=1"], eg, 60)
            ok = recon_parse.transfer_succeeded(res["stdout"], host)
            transfers.append({"name_server": ns, "address": found[0].address, "attempted": True, "succeeded": ok,
                              "records": len(recon_parse.dig(res["stdout"])) if ok else 0})
            raw += f"\n; AXFR {host} @{found[0].address}\n" + res["stdout"]
            if ok:
                records += [r for r in recon_parse.dig(res["stdout"]) if r not in records]
        mail = recon_parse.mail_policy(records, host)
        issues = list(mail["issues"])
        for t in transfers:
            if t.get("succeeded"):
                issues.append({"id": "zone_transfer", "detail": f"{t['name_server']} answers a zone transfer of "
                                                                 f"{host} ({t['records']} records)"})
        addressed = {r["name"] for r in records if r["type"] in ("A", "AAAA")}
        dangling = []
        for r in records:
            if r["type"] == "CNAME" and r["data"] not in addressed and r["name"] not in addressed:
                provider = next((t["provider"] for t in cat.get("takeover") or []
                                 if r["data"] == t["cname"] or r["data"].endswith("." + t["cname"])), None)
                dangling.append({"name": r["name"], "cname": r["data"], "provider": provider})
                issues.append({"id": "dangling_cname", "detail": f"{r['name']} points at {r['data']}, which has no "
                               "address" + (f" ({provider}: check the takeover fingerprint with probe_web)"
                                            if provider else "")})
        names = sorted({r["name"] for r in records} | {r["data"] for r in records if r["type"] in ("CNAME", "NS")}
                       | {r["data"].split()[-1] for r in records if r["type"] == "MX"})
        names = [n for n in names if n and not n.startswith("_")][:MAX_NAMES]
        observation = {"operation": "resolve_dns", "name": host, "resolver": resolver, "records": records[:400],
                       "zone_transfer": transfers, "mail": {"spf": mail["spf"], "dmarc": mail["dmarc"]},
                       "dangling": dangling, "issues": issues}
        with ctx.store.tx():
            rec = ctx.save("resolve_dns", observation, raw, [assets.host_template(host)], facts)
            sid = assets.host_surface(ctx.store, run_id, host, rec["id"]) if state == IN_SCOPE else None
            # A name counts as resolved when its own records were asked for: the name of this call, and every
            # name of the zone when a transfer gave the whole zone.
            resolved = {host} | ({r["name"] for r in records} if any(t.get("succeeded") for t in transfers) else set())
            for n in dict.fromkeys([host, *names]):
                valid = True
                try:
                    normalize_host(n)
                except ValueError:
                    valid = False
                if valid:
                    _note_host(ctx, n, "dns", rec["id"], {"resolved": True} if n in resolved else None)
            alias = {r["name"]: r["data"] for r in records if r["type"] == "CNAME"}
            for r in records:
                if r["type"] not in ("A", "AAAA"):
                    continue
                for name in [r["name"], *[a for a, target in alias.items() if target == r["name"]]]:
                    if ctx.scope.net.host_state(name)[0] == IN_SCOPE:
                        assets.record(ctx.store, run_id, "address", r["data"], name, "dns", rec["id"])
            if sid:
                fams = ["record_review", "mail_spoofing_records"] + (
                    ["zone_transfer"] if any(t["attempted"] for t in transfers) else [])
                assets.note_families(ctx.store, run_id, sid, "dns_misconfiguration", fams, rec["id"])
                assets.note_families(ctx.store, run_id, sid, "subdomain_takeover", ["dangling_record_check"], rec["id"])
            ctx.store.emit(run_id, "recon.resolve_dns", {"name": host, "records": len(records),
                                                         "issues": [i["id"] for i in issues], "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "name": host, "resolver": resolver,
                "records": records[:120], "zone_transfer": transfers, "mail": {"spf": mail["spf"],
                                                                               "dmarc": mail["dmarc"]},
                "dangling": dangling, "issues": issues, "names": _state_lists(ctx.scope, names)}


# ----------------------------------------------------------------------------- 3. scan_ports
@op(("run_id", "target"), ("profile", "ports"),
    "TCP connect scan of an in-scope host, address or address range (CIDR, at most 256 addresses per call). profile is top100, top1000 or full (never wider than the "
    "analyst granted); ports is an explicit list like 22,80,8000-8100 instead. Both are cut down to the ports the "
    "manifest allows. Runs nmap in the gated container at the manifest's rate; open ports go into the inventory "
    "and become SERVICE surfaces. An address that belongs to a CDN or shared host is refused. Needs the port_scan "
    "power.", exposure="active")
def scan_ports(run_id, target, profile=None, ports=None):
    with Ctx(run_id) as ctx:
        granted = ctx.power("port_scan")
        if ports not in (None, ""):
            wanted, used_profile = _port_list(ports), "explicit"
        else:
            used_profile = str(profile or granted["profile"]).lower()
            if used_profile not in PROFILES:
                raise OpError(f"profile must be one of {list(PROFILES)}", "bad_input")
            if PROFILES.index(used_profile) > PROFILES.index(granted["profile"]):
                raise netgate.refuse(ctx.store, run_id, f"profile {used_profile} is wider than the approved "
                                     f"{granted['profile']}", "power_not_granted", power="port_scan")
            wanted = profile_ports(used_profile)
        allowed = ctx.scope.net.allowed_ports(wanted)
        if not allowed:
            raise netgate.refuse(ctx.store, run_id, "none of the requested ports is allowed by the manifest "
                                 "(network.ports minus exclude.ports)", kind="scan", host=str(target))
        found = netgate.targets(ctx.store, run_id, ctx.scope, "scan", target)
        rate = netgate.rate_for(ctx.scope, int(granted["rate"]))
        is_range = "/" in str(target)
        key = str(target).strip() if is_range else _host_key(found[0])
        for t in found:
            netgate.charge(ctx.store, run_id, ctx.scope, t.host or t.address, len(allowed) * 2)
        egress = netgate.plan(found, allowed, rate=rate)
        timeout = int(min(3600, 180 + len(allowed) * len(found) * 3 / rate))
        args = ["-sT", "-Pn", "-n", "--unprivileged", "-p", _spec(allowed), "--max-rate", str(rate), "--max-retries",
                "1", "--host-timeout", "30m", "-oX", "-", *[t.address for t in found]]
        result, facts = gated(ctx, "nmap", args, egress, timeout)
        parsed = _only_targets(recon_parse.nmap(result["stdout"]), found, allowed)
        open_ports = [{"address": h["address"], "port": p["port"], "service_guess": p["service"]}
                      for h in parsed["hosts"] for p in h["ports"] if p["state"] == "open"]
        covers = ([assets.host_template(found[0].host)] if found[0].host else []) + [
            assets.service_template(o["address"], o["port"]) for o in open_ports]
        observation = {"operation": "scan_ports", "target": str(target), "addresses": [t.address for t in found],
                       "profile": used_profile, "ports_requested": len(wanted), "ports_scanned": len(allowed),
                       "ports_left_out": len(wanted) - len(allowed), "open": open_ports, "hosts": parsed["hosts"]}
        with ctx.store.tx():
            rec = ctx.save("scan_ports", observation, result["stdout"], covers, facts)
            if found[0].host:
                assets.record(ctx.store, run_id, "host", found[0].host, "", "scan_ports", rec["id"],
                              {"names": found[0].names})
                assets.host_surface(ctx.store, run_id, found[0].host, rec["id"])
            for t in found:
                assets.record(ctx.store, run_id, "address", t.address, t.host or "", "scan_ports", rec["id"],
                              {"scanned": True, "profile": used_profile, "ports_scanned": len(allowed)})
            for h in parsed["hosts"]:
                for p in h["ports"]:
                    d = assets.record(ctx.store, run_id, "port", f"{p['port']}/tcp", h["address"], "scan_ports",
                                      rec["id"], {"state": p["state"], "service_guess": p["service"]})["detail"]
                    if p["state"] == "open":
                        assets.service_surface(ctx.store, run_id, h["address"], p["port"], d, rec["id"])
            ctx.store.emit(run_id, "recon.scan_ports", {"target": key, "profile": used_profile,
                                                        "ports": len(allowed), "open": len(open_ports),
                                                        "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "target": key, "addresses": [t.address for t in found],
                "profile": used_profile, "ports_scanned": len(allowed), "ports_left_out": len(wanted) - len(allowed),
                "open": open_ports, "firewall": result["firewall"],
                "next": "identify_service for the open ports, then audit_tls for each TLS port and probe_web."}


# ----------------------------------------------------------------------------- 4. identify_service
@op(("run_id", "target"), ("ports",),
    "Service and version on the open ports of an in-scope host or address (nmap version detection in the gated "
    "container). ports defaults to every open port the inventory holds for the target and may only name ports a "
    "scan found open. Each service gets the infrastructure classes that apply to it. Needs the port_scan power.",
    exposure="active")
def identify_service(run_id, target, ports=None):
    with Ctx(run_id) as ctx:
        granted = ctx.power("port_scan")
        found = netgate.targets(ctx.store, run_id, ctx.scope, "scan", target)
        known = {t.address: [p["port"] for p in assets.ports(ctx.store, run_id, t.address)] for t in found}
        every = sorted({p for v in known.values() for p in v})
        if not every:
            raise OpError(f"the inventory has no open port for {target}; run scan_ports first", "bad_state")
        chosen = _port_list(ports) if ports not in (None, "") else every[:MAX_PORTS_PER_ID]
        unknown = [p for p in chosen if p not in every]
        if unknown:
            raise OpError(f"ports {unknown[:10]} were not found open by scan_ports; identify_service only looks at "
                          "open ports", "bad_input")
        chosen = ctx.scope.net.allowed_ports(chosen)[:MAX_PORTS_PER_ID]
        rate = netgate.rate_for(ctx.scope, int(granted["rate"]))
        key = _host_key(found[0])
        netgate.charge(ctx.store, run_id, ctx.scope, key, len(chosen) * len(found) * 10)
        egress = netgate.plan(found, chosen, rate=rate)
        args = ["-sT", "-sV", "--version-intensity", "5", "-Pn", "-n", "--unprivileged", "-p", _spec(chosen),
                "--max-rate", str(rate), "--host-timeout", "30m", "-oX", "-", *[t.address for t in found]]
        result, facts = gated(ctx, "nmap", args, egress, min(3600, 300 + len(chosen) * 30))
        parsed = _only_targets(recon_parse.nmap(result["stdout"]), found, chosen)
        services, covers = [], []
        with ctx.store.tx():
            for h in parsed["hosts"]:
                for p in h["ports"]:
                    if p["state"] != "open":
                        continue
                    tls = p["tunnel"] == "ssl" or p["service"] in ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps")
                    web = "http" in p["service"]
                    detail = {"state": "open", "service": p["service"], "product": p["product"],
                              "version": p["version"], "extra": p["extra"], "service_identified": True}
                    if tls:
                        detail["tls"] = True
                    services.append({"address": h["address"], "port": p["port"], **detail, "web": web,
                                     "classes": assets.service_classes(detail)})
                    covers.append(assets.service_template(h["address"], p["port"]))
            observation = {"operation": "identify_service", "target": str(target), "services": services}
            rec = ctx.save("identify_service", observation, result["stdout"], covers, facts)
            for s in services:
                detail = {k: s[k] for k in ("state", "service", "product", "version", "extra", "service_identified")}
                if s.get("tls"):
                    detail["tls"] = True
                d = assets.record(ctx.store, run_id, "port", f"{s['port']}/tcp", s["address"], "identify_service",
                                  rec["id"], detail)["detail"]
                sid = assets.service_surface(ctx.store, run_id, s["address"], s["port"], d, rec["id"])
                for cls in s["classes"]:
                    assets.note_families(ctx.store, run_id, sid, cls,
                                         ["port_state", "service_identification", "version_detection"], rec["id"])
            ctx.store.emit(run_id, "recon.identify_service", {"target": key, "services": len(services),
                                                              "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "target": key, "services": services,
                "firewall": result["firewall"],
                "next": "audit_tls each TLS port, probe_web each web port, then match_known_vulns."}


# ----------------------------------------------------------------------------- 5. audit_tls
@op(("run_id", "target"), ("port",),
    "TLS audit of one port (default 443) of an in-scope host or address: protocol versions, accepted ciphers, the "
    "certificate (validity, names, key, signature) and known TLS flaws, from sslscan in the gated container. "
    "A hostname behind a CDN is audited by name; that is a normal TLS handshake.", exposure="active")
def audit_tls(run_id, target, port=None):
    with Ctx(run_id) as ctx:
        try:
            number = int(port or 443)
        except (TypeError, ValueError):
            raise OpError("port must be a number", "bad_input")
        found = netgate.targets(ctx.store, run_id, ctx.scope, "tls", target, port=number)[:4]
        key = _host_key(found[0])
        netgate.charge(ctx.store, run_id, ctx.scope, key, 150 * len(found))
        audits, raw, covers, facts = [], "", [], None
        for t in found:
            egress = netgate.plan([t], [number], rate=netgate.rate_for(ctx.scope))
            shown = f"[{t.address}]:{number}" if ":" in t.address else f"{t.address}:{number}"
            args = ["--no-colour", "--xml=-"] + ([f"--sni-name={t.host}"] if t.host else []) + [shown]
            result, facts = gated(ctx, "sslscan", args, egress, 600)
            raw += result["stdout"] + "\n"
            try:
                parsed = recon_parse.sslscan(result["stdout"])
            except OpError as e:
                audits.append({"address": t.address, "port": number, "answered": False, "reason": str(e)})
                continue
            issues = list(parsed["issues"])
            if t.host and parsed["certificate"] and not recon_parse.name_matches_certificate(t.host,
                                                                                            parsed["certificate"]):
                issues.append({"id": "certificate_name_mismatch",
                               "detail": f"the certificate does not cover {t.host}"})
            audits.append({"address": t.address, "port": number, "answered": True, "host": t.host,
                           "protocols": parsed["protocols"], "certificate": parsed["certificate"],
                           "weak_ciphers": sorted({c["name"] for c in parsed["ciphers"] if c["weak"]})[:20],
                           "cipher_count": len(parsed["ciphers"]), "issues": issues})
            covers.append(assets.service_template(t.address, number))
        observation = {"operation": "audit_tls", "target": str(target), "port": number, "audits": audits}
        with ctx.store.tx():
            rec = ctx.save("audit_tls", observation, raw, covers, facts)
            for a in audits:
                if not a["answered"]:
                    continue
                assets.note_target(ctx.store, run_id, a["host"], a["address"], "audit_tls", rec["id"])
                names = (a["certificate"] or {}).get("alt_names") or []
                d = assets.record(ctx.store, run_id, "port", f"{number}/tcp", a["address"], "audit_tls", rec["id"],
                                  {"state": "open", "tls": True, "tls_audited": True,
                                   "tls_issues": [i["id"] for i in a["issues"]], "certificate_names": names[:20]})
                sid = assets.service_surface(ctx.store, run_id, a["address"], number, d["detail"], rec["id"])
                fams = ["protocol_versions", "cipher_strength", "certificate_validity", "known_tls_flaws"]
                assets.note_families(ctx.store, run_id, sid, "tls_weakness",
                                     fams + (["certificate_names"] if a.get("host") else []), rec["id"])
                for n in names:                         # names on a certificate are a passive source of hosts
                    try:
                        _note_host(ctx, normalize_host(n[2:] if n.startswith("*.") else n), "certificate", rec["id"])
                    except ValueError:
                        continue
            ctx.store.emit(run_id, "recon.audit_tls", {"target": key, "port": number, "evidence": rec["id"],
                                                       "issues": sorted({i["id"] for a in audits
                                                                         for i in a.get("issues", [])})})
        return {"run_id": run_id, "evidence_id": rec["id"], "target": key, "port": number, "audits": audits}


# ----------------------------------------------------------------------------- 6. probe_web
def _hardening(result: dict) -> list[dict]:
    issues, h = [], result.get("headers") or {}
    if result["scheme"] == "https" and "strict-transport-security" not in h:
        issues.append({"id": "hsts_missing", "detail": "no Strict-Transport-Security header"})
    if result["scheme"] == "http" and not str(result.get("location") or "").lower().startswith("https://"):
        issues.append({"id": "no_https_redirect", "detail": "plain HTTP is served without a redirect to HTTPS"})
    for name in ("content-security-policy", "x-content-type-options", "x-frame-options"):
        if name not in h and result["status"] < 400:
            issues.append({"id": name.replace("-", "_") + "_missing", "detail": f"no {name} header"})
    return issues


@op(("run_id", "target"), ("ports", "vhosts"),
    "Find the web services of an in-scope host or address: which ports speak HTTP or HTTPS, the status, title, "
    "server software, redirect and hardening headers of each. ports defaults to the open ports in the inventory. "
    "vhosts is a list of in-scope host names to ask for on the same address (virtual hosts, an origin behind a "
    "CDN). A web service whose origin is not in the manifest is listed under needs_approval: it is tested only "
    "after a scope amendment.", exposure="active")
def probe_web(run_id, target, ports=None, vhosts=None):
    with Ctx(run_id) as ctx:
        found = netgate.targets(ctx.store, run_id, ctx.scope, "web", target)[:4]
        key = _host_key(found[0])
        if ports not in (None, ""):
            chosen = _port_list(ports)
        else:
            chosen = sorted({p["port"] for t in found for p in assets.ports(ctx.store, run_id, t.address)}) or \
                [int(p) for p in assets.recon_catalog().get("web_ports") or [80, 443]]
        chosen = [p for p in chosen if ctx.scope.net.port_allowed(p, found[0].host)[0]][:60]
        if not chosen:
            raise netgate.refuse(ctx.store, run_id, "none of the ports is allowed by the manifest for this host",
                                 kind="web", host=key)
        names: list[str] = []
        from .scope_amend import _list
        for v in _list(vhosts, "vhosts"):
            try:
                vh = normalize_host(v)
            except ValueError as e:
                raise OpError(str(e), "bad_input")
            st, why = ctx.scope.net.host_state(vh)
            if st != IN_SCOPE:
                raise netgate.refuse(ctx.store, run_id, why, kind="web", host=vh)
            names.append(vh)
        budget = len(found) * len(chosen) * (2 + len(names))
        netgate.charge(ctx.store, run_id, ctx.scope, key, budget)
        ctx.spend(budget)
        fingerprints = assets.recon_catalog().get("takeover") or []
        services, covers = [], []
        for t in found:
            for port in chosen:
                base = PROBE(t.address, port, t.host, "https") or PROBE(t.address, port, t.host, "http")
                if base is None:
                    continue
                body = base.get("_body") or ""
                entry: dict[str, Any] = {"address": t.address, "port": port, "host": t.host, **_public(base),
                                         "issues": _hardening(base), "vhosts": []}
                for fp in fingerprints:
                    if fp["fingerprint"] in body:
                        entry["issues"].append({"id": "takeover_fingerprint", "detail":
                                                f"the page shows the {fp['provider']} 'no such site' text"})
                for vh in names:
                    alt = PROBE(t.address, port, vh, base["scheme"])
                    if alt is None:
                        continue
                    differs = (alt["status"], alt["title"], alt["body_sha256"]) != (
                        base["status"], base["title"], base["body_sha256"])
                    entry["vhosts"].append({"host": vh, "status": alt["status"], "title": alt["title"],
                                            "length": alt["length"], "differs_from_default": differs})
                origin_host = t.host or t.address
                origin = f"{base['scheme']}://{origin_host}:{port}"
                entry["origin"] = origin
                entry["in_manifest"] = ctx.scope.has_origin(origin)
                services.append(entry)
                covers.append(assets.service_template(t.address, port))
        needs = [s["origin"] for s in services if not s["in_manifest"]]
        observation = {"operation": "probe_web", "target": str(target), "ports_tried": chosen,
                       "vhosts_tried": names, "services": services, "needs_approval": needs}
        with ctx.store.tx():
            rec = ctx.save("probe_web", observation, None, covers + [assets.host_template(key)])
            host_sid = assets.host_surface(ctx.store, run_id, key, rec["id"])
            for s in services:
                assets.note_target(ctx.store, run_id, s["host"], s["address"], "probe_web", rec["id"])
                for v in s["vhosts"]:
                    if v["differs_from_default"]:      # a site of its own under that name: the name is accounted
                        assets.record(ctx.store, run_id, "host", v["host"], "", "probe_web", rec["id"],
                                      {"resolved": True, "virtual_host_at": f"{s['address']}:{s['port']}"})
                http_detail = {k: s[k] for k in ("scheme", "status", "server", "title", "origin", "in_manifest")}
                detail = {"state": "open", "http": http_detail, "service_identified": True}
                if s["scheme"] == "https":
                    detail["tls"] = True
                if "basic" in str(s.get("www_authenticate") or "").lower():
                    detail["default_login"] = True
                current = assets.ports(ctx.store, run_id, s["address"], only_open=False)
                known = next((p for p in current if p["port"] == s["port"]), {})
                if not known.get("service"):
                    detail["service"] = s["scheme"]
                d = assets.record(ctx.store, run_id, "port", f"{s['port']}/tcp", s["address"], "probe_web",
                                  rec["id"], detail)["detail"]
                sid = assets.service_surface(ctx.store, run_id, s["address"], s["port"], d, rec["id"])
                assets.note_families(ctx.store, run_id, sid, "hardening",
                                     ["security_headers", "banner_exposure",
                                      "hsts" if s["scheme"] == "https" else "transport_redirect"], rec["id"])
                assets.note_families(ctx.store, run_id, sid, "exposed_admin", ["interface_reachability"], rec["id"])
            assets.note_families(ctx.store, run_id, host_sid, "forgotten_hosts",
                                 ["web_service_inventory"] + (["virtual_host_probe"] if names else []), rec["id"])
            if names:
                assets.note_families(ctx.store, run_id, host_sid, "origin_exposure", ["direct_origin_request"],
                                     rec["id"])
            assets.note_families(ctx.store, run_id, host_sid, "subdomain_takeover", ["provider_fingerprint"], rec["id"])
            ctx.store.emit(run_id, "recon.probe_web", {"target": key, "services": len(services),
                                                       "needs_approval": needs[:20], "evidence": rec["id"]})
        out = {"run_id": run_id, "evidence_id": rec["id"], "target": key, "services": [
            {k: v for k, v in s.items() if k != "headers"} for s in services], "needs_approval": needs}
        if needs:
            out["next"] = ("These web services are not origins of the manifest. To test them with the application "
                           "classes call request_scope_amendment(run_id, reason, origins=" + json.dumps(needs[:5])
                           + "); the analyst approves it in a popup.")
        return out


# ----------------------------------------------------------------------------- 7. discover_content
@op(("run_id", "url"), ("address",),
    "Look under an in-scope URL for files that should not be served: source-control metadata, backups, "
    "configuration files and management pages, from AIRT's fixed list. A hit counts only when the answer carries "
    "the file's own signature, so a site that answers 200 to everything gives none. File contents are never "
    "stored: the record keeps the status, size, hash and the matched signature. address is the in-scope server "
    "to ask when the URL's host name has no DNS record (a virtual host that probe_web found). Needs the "
    "content_discovery power.", exposure="active")
def discover_content(run_id, url, address=None):
    with Ctx(run_id) as ctx:
        ctx.power("content_discovery")
        base = str(url or "").strip()
        ok, why = ctx.scope.check_url(base)
        sp = urlsplit(base)
        if not ok or sp.scheme not in ("http", "https") or not sp.hostname:
            raise netgate.refuse(ctx.store, run_id, f"{base[:120]} is out of scope ({why})", kind="web")
        port = sp.port or (443 if sp.scheme == "https" else 80)
        if address not in (None, ""):
            # A virtual host: the name is checked as a name, the server as an address, and the request goes to
            # that address with the name in the Host header.
            state, why = ctx.scope.net.host_state(sp.hostname)
            if state != IN_SCOPE:
                raise netgate.refuse(ctx.store, run_id, why, kind="web", host=sp.hostname)
            if parse_address(address) is None:
                raise OpError("address must be one IP address", "bad_input")
            found = netgate.targets(ctx.store, run_id, ctx.scope, "web", str(parse_address(address)), port=port)[:1]
        else:
            found = netgate.targets(ctx.store, run_id, ctx.scope, "web", sp.hostname, port=port)[:1]
        t = found[0]
        prefix = sp.path if sp.path.endswith("/") else sp.path.rsplit("/", 1)[0] + "/"
        entries = [e for e in assets.recon_catalog().get("content") or []
                   if ctx.scope.check_url(f"{sp.scheme}://{sp.netloc}{prefix}{e['path']}")[0]]
        netgate.charge(ctx.store, run_id, ctx.scope, sp.hostname, len(entries) + 1)
        ctx.spend(len(entries) + 1)
        canary = PROBE(t.address, port, sp.hostname, sp.scheme, f"{prefix}airt-{secrets.token_hex(6)}.txt")
        if canary is None:
            raise OpError(f"{sp.scheme}://{sp.netloc} does not answer", "target_unavailable")
        hits, checked = [], 0
        for e in entries:
            r = PROBE(t.address, port, sp.hostname, sp.scheme, prefix + e["path"])
            checked += 1
            if r is None or r["status"] != 200:
                continue
            m = re.search(e["match"], r.get("_body") or "")
            if not m or r["body_sha256"] == canary["body_sha256"]:
                continue
            hits.append({"path": prefix + e["path"], "url": f"{sp.scheme}://{sp.netloc}{prefix}{e['path']}",
                         "what": e["what"], "class": e["class"], "status": r["status"], "length": r["length"],
                         "body_sha256": r["body_sha256"], "signature": m.group(0)[:40]})
        virtual = address not in (None, "")
        covers = [assets.service_template(t.address, port)] + ([assets.host_template(sp.hostname)] if virtual else [])
        observation = {"operation": "discover_content", "base": f"{sp.scheme}://{sp.netloc}{prefix}",
                       "address": t.address, "virtual_host": virtual,
                       "paths_checked": checked, "not_found_baseline": {"status": canary["status"],
                                                                        "length": canary["length"]}, "hits": hits}
        from . import coverage
        with ctx.store.tx():
            rec = ctx.save("discover_content", observation, None, covers)
            assets.note_target(ctx.store, run_id, t.host, t.address, "discover_content", rec["id"])
            http_detail = {} if virtual else {"http": {"scheme": sp.scheme, "origin": f"{sp.scheme}://{sp.netloc}",
                                                       "in_manifest": True}}       # a virtual host keeps the
            d = assets.record(ctx.store, run_id, "port", f"{port}/tcp", t.address,  # server's own record
                              "discover_content", rec["id"],
                              {"state": "open", **http_detail, "service_identified": True})["detail"]
            sid = assets.service_surface(ctx.store, run_id, t.address, port, d, rec["id"])
            assets.note_families(ctx.store, run_id, sid, "exposed_files",
                                 ["vcs_metadata", "backup_files", "config_files"], rec["id"])
            assets.note_families(ctx.store, run_id, sid, "exposed_admin", ["management_paths"], rec["id"])
            for h in hits:
                coverage.register_surface(ctx.store, ctx.scope, run_id, "GET", h["url"], source="recon")
            ctx.store.emit(run_id, "recon.discover_content", {"base": observation["base"], "checked": checked,
                                                              "hits": len(hits), "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "base": observation["base"], "paths_checked": checked,
                "hits": hits, "service_surface": sid,
                "next": "Each hit is a lead. Propose a finding with this evidence id, then validate_finding."
                if hits else "No listed file answered with its signature."}


# ----------------------------------------------------------------------------- 8. match_known_vulns
def known_vulns(product: str, version: str) -> list[dict]:
    import yaml
    rules = yaml.safe_load((assets.CATALOG / "known-vulns.yaml").read_text(encoding="utf-8")).get("rules") or []
    out = []
    for r in rules:
        if re.search(str(r["product"]), product or "", re.I) and recon_parse.version_in(version, str(r["from"]),
                                                                                       str(r["to"])):
            out.append({k: r[k] for k in ("cve", "severity", "cwe", "summary", "confirm")})
    return out


def _server_product(server: str) -> tuple[str, str]:
    m = re.match(r"\s*([A-Za-z][A-Za-z ._-]*?)[/ ]v?(\d[\w.]*)", server or "")
    if not m:
        return "", ""
    name = m.group(1).strip().lower()
    return {"apache": "apache httpd", "microsoft-iis": "microsoft iis"}.get(name, name), m.group(2)


@op(("run_id",), ("target",),
    "Compare the product versions in the inventory (from identify_service and probe_web) with AIRT's list of "
    "well-known vulnerable versions. Sends nothing. A match is a lead with the CVE, the affected range and the "
    "benign way to confirm it; AIRT never runs an exploit. target limits the check to one host or address.")
def match_known_vulns(run_id, target=None):
    with Ctx(run_id) as ctx:
        inv = assets.build(ctx.store, run_id, ctx.scope)
        want = str(target or "").strip().lower()
        leads, checked, covers = [], 0, []
        plan_notes = []
        for h in inv["hosts"]:
            if h["state"] != IN_SCOPE:
                continue
            for a in h["addresses"]:
                if want and want not in (str(h["host"] or "").lower(), a["address"]):
                    continue
                for p in a["ports"]:
                    pairs = [(p.get("product") or "", p.get("version") or "")]
                    if p.get("http"):
                        pairs.append(_server_product(p["http"].get("server") or ""))
                    hit = False
                    for product, version in pairs:
                        if not product or not version:
                            continue
                        checked += 1
                        for v in known_vulns(product, version):
                            hit = True
                            leads.append({"host": h["host"], "address": a["address"], "port": p["port"],
                                          "product": product, "version": version, **v,
                                          "version_evidence": (p.get("evidence") or [None])[-1]})
                    covers.append(assets.service_template(a["address"], p["port"]))
                    plan_notes.append((a["address"], p["port"], hit))
        observation = {"operation": "match_known_vulns", "target": want or "all in-scope hosts",
                       "versions_checked": checked, "leads": leads}
        with ctx.store.tx():
            rec = ctx.save("match_known_vulns", observation, None, covers)
            for address, port, _ in plan_notes:
                row = ctx.store.conn.execute("SELECT id FROM surface WHERE run_id=? AND method=? AND path_template=?",
                                             (run_id, assets.SERVICE, assets.service_template(address, port))).fetchone()
                if row:
                    assets.note_families(ctx.store, run_id, row["id"], "known_vulnerable_version",
                                         ["known_cve_lookup"], rec["id"])
            ctx.store.emit(run_id, "recon.match_known_vulns", {"checked": checked, "leads": len(leads),
                                                               "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "versions_checked": checked, "leads": leads,
                "note": "The list is a seed catalog (airt/catalog/known-vulns.yaml), not a vulnerability database. "
                        "No match does not mean no known vulnerability. Distributions backport fixes, so a version "
                        "match is a lead until the owner or a benign check confirms it."}


# ----------------------------------------------------------------------------- 9. check_cloud_exposure
def cloud_candidates(hosts: list[str], limit: int, suffixes: list[str]) -> list[str]:
    bases: list[str] = []
    for h in hosts:
        labels = h.split(".")
        if len(labels) >= 2:
            bases += [labels[-2], h.replace(".", "-"), labels[0] + "-" + labels[-2] if len(labels) > 2 else labels[-2]]
    out: list[str] = []
    for b in dict.fromkeys(bases):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", b) or b in ("www", "com", "net", "org"):
            continue
        for s in suffixes:
            out.append(b + s)
    return list(dict.fromkeys(out))[:limit]


@op(("run_id",), ("host",),
    "Look for public cloud storage named after the in-scope hosts (AWS S3, Azure Blob, Google Cloud Storage). "
    "One anonymous listing request per candidate name and provider goes to the cloud provider, never to the "
    "target, and nothing is written. A storage name that matches is a lead: the analyst confirms the owner. "
    "host limits the names to one in-scope host. Needs the cloud_checks power.", exposure="active")
def check_cloud_exposure(run_id, host=None):
    with Ctx(run_id) as ctx:
        ctx.power("cloud_checks")
        cat = assets.recon_catalog().get("cloud") or {}
        if host not in (None, ""):
            try:
                one = normalize_host(host)
            except ValueError as e:
                raise OpError(str(e), "bad_input")
            st, why = ctx.scope.net.host_state(one)
            if st != IN_SCOPE:
                raise netgate.refuse(ctx.store, run_id, why, kind="cloud", host=one)
            hosts = [one]
        else:
            hosts = [r.name for r in ctx.scope.net.hosts]
        names = cloud_candidates(hosts, int(cat.get("max_candidates") or 30), list(cat.get("suffixes") or [""]))
        results, raw = [], []
        for name in names:
            for pid, spec in (cat.get("providers") or {}).items():
                url = spec["url"].format(name=name)
                try:
                    status, text = FETCH(url, 15, 200_000)
                except OpError:
                    continue
                if spec["listing"] and spec["listing"] in text and status == 200:
                    verdict = "public_listing"
                elif (spec.get("missing") and spec["missing"] in text) or status == 404:
                    verdict = "missing"
                elif status in (401, 403) or (spec.get("exists") and re.search(spec["exists"], text)):
                    verdict = "exists_private"
                else:
                    verdict = "unclear"
                if verdict in ("public_listing", "exists_private"):
                    results.append({"name": name, "provider": pid, "url": url, "status": status, "verdict": verdict,
                                    "keys_listed": len(re.findall(r"<Key>|<Name>", text)) if
                                    verdict == "public_listing" else 0})
                    raw.append(f"# {url} -> {status}\n{text[:600]}")
        public = [r for r in results if r["verdict"] == "public_listing"]
        covers = [assets.host_template(h) for h in hosts]
        observation = {"operation": "check_cloud_exposure", "hosts": hosts, "candidates": len(names),
                       "providers": list((cat.get("providers") or {}).keys()), "storage": results}
        with ctx.store.tx():
            rec = ctx.save("check_cloud_exposure", observation, "\n".join(raw) if raw else None, covers)
            for h in hosts:
                sid = assets.host_surface(ctx.store, run_id, h, rec["id"])
                assets.note_families(ctx.store, run_id, sid, "cloud_storage_exposure",
                                     ["name_enumeration", "anonymous_listing"], rec["id"])
            ctx.store.emit(run_id, "recon.check_cloud_exposure", {"candidates": len(names), "public": len(public),
                                                                  "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "candidates_tried": len(names), "storage": results,
                "public": public,
                "note": "A storage name built from the target's name can belong to someone else. Ask the analyst "
                        "to confirm the owner before reporting, and never write to it."}


# ----------------------------------------------------------------------------- default credentials
@op(("run_id", "url"), (),
    "Try AIRT's short fixed list of default sign-ins on one in-scope URL that asks for HTTP Basic authentication. "
    "At most five attempts, in order, and it stops at the first success or at any lockout signal. The record "
    "names the user that worked, never the password. Needs the default_credentials power.", exposure="active")
def check_default_credentials(run_id, url):
    import base64
    with Ctx(run_id) as ctx:
        ctx.power("default_credentials")
        base = str(url or "").strip()
        ok, why = ctx.scope.check_url(base)
        sp = urlsplit(base)
        if not ok or sp.scheme not in ("http", "https") or not sp.hostname:
            raise netgate.refuse(ctx.store, run_id, f"{base[:120]} is out of scope ({why})", kind="web")
        port = sp.port or (443 if sp.scheme == "https" else 80)
        t = netgate.targets(ctx.store, run_id, ctx.scope, "web", sp.hostname, port=port)[0]
        cat = assets.recon_catalog().get("default_credentials") or {}
        pairs = list(cat.get("http_basic") or [])[:int(cat.get("max_attempts") or 5)]
        path = sp.path or "/"
        ctx.spend(1)
        first = PROBE(t.address, port, sp.hostname, sp.scheme, path)
        if first is None:
            raise OpError(f"{sp.scheme}://{sp.netloc} does not answer", "target_unavailable")
        if first["status"] != 401 or "basic" not in first["www_authenticate"].lower():
            raise OpError("this URL does not ask for HTTP Basic authentication (no 401 with WWW-Authenticate: Basic); "
                          "form sign-ins are tested with the auth_session playbook", "not_applicable")
        attempts, worked, stopped, control = [], None, None, None
        signals = [re.compile(s) for s in cat.get("lockout_signals") or []]
        for i, (user, password) in enumerate(pairs, 1):
            ctx.spend(1)
            netgate.charge(ctx.store, run_id, ctx.scope, sp.hostname, 1)
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            r = PROBE(t.address, port, sp.hostname, sp.scheme, path, {"Authorization": "Basic " + token})
            if r is None:
                stopped = "the target stopped answering"
                break
            attempts.append({"attempt": i, "user": user, "status": r["status"]})
            if r["status"] in (423, 429) or any(s.search(r.get("_body") or "") for s in signals):
                stopped = f"lockout signal after attempt {i} (status {r['status']})"
                break
            if r["status"] not in (401, 403):
                worked = {"attempt": i, "user": user, "status": r["status"]}
                ctx.spend(1)                              # control: a random password must be refused
                wrong = base64.b64encode(f"{user}:{secrets.token_urlsafe(12)}".encode()).decode()
                c = PROBE(t.address, port, sp.hostname, sp.scheme, path, {"Authorization": "Basic " + wrong})
                control = {"status": c["status"] if c else None,
                           "refused": bool(c and c["status"] in (401, 403))}
                if not control["refused"]:
                    worked, stopped = None, ("the service also accepts a random password, so this is open access "
                                             "and not a default sign-in")
                break
        observation = {"operation": "check_default_credentials", "url": f"{sp.scheme}://{sp.netloc}{path}",
                       "attempts": attempts, "accepted": worked, "stopped": stopped, "control": control,
                       "limit": len(pairs)}
        with ctx.store.tx():
            rec = ctx.save("check_default_credentials", observation, None,
                           [assets.service_template(t.address, port)])
            assets.note_target(ctx.store, run_id, t.host, t.address, "check_default_credentials", rec["id"])
            d = assets.record(ctx.store, run_id, "port", f"{port}/tcp", t.address, "check_default_credentials",
                              rec["id"], {"state": "open", "service_identified": True,
                                          "default_login": True})["detail"]
            sid = assets.service_surface(ctx.store, run_id, t.address, port, d, rec["id"])
            assets.note_families(ctx.store, run_id, sid, "default_credentials",
                                 ["vendor_defaults", "lockout_respected"], rec["id"])
            ctx.store.emit(run_id, "recon.check_default_credentials", {"url": observation["url"],
                                                                       "attempts": len(attempts),
                                                                       "accepted": bool(worked), "stopped": stopped,
                                                                       "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "url": observation["url"], "attempts": attempts,
                "accepted": worked, "stopped": stopped, "control": control, "service_surface": sid}
