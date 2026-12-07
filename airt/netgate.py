"""Scope enforcement for traffic that is not HTTP: port scans, TLS probes, DNS queries.

The scope proxy only sees HTTP. A network tool therefore runs in a gated container (runner/netgate.py is its entry
point): the firewall of the container's own network namespace drops everything except the address and port pairs
AIRT computed for this one operation, the default route leads nowhere, and the tool runs as an unprivileged user.

This module is the host side:
  - `require` and `require_power` are the checks every network operation passes; a refusal is written to the
    audit log (`scope.blocked`, via netscope) before the error is raised;
  - `pin` resolves a hostname once per run and keeps the answer, so a name cannot drift to another address
    mid-run (DNS rebinding) and tools are handed addresses, never names to resolve themselves;
  - `plan` turns checked targets into firewall rules; `run_gated` starts the container and reads back how many
    packets the firewall dropped.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from . import runner
from .common import OpError, data_root_flag, now_iso
from .netscope import IN_SCOPE, parse_address, special_address
from .store import Store

MAX_RANGE_TARGET = 256

GATE_SCRIPT = "/opt/airt/netgate.py"
MARK = "AIRT-NETGATE "
GATE_FAIL = 97
MAX_RULES = 2000
Resolver = Callable[[str], tuple[list[str], list[str]]]


# ----------------------------------------------------------------------------- refusals are logged
def refuse(store: Store, run_id: str, reason: str, code: str = "out_of_scope", **context: Any) -> OpError:
    """Record the refusal in the audit log and return the error to raise."""
    store.emit(run_id, "scope.blocked", {"via": "netscope", "code": code, "reason": reason[:400],
                                         **{k: v for k, v in context.items() if v not in (None, "", [])}})
    return OpError(reason, code)


def require(store: Store, run_id: str, scope, kind: str, host: Any = None, address: Any = None, port: Any = None,
            names: Iterable[str] = ()) -> None:
    ok, why = scope.net.check(kind, host=host, address=address, port=port, names=names)
    if not ok:
        raise refuse(store, run_id, why, kind=kind, host=host, address=None if address is None else str(address),
                     port=port)


def require_power(store: Store, run, scope, power: str) -> Any:
    """The manifest asked for this power and the analyst ticked it in the approval popup. Returns its settings."""
    from . import authz
    if power in authz.WEB_POWERS:
        setting = power in authz.web_powers(scope)
        if not setting:
            raise refuse(store, run["run_id"], f"the manifest does not allow {power} (autonomy.{power} is false, or "
                         "model_requests is off); the analyst changes the manifest and approves a new run",
                         "power_not_granted", power=power)
    else:
        setting = scope.net.recon.get(power)
    if not setting:
        raise refuse(store, run["run_id"], f"the manifest does not ask for {power} (network.recon.{power}); the "
                     "analyst adds it to the manifest and approves a new run", "power_not_granted", power=power)
    ok, reason, _ = authz.is_authorized(store, run, "active")
    if not ok:
        raise OpError(f"active testing is not authorized for run {run['run_id']} ({reason}); the analyst must run "
                      f"`authorize_active --run-id {run['run_id']}{data_root_flag()}` and approve the popup", "active_not_authorized")
    if power not in authz.granted_powers(store, run, scope):
        raise refuse(store, run["run_id"], f"the analyst did not grant {power} in the approval popup for this run",
                     "power_not_granted", power=power)
    return setting


# ----------------------------------------------------------------------------- pinned name resolution
def system_resolver(host: str) -> tuple[list[str], list[str]]:
    """(addresses, other names) from the operating system's resolver. Other names are the canonical name and
    aliases: they feed the third-party guard (a CNAME to a CDN)."""
    names: list[str] = []
    try:
        canonical, aliases, _ = socket.gethostbyname_ex(host)
        names = [n for n in [canonical, *aliases] if n and n.lower().rstrip(".") != host]
    except OSError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return [], names
    addresses = list(dict.fromkeys(str(i[4][0]) for i in infos))
    known = {n.lower().rstrip(".") for n in names} | {host}
    return addresses, names + [n for n in reverse_names(addresses) if n.lower().rstrip(".") not in known]


def reverse_names(addresses: list[str], wait: float = 3.0, most: int = 4) -> list[str]:
    """The reverse (PTR) names of the first few addresses, for the third-party guard: a provider that publishes no
    address list is recognised by the name its addresses carry. The lookups share one short wait; a resolver that
    does not answer in time gives no names, and the address rules still hold. Loopback, private and other special
    addresses are not asked: their names say nothing about a provider and may name this workstation."""
    found: dict[str, str] = {}
    public = [a for a in addresses if (p := parse_address(a)) is not None and special_address(p) is None]

    def ask(address: str) -> None:
        try:
            found[address] = socket.gethostbyaddr(address)[0]
        except OSError:
            pass
    workers = [threading.Thread(target=ask, args=(a,), daemon=True) for a in public[:most]]
    for w in workers:
        w.start()
    deadline = time.monotonic() + wait
    for w in workers:
        w.join(max(0.0, deadline - time.monotonic()))
    return [n for n in dict.fromkeys(found.values()) if n and parse_address(n) is None]


def manifest_resolver(store: Store, run_id: str, scope, host: str) -> tuple[list[str], list[str]]:
    """(addresses, other names) from the DNS server the manifest names (network.resolver), asked through the gated
    container. It is the second resort, for a name this workstation's own resolver does not know: an internal zone,
    a lab. It sends DNS queries, so it needs the dns power; without the power, a named resolver or the sealed
    container it answers nothing and the name stays unresolved."""
    server = scope.net.resolver
    if not server or not scope.net.recon.get("dns"):
        return [], []
    from . import assets, authz, recon_parse
    run = store.get_run(run_id)
    if not authz.is_authorized(store, run, "active")[0] or "dns" not in authz.granted_powers(store, run, scope):
        return [], []
    try:
        rt = runtime()
    except OpError:
        return [], []
    egress = Egress(rate=rate_for(scope))
    egress.allow(server, 53, protocol="udp")
    egress.allow(server, 53, protocol="tcp")
    charge(store, run_id, scope, host, 2)
    dig = ((assets.recon_catalog().get("tools") or {}).get("dig") or {}).get("path") or "dig"
    result = run_gated(store, run_id, egress, [dig, f"@{server}", "+noall", "+answer", "+time=3", "+tries=2",
                                               host, "A", host, "AAAA"], 60, rt=rt)
    records = recon_parse.dig(result["stdout"])
    addresses = [str(parse_address(r["data"])) for r in records
                 if r["type"] in ("A", "AAAA") and parse_address(r["data"]) is not None]
    names = [r["data"] for r in records if r["type"] == "CNAME" and r["data"] != host]
    store.emit(run_id, "dns.asked", {"host": host, "resolver": server, "addresses": addresses, "names": names,
                                     "firewall": result["firewall"]})
    return list(dict.fromkeys(addresses)), list(dict.fromkeys(names))


def pin(store: Store, run_id: str, host: str, resolver: Resolver | None = None) -> dict:
    """The addresses of a hostname for this run: resolved once, then read from the store."""
    row = store.conn.execute("SELECT addresses, names, resolved_at FROM dns_pins WHERE run_id=? AND host=?",
                             (run_id, host)).fetchone()
    if row:
        return {"host": host, "addresses": json.loads(row["addresses"]), "names": json.loads(row["names"]),
                "resolved_at": row["resolved_at"], "pinned": True}
    addresses, names = (resolver or system_resolver)(host)
    record = {"host": host, "addresses": addresses, "names": names, "resolved_at": now_iso(), "pinned": False}
    if addresses:
        with store.tx():
            store.insert("dns_pins", {"run_id": run_id, "host": host, "addresses": json.dumps(addresses),
                                      "names": json.dumps(names), "resolved_at": record["resolved_at"]}, replace=True)
            store.emit(run_id, "dns.pinned", {"host": host, "addresses": addresses, "names": names})
    return record


@dataclass
class Target:
    host: str | None
    address: str
    names: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.host} ({self.address})" if self.host else self.address


def targets(store: Store, run_id: str, scope, kind: str, target: Any, port: Any = None,
            resolver: Resolver | None = None) -> list[Target]:
    """Checked targets for a host name or an address. A name is pinned; each address is checked on its own and a
    refused one is logged and left out. Raises when nothing is left."""
    text = str(target or "").strip()
    if "/" in text:                                  # an address range: each address checked on its own
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise OpError(f"'{text[:60]}' is not an address, a CIDR range or a host name", "bad_input")
        if net.num_addresses > MAX_RANGE_TARGET:
            raise OpError(f"{net} holds {net.num_addresses} addresses; give ranges of at most {MAX_RANGE_TARGET} "
                          "(a /24) per call", "bad_input")
        # Every address of the range, apart from the network and broadcast address of a subnet the manifest
        # itself lists. A smaller range the caller named (a /26 inside a listed /24) is no subnet of its own,
        # so its first and last address are ordinary hosts and are probed.
        # IPv6 has no broadcast address: only the first address of its subnets is left out.
        edges = {a for n in scope.net.nets if n.num_addresses > 2
                 for a in ((n.network_address, n.broadcast_address) if n.version == 4 else (n.network_address,))}
        members = [a for a in net if a not in edges] if net.num_addresses > 2 else list(net)
        kept = [Target(None, str(a)) for a in members if scope.net.check(kind, address=a, port=port)[0]]
        left_out = len(members) - len(kept)
        if left_out:
            store.emit(run_id, "scope.blocked", {"via": "netscope", "code": "out_of_scope", "kind": kind,
                                                 "reason": f"{left_out} addresses of {net} are excluded, not listed "
                                                           "or third-party; they were left out", "range": str(net)})
        if not kept:
            raise refuse(store, run_id, f"no address of {net} is in scope for {kind}", kind=kind, address=str(net))
        return kept
    if parse_address(text) is not None:
        require(store, run_id, scope, kind, address=text, port=port)
        return [Target(None, str(parse_address(text)))]
    state, why = scope.net.host_state(text)
    if state != IN_SCOPE:
        raise refuse(store, run_id, why, kind=kind, host=text)
    host = text.lower().rstrip(".")
    p = pin(store, run_id, host, resolver)
    if not p["addresses"] and resolver is None:      # this workstation does not know the name: ask the manifest's resolver
        p = pin(store, run_id, host, lambda h: manifest_resolver(store, run_id, scope, h))
    if not p["addresses"]:
        raise OpError(f"{host} does not resolve to an address", "unresolved")
    out, last = [], ""
    for address in p["addresses"]:
        ok, last_why = scope.net.check(kind, host=host, address=address, port=port, names=p["names"])
        if ok:
            out.append(Target(host, address, list(p["names"])))
        else:
            last = last_why
            store.emit(run_id, "scope.blocked", {"via": "netscope", "code": "out_of_scope", "reason": last_why[:400],
                                                 "kind": kind, "host": host, "address": address, "port": port})
    if not out:
        raise OpError(last or f"no address of {host} may be reached", "out_of_scope")
    return out


# ----------------------------------------------------------------------------- noise budget
def charge(store: Store, run_id: str, scope, host: str, units: int) -> int:
    """Count `units` probes against a host's noise budget (network.noise.per_host_requests). Refuses over it."""
    limit = int(scope.net.noise["per_host_requests"])
    with store.tx():                                    # read, check and write under one lock
        row = store.conn.execute("SELECT requests FROM net_usage WHERE run_id=? AND host=?",
                                 (run_id, host)).fetchone()
        used = int(row["requests"]) if row else 0
        fits = used + units <= limit
        if fits:
            store.insert("net_usage", {"run_id": run_id, "host": host, "requests": used + units}, replace=True)
    if not fits:
        raise refuse(store, run_id, f"the noise budget for {host} would be exceeded ({used} used + {units} > {limit} "
                     "probes, network.noise.per_host_requests)", "budget_exhausted", host=host)
    return used + units


def rate_for(scope, wanted: int | None = None) -> int:
    """Packets per second for this operation: the manifest's per-host cap, never more."""
    cap = int(scope.net.noise["per_host_rate"])
    return max(1, min(int(wanted or cap), cap))


# ----------------------------------------------------------------------------- firewall plan and the container
@dataclass
class Egress:
    rules: list[tuple[str, str, int, int]] = field(default_factory=list)      # address, tcp|udp, low, high
    hosts: dict[str, str] = field(default_factory=dict)                       # name -> pinned address (/etc/hosts)
    rate: int = 0
    _seen: set = field(default_factory=set, repr=False)

    def allow(self, address: str, port_low: int, port_high: int | None = None, protocol: str = "tcp",
              host: str | None = None) -> None:
        rule = (str(address), protocol, int(port_low), int(port_high or port_low))
        if rule not in self._seen:
            self._seen.add(rule)
            self.rules.append(rule)
        if host:
            self.hosts.setdefault(host, str(address))

    def gate_args(self) -> list[str]:
        out = ["--rate", str(self.rate)] if self.rate else []
        for addresses, protocol, ranges in self.groups():
            shown = ",".join(f"[{a}]" if ":" in a else a for a in addresses)
            out += ["--allow", f"{shown}/{protocol}/" + ",".join(str(lo) if lo == hi else f"{lo}-{hi}"
                                                                 for lo, hi in ranges)]
        return out

    def groups(self) -> list[tuple[list[str], str, list[tuple[int, int]]]]:
        """Addresses that share a protocol, an IP version and the same port ranges, as one firewall group."""
        per: dict[tuple[str, str], list[tuple[int, int]]] = {}
        for address, protocol, lo, hi in self.rules:
            per.setdefault((address, protocol), []).append((lo, hi))
        merged: dict[tuple, list[str]] = {}
        for (address, protocol), ranges in per.items():
            merged.setdefault((protocol, ":" in address, tuple(sorted(ranges))), []).append(address)
        return [(addresses, key[0], list(key[2])) for key, addresses in merged.items()]

    def summary(self, limit: int = 40) -> list[str]:
        """What the firewall lets through, short enough for an evidence record."""
        out = []
        for addresses, protocol, ranges in self.groups():
            ports = ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges)
            shown = ",".join(addresses[:8]) + (f" (+{len(addresses) - 8} more)" if len(addresses) > 8 else "")
            out.append(f"{shown} {protocol} {ports if len(ports) <= 400 else ports[:400] + '...'}")
        return out[:limit]


def spans(ports: Iterable[int]) -> list[tuple[int, int]]:
    """Sorted ports as inclusive ranges: [80, 81, 82, 443] -> [(80, 82), (443, 443)]."""
    out: list[tuple[int, int]] = []
    for p in sorted(set(int(x) for x in ports)):
        if out and p == out[-1][1] + 1:
            out[-1] = (out[-1][0], p)
        else:
            out.append((p, p))
    return out


def plan(found: Iterable[Target], ports: Iterable[int], rate: int = 0, protocol: str = "tcp") -> Egress:
    egress = Egress(rate=rate)
    ranges = spans(ports)
    for t in found:
        for lo, hi in ranges:
            egress.allow(t.address, lo, hi, protocol, t.host)
    needed = sum(len(a) + len(r) for a, _, r in egress.groups())
    if needed > MAX_RULES:
        raise OpError(f"this operation needs {needed} firewall rules (limit {MAX_RULES}); scan fewer addresses at a "
                      "time", "bad_input")
    return egress


def docker_args(cfg: dict, run_id: str, name: str, work: Path, egress: Egress, command: list[str]) -> list[str]:
    """`docker run` arguments of one gated tool. Root with three capabilities only until netgate.py has locked the
    network down; the tool itself runs as 1000:1000 with none."""
    out = ["run", "--rm", "--pull", "never", "--name", name, "--label", f"airt.run={runner.run_hash(run_id)}",
           "--label", "airt.role=gated", "--network", gate_network(), "--dns", "127.0.0.1",
           "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "SETUID", "--cap-add", "SETGID",
           "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/run",  # noqa: S108
           "--user", "0:0", "--pids-limit", str(cfg["pids"]), "--memory", cfg["memory"], "--memory-swap",
           cfg["memory"], "--cpus", str(cfg["cpus"]), "-v", f"{work}:{runner.WORK_MOUNT}", "-w", runner.WORK_MOUNT,
           "-e", f"HOME={runner.WORK_MOUNT}", "-e", "PYTHONIOENCODING=utf-8"]
    if not any(":" in rule[0] for rule in egress.rules):     # no IPv6 target: the container gets no IPv6 at all
        out += ["--sysctl", "net.ipv6.conf.all.disable_ipv6=1"]
    for host, address in sorted(egress.hosts.items()):
        out += ["--add-host", f"{host}:{address}"]
    return out + [cfg["image"], "python", GATE_SCRIPT, "--uid", "1000", "--gid", "1000", *egress.gate_args(),
                  "--", *command]


def split_report(text: str) -> tuple[str, dict | None]:
    """Tool output without the netgate trailer, and the trailer ({dropped, accepted, exit}) if it is there."""
    report = None
    kept = []
    for line in text.splitlines():
        if line.startswith(MARK):
            try:
                report = json.loads(line[len(MARK):])
            except ValueError:
                pass
        else:
            kept.append(line)
    return "\n".join(kept), report


def gate_network() -> str:
    """The docker network gated tools start on: `bridge`, or the one named by runner.gate_network in config.yaml
    (a lab's own network). The firewall inside the container is what limits where packets go, on either."""
    from .common import load_config
    name = str((load_config().get("runner") or {}).get("gate_network") or "bridge").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name) or name in ("host", "none"):
        raise OpError("config.yaml: runner.gate_network must be the name of a docker bridge network", "bad_config")
    return name


def runtime() -> runner.Runtime:
    """Network tools never run on the host: without the container runner there is no firewall to hold them."""
    cfg = runner.config()
    if cfg["mode"] != "docker":
        raise OpError("network tools run only in the sealed container (runner.mode: docker in config.yaml, image "
                      "built with setup.ps1 -Runner). Nothing was run; AIRT will not run them on the host",
                      "isolation_unavailable")
    return runner.runtime(cfg)


def run_gated(store: Store, run_id: str, egress: Egress, command: list[str], timeout: int,
              rt: runner.Runtime | None = None) -> dict:
    """Run one tool behind the firewall. Returns exit code, output, the firewall report and what was run."""
    if not egress.rules:
        raise OpError("no address and port pair to allow; nothing was run", "bad_input")
    rt = rt or runtime()
    work = store.data_root / "workspace" / run_id
    work.mkdir(parents=True, exist_ok=True)
    name = f"airt-gated-{runner.run_hash(run_id)}-{uuid.uuid4().hex[:8]}"
    args = docker_args(rt.cfg, run_id, name, work, egress, command)
    p = subprocess.Popen([rt.binary, *args], cwd=str(work), env=dict(os.environ), stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    timed_out = False
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        runner.docker(rt.binary, ["kill", name], timeout=20)
        p.kill()
        out, err = p.communicate()
        runner.docker(rt.binary, ["rm", "-f", name], timeout=30)
    stderr, report = split_report((err or b"").decode("utf-8", "replace"))
    if p.returncode == GATE_FAIL and report is None:
        raise OpError("the gated container could not lock its network down, so the tool was not started: "
                      + (re.sub(r"\s+", " ", stderr)[-300:] or "no message"), "isolation_unavailable")
    dropped = int((report or {}).get("dropped") or 0)
    if dropped:
        store.emit(run_id, "scope.blocked", {"via": "netgate", "code": "firewall_drop", "dropped_packets": dropped,
                                             "reason": "the container firewall dropped packets to addresses or "
                                                       "ports outside this operation's allow list",
                                             "tool": command[0]})
    return {"exit_code": p.returncode, "timed_out": timed_out, "stdout": (out or b"").decode("utf-8", "replace"),
            "stderr": stderr, "firewall": report, "container": {"image": rt.image, "image_id": rt.image_id,
                                                                "name": name, "network": "bridge (gated)"},
            "command": command, "allowed": egress.summary(), "rate": egress.rate}
