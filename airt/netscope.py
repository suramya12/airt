"""Network scope: the hostnames, addresses, ports and protocols of an engagement (manifest block `network`).

    network:
      hosts: [app.lab.test, "*.lab.test"]       # exact names, or *.suffix for every name below it
      addresses: [10.20.0.0/24, 192.0.2.10]     # single addresses and CIDR ranges
      ports: [80, 443, "8000-8100"]
      protocols: [http, tls, dns, tcp]
      exclude: {hosts: [mail.lab.test], addresses: [10.20.0.7], ports: [25]}
      shared_addresses: [192.0.2.10]            # CDN or shared-hosting addresses that may be scanned by address
      recon: {passive_discovery: true, dns: true, port_scan: {profile: top100, rate: 50}}
      resolver: 10.20.0.2                       # DNS server resolve_dns asks (default: a public resolver)
      noise: {per_host_rate: 50, per_host_requests: 20000}

A manifest without the block keeps its old meaning: web and TLS requests to the hosts and ports of its origins.
Exclusions always win over inclusions. A host or address nobody listed is `discovered_unapproved`: it gets no
active traffic until a scope amendment (an approval popup) adds it. The state is computed from the manifest on
every check, so there is one source of truth and nothing to keep in step.
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Union

import yaml

from .common import OpError

IN_SCOPE, UNAPPROVED, OUT_OF_SCOPE = "in_scope", "discovered_unapproved", "out_of_scope"
PROTOCOLS = ("http", "tls", "dns", "tcp")
# What an operation does on the wire -> the protocol the manifest must allow for it.
KIND_PROTOCOL = {"web": "http", "tls": "tls", "dns": "dns", "scan": "tcp"}
LEGACY_PROTOCOLS = ("http", "tls")
MAX_RANGE = 65536                                   # addresses one entry may hold (a /16)
MAX_ENTRIES = 200
PROFILES = ("top100", "top1000", "full")
GUESS_CAP = 1000          # the most host names one run may guess (recon.dns.guess_names)
POWERS = ("passive_discovery", "dns", "port_scan", "tls_audit", "web_probe", "content_discovery",
          "default_credentials", "cloud_checks", "template_scan")
RATE_CAP = 1000                                     # packets per second a manifest may ask for
DEFAULT_RATE = 50
CATALOG = Path(__file__).resolve().parent / "catalog" / "third-party.yaml"
_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
_METADATA = ipaddress.ip_address("169.254.169.254")
# Ranges that are somebody's own network, never a public target: the private blocks, carrier NAT, unique local IPv6.
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                              "fc00::/7")]
# Set aside by the standards: "this network", protocol assignments, benchmarking, class E, old site-local IPv6.
_RESERVED = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
                                               "fec0::/10")]

Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _bad(message: str) -> OpError:
    return OpError(f"manifest network: {message}", "bad_manifest")


def parse_address(value: Any) -> Address | None:
    """An IP address, or None when the text is not one (brackets around IPv6 are accepted). An IPv4 address
    written as IPv6 (::ffff:203.0.113.5) comes back as that IPv4 address: it reaches the same machine, so every
    rule (exclusions, listed ranges, special addresses, shared providers) must see it as one."""
    text = str(value).strip().strip("[]")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def normalize_host(value: Any) -> str:
    """Lower case, no trailing dot, IDNA for non-ASCII labels. Raises ValueError for anything that is not a name."""
    text = str(value).strip().rstrip(".").lower()
    if not text or len(text) > 253 or parse_address(text) is not None:
        raise ValueError(f"'{str(value)[:80]}' is not a hostname")
    try:
        text = text.encode("idna").decode("ascii") if not text.isascii() else text
    except UnicodeError:
        raise ValueError(f"'{str(value)[:80]}' is not a hostname")
    if not all(_LABEL.fullmatch(part) for part in text.split(".")):
        raise ValueError(f"'{str(value)[:80]}' is not a hostname")
    return text


class HostRule:
    """One entry of network.hosts: an exact name, or `*.suffix` for every name below the suffix (not the suffix)."""

    def __init__(self, text: str):
        raw = str(text).strip().lower().rstrip(".")
        self.wildcard = raw.startswith("*.")
        try:
            self.name = normalize_host(raw[2:] if self.wildcard else raw)
        except ValueError as e:
            raise _bad(str(e))
        if "*" in self.name:
            raise _bad(f"'{text}': a wildcard is only allowed as the first label (*.example.com)")
        if self.wildcard and self.name.count(".") < 1:
            raise _bad(f"'{text}': a wildcard needs a registered domain below it (*.example.com, never *.com)")
        self.text = ("*." if self.wildcard else "") + self.name

    def matches(self, host: str) -> bool:
        return host.endswith("." + self.name) if self.wildcard else host == self.name


def _networks(values: Iterable, what: str) -> list[Network]:
    out: list[Network] = []
    for v in values:
        try:
            net = ipaddress.ip_network(str(v).strip(), strict=False)
        except ValueError:
            raise _bad(f"{what} entry '{str(v)[:60]}' is not an address or CIDR range")
        if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96:
            mapped = net.network_address.ipv4_mapped
            if mapped is not None:
                net = ipaddress.IPv4Network((mapped, net.prefixlen - 96))
        if net.num_addresses > MAX_RANGE:
            raise _bad(f"{what} entry {net} holds more than {MAX_RANGE} addresses; split it into /16 or smaller")
        out.append(net)
    return out


def _ports(values: Iterable, what: str) -> list[tuple[int, int]]:
    out = []
    for v in values:
        m = re.fullmatch(r"\s*(\d{1,5})\s*(?:-\s*(\d{1,5})\s*)?", str(v))
        if not m:
            raise _bad(f"{what} entry '{str(v)[:40]}' is not a port or a range like 8000-8100")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= lo <= hi <= 65535):
            raise _bad(f"{what} entry '{str(v)[:40]}' is outside 1-65535")
        out.append((lo, hi))
    return out


def _listed(block: dict, key: str) -> list:
    value = block.get(key) or []
    if not isinstance(value, (list, tuple)) or len(value) > MAX_ENTRIES:
        raise _bad(f"{key} must be a list of at most {MAX_ENTRIES} entries")
    return list(value)


def _truthy(v: Any) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")


class NetScope:
    def __init__(self, block: Any, origins: Iterable[str]):
        self.explicit = block is not None
        block = block or {}
        if not isinstance(block, dict):
            raise _bad("must be a mapping (hosts, addresses, ports, protocols, exclude, recon)")
        unknown = set(block) - {"hosts", "addresses", "ports", "protocols", "exclude", "shared_addresses", "recon",
                                "noise", "resolver"}
        if unknown:
            raise _bad(f"unknown key(s) {sorted(unknown)}")
        ex = block.get("exclude") or {}
        if not isinstance(ex, dict) or set(ex) - {"hosts", "addresses", "ports"}:
            raise _bad("exclude must be a mapping with hosts, addresses and ports")
        self.hosts = [HostRule(h) for h in _listed(block, "hosts")]
        self.nets = _networks(_listed(block, "addresses"), "addresses")
        self.ports = _ports(_listed(block, "ports"), "ports")
        self.ex_hosts = [HostRule(h) for h in _listed(ex, "hosts")]
        self.ex_nets = _networks(_listed(ex, "addresses"), "exclude.addresses")
        self.ex_ports = _ports(_listed(ex, "ports"), "exclude.ports")
        protocols = [str(p).strip().lower() for p in (block.get("protocols") or LEGACY_PROTOCOLS)]
        if not set(protocols) <= set(PROTOCOLS):
            raise _bad(f"protocols must be from {list(PROTOCOLS)}")
        self.protocols = frozenset(protocols)
        self.shared: set[Address] = set()
        for v in _listed(block, "shared_addresses"):
            addr = parse_address(v)
            if addr is None:
                raise _bad(f"shared_addresses entry '{str(v)[:60]}' is not a single address")
            self.shared.add(addr)
        self.origin_ports: dict[str, set[int]] = {}
        for origin in origins:                       # scheme://host:port (already normalized by scope.origin_of)
            host, _, port = origin.split("://", 1)[1].rpartition(":")
            host = host.strip("[]")
            self.origin_ports.setdefault(host, set()).add(int(port))
            addr = parse_address(host)
            if addr is not None:
                self.nets.append(ipaddress.ip_network(addr))
            else:
                self.hosts.append(HostRule(host))
            self.ports.append((int(port), int(port)))
            if self._excluded_host(host) or (addr is not None and self._excluded_address(addr)):
                raise _bad(f"{host} is an origin and is also excluded; remove one of the two")
        self.resolver: str | None = None            # the DNS server resolve_dns asks (a lab's own, for example)
        if block.get("resolver") not in (None, ""):
            addr = parse_address(block["resolver"])
            if addr is None:
                raise _bad("resolver must be one IP address")
            self.resolver = str(addr)
        self.recon = self._recon(block.get("recon") or {})
        noise = block.get("noise") or {}
        if not isinstance(noise, dict):
            raise _bad("noise must be a mapping (per_host_rate, per_host_requests)")
        self.noise = {"per_host_rate": self._rate(noise.get("per_host_rate", DEFAULT_RATE), "noise.per_host_rate"),
                      "per_host_requests": max(1, int(noise.get("per_host_requests", 20000)))}

    # ------------------------------------------------------------------ recon powers
    @staticmethod
    def _rate(value: Any, what: str) -> int:
        try:
            rate = int(value)
        except (TypeError, ValueError):
            raise _bad(f"{what} must be a whole number")
        if not 1 <= rate <= RATE_CAP:
            raise _bad(f"{what} must be between 1 and {RATE_CAP}")
        return rate

    def _recon(self, raw: Any) -> dict:
        if not isinstance(raw, dict) or set(raw) - set(POWERS):
            raise _bad(f"recon must be a mapping with keys from {list(POWERS)}")
        out: dict[str, Any] = {name: False for name in POWERS}
        for name, value in raw.items():
            if name == "port_scan" and isinstance(value, dict):
                profile = str(value.get("profile", "top100")).lower()
                if profile not in PROFILES:
                    raise _bad(f"recon.port_scan.profile must be one of {list(PROFILES)}")
                out[name] = {"profile": profile, "rate": self._rate(value.get("rate", DEFAULT_RATE), "recon.port_scan.rate")}
            elif name == "port_scan" and _truthy(value):
                out[name] = {"profile": "top100", "rate": DEFAULT_RATE}
            elif name == "dns" and isinstance(value, dict):
                if set(value) - {"guess_names"}:
                    raise _bad("recon.dns takes true, or a mapping with guess_names")
                try:
                    guesses = int(value.get("guess_names") or 0)
                except (TypeError, ValueError):
                    raise _bad("recon.dns.guess_names must be a whole number")
                if not 0 <= guesses <= GUESS_CAP:
                    raise _bad(f"recon.dns.guess_names must be between 0 and {GUESS_CAP}")
                out[name] = {"guess_names": guesses}
            else:
                out[name] = _truthy(value)
        if out["port_scan"] and "tcp" not in self.protocols:
            raise _bad("recon.port_scan needs tcp in protocols")
        if out["dns"] and "dns" not in self.protocols:
            raise _bad("recon.dns needs dns in protocols")
        if out["tls_audit"] and "tls" not in self.protocols:
            raise _bad("recon.tls_audit needs tls in protocols")
        if out["web_probe"] and "http" not in self.protocols:
            raise _bad("recon.web_probe needs http in protocols")
        return out

    def requested_powers(self) -> list[str]:
        return [name for name in POWERS if self.recon[name]]

    # ------------------------------------------------------------------ states
    def _excluded_host(self, host: str) -> bool:
        return any(r.matches(host) for r in self.ex_hosts)

    def _excluded_address(self, addr: Address) -> bool:
        return any(addr.version == n.version and addr in n for n in self.ex_nets)

    def excluded_among(self, addresses: Iterable[Any]) -> str | None:
        """The first of these addresses that an exclusion covers, else None."""
        for value in addresses:
            addr = parse_address(value)
            if addr is not None and self._excluded_address(addr):
                return str(addr)
        return None

    def host_state(self, host: Any) -> tuple[str, str]:
        try:
            name = normalize_host(host)
        except ValueError as e:
            return OUT_OF_SCOPE, str(e)
        if self._excluded_host(name):
            return OUT_OF_SCOPE, f"host {name} is excluded by the manifest"
        if any(r.matches(name) for r in self.hosts):
            return IN_SCOPE, f"host {name} is in scope"
        return UNAPPROVED, f"host {name} is not listed in the scope; it needs the analyst's approval first"

    def address_state(self, value: Any) -> tuple[str, str]:
        addr = parse_address(value)
        if addr is None:
            return OUT_OF_SCOPE, f"'{str(value)[:60]}' is not an address"
        if self._excluded_address(addr):
            return OUT_OF_SCOPE, f"address {addr} is excluded by the manifest"
        if any(addr.version == n.version and addr in n for n in self.nets):
            return IN_SCOPE, f"address {addr} is in scope"
        return UNAPPROVED, f"address {addr} is not listed in the scope; it needs the analyst's approval first"

    def state(self, value: Any) -> tuple[str, str]:
        """State of a host name or an address, whichever the text is."""
        return self.address_state(value) if parse_address(value) is not None else self.host_state(value)

    def port_allowed(self, port: Any, host: str | None = None) -> tuple[bool, str]:
        try:
            p = int(port)
        except (TypeError, ValueError):
            return False, f"'{port}' is not a port"
        if any(lo <= p <= hi for lo, hi in self.ex_ports):
            return False, f"port {p} is excluded by the manifest"
        if not self.explicit and host is not None:      # old manifests: only the ports of that host's own origins
            ok = p in self.origin_ports.get(host, set())
            return ok, f"port {p} is in scope" if ok else f"{host}:{p} is not an in-scope origin"
        if any(lo <= p <= hi for lo, hi in self.ports):
            return True, f"port {p} is in scope"
        return False, f"port {p} is not in network.ports"

    def allowed_ports(self, candidates: Iterable[int]) -> list[int]:
        return [p for p in candidates if self.port_allowed(p)[0]]

    # ------------------------------------------------------------------ the one check
    def check(self, kind: str, host: Any = None, address: Any = None, port: Any = None,
              names: Iterable[str] = ()) -> tuple[bool, str]:
        """May an operation of this kind (web, tls, dns, scan) reach this host and/or address on this port?
        `names` are other names of the address (a CNAME chain, a reverse name) for the third-party guard."""
        protocol = KIND_PROTOCOL.get(kind)
        if protocol is None:
            return False, f"unknown traffic kind '{kind}'"
        if protocol not in self.protocols:
            return False, f"protocol {protocol} is not allowed by the manifest (network.protocols)"
        name = None
        if host not in (None, ""):
            if parse_address(host) is not None:
                address, host = host, None
            else:
                state, why = self.host_state(host)
                if state != IN_SCOPE:
                    return False, why
                name = normalize_host(host)
        if address not in (None, ""):
            addr = parse_address(address)
            if addr is None:
                return False, f"'{str(address)[:60]}' is not an address"
            if self._excluded_address(addr):
                return False, f"address {addr} is excluded by the manifest"
            listed = any(addr.version == n.version and addr in n for n in self.nets)
            local_name = name is not None and (name == "localhost" or name.endswith(".localhost"))
            if not listed and special_address(addr) and not (local_name and addr.is_loopback):
                return False, (f"address {addr} is a {special_address(addr)} address; a hostname that points at one "
                               "is refused unless the manifest lists the address")
            if name is None and not listed:
                return False, f"address {addr} is not listed in the scope; it needs the analyst's approval first"
            owner = third_party(addr, names)
            if owner and owner["kind"] == "cloud" and listed:
                owner = None                     # a public cloud address the manifest lists is the client's own
            if owner and addr not in self.shared:
                if kind == "scan" and owner["kind"] == "cloud":
                    return False, (f"address {addr} is in the address space of {owner['provider']} (matched by "
                                   f"{owner['via']}), where an address can be a shared front end. Only a hostname "
                                   "led here, so port scans are refused. Web requests to the approved hostname stay "
                                   "allowed; to scan this address the manifest must list it in network.addresses")
                if kind == "scan":
                    return False, (f"address {addr} belongs to {owner['provider']} ({owner['kind']}, matched by "
                                   f"{owner['via']}): it is shared with other customers, so port scans are refused. "
                                   "Web requests to the approved hostname stay allowed; to scan this address the "
                                   "manifest must name it in network.shared_addresses")
                if name is None:
                    return False, (f"address {addr} belongs to {owner['provider']} ({owner['kind']}); reach it "
                                   "through its approved hostname, not by address")
        elif name is None:
            return False, "no host or address given"
        if port not in (None, "") and kind != "dns":
            ok, why = self.port_allowed(port, name)
            if not ok:
                return False, why
        return True, "in scope"

    def describe(self) -> dict:
        """Plain numbers for the approval popup and authz_status."""
        def spans(items: list[tuple[int, int]]) -> list[str]:
            return [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in dict.fromkeys(items)]
        return {"hosts": list(dict.fromkeys(r.text for r in self.hosts)),
                "addresses": [str(n) for n in dict.fromkeys(self.nets)],
                "address_count": sum(n.num_addresses for n in dict.fromkeys(self.nets)),
                "ports": spans(self.ports), "protocols": sorted(self.protocols),
                "excluded": {"hosts": [r.text for r in self.ex_hosts], "addresses": [str(n) for n in self.ex_nets],
                             "ports": spans(self.ex_ports)},
                "shared_addresses": sorted(str(a) for a in self.shared), "powers": self.requested_powers(),
                "port_scan": self.recon["port_scan"] or None, "noise": dict(self.noise)}


def special_address(addr: Address) -> str | None:
    """Loopback, link-local, cloud metadata, multicast, unspecified, private and reserved addresses: never a target
    by accident. A name that points at one is refused unless the manifest lists the address, so a target's DNS
    cannot aim the tester at the tester's own network."""
    if addr == _METADATA:
        return "cloud metadata"
    for flag, label in (("is_loopback", "loopback"), ("is_link_local", "link-local"), ("is_multicast", "multicast"),
                        ("is_unspecified", "unspecified")):
        if getattr(addr, flag):
            return label
    for nets, label in ((_PRIVATE, "private"), (_RESERVED, "reserved")):
        if any(addr.version == n.version and addr in n for n in nets):
            return label
    if addr.version == 6 and addr.is_reserved:
        return "reserved"
    return None


@lru_cache(maxsize=1)
def _providers() -> list[dict]:
    data = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    out = []
    for name, spec in (data.get("providers") or {}).items():
        out.append({"provider": name, "kind": spec["kind"],
                    "nets": [ipaddress.ip_network(str(c)) for c in spec.get("cidrs") or []],
                    "cname": [str(s).lower().strip(".") for s in spec.get("cname_suffixes") or []],
                    "ptr": [str(s).lower().strip(".") for s in spec.get("ptr_suffixes") or []]})
    return out


def third_party(address: Any, names: Iterable[str] = ()) -> dict | None:
    """The CDN, cloud load balancer or shared host an address belongs to, or None. `names` are the CNAME chain and
    the reverse name, when the caller has them."""
    addr = parse_address(address)
    lowered = [str(n).lower().rstrip(".") for n in names if n]
    for p in _providers():
        if addr is not None and any(addr.version == n.version and addr in n for n in p["nets"]):
            return {"provider": p["provider"], "kind": p["kind"], "via": "its published address range"}
        for n in lowered:
            for suffix in p["cname"] + p["ptr"]:
                if n == suffix or n.endswith("." + suffix):
                    return {"provider": p["provider"], "kind": p["kind"], "via": f"the name {n}"}
    return None
