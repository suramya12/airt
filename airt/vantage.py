"""Vantages: the network positions AIRT measures reach from.

A vantage is a place in the client's network that the client authorized AIRT to measure from. Every run has the
machine AIRT runs on (`local`). A manifest may declare more, each with its own authorization reference, the range
it may reach and a probe budget. The approval popup names them; nothing here sends a packet.

AIRT never creates a vantage. A system behind a finding stays an untaken step (`paths.record_stop_line`) until the
client provisions it and the analyst approves a scope amendment that adds it. See docs/DESIGN-reach.md.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .common import OpError
from .netscope import Network, _networks, _ports, parse_address

LOCAL = "local"                      # the machine AIRT runs on: every run has it, and it needs no authorization
KINDS = (LOCAL, "agent")
TRANSPORTS = ("ssh", "runner")       # how AIRT reaches an agent vantage the client started for it
NAME_MAX, REF_MAX = 40, 120
MAX_VANTAGES, MAX_TARGET_ADDRESSES, MAX_PORTS = 8, 4096, 64
DEFAULT_PROBES, MAX_PROBES = 2000, 20000
LOCAL_NOTE = "the machine AIRT runs on"


def _bad(message: str) -> OpError:
    return OpError(f"manifest vantages: {message}", "bad_manifest")


def _name(value: Any) -> str:
    text = " ".join(str(value or "").split())
    if not text or len(text) > NAME_MAX:
        raise _bad(f"each vantage needs a name of 1 to {NAME_MAX} characters")
    if not all(c.isalnum() or c in "-_." for c in text):
        raise _bad(f"vantage name '{text[:40]}' may hold letters, digits, '-', '_' and '.' only")
    return text


@dataclass(frozen=True)
class Vantage:
    """One authorized position. `targets` and `ports` bound what may be measured from it, inside the run's scope."""
    name: str
    kind: str
    address: str | None = None
    transport: str | None = None
    authorization: str | None = None
    targets: tuple[Network, ...] = ()
    ports: tuple[int, ...] = ()
    max_probes: int = DEFAULT_PROBES
    note: str = ""

    @property
    def is_local(self) -> bool:
        return self.kind == LOCAL

    def covers(self, address: Any, port: Any = None) -> bool:
        """Is this address (and port) inside what the analyst approved for this vantage? The run's own scope check
        still runs on top of this; a vantage narrows, it never widens."""
        addr = parse_address(address)
        if addr is None or not any(addr in net for net in self.targets):
            return False
        return port is None or int(port) in self.ports

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "address": self.address, "transport": self.transport,
                "authorization": self.authorization, "targets": [str(n) for n in self.targets],
                "target_addresses": sum(n.num_addresses for n in self.targets), "ports": list(self.ports),
                "max_probes": self.max_probes, "note": self.note}

    def popup_line(self) -> str:
        if self.is_local:
            return f"{self.name} ({LOCAL_NOTE}): the origins and addresses of this scope"
        where = ", ".join(str(n) for n in self.targets)
        ports = ", ".join(str(p) for p in self.ports)
        return (f"{self.name} ({self.transport} to {self.address}, authorized by {self.authorization}): "
                f"measures {where} on ports {ports}, at most {self.max_probes} probes")


def _targets(raw: Any, net) -> tuple[Network, ...]:
    listed = raw if isinstance(raw, (list, tuple)) else [raw]
    found = _networks([v for v in listed if v not in (None, "")], "a vantage's reach.targets")
    if not found:
        raise _bad("an agent vantage needs reach.targets: the addresses it may measure")
    if not net.nets:
        raise _bad("reach.targets must sit inside the manifest's network.addresses, and this manifest lists none")
    for want in found:
        if not any(want.subnet_of(have) for have in net.nets if want.version == have.version):
            raise _bad(f"reach.targets {want} is not inside the manifest's network.addresses")
        if any(want.version == bad.version and want.subnet_of(bad) for bad in net.ex_nets):
            raise _bad(f"reach.targets {want} is inside an excluded range")
        # An exclusion that covers part of the range stands: the run's scope check refuses those addresses at
        # probe time. A vantage narrows what may be measured; it never widens the scope.
    total = sum(n.num_addresses for n in found)
    if total > MAX_TARGET_ADDRESSES:
        raise _bad(f"reach.targets holds {total} addresses; {MAX_TARGET_ADDRESSES} is the most one vantage may take")
    return tuple(found)


def _vantage_ports(raw: Any, net) -> tuple[int, ...]:
    listed = raw if isinstance(raw, (list, tuple)) else [raw]
    spans = _ports([v for v in listed if v not in (None, "")], "a vantage's reach.ports")
    found: list[int] = []
    for lo, hi in spans:
        found.extend(range(lo, hi + 1))
    found = sorted(dict.fromkeys(found))
    if not found:
        raise _bad("an agent vantage needs reach.ports: the ports it may probe")
    if len(found) > MAX_PORTS:
        raise _bad(f"reach.ports holds {len(found)} ports; {MAX_PORTS} is the most one vantage may take")
    for port in found:
        ok, why = net.port_allowed(port)
        if not ok:
            raise _bad(f"reach.ports {port} is outside the manifest's network.ports ({why})")
    return tuple(found)


def _one(raw: Any, net) -> Vantage:
    if not isinstance(raw, dict):
        raise _bad("each entry must be a mapping (name, kind, address, transport, authorization, reach)")
    unknown = set(raw) - {"name", "kind", "address", "transport", "authorization", "reach", "note"}
    if unknown:
        raise _bad(f"unknown key(s) {sorted(unknown)}")
    name, kind = _name(raw.get("name")), str(raw.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise _bad(f"vantage '{name}': kind must be one of {list(KINDS)}")
    note = " ".join(str(raw.get("note") or "").split())[:NAME_MAX * 3]
    if kind == LOCAL:
        for key in ("address", "transport", "authorization", "reach"):
            if raw.get(key) not in (None, "", {}, []):
                raise _bad(f"vantage '{name}' is the machine AIRT runs on, so it takes no {key}")
        return Vantage(name=name, kind=LOCAL, note=note or LOCAL_NOTE)
    transport = str(raw.get("transport") or "").strip().lower()
    if transport not in TRANSPORTS:
        raise _bad(f"vantage '{name}': transport must be one of {list(TRANSPORTS)}")
    address = str(raw.get("address") or "").strip()
    if parse_address(address) is None:
        raise _bad(f"vantage '{name}': address must be one IP address of the host the client provisioned")
    reference = " ".join(str(raw.get("authorization") or "").split())
    if not 1 <= len(reference) <= REF_MAX:
        raise _bad(f"vantage '{name}': authorization must name the client's own reference for this position "
                   f"(1 to {REF_MAX} characters). AIRT measures from a position the client provisioned, never one "
                   "it reached by itself")
    reach = raw.get("reach")
    if not isinstance(reach, dict) or set(reach) - {"targets", "ports", "max_probes"}:
        raise _bad(f"vantage '{name}': reach must be a mapping with targets, ports and an optional max_probes")
    probes = reach.get("max_probes", DEFAULT_PROBES)
    if isinstance(probes, bool) or not isinstance(probes, int) or not 1 <= probes <= MAX_PROBES:
        raise _bad(f"vantage '{name}': reach.max_probes must be a whole number from 1 to {MAX_PROBES}")
    return Vantage(name=name, kind=kind, address=address, transport=transport, authorization=reference,
                   targets=_targets(reach.get("targets"), net), ports=_vantage_ports(reach.get("ports"), net),
                   max_probes=probes, note=note)


def parse(block: Any, net) -> tuple[Vantage, ...]:
    """The manifest's `vantages` section. Every run keeps the local vantage, declared or not, and it comes first."""
    if block in (None, "", [], {}):
        return (Vantage(name=LOCAL, kind=LOCAL, note=LOCAL_NOTE),)
    if not isinstance(block, (list, tuple)):
        raise _bad("must be a list of positions AIRT may measure from")
    if len(block) > MAX_VANTAGES:
        raise _bad(f"{len(block)} positions listed; {MAX_VANTAGES} is the most one run may take")
    found = [_one(raw, net) for raw in block]
    names = [v.name for v in found]
    if len(set(names)) != len(names):
        raise _bad("two positions share a name; each one needs its own")
    locals_ = [v for v in found if v.is_local]
    if len(locals_) > 1:
        raise _bad("only one position may be the machine AIRT runs on")
    addresses = [v.address for v in found if v.address]
    if len(set(addresses)) != len(addresses):
        raise _bad("two positions share an address; each one needs its own")
    rest = [v for v in found if not v.is_local]
    return tuple([locals_[0] if locals_ else Vantage(name=LOCAL, kind=LOCAL, note=LOCAL_NOTE)] + rest)


def by_name(vantages: Iterable[Vantage], name: Any) -> Vantage:
    listed = list(vantages)
    want = " ".join(str(name or "").split())
    for v in listed:
        if v.name == want or (not want and v.is_local):       # no name: the machine AIRT runs on, whatever it is called
            return v
    known = ", ".join(v.name for v in listed)
    raise OpError(f"unknown vantage '{want or LOCAL}'; this run measures from: {known}", "unknown_vantage")


def popup_block(vantages: Iterable[Vantage]) -> dict:
    """What the approval popup says about the positions this run measures from."""
    listed = list(vantages)
    agents = [v for v in listed if not v.is_local]
    return {"count": len(listed), "agents": len(agents), "lines": [v.popup_line() for v in listed],
            "note": ("AIRT measures reach from these positions and no others. It never moves itself to a new "
                     "position: adding one needs a scope amendment with the client's authorization."
                     if agents else "AIRT measures reach from this computer only.")}
