"""Measured reach: what the position AIRT runs from can connect to, inside the approved scope.

`measure_reach` sweeps in-scope addresses and ports with plain TCP connects, from the gated container (airt/netgate.py)
and nothing else, and stores each result as an edge of the reach map. Six rules keep false positives out (see
docs/DESIGN-reach.md): only a measured answer says reachable; every pair is probed twice, apart in time, and two answers
that disagree make the pair `unstable`; a control pair that must answer is probed first, and a position that fails it
publishes nothing; a refusal (the host sent a reset) and silence (nothing came back) are different results and neither is
called blocked; an open port is a map entry, never a finding; an address that answers alike on many ports or changes its
answers between reads is marked a likely decoy and kept out of the counts.

This release measures from the `local` vantage only (the machine AIRT runs on).
"""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

from . import assets, netgate, recon, recon_parse
from .common import OpError, data_root, now_iso
from .netscope import IN_SCOPE, parse_address
from .ops import op
from .scope import load_manifest
from .store import Store
from .vantage import by_name

EDGE, SWEEP = "reach.edge", "reach.sweep"
PROBED = "recon.measure_reach"       # one activity-ledger action per address of a sweep (airt/scorecard.py)
ANSWERED, REFUSED, NO_ANSWER, UNSTABLE = "answered", "refused", "no_answer", "unstable"
CONFIRM_GAP_S = 2.0                  # seconds between the two passes; tests set it to 0
MAX_PORTS, SILENT_SAMPLE = 64, 50
DECOY_ANSWERED, DECOY_UNSTABLE = 12, 3
MAX_ADDRESSES, MAX_EDGES, MAX_SWEEPS = 200, 500, 20
NOT_BUILT = ("measuring from a provisioned position ({name}) is not built yet: this release measures from the machine "
             "AIRT runs on only. The analyst should run AIRT from that position instead")
NOTE = ("answered: the connection completed. refused: the host sent a reset, so it is up and the port is closed. "
        "no_answer: nothing came back, which says nothing about why (AIRT never calls it blocked). Each pair was probed "
        "twice, apart in time, and only two answers that agree make an edge; a silent pair that was not re-probed is "
        "counted, not published. Reach is a map, not a finding.")
NOTE_UNRELIABLE = ("The control pair (the run's own target) did not answer from this position, so nothing in this sweep "
                   "says anything about the network: no edge was published. Check the position's own connectivity and "
                   "run the sweep again.")
NOTE_BUDGET = "The probe budget ran out before every pair was confirmed, so no edge of this sweep was published."
STOPPED = ("paused", "stopping", "stopped")
NOTE_NO_BASELINE = (" This sweep had no control pair ({why}). A pair that answered or was refused is still a "
                    "measured fact; silence in this sweep establishes nothing, about either the position or the "
                    "network.")
LOOPBACK = ("a loopback address cannot be measured ({shown}): inside the container the probe runs in it means "
            "the container itself, so a sweep of it says nothing about the network. Put the target on a docker "
            "network and name that network in config.yaml as runner.gate_network, or name the position's own "
            "address")
CONTROL_LOOPBACK = ("the control pair, the run's own origin {origin}, is a loopback address, which inside the "
                    "container the probe runs in means the container itself, so its silence says nothing about "
                    "this position")


# ------------------------------------------------------------------ what the probe reads
def _result(state: str | None) -> str:
    """nmap's connect-scan states in AIRT's three words. Only `open` is an answer; `closed` is a reset; every other
    state (filtered, open|filtered, unfiltered, nothing listed) is silence."""
    if state == "open":
        return ANSWERED
    if state == "closed":
        return REFUSED
    return NO_ANSWER


def _spans(text: Any) -> set[int]:
    """The ports of nmap's `ports="1-3,7"` attribute. A part that does not read as ports gives nothing."""
    out: set[int] = set()
    for part in str(text or "").split(","):
        m = re.fullmatch(r"\s*(\d{1,5})(?:-(\d{1,5}))?\s*", part)
        if m and 1 <= int(m.group(1)) <= int(m.group(2) or m.group(1)) <= 65535:
            out.update(range(int(m.group(1)), int(m.group(2) or m.group(1)) + 1))
    return out


def _read(text: str, asked: dict[str, set[int]]) -> tuple[dict[tuple[str, int], tuple[str, float | None]], set[str]]:
    """((address, port) -> (result, latency_ms), the addresses the output reports on) from nmap's XML. The output is
    data: an address or a port nobody asked about is dropped, and a pair the output does not mention is left out
    (the caller counts it as no answer). An asked address with no host entry was not probed at all: the caller
    must not read that as silence."""
    root = recon_parse._xml(text, "nmaprun")
    found: dict[tuple[str, int], tuple[str, float | None]] = {}
    reported: set[str] = set()
    for h in root.findall("host"):
        raw = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        addr = parse_address(raw) if raw else None
        if addr is None or str(addr) not in asked:
            continue
        address = str(addr)
        reported.add(address)
        times, latency = h.find("times"), None
        if times is not None and str(times.get("srtt") or "").isdigit():
            latency = round(int(str(times.get("srtt"))) / 1000, 1)
        listed: dict[int, str] = {}
        for p in h.findall("ports/port"):
            try:
                number = int(p.get("portid") or 0)
            except ValueError:
                continue
            st = p.find("state")
            if (p.get("protocol") or "tcp") == "tcp" and number in asked[address] and st is not None:
                listed[number] = str(st.get("state") or "")
        groups = h.findall("ports/extraports")              # ports nmap folded away, one group for each state
        folded: dict[int, str] = {}
        for g in groups:
            for reason in g.findall("extrareasons"):          # nmap names the ports of a group here
                for port in _spans(reason.get("ports")) & asked[address]:
                    folded[port] = str(g.get("state") or "")
        fill = str(groups[0].get("state") or "") if len(groups) == 1 else None   # one group: the rest share its state
        for port in asked[address]:
            state = listed.get(port, folded.get(port, fill))
            if state is not None:
                result = _result(state)
                found[(address, port)] = (result, latency if result == ANSWERED else None)
    return found, reported


def _ipkey(address: str) -> tuple[int, int]:
    a = ipaddress.ip_address(address)
    return a.version, int(a)


def _shown(address: str, port: int | None = None) -> str:
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def decoy_reason(answered: int, unstable: int) -> str | None:
    """Why an address looks like a decoy, or None. Many answering ports, or answers that change between reads."""
    why = []
    if answered >= DECOY_ANSWERED:
        why.append(f"it answered on {answered} ports ({DECOY_ANSWERED} or more is how a decoy behaves; a real host "
                   "serves a few)")
    if unstable >= DECOY_UNSTABLE:
        why.append(f"its answers changed between the two passes on {unstable} ports")
    return "; ".join(why) or None


# ------------------------------------------------------------------ the probe
class _Sweep:
    """The state of one call: what was sent, what came back, and the raw output kept as evidence."""

    def __init__(self, ctx: recon.Ctx, rate: int, host_of: dict[str, str]):
        self.ctx, self.rate, self.host_of = ctx, rate, host_of
        self.sent = 0
        self.per: dict[str, int] = {}                 # probes sent to each address, for the activity ledger
        self.raw: list[str] = []
        self.facts: dict | None = None

    def probe(self, pairs: list[tuple[str, int]], label: str) -> dict[tuple[str, int], tuple[str, float | None]]:
        """One TCP connect per pair, from the gated container, one run for each set of addresses that share their
        ports. Every pair is charged against its host's noise budget before anything is sent."""
        by_address: dict[str, list[int]] = {}
        for address, port in pairs:
            by_address.setdefault(address, []).append(port)
        groups: dict[tuple[int, tuple[int, ...]], list[str]] = {}      # nmap takes one address family in a run
        for address, wanted in by_address.items():
            groups.setdefault((ipaddress.ip_address(address).version, tuple(sorted(set(wanted)))), []).append(address)
        out: dict[tuple[str, int], tuple[str, float | None]] = {}
        for n, ((family, ports), addresses) in enumerate(sorted(groups.items()), 1):
            self._still_allowed()
            for address in addresses:
                netgate.charge(self.ctx.store, self.ctx.run_id, self.ctx.scope, self.host_of.get(address) or address,
                               len(ports))
            egress = netgate.plan([netgate.Target(None, a) for a in addresses], ports, rate=self.rate)
            args = ["-sT", "-Pn", "-n", "--unprivileged", *(["-6"] if family == 6 else []), "--reason", "-p",
                    recon._spec(list(ports)), "--max-rate", str(self.rate), "--max-retries", "1", "--host-timeout",
                    "30m", "-oX", "-", *addresses]
            timeout = int(min(3600, 180 + len(ports) * len(addresses) * 3 / self.rate))
            result, facts = recon.gated(self.ctx, "nmap", args, egress, timeout)
            self.facts = self.facts or facts
            self.sent += len(ports) * len(addresses)
            for address in addresses:
                self.per[address] = self.per.get(address, 0) + len(ports)
            self.raw.append(f"--- {label}, run {n} of {len(groups)}: {len(addresses)} addresses, ports "
                            f"{recon._spec(list(ports))}\n{result['stdout']}")
            if result.get("timed_out"):
                raise OpError(f"the probe run of {label} timed out; nothing was concluded from it", "tool_unavailable")
            if result.get("exit_code") not in (0, None):
                raise OpError(f"the probe run of {label} ended with exit code {result.get('exit_code')}; nothing was "
                              "concluded from it", "tool_unavailable")
            got, reported = _read(result["stdout"], {a: set(ports) for a in addresses})
            missing = [a for a in addresses if a not in reported]
            if missing:                                    # not probed is not silent: the tool skipped these
                raise OpError(f"the probe run of {label} reports on {len(addresses) - len(missing)} of "
                              f"{len(addresses)} addresses ({missing[0]} is not in it); nothing was concluded from it",
                              "bad_tool_output")
            out.update(got)
        return out

    def _still_allowed(self) -> None:
        """A sweep is several runs, seconds apart. The pause, the engagement window and the approval are checked
        before each one, so a sweep stops where the run was stopped."""
        run = self.ctx.store.get_run(self.ctx.run_id)
        if run["status"] in STOPPED:
            raise OpError(f"run {self.ctx.run_id} is {run['status']}; the sweep stops here", "run_not_active")
        ok, why = self.ctx.scope.check_window()
        if not ok:
            raise OpError(why, "out_of_window")
        netgate.require_power(self.ctx.store, run, self.ctx.scope, "port_scan")


def _control(ctx: recon.Ctx) -> tuple[netgate.Target, int]:
    """The pair that must answer: the address and port of the run's own first origin. A loopback origin is no
    control at all (see measure_reach): in the container the probe runs in, that address is the container."""
    if not ctx.scope.origins:
        raise OpError("the manifest lists no origin, so there is no control pair to check the position with",
                      "bad_state")
    parts = urlsplit(ctx.scope.origins[0])
    host, port = parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)
    try:
        found = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "scan", host, port=port)
    except OpError as e:
        raise OpError(f"the control pair, the run's own origin {ctx.scope.origins[0]}, cannot be probed: {e}", e.code)
    return found[0], port


def _loopback(found: dict[str, netgate.Target]) -> list[str]:
    """The loopback addresses, taken out of the sweep: the probe runs in a container, where 127.0.0.1 is the
    container itself."""
    out = [a for a in found if ipaddress.ip_address(a).is_loopback]
    for a in out:
        found.pop(a)
    return out


def _targets(ctx: recon.Ctx, wanted: Any) -> tuple[list[netgate.Target], str]:
    """Checked targets: the addresses and CIDR ranges the caller named, or the in-scope addresses the run knows."""
    found: dict[str, netgate.Target] = {}
    if wanted in (None, "", []):
        inv = assets.build(ctx.store, ctx.run_id, ctx.scope)
        for h in inv["hosts"]:
            if h["state"] != IN_SCOPE:
                continue
            asks = [h["host"]] if h["host"] else [a["address"] for a in h["addresses"] if a["listed"] and not a["excluded"]]
            for ask in asks:
                try:
                    for t in netgate.targets(ctx.store, ctx.run_id, ctx.scope, "scan", ask):
                        found.setdefault(t.address, t)
                except OpError:
                    continue                                   # a refusal is already in the audit log
        left_out = _loopback(found)
        if not found:
            raise OpError(LOOPBACK.format(shown=", ".join(left_out)) if left_out else
                          "the run knows no in-scope address yet: name targets (addresses or CIDR ranges) or map "
                          "the hosts first (resolve_dns, scan_ports)", "bad_input")
        return list(found.values()), (f"the recon inventory ({len(found)} addresses"
                                      + (f", {len(left_out)} loopback left out" if left_out else "") + ")")
    items = [str(x).strip() for x in (wanted if isinstance(wanted, (list, tuple)) else re.split(r"[,\s]+", str(wanted)))]
    items = [i for i in items if i]
    if not items:
        raise OpError("targets is empty", "bad_input")
    for item in items:
        if "/" not in item and parse_address(item) is None:
            raise OpError(f"'{item[:60]}' is not an address or a CIDR range; targets are addresses and ranges", "bad_input")
        for t in netgate.targets(ctx.store, ctx.run_id, ctx.scope, "scan", item):
            found.setdefault(t.address, t)
    if left_out := _loopback(found):
        raise OpError(LOOPBACK.format(shown=", ".join(left_out)), "bad_input")
    return list(found.values()), ", ".join(items)[:300]


def _ports(ctx: recon.Ctx, wanted: Any, first: netgate.Target) -> list[int]:
    """Checked ports. Named ports are all checked and any refusal is final; the default is the scope's allowed ports,
    the common ones first, at most MAX_PORTS."""
    net = ctx.scope.net
    if wanted in (None, "", []):
        common = net.allowed_ports(recon.profile_ports("top100"))
        chosen = common[:MAX_PORTS]
        for lo, hi in net.ports:
            for p in range(lo, hi + 1):
                if len(chosen) >= MAX_PORTS:
                    break
                if p not in chosen and net.port_allowed(p)[0]:
                    chosen.append(p)
        ports = sorted(chosen)
    else:
        ports = recon._port_list(",".join(str(p) for p in wanted) if isinstance(wanted, (list, tuple)) else wanted)
        if len(ports) > MAX_PORTS:
            raise OpError(f"{len(ports)} ports named; measure_reach takes at most {MAX_PORTS} per call", "bad_input")
    if not ports:
        raise netgate.refuse(ctx.store, ctx.run_id, "none of the ports is allowed by the manifest (network.ports minus "
                             "exclude.ports)", kind="scan", host=first.address)
    for p in ports:
        netgate.require(ctx.store, ctx.run_id, ctx.scope, "scan", host=first.host, address=first.address, port=p,
                        names=first.names)
    return ports


def _sample(pairs: list[tuple[str, int]], most: int) -> list[tuple[str, int]]:
    """At most `most` pairs spread evenly over the sorted list (the same input always gives the same sample)."""
    ordered = sorted(pairs, key=lambda p: (_ipkey(p[0]), p[1]))
    if len(ordered) <= most:
        return ordered
    return [ordered[i * len(ordered) // most] for i in range(most)]


# ------------------------------------------------------------------ the operation
@op(("run_id",), ("targets", "ports", "vantage"),
    "Measure reach from a vantage: a TCP connect to each in-scope address and port, from the machine AIRT runs on, "
    "recorded as edges of the reach map with their evidence. targets (optional) are addresses or CIDR ranges; it "
    "defaults to the in-scope addresses the run already knows. ports (optional) defaults to the scope's allowed ports "
    "(common ones first), at most 64. vantage defaults to local; a provisioned position is not built yet "
    "(vantage_unavailable). Each pair is probed twice, at least 2 seconds apart, and only two answers that agree make "
    "an edge; a pair whose answers differ is unstable. Results are answered (the connection completed), refused (the "
    "host sent a reset: up, port closed) and no_answer (nothing came back); none is called blocked. A control pair "
    "(the run's own target) is probed first, and a position that fails it publishes no edges (vantage_unreliable); a "
    "loopback origin is no control at all, so the sweep keeps its answers, reports baseline none and says that its "
    "silence establishes nothing. A pair the map already shows as answering is always probed again, so a port that "
    "went quiet replaces its old edge. A probe run that fails, or that does not report on an address it was given, "
    "concludes nothing: the probes sent are recorded and the error stands. An address that answers on 12 or more ports, or whose answers change, is flagged a "
    "likely decoy, kept out of the host count and kept in the inventory with its reason. Each address probed is one "
    "action in the activity ledger, naming the position it was probed from. AIRT builds the probe itself; nothing a "
    "caller writes reaches a command. Reach is a map, never a finding. Needs the port_scan power; read the result "
    "with list_reach_edges or reach_map.", exposure="active")
def measure_reach(run_id, targets=None, ports=None, vantage=None):
    with recon.Ctx(run_id) as ctx:
        granted = ctx.power("port_scan")
        spot = by_name(ctx.scope.vantages, vantage)
        if not spot.is_local:
            raise OpError(NOT_BUILT.format(name=spot.name), "vantage_unavailable")
        # The local vantage is the scope itself. A provisioned one narrows it: when its transport lands, every pair
        # must pass spot.covers before the sweep.
        found, shown_targets = _targets(ctx, targets)
        chosen = _ports(ctx, ports, found[0])
        pairs = [(t.address, p) for t in found for p in chosen]
        if 2 * len(pairs) + 1 > spot.max_probes:
            raise OpError(f"{len(pairs)} pairs need up to {2 * len(pairs) + 1} probes; vantage {spot.name} may send "
                          f"{spot.max_probes}. Name fewer targets or ports", "bad_input")
        host_of = {t.address: t.host or "" for t in found}
        control, control_port = _control(ctx)
        host_of.setdefault(control.address, control.host or "")
        sweep = _Sweep(ctx, netgate.rate_for(ctx.scope, int(granted["rate"])), host_of)
        sweep_id, started = "RS-" + secrets.token_hex(4), now_iso()
        status, baseline, why_baseline = "complete", "ok", ""
        stop: OpError | None = None
        shown_before = {(e.get("address"), e.get("port")) for e in edges(ctx.store, run_id)
                        if e.get("vantage") == spot.name and e.get("result") != NO_ANSWER}
        first: dict[tuple[str, int], tuple[str, float | None]] = {}
        second: dict[tuple[str, int], tuple[str, float | None]] = {}
        first_at = last_at = started
        try:
            pair = (control.address, control_port)
            try:
                got = sweep.probe([pair], "the control pair")
                if got.get(pair, (NO_ANSWER, None))[0] != ANSWERED:
                    baseline = "failed"
            except OpError as e:
                if e.code not in ("bad_tool_output", "tool_unavailable"):
                    raise
                baseline = "failed"
            if baseline == "failed" and ipaddress.ip_address(control.address).is_loopback:
                baseline = "none"                  # a wrong control, not a failed one: in there it is the container
                why_baseline = CONTROL_LOOPBACK.format(origin=ctx.scope.origins[0])
            if baseline == "failed":
                status = "vantage_unreliable"
            else:
                first = sweep.probe(pairs, "pass 1")
                first_at = now_iso()
                seen = {p: first.get(p, (NO_ANSWER, None))[0] for p in pairs}
                again = [p for p, r in seen.items() if r in (ANSWERED, REFUSED)]
                silent = [p for p, r in seen.items() if r == NO_ANSWER]
                again += [p for p in silent if p in shown_before]   # the map shows it answering: confirm the change
                again += _sample([p for p in silent if p not in shown_before], SILENT_SAMPLE)
                time.sleep(max(0.0, CONFIRM_GAP_S))
                second = sweep.probe(again, "pass 2")
                last_at = now_iso()
                second = {p: second.get(p, (NO_ANSWER, None)) for p in again}
        except OpError as e:
            if e.code == "budget_exhausted":
                status = "budget_exhausted"
            elif not sweep.sent:
                raise                                     # nothing left this machine: nothing to record
            else:
                status, stop = "interrupted", e           # what was sent is recorded below, then the error stands
        finished = now_iso()

        finals: dict[tuple[str, int], dict] = {}
        if status == "complete":
            for pair in pairs:
                one = first.get(pair, (NO_ANSWER, None))
                two = second.get(pair)
                if two is None:                           # a silent pair that was not re-probed: counted, not published
                    finals[pair] = {"result": NO_ANSWER, "confirmed": False, "probes": 1, "latency_ms": None,
                                    "first_at": first_at, "last_at": first_at}
                elif one[0] == two[0]:
                    finals[pair] = {"result": one[0], "confirmed": True, "probes": 2,
                                    "latency_ms": two[1] if two[1] is not None else one[1],
                                    "first_at": first_at, "last_at": last_at}
                else:
                    finals[pair] = {"result": UNSTABLE, "confirmed": False, "probes": 2, "latency_ms": None,
                                    "first_at": first_at, "last_at": last_at}
        summary = _addresses(found, chosen, finals)
        counts = _counts(summary, finals, sweep.sent)
        observation = {"operation": "measure_reach", "vantage": spot.name, "sweep_id": sweep_id, "status": status,
                       "baseline": baseline, "baseline_reason": why_baseline or None, "targets": shown_targets,
                       "ports": chosen, "pairs": len(pairs),
                       "control": {"address": control.address, "port": control_port},
                       "pass_gap_s": CONFIRM_GAP_S,
                       "counts": counts, "decoys": [a["address"] for a in summary if a["decoy"]],
                       **({"error": {"code": stop.code, "message": str(stop)[:300]}} if stop else {})}
        swept = {t.address for t in found}
        with ctx.store.tx():
            rec = ctx.save("measure_reach", observation, "\n\n".join(sweep.raw), [], sweep.facts)
            if status == "complete":
                _publish(ctx, spot.name, sweep_id, finals, summary, host_of, rec["id"], baseline)
            for address, probes in sorted(sweep.per.items(), key=lambda kv: _ipkey(kv[0])):
                ctx.store.emit(run_id, PROBED, {       # the defence team's line: which position probed what, when
                    "target": address, "vantage": spot.name, "sweep_id": sweep_id, "probes": probes,
                    "role": "target" if address in swept else "control",
                    "host": host_of.get(address) or None, "evidence": rec["id"]})
            ctx.store.emit(run_id, SWEEP, {"sweep_id": sweep_id, "vantage": spot.name, "started_at": started,
                                           "finished_at": finished, "targets": shown_targets, "ports": chosen,
                                           "pairs": len(pairs), "probes_sent": sweep.sent, "baseline": baseline,
                                           "baseline_reason": why_baseline or None, "status": status,
                                           "counts": counts, "evidence_id": rec["id"]})
        if stop:
            raise stop
        note = {"complete": NOTE, "vantage_unreliable": NOTE_UNRELIABLE, "budget_exhausted": NOTE_BUDGET}[status]
        if baseline == "none" and status == "complete":
            note += NOTE_NO_BASELINE.format(why=why_baseline)
        return {"run_id": run_id, "sweep_id": sweep_id, "vantage": spot.name, "status": status,
                "baseline": baseline, "baseline_reason": why_baseline or None, "counts": counts,
                "addresses": summary[:MAX_ADDRESSES], "evidence_id": rec["id"], "note": note}


def _addresses(found: list[netgate.Target], ports: list[int], finals: dict[tuple[str, int], dict]) -> list[dict]:
    """One entry per address: what answered, what was refused, how many pairs stayed silent, and the decoy mark."""
    out = []
    for t in sorted(found, key=lambda t: _ipkey(t.address)):
        mine = {p: finals[(t.address, p)] for p in ports if (t.address, p) in finals}
        answered = sorted(p for p, f in mine.items() if f["result"] == ANSWERED)
        refused = sum(1 for f in mine.values() if f["result"] == REFUSED)
        unstable = sum(1 for f in mine.values() if f["result"] == UNSTABLE)
        silent = sum(1 for f in mine.values() if f["result"] == NO_ANSWER)
        why = decoy_reason(len(answered), unstable)
        out.append({"address": t.address, "up": bool(answered or refused), "open_ports": answered,
                    "closed_ports": refused, "silent_ports": silent, "unstable_ports": unstable,
                    "decoy": {"reason": why} if why else None})
    return out


def _counts(summary: list[dict], finals: dict[tuple[str, int], dict], sent: int) -> dict:
    """Pair counts and host count. A decoy address stays out of every count except `decoys`."""
    real = {a["address"] for a in summary if not a["decoy"]}
    tally = {ANSWERED: 0, REFUSED: 0, NO_ANSWER: 0, UNSTABLE: 0}
    for (address, _), f in finals.items():
        if address in real:
            tally[f["result"]] += 1
    return {**tally, "hosts_up": sum(1 for a in summary if a["up"] and not a["decoy"]), "probes_sent": sent,
            "decoys": sum(1 for a in summary if a["decoy"])}


def _publish(ctx: recon.Ctx, vantage: str, sweep_id: str, finals: dict[tuple[str, int], dict], summary: list[dict],
             host_of: dict[str, str], evidence_id: str, baseline: str) -> None:
    """Edges for every pair that was probed twice, and the hosts and ports for the inventory. A likely decoy keeps
    its address in the inventory with the reason, and gives it no port rows: a heuristic must not make a real host
    disappear from the client's asset list."""
    for (address, port), f in sorted(finals.items(), key=lambda kv: (_ipkey(kv[0][0]), kv[0][1])):
        if f["probes"] < 2:
            continue
        ctx.store.emit(ctx.run_id, EDGE, {
            "edge_id": "RE-" + secrets.token_hex(4), "vantage": vantage,
            "asset": _shown(address, port) if f["result"] == ANSWERED else address, "address": address, "port": port,
            "result": f["result"], "source": "measured", "confirmed": f["confirmed"], "probes": f["probes"],
            "first_at": f["first_at"], "last_at": f["last_at"], "latency_ms": f["latency_ms"],
            "sweep_id": sweep_id, "baseline": baseline})
    listed: dict[str, set[int]] = {}
    for (address, port), f in finals.items():             # a port the inventory lists as open, confirmed quiet now
        if f["probes"] < 2 or f["result"] not in (REFUSED, NO_ANSWER):
            continue
        if address not in listed:
            listed[address] = {p["port"] for p in assets.ports(ctx.store, ctx.run_id, address)}
        if port in listed[address]:
            assets.record(ctx.store, ctx.run_id, "port", f"{port}/tcp", address, "measure_reach", evidence_id,
                          {"state": "closed" if f["result"] == REFUSED else "filtered", "measured_from": vantage})
    for a in summary:
        if not a["up"]:
            continue
        host = "" if a["decoy"] else (host_of.get(a["address"]) or "")
        if host:
            assets.record(ctx.store, ctx.run_id, "host", host, "", "measure_reach", evidence_id)
        assets.record(ctx.store, ctx.run_id, "address", a["address"], host, "measure_reach", evidence_id,
                      {"likely_decoy": a["decoy"]["reason"]} if a["decoy"] else None)
        if a["decoy"]:
            continue
        for port in a["open_ports"]:
            assets.record(ctx.store, ctx.run_id, "port", f"{port}/tcp", a["address"], "measure_reach", evidence_id,
                          {"state": "open", "measured_from": vantage})


# ------------------------------------------------------------------ reading what was stored
def _events(store: Store, run_id: str, kind: str) -> list[dict]:
    out = []
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, kind)):
        try:
            out.append(json.loads(r["payload_json"]))
        except ValueError:
            continue
    return out


def edges(store: Store, run_id: str) -> list[dict]:
    """The latest edge for each (vantage, address, port), oldest first."""
    latest: dict[tuple, dict] = {}
    for e in _events(store, run_id, EDGE):
        key = (e.get("vantage"), e.get("address"), e.get("port"))
        latest.pop(key, None)
        latest[key] = e
    return list(latest.values())


def sweeps(store: Store, run_id: str, vantage: str | None = None) -> list[dict]:
    """The run's sweeps, newest first."""
    found = [s for s in _events(store, run_id, SWEEP) if vantage in (None, s.get("vantage"))]
    return found[::-1]


@op(("run_id",), ("vantage",),
    "The measured reach edges and sweeps of a run, newest sweep first: for each address and port the latest result "
    "(answered, refused, no_answer or unstable), the vantage it was measured from and its sweep. vantage (optional) "
    "limits the list to one. Reads only; sends nothing.", exposure="passive")
def list_reach_edges(run_id, vantage=None):
    store = Store(data_root())
    try:
        scope = load_manifest(store.get_engagement(store.get_run(run_id)["engagement_id"])["manifest_path"])
        name = by_name(scope.vantages, vantage).name if vantage not in (None, "") else None
        found = [e for e in edges(store, run_id) if name in (None, e.get("vantage"))]
        listed = sweeps(store, run_id, name)
        by_address: dict[tuple, list[dict]] = {}
        for e in found:
            by_address.setdefault((e["vantage"], e["address"]), []).append(e)
        decoys = {k for k, v in by_address.items() if decoy_reason(
            sum(1 for e in v if e["result"] == ANSWERED), sum(1 for e in v if e["result"] == UNSTABLE))}
        tally = {ANSWERED: 0, REFUSED: 0, NO_ANSWER: 0, UNSTABLE: 0}
        up: set[tuple] = set()
        for e in found:
            key = (e["vantage"], e["address"])
            if key in decoys:
                continue
            tally[e["result"]] += 1
            if e["result"] in (ANSWERED, REFUSED):
                up.add(key)
        counts = {**tally, "hosts_up": len(up), "probes_sent": sum(int(s.get("probes_sent") or 0) for s in listed),
                  "decoys": len(decoys)}
        marked = [{**e, "decoy": (e["vantage"], e["address"]) in decoys} for e in found]
        return {"run_id": run_id, "vantage": name, "sweeps": listed[:MAX_SWEEPS], "sweeps_total": len(listed),
                "edges": marked[:MAX_EDGES], "edges_total": len(marked), "counts": counts, "note": NOTE}
    finally:
        store.close()
