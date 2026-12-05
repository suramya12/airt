"""Measured reach (airt/reach_probe.py) without a container: a network on paper stands where the gated nmap is, so
no test sends a packet. The container itself is covered by test_netgate_run.py and the lab tests."""
from pathlib import Path

import pytest

from airt import assets, netgate, ops, reach, reach_probe, scorecard
from airt.common import OpError
from airt.store import Store

from . import netlab

pytestmark = pytest.mark.unit

A, B, C = "203.0.113.10", "203.0.113.11", "203.0.113.12"
CONTROL, CONTROL_PORT = "203.0.113.13", 443              # the run's own origin: the pair that must answer
ORIGIN = f"https://ctl.corp.example.test:{CONTROL_PORT}"
VANTAGES = """
vantages:
  - name: dmz-jump
    kind: agent
    transport: ssh
    address: 10.20.0.5
    authorization: "CR-2291 appendix B"
    reach: {targets: ["203.0.113.8/29"], ports: [22, 80, 443]}
"""


def ports_of(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        out += range(int(lo), int(hi or lo) + 1)
    return out


class Net:
    """A network on paper. `states[(address, port)]` lists what successive probes of that pair see (the last one
    repeats): open, closed or filtered. An address in `fold` is printed the way nmap folds a silent host."""

    def __init__(self, states, fold=()):
        self.states, self.fold, self.seen, self.calls = dict(states), set(fold), {}, []

    def __call__(self, tool, args):
        assert tool == "nmap" and "-sT" in args and "-Pn" in args
        ports = ports_of(args[args.index("-p") + 1])
        addresses = args[args.index("-oX") + 2:]
        self.calls.append({"ports": ports, "addresses": addresses, "args": list(args)})
        hosts = []
        for a in addresses:
            rows = []
            for p in ports:
                seq = self.states.get((a, p), ["filtered"])
                n = self.seen.get((a, p), 0)
                self.seen[(a, p)] = n + 1
                rows.append((p, seq[min(n, len(seq) - 1)]))
            if a in self.fold:
                assert all(s == "filtered" for _, s in rows)
                body = f'<extraports state="filtered" count="{len(rows)}"><extrareasons reason="no-responses"/></extraports>'
            else:
                body = "".join(f'<port protocol="tcp" portid="{p}"><state state="{s}" reason="x"/></port>'
                               for p, s in rows)
            hosts.append(f'<host><status state="up" reason="user-set"/><address addr="{a}" addrtype="ipv4"/>'
                         f'<ports>{body}</ports><times srtt="2500" rttvar="10" to="100000"/></host>')
        return '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95">' + "".join(hosts) + "</nmaprun>"

    @property
    def pairs_sent(self) -> int:
        return sum(len(c["ports"]) * len(c["addresses"]) for c in self.calls)


@pytest.fixture(autouse=True)
def no_gap(monkeypatch):
    monkeypatch.setattr(reach_probe, "CONFIRM_GAP_S", 0)


class Lab:
    def __init__(self, workspace, monkeypatch, extra="", origin=ORIGIN, replace=()):
        self.ws, self.run_id, _ = netlab.start(workspace, monkeypatch, extra=extra, origin=origin,
                                               replace=replace)
        self.monkeypatch = monkeypatch
        self.control = (CONTROL, CONTROL_PORT) if origin else ("127.0.0.1", self.ws.port)

    def net(self, states=None, control="open", **kw) -> Net:
        n = Net({self.control: [control], **(states or {})}, **kw)
        netlab.gate(self.monkeypatch, n)
        return n

    def measure(self, **args):
        return ops.call("measure_reach", {"run_id": self.run_id, **args})

    def edges(self):
        return netlab.events(self.run_id, "reach.edge")


@pytest.fixture
def lab(workspace, monkeypatch):
    return Lab(workspace, monkeypatch)


def refused(call) -> OpError:
    with pytest.raises(OpError) as e:
        call()
    return e.value


def test_a_sweep_keeps_answered_refused_and_no_answer_apart(lab):
    net = lab.net({(A, 22): ["open"], (A, 80): ["closed"]}, fold=[B])
    out = lab.measure(targets=f"{A},{B}", ports="22,80,443")
    assert out["status"] == "complete" and out["vantage"] == "local" and out["sweep_id"].startswith("RS-")
    assert out["counts"] == {"answered": 1, "refused": 1, "no_answer": 4, "unstable": 0, "hosts_up": 1,
                             "probes_sent": 13, "decoys": 0}
    assert len(net.calls) == 3 and net.calls[0]["addresses"] == [CONTROL]           # control, pass 1, pass 2
    up, silent = out["addresses"]
    assert up == {"address": A, "up": True, "open_ports": [22], "closed_ports": 1, "silent_ports": 1,
                  "unstable_ports": 0, "decoy": None}
    assert silent["address"] == B and silent["up"] is False and silent["silent_ports"] == 3
    by_asset = {(e["address"], e["port"]): e for e in lab.edges()}
    assert len(by_asset) == 6
    ok = by_asset[(A, 22)]
    assert ok["result"] == "answered" and ok["asset"] == f"{A}:22" and ok["confirmed"] is True and ok["probes"] == 2
    assert ok["source"] == "measured" and ok["vantage"] == "local" and ok["latency_ms"] == 2.5
    assert ok["edge_id"].startswith("RE-") and len(ok["edge_id"]) == 11 and ok["sweep_id"] == out["sweep_id"]
    assert by_asset[(A, 80)]["result"] == "refused" and by_asset[(A, 80)]["asset"] == A
    assert by_asset[(A, 443)]["result"] == "no_answer" and by_asset[(B, 22)]["latency_ms"] is None
    assert not any(e["result"] == "blocked" for e in by_asset.values())
    sweep, = netlab.events(lab.run_id, "reach.sweep")
    assert sweep["baseline"] == "ok" and sweep["status"] == "complete" and sweep["pairs"] == 6
    assert sweep["probes_sent"] == 13 and sweep["ports"] == [22, 80, 443] and sweep["targets"] == f"{A}, {B}"
    assert sweep["counts"] == out["counts"] and sweep["started_at"] <= sweep["finished_at"]


def test_the_sweep_and_its_evidence_land_in_the_inventory(lab):
    lab.net({(A, 22): ["open"], (A, 80): ["closed"]})
    out = lab.measure(targets=A, ports="22,80")
    store = Store()
    try:
        assert [p["port"] for p in assets.ports(store, lab.run_id, A)] == [22]
    finally:
        store.close()
    assert netlab.record(out["evidence_id"])["adapter"] == "measure_reach"


def test_two_passes_that_disagree_make_the_pair_unstable_never_answered(lab):
    lab.net({(A, 22): ["open", "filtered"], (A, 80): ["filtered", "open"]})
    out = lab.measure(targets=A, ports="22,80")
    assert out["counts"]["answered"] == 0 and out["counts"]["unstable"] == 2 and out["counts"]["hosts_up"] == 0
    assert out["addresses"][0]["open_ports"] == [] and out["addresses"][0]["up"] is False
    assert {(e["port"], e["result"], e["confirmed"], e["asset"]) for e in lab.edges()} == {
        (22, "unstable", False, A), (80, "unstable", False, A)}


def test_the_second_pass_waits_the_configured_gap(lab, monkeypatch):
    lab.net({(A, 22): ["open"]})
    monkeypatch.setattr(reach_probe, "CONFIRM_GAP_S", 2.0)
    waits = []
    monkeypatch.setattr(reach_probe.time, "sleep", waits.append)
    lab.measure(targets=A, ports="22")
    assert waits == [2.0]


def test_the_second_pass_probes_answers_refusals_and_a_bounded_sample_of_silence(lab):
    net = lab.net({(A, 22): ["open"], (A, 80): ["closed"]}, fold=[B])
    lab.measure(targets=f"{A},{B}", ports="22,80,443,8080")
    first, second = net.calls[1], net.calls[2]
    assert first["addresses"] == [A, B] and first["ports"] == [22, 80, 443, 8080]
    assert (second["addresses"], second["ports"]) == ([A, B], [22, 80, 443, 8080])     # 2 + 6 silent, all in the sample
    big = ["203.0.113.%d" % n for n in range(1, 5)]
    n2 = lab.net()
    lab.measure(targets=big, ports="1-20")                                       # 80 silent pairs: 50 are re-probed
    assert n2.pairs_sent == 1 + 80 + reach_probe.SILENT_SAMPLE


def test_a_failed_baseline_publishes_no_edges(lab):
    net = lab.net({(A, 22): ["open"]}, control="filtered")
    out = lab.measure(targets=A, ports="22")
    assert out["status"] == "vantage_unreliable" and out["counts"]["answered"] == 0 and out["counts"]["hosts_up"] == 0
    assert "no edge was published" in out["note"] and len(net.calls) == 1            # nothing was swept
    assert lab.edges() == []
    sweep, = netlab.events(lab.run_id, "reach.sweep")
    assert sweep["baseline"] == "failed" and sweep["status"] == "vantage_unreliable" and sweep["probes_sent"] == 1
    assert ops.call("list_reach_edges", {"run_id": lab.run_id})["edges"] == []


def test_a_baseline_that_refuses_is_not_an_answer_either(lab):
    lab.net({(A, 22): ["open"]}, control="closed")
    assert lab.measure(targets=A, ports="22")["status"] == "vantage_unreliable"


def test_targets_and_ports_outside_the_scope_are_refused_before_a_packet_is_sent(lab):
    net = lab.net()
    for target in ("198.51.100.7", "203.0.113.5", "169.254.169.254"):                # unlisted, excluded, metadata
        assert refused(lambda t=target: lab.measure(targets=t, ports="22")).code == "out_of_scope"
    for port in ("25", "2000", "22,25"):                                            # excluded, not listed, one bad of two
        assert refused(lambda p=port: lab.measure(targets=A, ports=p)).code == "out_of_scope"
    assert refused(lambda: lab.measure(targets="not an address", ports="22")).code == "bad_input"
    assert refused(lambda: lab.measure(targets=A, ports="1-65")).code == "bad_input"      # 65 ports: more than 64
    assert net.calls == []
    assert netlab.events(lab.run_id, "reach.sweep") == [] and lab.edges() == []


def test_default_targets_are_the_known_addresses_and_default_ports_are_the_allowed_ones(lab):
    net = lab.net({(A, 22): ["open"]})
    assert refused(lambda: lab.measure()).code == "bad_input"                         # nothing known yet
    store = Store()
    try:
        assets.record(store, lab.run_id, "address", A, "", "test")
        store.conn.commit()
    finally:
        store.close()
    out = lab.measure()
    sweep, = netlab.events(lab.run_id, "reach.sweep")
    assert [a["address"] for a in out["addresses"]] == [A] and sweep["targets"].startswith("the recon inventory")
    assert len(sweep["ports"]) == reach_probe.MAX_PORTS and 25 not in sweep["ports"] and 22 in sweep["ports"]
    assert all(p <= 1024 or p in (6379, 8080, 8443, lab.ws.port) for p in sweep["ports"])
    assert net.calls[1]["addresses"] == [A] and out["addresses"][0]["open_ports"] == [22]


def test_a_provisioned_vantage_is_refused_for_now_and_an_unknown_one_by_name(workspace, monkeypatch):
    lab = Lab(workspace, monkeypatch, extra=VANTAGES)
    net = lab.net()
    e = refused(lambda: lab.measure(targets=A, ports="22", vantage="dmz-jump"))
    assert e.code == "vantage_unavailable" and "not built yet" in str(e) and "run AIRT from that position" in str(e)
    assert refused(lambda: lab.measure(targets=A, ports="22", vantage="nowhere")).code == "unknown_vantage"
    assert net.calls == [] and lab.edges() == []
    assert lab.measure(targets=A, ports="22", vantage="local")["vantage"] == "local"
    names = [v["name"] for v in ops.call("reach_map", {"run_id": lab.run_id})["vantages"]]
    assert names == ["local", "dmz-jump"]


def test_an_address_that_answers_on_many_ports_is_a_decoy_and_not_a_host(lab):
    answers = {(C, p): ["open"] for p in range(1, 13)}
    lab.net({**answers, (A, 2): ["open"]})
    out = lab.measure(targets=f"{A},{C}", ports="1-12")
    real, decoy = out["addresses"]
    assert real["address"] == A and real["decoy"] is None and real["open_ports"] == [2]
    assert decoy["address"] == C and decoy["up"] is True and "12 ports" in decoy["decoy"]["reason"]
    assert out["counts"]["hosts_up"] == 1 and out["counts"]["decoys"] == 1 and out["counts"]["answered"] == 1
    assert len([e for e in lab.edges() if e["address"] == C and e["result"] == "answered"]) == 12   # edges are kept
    store = Store()
    try:
        assert assets.ports(store, lab.run_id, C) == [] and [p["port"] for p in assets.ports(store, lab.run_id, A)] == [2]
        marked = assets.address_detail(store, lab.run_id, C)                 # kept, so a real host cannot vanish
        assert "12 ports" in marked["likely_decoy"] and assets.address_found(store, lab.run_id, C)["evidence"]
    finally:
        store.close()
    data = ops.call("reach_map", {"run_id": lab.run_id})
    row = next(a for a in data["assets"] if a["asset"] == C)
    assert row["verdict"] == "likely_decoy" and not row["reach"]["shown"] and "measured" not in row["reach"]["sources"]
    assert row["by_vantage"]["local"]["decoy"] and [d["asset"] for d in data["decoys"]] == [C]
    assert data["counts"]["measured"] == 1


def test_answers_that_change_between_passes_also_make_a_decoy():
    assert reach_probe.decoy_reason(11, 2) is None
    assert "12 ports" in reach_probe.decoy_reason(12, 0)
    assert "changed" in reach_probe.decoy_reason(0, 3)


def test_measured_edges_reach_the_map_as_a_vantage_axis_and_set_nothing_else(lab):
    lab.net({(A, 22): ["open"], (A, 80): ["closed"], (B, 80): ["closed"]}, fold=[])
    out = lab.measure(targets=f"{A},{B}", ports="22,80")
    data = ops.call("reach_map", {"run_id": lab.run_id})
    row = next(a for a in data["assets"] if a["asset"] == A)
    cell = row["by_vantage"]["local"]
    assert cell["result"] == "answered" and cell["ports_open"] == [22] and cell["source"] == "measured" and cell["at"]
    assert row["reach"]["shown"] and row["reach"]["sources"] == ["recon", "measured"] and row["level"] == "reach"
    assert row["reach"]["evidence_ids"] == [out["evidence_id"]]
    assert not row["access"]["shown"] and not row["permission"]["shown"]
    refused_only = next(a for a in data["assets"] if a["asset"] == B)
    assert refused_only["by_vantage"]["local"]["result"] == "refused" and not refused_only["reach"]["shown"]
    assert data["counts"]["measured"] == 1 and data["counts"]["unstable"] == 0 and data["counts"]["access"] == 0
    assert data["counts"]["permission"] == 0
    assert [s["sweep_id"] for s in data["sweeps"]] == [out["sweep_id"]] and data["vantages"][0]["name"] == "local"
    assert all(a["by_vantage"] == {} for a in data["assets"] if a["asset"] not in (A, B))


def test_a_measured_answer_adds_to_the_recon_source_it_does_not_replace_it(lab):
    store = Store()
    try:
        assets.record(store, lab.run_id, "address", A, "", "test", None)
        assets.record(store, lab.run_id, "port", "22/tcp", A, "test", None, {"state": "open"})
        store.conn.commit()
    finally:
        store.close()
    lab.net({(A, 22): ["open"]})
    lab.measure(targets=A, ports="22")
    row = next(a for a in ops.call("reach_map", {"run_id": lab.run_id})["assets"] if a["asset"] == A)
    assert row["reach"]["sources"] == ["recon", "measured"]


def test_an_unstable_asset_is_counted_apart(lab):
    lab.net({(A, 22): ["open", "filtered"]})
    lab.measure(targets=A, ports="22")
    data = ops.call("reach_map", {"run_id": lab.run_id})
    row = next(a for a in data["assets"] if a["asset"] == A)
    assert row["by_vantage"]["local"]["result"] == "unstable" and not row["reach"]["shown"]
    assert data["counts"]["unstable"] == 1 and data["counts"]["measured"] == 0


def test_list_reach_edges_is_passive_and_reads_newest_sweep_first(lab):
    assert ops.OPS["measure_reach"].exposure == "active" and ops.OPS["list_reach_edges"].exposure == "passive"
    lab.net({(A, 22): ["open", "open", "closed", "closed"]})
    first = lab.measure(targets=A, ports="22")
    second = lab.measure(targets=A, ports="22")
    out = ops.call("list_reach_edges", {"run_id": lab.run_id})
    assert [s["sweep_id"] for s in out["sweeps"]] == [second["sweep_id"], first["sweep_id"]]
    edge, = out["edges"]                                                         # the latest edge of the pair
    assert edge["result"] == "refused" and edge["sweep_id"] == second["sweep_id"]
    assert out["counts"] == {"answered": 0, "refused": 1, "no_answer": 0, "unstable": 0, "hosts_up": 1,
                             "probes_sent": 6, "decoys": 0}
    assert ops.call("list_reach_edges", {"run_id": lab.run_id, "vantage": "local"})["vantage"] == "local"
    assert refused(lambda: ops.call("list_reach_edges", {"run_id": lab.run_id, "vantage": "x"})).code == "unknown_vantage"
    assert reach_probe.edges(Store(), lab.run_id)[0]["result"] == "refused"


def test_every_probe_is_charged_to_its_host_and_an_empty_budget_publishes_nothing(lab):
    lab.net({(A, 22): ["open"]})
    lab.measure(targets=A, ports="22,80")
    store = Store()
    try:
        used = {r["host"]: r["requests"] for r in store.conn.execute(
            "SELECT host, requests FROM net_usage WHERE run_id=?", (lab.run_id,))}
        assert used[A] == 4 and used["ctl.corp.example.test"] == 1               # two ports, two passes; the control
        scope = reach._scope_of(store, lab.run_id)
        netgate.charge(store, lab.run_id, scope, B, 4999)
    finally:
        store.close()
    out = lab.measure(targets=B, ports="22,80")
    assert out["status"] == "budget_exhausted" and "no edge of this sweep was published" in out["note"]
    assert [e for e in lab.edges() if e["address"] == B] == []
    assert netlab.events(lab.run_id, "reach.sweep")[-1]["status"] == "budget_exhausted"


def test_a_probe_run_that_prints_no_xml_is_a_failed_baseline_not_a_closed_network(lab):
    netlab.gate(lab.monkeypatch, lambda tool, args: "the tool printed nothing useful")
    out = lab.measure(targets=A, ports="22")
    assert out["status"] == "vantage_unreliable" and lab.edges() == []


def test_a_loopback_origin_is_no_control_so_the_sweep_keeps_its_answers_and_claims_no_baseline(workspace, monkeypatch):
    lab = Lab(workspace, monkeypatch, origin=None)              # the demo manifest's own origin, on loopback
    net = lab.net({(A, 22): ["open"], ("127.0.0.1", lab.ws.port): ["filtered"]})
    out = lab.measure(targets=A, ports="22")
    assert out["status"] == "complete" and out["baseline"] == "none"
    assert "loopback address" in out["baseline_reason"] and "the container itself" in out["baseline_reason"]
    assert "silence in this sweep establishes nothing" in out["note"]
    assert out["counts"]["answered"] == 1 and len(net.calls) == 3          # the sweep ran and its answer is published
    edge, = lab.edges()
    assert edge["result"] == "answered" and edge["baseline"] == "none"
    sweep, = netlab.events(lab.run_id, "reach.sweep")
    assert sweep["baseline"] == "none" and "loopback" in sweep["baseline_reason"]


def test_a_loopback_target_is_left_out_of_a_sweep_and_refused_when_it_is_named(workspace, monkeypatch):
    lab = Lab(workspace, monkeypatch,                  # a manifest that lists loopback, as a local demo does
              replace=[('addresses: ["203.0.113.0/28"]', 'addresses: ["203.0.113.0/28", "127.0.0.1/32"]')])
    lab.net({(A, 22): ["open"]})
    e = refused(lambda: lab.measure(targets="127.0.0.1", ports="22"))
    assert e.code == "bad_input" and "loopback address cannot be measured" in str(e)
    assert "runner.gate_network" in str(e)                                 # what the analyst changes
    store = Store()
    try:
        assets.record(store, lab.run_id, "address", A, "", "test")
        assets.record(store, lab.run_id, "address", "127.0.0.1", "", "test")
        store.conn.commit()
    finally:
        store.close()
    out = lab.measure()                                                    # from the inventory: the loopback one drops
    assert [a["address"] for a in out["addresses"]] == [A]
    assert "1 loopback left out" in netlab.events(lab.run_id, "reach.sweep")[-1]["targets"]


def test_each_probed_address_is_one_action_in_the_activity_ledger_with_its_vantage(lab):
    lab.net({(A, 22): ["open"]})
    out = lab.measure(targets=f"{A},{B}", ports="22,80")
    probes = netlab.events(lab.run_id, reach_probe.PROBED)
    assert [(p["target"], p["role"], p["probes"]) for p in probes] == [
        (A, "target", 4), (B, "target", 4), (CONTROL, "control", 1)]        # two ports, two passes, one control
    assert {p["vantage"] for p in probes} == {"local"} and {p["sweep_id"] for p in probes} == {out["sweep_id"]}
    store = Store()
    try:
        ledger = {a["target"]: a for a in scorecard.actions(store, lab.run_id) if a["kind"] == reach_probe.PROBED}
    finally:
        store.close()
    assert set(ledger) == {A, B, CONTROL} and ledger[A]["technique"] == "Reach sweep from a declared position"
    assert ledger[A]["attack_id"] == "T1046" and ledger[A]["detection"]["verdict"] == "not_reviewed"
    assert ledger[A]["vantage"] == "local" and ledger[A]["action_id"].startswith("A-")
    pack = ops.call("export_activity", {"run_id": lab.run_id})               # what the defence team receives
    written = Path(pack["path"]).read_text(encoding="utf-8")
    assert written.count('"vantage":"local"') == 3 and f'"record":"action","action_id":"{ledger[A]["action_id"]}"' in written


def test_the_reach_map_carries_the_correlation_ids_that_prove_how_far_the_sweep_got(lab):
    lab.net({(A, 22): ["open"]})
    lab.measure(targets=A, ports="22")
    data = ops.call("reach_map", {"run_id": lab.run_id})
    row = next(a for a in data["assets"] if a["asset"] == A)
    store = Store()
    try:
        ids = [a["action_id"] for a in scorecard.actions(store, lab.run_id)
               if a["kind"] == reach_probe.PROBED and a["target"] == A]
    finally:
        store.close()
    assert row["reach"]["shown"] and ids and row["proof"]["actions"] == ids
    assert row["proof"]["markers"] == [] and data["counts"]["proved"] == 1     # the probe reached it, nothing written


def test_ports_nmap_folds_into_two_groups_keep_their_own_state():
    """Above 25 ports of one state nmap prints a group, not the ports. Two groups name their ports; a refusal folded
    into one must stay a refusal, and a port no group names stays unread."""
    xml = ('<?xml version="1.0"?><nmaprun scanner="nmap"><host><address addr="203.0.113.2" addrtype="ipv4"/><ports>'
           '<extraports state="closed" count="30"><extrareasons reason="conn-refused" count="30" ports="1-30"/>'
           '</extraports><extraports state="filtered" count="30"><extrareasons reason="no-response" count="30" '
           'ports="31-60"/></extraports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>'
           '</nmaprun>')
    got, reported = reach_probe._read(xml, {"203.0.113.2": {5, 30, 31, 80, 99}, "203.0.113.3": {80}})
    assert reported == {"203.0.113.2"}                                    # .3 was asked and is not in the output
    assert {k[1]: v[0] for k, v in got.items()} == {5: "refused", 30: "refused", 31: "no_answer", 80: "answered"}
    assert reach_probe._spans("1-3, 7,x,70000,9-8") == {1, 2, 3, 7}


def test_a_port_that_went_quiet_replaces_the_edge_the_map_showed(lab, monkeypatch):
    lab.net({(A, 22): ["open", "open", "filtered"]})
    assert lab.measure(targets=A, ports="22")["counts"]["answered"] == 1
    monkeypatch.setattr(reach_probe, "SILENT_SAMPLE", 0)                 # no silent pair is sampled by luck
    out = lab.measure(targets=A, ports="22,80")
    assert out["counts"]["answered"] == 0
    latest = {(e["address"], e["port"]): e for e in lab.edges()}          # the newest event for each pair
    assert latest[(A, 22)]["result"] == "no_answer" and latest[(A, 22)]["confirmed"] and latest[(A, 22)]["probes"] == 2
    assert (A, 80) not in latest                                          # never shown, not sampled: counted only
    row = next(r for r in ops.call("reach_map", {"run_id": lab.run_id})["assets"] if r["asset"] == A)
    assert not row["reach"]["shown"] and row["by_vantage"]["local"]["result"] == "no_answer"


def test_an_address_the_probe_run_does_not_report_is_no_silence_and_what_was_sent_is_recorded(lab):
    net = lab.net({(A, 22): ["open"]})

    def skips_b(tool, args):                                              # the tool leaves B out, as it does a target it rejects
        text = net(tool, args)
        start = text.find(f'<host><status state="up" reason="user-set"/><address addr="{B}"')
        return text if start < 0 else text[:start] + text[text.find("</host>", start) + len("</host>"):]

    netlab.gate(lab.monkeypatch, skips_b)
    e = refused(lambda: lab.measure(targets=f"{A},{B}", ports="22"))
    assert e.code == "bad_tool_output" and "is not in it" in str(e) and lab.edges() == []
    (sweep,) = netlab.events(lab.run_id, "reach.sweep")
    assert sweep["status"] == "interrupted" and sweep["probes_sent"] == 3  # the control pair, then A and B once
    probed = {p["target"]: p["probes"] for p in netlab.events(lab.run_id, reach_probe.PROBED)}
    assert probed == {A: 1, B: 1, CONTROL: 1}


def test_an_ipv6_address_is_probed_in_its_own_run_with_the_ipv6_switch(workspace, monkeypatch):
    lab = Lab(workspace, monkeypatch, replace=[('addresses: ["203.0.113.0/28"]',
                                                'addresses: ["203.0.113.0/28", "2001:db8::/126"]')])
    net = lab.net({("2001:db8::1", 22): ["open"], (A, 22): ["open"]})
    out = lab.measure(targets=f"{A},2001:db8::1", ports="22")
    assert out["counts"]["answered"] == 2
    runs = [c for c in net.calls if c["addresses"] != [CONTROL]]
    assert all(("-6" in c["args"]) == (c["addresses"] == ["2001:db8::1"]) for c in runs) and len(runs) == 4
