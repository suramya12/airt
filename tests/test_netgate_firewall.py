"""Non-HTTP enforcement: the firewall rule list of the gated container (runner/netgate.py), the docker arguments,
name pinning and the noise budget (airt/netgate.py). The rule list is tested here on every platform; the container
test at the end needs Docker and is marked `lab`."""
import importlib.util
import ipaddress
import os
from pathlib import Path

import pytest

from airt import netgate, ops, runner
from airt.common import OpError
from airt.store import Store

from . import netlab

KIT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gate_script", KIT / "runner" / "netgate.py")
gate_script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate_script)


def egress_for(addresses, ports, rate=20):
    return netgate.plan([netgate.Target(None, a) for a in addresses], ports, rate=rate)


def test_rule_list_drops_everything_but_the_listed_pairs():
    eg = egress_for(["203.0.113.10", "203.0.113.11"], [22, 80, 81, 82, 443])
    allows = [gate_script.parse_allow(a) for a in eg.gate_args()[3::2]]
    assert eg.gate_args()[:2] == ["--rate", "20"] and len(allows) == 1               # one group: same ports
    cmds = gate_script.firewall_commands(allows, rate=20)
    for tool in ("iptables", "ip6tables"):                                           # default deny, both families
        for chain in ("INPUT", "FORWARD", "OUTPUT"):
            assert [tool, "-P", chain, "DROP"] in cmds
        assert cmds.index([tool, "-P", "OUTPUT", "DROP"]) < min(i for i, c in enumerate(cmds) if "-N" in c)
    accepts = [c for c in cmds if c[-1] == "ACCEPT" and "--dport" in c]
    assert [c[c.index("--dport") + 1] for c in accepts] == ["22", "80:82", "443"]
    assert all("--syn" in c and "20/second" in c for c in accepts)                    # the rate limit is in the rule
    jumps = [c for c in cmds if c[-1].startswith("AIRT") and "-d" in c]
    assert sorted(c[c.index("-d") + 1] for c in jumps) == ["203.0.113.10", "203.0.113.11"]
    assert ["iptables", "-A", "AIRT0", "-j", "DROP"] in cmds                          # a listed address, another port
    text = " ".join(" ".join(c) for c in cmds)
    assert "0.0.0.0/0" not in text and "-j ACCEPT -d" not in text
    assert not any(c[:3] == ["iptables", "-A", "OUTPUT"] and c[-1] == "ACCEPT" and "-d" not in c
                   and "ESTABLISHED" not in c for c in cmds)                         # no blanket accept
    assert ["iptables", "-A", "OUTPUT", "-o", "lo", "-d", "127.0.0.0/8", "-j", "ACCEPT"] in cmds   # loopback only
    assert ["ip6tables", "-A", "OUTPUT", "-o", "lo", "-d", "::1/128", "-j", "ACCEPT"] in cmds
    assert cmds[-2:] == [["iptables", "-A", "OUTPUT", "-j", "DROP"], ["ip6tables", "-A", "OUTPUT", "-j", "DROP"]]
    # base + chain + ports + drop + addresses + the counted drop that ends OUTPUT
    assert len([c for c in cmds if c[0] == "iptables"]) == 9 + 1 + 3 + 1 + 2 + 1


def test_rule_count_is_addresses_plus_ranges_not_their_product():
    addresses = [f"203.0.113.{i}" for i in range(1, 201)]
    ports = list(range(1, 200, 2))                                                    # 100 separate ranges
    eg = egress_for(addresses, ports)
    assert len(eg.gate_args()) == 4                                                   # --rate N --allow <one group>
    cmds = gate_script.firewall_commands([gate_script.parse_allow(eg.gate_args()[3])])
    assert len([c for c in cmds if c[0] == "iptables"]) == 9 + 1 + 100 + 1 + 200 + 1
    with pytest.raises(OpError) as e:
        egress_for([f"10.0.{i}.{j}" for i in range(10) for j in range(1, 250)], [80])
    assert e.value.code == "bad_input" and "firewall rules" in str(e.value)


def test_allow_values_are_strict():
    assert gate_script.parse_allow("[2001:db8::5]/tcp/443") == ([ipaddress.ip_address("2001:db8::5")], "tcp", [(443, 443)])
    assert gate_script.parse_allow("10.0.0.5,10.0.0.6/udp/53,100-200")[2] == [(53, 53), (100, 200)]
    for bad in ("10.0.0.0/24/tcp/80", "example.test/tcp/80", "10.0.0.5/icmp/1", "10.0.0.5/tcp/0", "10.0.0.5/tcp/90-80",
                "10.0.0.5,2001:db8::1/tcp/80", "10.0.0.5/tcp/", "0.0.0.0/0"):
        with pytest.raises(ValueError):
            gate_script.parse_allow(bad)


def test_routes_and_counters():
    allows = [gate_script.parse_allow("203.0.113.10,203.0.113.11/tcp/443")]
    routes = gate_script.route_commands(allows, "default via 172.17.0.1 dev eth0 \n")
    assert routes[:2] == [["ip", "route", "replace", f"203.0.113.{n}/32", "via", "172.17.0.1", "dev", "eth0"]
                          for n in (10, 11)]
    dead_end = ["ip", "route", "replace", "default", "dev", "lo"]      # every other packet still meets the firewall
    assert routes[2:] == [dead_end] and gate_script.route_commands(allows, "") == [dead_end]
    listing = ("Chain INPUT (policy DROP 0 packets, 0 bytes)\n"
               "Chain OUTPUT (policy DROP 0 packets, 0 bytes)\n"
               "    pkts      bytes target     prot opt in     out     source               destination\n"
               "      40     2400 ACCEPT     all  --  *      lo      0.0.0.0/0            0.0.0.0/0\n"
               "      12      720 AIRT0      tcp  --  *      *       0.0.0.0/0            203.0.113.10\n"
               "       7      420 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0\n"
               "Chain AIRT0 (1 references)\n"
               "      10      600 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0  tcp dpt:443\n"
               "       2      120 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0\n")
    assert gate_script.counters(listing) == (9, 10)


def test_gate_refuses_to_start_a_tool_without_a_firewall(capsys):
    assert gate_script.main(["--allow", "203.0.113.10/tcp/443", "--uid", "0", "--", "nmap"]) == gate_script.FAIL
    assert gate_script.main(["--allow", "not-an-address/tcp/443", "--", "nmap"]) == gate_script.FAIL
    assert gate_script.main(["--allow", "203.0.113.10/tcp/443"]) == gate_script.FAIL
    assert "the tool was not started" in capsys.readouterr().err


def test_without_an_ipv6_firewall_the_gate_starts_only_when_the_container_has_no_ipv6(monkeypatch):
    class Done:
        def __init__(self, code=0, out=""):
            self.returncode, self.stdout, self.stderr = code, out, "ip6tables: not found"
    state = {"routes": "", "addresses": "", "ip6tables": 1}

    def run(cmd):
        if cmd[0] == "ip6tables":
            return Done(state["ip6tables"])
        if cmd[:3] == ["iptables", "-S", "OUTPUT"]:
            return Done(0, "-P OUTPUT DROP")
        if cmd[:4] == ["ip", "-6", "route", "show"]:
            return Done(0, state["routes"])
        if cmd[:3] == ["ip", "-6", "-o"]:
            return Done(0, state["addresses"])
        if cmd[:5] == ["ip", "-4", "route", "show", "default"]:
            return Done(0, "default dev lo scope link")
        return Done(0)
    monkeypatch.setattr(gate_script, "_run", run)
    monkeypatch.setattr(gate_script, "route_commands", lambda allows, routes: [])
    v4 = [gate_script.parse_allow("203.0.113.10/tcp/443")]
    assert gate_script.lock_down(v4, 0) is None                          # IPv6 is off: nothing to filter
    state["routes"] = "fe80::/64 dev eth0 proto kernel metric 256 pref medium"
    assert "the container has IPv6" in gate_script.lock_down(v4, 0)      # a route out: refuse to start the tool
    state.update(routes="", addresses="2: eth0    inet6 fd00::2/64 scope global")
    assert "the container has IPv6" in gate_script.lock_down(v4, 0)
    state.update(addresses="1: lo    inet6 ::1/128 scope host", routes="::1 dev lo proto kernel metric 256")
    assert gate_script.lock_down(v4, 0) is None                          # loopback only
    v6 = [gate_script.parse_allow("[2001:db8::10]/tcp/443")]
    assert "cannot install the firewall" in gate_script.lock_down(v6, 0)  # an IPv6 target needs the IPv6 firewall
    state["ip6tables"] = 0
    assert gate_script.lock_down(v6, 0) is None
    assert gate_script.ipv6_open("", "") is False and gate_script.ipv6_open("default via fe80::1 dev eth0", "")


def test_docker_arguments_pin_names_and_drop_privileges(tmp_path):
    eg = netgate.plan([netgate.Target("app.example.test", "203.0.113.10")], [443], rate=5)
    cfg = {**runner.DEFAULTS, "image": "airt-runner:1"}
    args = netgate.docker_args(cfg, "RUN-1", "airt-gated-x", tmp_path, eg, ["nmap", "-sT", "203.0.113.10"])
    text = " ".join(args)
    assert "--network bridge" in text and "--network host" not in text and "--privileged" not in text
    assert "--dns 127.0.0.1" in text                                   # no resolver in the container: names are pinned
    assert "--add-host app.example.test:203.0.113.10" in text
    assert "--cap-drop ALL" in text and args.count("--cap-add") == 3 and "--read-only" in text
    assert "--security-opt no-new-privileges" in text
    tail = args[args.index("airt-runner:1"):]
    assert tail[1:7] == ["python", netgate.GATE_SCRIPT, "--uid", "1000", "--gid", "1000"]
    assert tail[-4:] == ["--", "nmap", "-sT", "203.0.113.10"]
    assert "--allow" in tail and "203.0.113.10/tcp/443" in tail
    assert "--sysctl net.ipv6.conf.all.disable_ipv6=1" in text         # no IPv6 target: no IPv6 in the container
    six = netgate.plan([netgate.Target(None, "2001:db8::10")], [443])
    assert "disable_ipv6" not in " ".join(netgate.docker_args(cfg, "RUN-1", "airt-gated-y", tmp_path, six, ["nmap"]))


def test_names_are_resolved_once_and_pinned(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    scope = __import__("airt.scope", fromlist=["load_manifest"]).load_manifest(ws.manifest)
    store = Store()
    try:
        first = netgate.targets(store, run_id, scope, "scan", netlab.HOST, port=443)
        monkeypatch.setattr(netgate, "system_resolver", lambda host: (["198.51.100.99"], []))     # DNS changes later
        again = netgate.targets(store, run_id, scope, "scan", netlab.HOST, port=443)
    finally:
        store.close()
    assert [t.address for t in first] == [t.address for t in again] == [netlab.ADDRESS]
    assert len([p for p in netlab.events(run_id, "dns.pinned") if p["host"] == netlab.HOST]) == 1


def test_noise_budget_is_enforced_by_airt(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra="")
    text = ws.manifest.read_text(encoding="utf-8")
    assert "per_host_requests: 5000" in text
    scope = __import__("airt.scope", fromlist=["load_manifest"]).load_manifest(ws.manifest)
    store = Store()
    try:
        assert netgate.charge(store, run_id, scope, netlab.HOST, 4000) == 4000
        with pytest.raises(OpError) as e:
            netgate.charge(store, run_id, scope, netlab.HOST, 1500)
        assert e.value.code == "budget_exhausted"
        assert netgate.rate_for(scope, 500) == 30 and netgate.rate_for(scope, 10) == 10       # never above the cap
    finally:
        store.close()
    assert any(b["code"] == "budget_exhausted" for b in netlab.events(run_id, "scope.blocked"))


def test_network_tools_never_run_on_the_host(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    monkeypatch.setenv("AIRT_RUNNER_MODE", "host")
    monkeypatch.setattr(runner, "docker", lambda *a, **k: (_ for _ in ()).throw(AssertionError("docker was called")))
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": netlab.HOST})
    assert e.value.code == "isolation_unavailable" and "will not run them on the host" in str(e.value)


@pytest.mark.lab
@pytest.mark.skipif(os.environ.get("AIRT_LIVE_DOCKER") != "1", reason="set AIRT_LIVE_DOCKER=1 to run it; it needs Docker and the runner image "
                           "(python -m airt.runner build). CI runs it on every push")
def test_a_packet_to_an_out_of_scope_address_never_leaves(workspace, monkeypatch):
    """Inside the gated container, with one address and port allowed, a connection to any other address fails and
    the firewall counts the dropped packet. The tool cannot lift the rules: it runs without NET_ADMIN."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    monkeypatch.setenv("AIRT_RUNNER_MODE", "docker")
    eg = netgate.Egress(rate=5)
    eg.allow("192.0.2.1", 9)                                         # a documentation address: nothing answers
    probe = ("import socket,sys\n"
             "for addr in ('1.1.1.1', '8.8.8.8'):\n"
             "    s = socket.socket(); s.settimeout(3)\n"
             "    try:\n        s.connect((addr, 53)); print('LEAKED', addr)\n"
             "    except OSError as e:\n        print('blocked', addr, type(e).__name__)\n")
    store = Store()
    try:
        res = netgate.run_gated(store, run_id, eg, ["python", "-c", probe], 60)
        lift = netgate.run_gated(store, run_id, eg, ["iptables", "-P", "OUTPUT", "ACCEPT"], 30)
    finally:
        store.close()
    assert "LEAKED" not in res["stdout"] and res["stdout"].count("blocked") == 2
    assert res["firewall"]["dropped"] >= 2
    assert netgate.parse_address(res["firewall"]["source"]) is not None      # the container names its own address
    assert lift["exit_code"] != 0                                    # the tool has no right to change the firewall
    assert any(b.get("code") == "firewall_drop" for b in netlab.events(run_id, "scope.blocked"))
