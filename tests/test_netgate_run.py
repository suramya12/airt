"""The gated run itself (airt/netgate.py run_gated) without Docker: a stand-in object sits where `docker run` is, so
what AIRT does with the container's answer is tested on every platform. The container test with a real firewall
is in test_netgate_firewall.py (marked `lab`)."""
import json
import socket
import subprocess

import pytest

from airt import common, netgate, runner
from airt.common import OpError
from airt.store import Store

from . import netlab

pytestmark = pytest.mark.unit

SYSTEM_RESOLVER = netgate.system_resolver            # netlab.start replaces it; these tests want the real one


class Container:
    """Stands where `docker run` is: answers once with what the test planted, and notes every docker call."""

    def __init__(self, monkeypatch, code=0, out=b"", err=b"", hang=False):
        self.code, self.out, self.err, self.hang, self.argv, self.calls = code, out, err, hang, [], []
        monkeypatch.setattr(netgate.subprocess, "Popen", self.popen)
        monkeypatch.setattr(runner, "docker", lambda binary, args, timeout=0: self.calls.append(args[:1]))

    def popen(self, argv, **kw):
        box = self
        box.argv = list(argv)

        class Process:
            returncode = box.code

            def communicate(self, timeout=None):
                if box.hang and timeout is not None:
                    raise subprocess.TimeoutExpired(argv, timeout)
                return box.out, box.err

            def kill(self):
                box.calls.append(["killed"])
        return Process()


def trailer(**report) -> bytes:
    return (netgate.MARK + json.dumps(report) + "\n").encode()


@pytest.fixture
def run(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    store = Store()
    rt = runner.Runtime(cfg={**runner.DEFAULTS, "image": "airt-runner:1"}, binary="docker", image_id="sha256:0",
                        bind="127.0.0.1")
    egress = netgate.plan([netgate.Target(None, "203.0.113.10")], [443], rate=5)
    yield store, run_id, rt, egress
    store.close()


def test_a_gated_run_returns_the_tool_output_and_the_firewall_report(run, monkeypatch):
    store, run_id, rt, egress = run
    box = Container(monkeypatch, out=b"443/tcp open https\n", err=b"note\n" + trailer(dropped=0, accepted=3, exit=0))
    out = netgate.run_gated(store, run_id, egress, ["nmap", "-sT", "203.0.113.10"], timeout=30, rt=rt)
    assert out["exit_code"] == 0 and out["timed_out"] is False and out["stdout"] == "443/tcp open https\n"
    assert out["stderr"] == "note" and out["firewall"] == {"dropped": 0, "accepted": 3, "exit": 0}
    assert out["allowed"] == egress.summary() and out["rate"] == 5 and out["container"]["image"] == "airt-runner:1"
    assert box.argv[:3] == ["docker", "run", "--rm"] and box.argv[-3:] == ["nmap", "-sT", "203.0.113.10"]
    assert out["container"]["name"] in box.argv and netlab.events(run_id, "scope.blocked") == []


def test_packets_the_firewall_dropped_are_logged_against_the_run(run, monkeypatch):
    store, run_id, rt, egress = run
    Container(monkeypatch, err=trailer(dropped=7, accepted=1, exit=0))
    netgate.run_gated(store, run_id, egress, ["nmap"], timeout=30, rt=rt)
    event, = netlab.events(run_id, "scope.blocked")
    assert event["via"] == "netgate" and event["code"] == "firewall_drop" and event["dropped_packets"] == 7
    assert event["tool"] == "nmap"


def test_a_container_that_cannot_lock_its_network_down_runs_nothing(run, monkeypatch):
    store, run_id, rt, egress = run
    Container(monkeypatch, code=netgate.GATE_FAIL, err=b"iptables: Permission denied\n")
    with pytest.raises(OpError) as e:
        netgate.run_gated(store, run_id, egress, ["nmap"], timeout=30, rt=rt)
    assert e.value.code == "isolation_unavailable" and "iptables: Permission denied" in str(e.value)
    Container(monkeypatch, code=netgate.GATE_FAIL)                           # and with no message at all
    with pytest.raises(OpError, match="no message"):
        netgate.run_gated(store, run_id, egress, ["nmap"], timeout=30, rt=rt)


def test_a_tool_that_overruns_its_time_is_killed_and_its_container_removed(run, monkeypatch):
    store, run_id, rt, egress = run
    box = Container(monkeypatch, code=137, out=b"partial\n", hang=True)
    out = netgate.run_gated(store, run_id, egress, ["nmap"], timeout=1, rt=rt)
    assert out["timed_out"] is True and out["stdout"] == "partial\n" and out["firewall"] is None
    assert box.calls == [["kill"], ["killed"], ["rm"]]


def test_nothing_runs_without_an_allow_list_or_without_the_container(run, monkeypatch):
    store, run_id, rt, egress = run
    box = Container(monkeypatch)
    with pytest.raises(OpError) as e:
        netgate.run_gated(store, run_id, netgate.Egress(), ["nmap"], timeout=30, rt=rt)
    assert e.value.code == "bad_input" and box.argv == []
    monkeypatch.setattr(runner, "config", lambda: {**runner.DEFAULTS, "mode": "host"})
    with pytest.raises(OpError) as e:
        netgate.run_gated(store, run_id, egress, ["nmap"], timeout=30)       # no runtime given: AIRT looks for one
    assert e.value.code == "isolation_unavailable" and "will not run them on the host" in str(e.value)
    assert box.argv == []


def test_the_report_line_is_taken_out_of_the_tool_output():
    text = "first\n" + netgate.MARK + '{"dropped": 2}\nlast'
    assert netgate.split_report(text) == ("first\nlast", {"dropped": 2})
    assert netgate.split_report("first\n" + netgate.MARK + "not json") == ("first", None)
    assert netgate.split_report("") == ("", None)


@pytest.mark.parametrize("name, ok", [("bridge", True), ("airt-lab", True), ("host", False), ("none", False),
                                      ("two words", False), ("-x", False)])
def test_gated_tools_start_on_a_bridge_network_only(monkeypatch, name, ok):
    monkeypatch.setattr(common, "load_config", lambda: {"runner": {"gate_network": name}})
    if ok:
        assert netgate.gate_network() == name
    else:
        with pytest.raises(OpError) as e:
            netgate.gate_network()
        assert e.value.code == "bad_config"


def test_the_system_resolver_gives_addresses_and_the_other_names_of_a_host(monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname_ex",
                        lambda host: ("edge.cdn.example.net", ["app.example.test", "www.example.test"], []))
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, proto=0: [
        (2, 1, 6, "", ("203.0.113.10", 0)), (2, 1, 6, "", ("203.0.113.10", 0)), (2, 1, 6, "", ("203.0.113.11", 0))])
    monkeypatch.setattr(netgate, "reverse_names", lambda addresses: ["ptr.example.net", "www.example.test"])
    addresses, names = SYSTEM_RESOLVER("app.example.test")
    assert addresses == ["203.0.113.10", "203.0.113.11"]                     # each address once
    assert names == ["edge.cdn.example.net", "www.example.test", "ptr.example.net"]      # no name twice, not itself

    def unknown(*a, **kw):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(socket, "getaddrinfo", unknown)
    assert SYSTEM_RESOLVER("app.example.test") == ([], ["edge.cdn.example.net", "www.example.test"])
    monkeypatch.setattr(socket, "gethostbyname_ex", unknown)
    assert SYSTEM_RESOLVER("app.example.test") == ([], [])
