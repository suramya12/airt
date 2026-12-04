"""Scope for hosts and networks (airt/netscope.py): hostnames with wildcards, addresses and ranges, ports,
protocols, exclusions that always win, the three asset states and the third-party guard. Refusals carry their
reason into the audit log."""
import pytest

from airt import ops
from airt.common import OpError
from airt.netscope import IN_SCOPE, OUT_OF_SCOPE, UNAPPROVED, NetScope, third_party
from airt.scope import load_manifest

from . import netlab

BLOCK = {"hosts": ["*.corp.example.test", "app.example.test"], "addresses": ["203.0.113.0/28"],
         "ports": ["1-1024", "8443"], "protocols": ["http", "tls", "dns", "tcp"],
         "exclude": {"hosts": ["payroll.corp.example.test"], "addresses": ["203.0.113.5"], "ports": ["25"]}}
ORIGINS = ["https://app.example.test:443"]


def net(**changes):
    return NetScope({**BLOCK, **changes}, ORIGINS)


def test_old_manifest_keeps_its_meaning(workspace):
    ws = workspace()
    scope = load_manifest(ws.manifest)
    assert scope.net.explicit is False and scope.net.requested_powers() == []
    assert scope.net.check("web", host="localhost", port=ws.port) == (True, "in scope")
    assert scope.net.check("tls", host="localhost", port=ws.port)[0]
    ok, why = scope.net.check("scan", host="localhost", port=ws.port)
    assert not ok and "protocol tcp is not allowed" in why
    ok, why = scope.net.check("web", host="localhost", port=22)
    assert not ok and "not an in-scope origin" in why
    assert scope.net.check("web", host="other.example.test", port=443)[0] is False


def test_states_wildcards_and_exclusions():
    n = net()
    assert n.host_state("app.example.test")[0] == IN_SCOPE
    assert n.host_state("dev.corp.example.test")[0] == IN_SCOPE            # the wildcard covers names below it
    assert n.host_state("a.b.corp.example.test")[0] == IN_SCOPE
    assert n.host_state("corp.example.test")[0] == UNAPPROVED              # ... and not the name itself
    state, why = n.host_state("new.example.test")
    assert state == UNAPPROVED and "needs the analyst's approval" in why
    state, why = n.host_state("payroll.corp.example.test")
    assert state == OUT_OF_SCOPE and "excluded" in why                      # an exclusion beats the wildcard
    assert n.address_state("203.0.113.9")[0] == IN_SCOPE
    state, why = n.address_state("203.0.113.5")
    assert state == OUT_OF_SCOPE and "excluded" in why                      # an exclusion beats the range
    assert n.address_state("203.0.113.200")[0] == UNAPPROVED
    assert n.state("not a host")[0] == OUT_OF_SCOPE


def test_the_one_check_names_its_reason():
    n = net()
    assert n.check("scan", address="203.0.113.9", port=443) == (True, "in scope")
    for kwargs, needle in (
            ({"host": "new.example.test", "port": 443}, "not listed in the scope"),
            ({"address": "203.0.113.5", "port": 443}, "excluded by the manifest"),
            ({"host": "inside.corp.example.test", "address": "203.0.113.5", "port": 443}, "excluded by the manifest"),
            ({"address": "198.51.100.7", "port": 443}, "not listed in the scope"),
            ({"address": "203.0.113.9", "port": 25}, "port 25 is excluded"),
            ({"address": "203.0.113.9", "port": 3306}, "not in network.ports"),
            ({"host": "meta.corp.example.test", "address": "169.254.169.254", "port": 80}, "cloud metadata"),
            ({"host": "dev.corp.example.test", "address": "127.0.0.1", "port": 80}, "loopback")):
        ok, why = n.check("scan", **kwargs)
        assert not ok and needle in why, (kwargs, why)
    assert net(protocols=["http", "tls"]).check("scan", address="203.0.113.9", port=443)[1].startswith("protocol tcp")
    assert n.check("dns", host="app.example.test")[0] and n.check("nonsense", host="app.example.test")[0] is False
    assert n.allowed_ports([22, 25, 80, 3306, 8443]) == [22, 80, 8443]


def test_third_party_guard():
    cdn = netlab.CDN_ADDRESS
    owner = third_party(cdn)
    assert owner and owner["kind"] == "cdn"
    assert third_party("203.0.113.9") is None
    assert third_party("203.0.113.9", ["x.cloudfront.net"])["via"] != owner["via"]       # matched by its name
    n = net()
    ok, why = n.check("scan", host="cdn.corp.example.test", address=cdn, port=443)
    assert not ok and owner["provider"] in why and "shared with other customers" in why
    assert n.check("web", host="cdn.corp.example.test", address=cdn, port=443)[0]          # the hostname stays usable
    assert n.check("tls", host="cdn.corp.example.test", address=cdn, port=443)[0]
    listed = net(addresses=["203.0.113.0/28", cdn])
    ok, why = listed.check("web", address=cdn, port=443)
    assert not ok and "reach it through its approved hostname" in why
    shared = net(addresses=["203.0.113.0/28", cdn], shared_addresses=[cdn])
    assert shared.check("scan", address=cdn, port=443)[0]                                  # the manifest named it


@pytest.mark.parametrize("change, needle", [
    ({"hosts": ["*.com"]}, "wildcard needs a registered domain"),
    ({"hosts": ["a.*.example.test"]}, "is not a hostname"),
    ({"addresses": ["10.0.0.0/8"]}, "more than 65536"),
    ({"ports": ["0-70000"]}, "outside 1-65535"),
    ({"protocols": ["icmp"]}, "protocols must be from"),
    ({"surprise": 1}, "unknown key"),
    ({"exclude": {"hosts": ["app.example.test"]}}, "is an origin and is also excluded"),
    ({"recon": {"port_scan": True}, "protocols": ["http", "tls"]}, "needs tcp"),
    ({"recon": {"dns": True}, "protocols": ["http", "tcp"]}, "needs dns"),
    ({"recon": {"exploit": True}}, "recon must be a mapping"),
    ({"recon": {"port_scan": {"profile": "everything"}}}, "profile must be one of"),
    ({"noise": {"per_host_rate": 100000}}, "between 1 and"),
    ({"resolver": "ns.example.test"}, "resolver must be one IP address"),
])
def test_bad_blocks_are_refused(change, needle):
    with pytest.raises(OpError) as e:
        net(**change)
    assert e.value.code == "bad_manifest" and needle in str(e.value)


def test_describe_gives_plain_numbers():
    d = net(recon={"port_scan": {"profile": "top1000", "rate": 40}, "dns": True}).describe()
    assert d["address_count"] == 16 and d["addresses"] == ["203.0.113.0/28"]
    assert d["ports"] == ["1-1024", "8443", "443"] and d["powers"] == ["dns", "port_scan"]
    assert d["excluded"] == {"hosts": ["payroll.corp.example.test"], "addresses": ["203.0.113.5/32"], "ports": ["25"]}
    assert d["port_scan"] == {"profile": "top1000", "rate": 40}


# ----------------------------------------------------------------------------- through the operations
@pytest.mark.parametrize("target, needle", [
    ("new.example.test", "not listed in the scope"),                         # an unlisted subdomain
    ("203.0.113.5", "excluded by the manifest"),                             # an excluded address inside a listed range
    ("inside.corp.example.test", "excluded by the manifest"),                # an in-scope name that points at it
    ("cdn.corp.example.test", "shared with other customers"),                # a CDN-owned address
    ("payroll.corp.example.test", "excluded by the manifest"),
    ("meta.corp.example.test", "cloud metadata"),
])
def test_refusals_reach_the_log_with_their_reason(workspace, monkeypatch, target, needle):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": target})
    assert e.value.code == "out_of_scope" and needle in str(e.value)
    assert g.calls == []                                                     # no tool was started
    blocked = [b for b in netlab.events(run_id, "scope.blocked") if b.get("via") == "netscope"]
    assert blocked and needle in blocked[-1]["reason"]


def test_a_range_is_checked_address_by_address(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    out = ops.call("scan_ports", {"run_id": run_id, "target": "203.0.113.0/29", "ports": "443"})
    assert g.addresses == ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.6"]
    assert "203.0.113.5" not in " ".join(g.calls[0]["args"])                # the excluded one is not on the command line
    assert out["ports_scanned"] == 1
    assert any("left out" in b["reason"] for b in netlab.events(run_id, "scope.blocked"))
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": "203.0.0.0/16"})
    assert e.value.code == "bad_input" and "at most 256" in str(e.value)
