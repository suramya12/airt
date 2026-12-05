"""Scope for hosts and networks (airt/netscope.py): hostnames with wildcards, addresses and ranges, ports,
protocols, exclusions that always win, the three asset states and the third-party guard. Refusals carry their
reason into the audit log."""
import pytest

from airt import ops
from airt.common import OpError
from airt import netgate
from airt.netscope import (IN_SCOPE, OUT_OF_SCOPE, UNAPPROVED, NetScope, parse_address, special_address,
                           third_party)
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
    # .0 is the network address of the listed /28 and is left out; .7 is the last address of the range the caller
    # named, an ordinary host of that /28, and is scanned
    assert g.addresses == ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.6",
                           "203.0.113.7"]
    assert "203.0.113.5" not in " ".join(g.calls[0]["args"])                # the excluded one is not on the command line
    assert out["ports_scanned"] == 1
    assert any("left out" in b["reason"] for b in netlab.events(run_id, "scope.blocked"))
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": "203.0.0.0/16"})
    assert e.value.code == "bad_input" and "at most 256" in str(e.value)


# ----------------------------------------------------------------------------- the reviewer's scope cases
H = "app.example.test"


def test_an_ipv4_address_written_as_ipv6_is_that_ipv4_address():
    n = net()
    assert str(parse_address("::ffff:203.0.113.5")) == "203.0.113.5" and parse_address("[::ffff:127.0.0.1]").is_loopback
    assert str(parse_address("2001:db8::1")) == "2001:db8::1"                        # real IPv6 stays IPv6
    ok, why = n.check("scan", host=H, address="::ffff:203.0.113.5", port=80)         # the exclusion
    assert not ok and "203.0.113.5 is excluded" in why
    assert n.address_state("::ffff:203.0.113.5")[0] == OUT_OF_SCOPE
    assert n.check("scan", address="::ffff:203.0.113.6", port=80) == (True, "in scope")     # the listed range
    assert n.address_state("::ffff:203.0.113.6")[0] == IN_SCOPE
    for special, label in (("::ffff:169.254.169.254", "cloud metadata"), ("::ffff:127.0.0.1", "loopback"),
                           ("::ffff:10.0.0.5", "private"), ("::ffff:0.0.0.0", "unspecified")):
        ok, why = n.check("web", host=H, address=special, port=443)                  # the special addresses
        assert not ok and label in why, special
    ok, why = n.check("scan", host=H, address="::ffff:104.16.1.1", port=443)         # the shared providers
    assert not ok and "cloudflare" in why
    assert third_party("::ffff:104.16.1.1")["provider"] == "cloudflare"
    assert NetScope({**BLOCK, "shared_addresses": ["::ffff:104.16.1.1"]}, ORIGINS).check(
        "scan", host=H, address="104.16.1.1", port=443)[0]


@pytest.mark.parametrize("address,label", [
    ("10.0.0.5", "private"), ("172.16.9.1", "private"), ("192.168.1.1", "private"), ("100.64.0.9", "private"),
    ("fd12:3456::1", "private"), ("0.1.2.3", "reserved"), ("192.0.0.8", "reserved"), ("198.18.0.1", "reserved"),
    ("240.0.0.1", "reserved"), ("255.255.255.255", "reserved"), ("fec0::1", "reserved"), ("64:ff9b::a00:5", "reserved"),
    ("169.254.169.254", "cloud metadata"), ("127.0.0.1", "loopback"), ("169.254.1.1", "link-local"),
    ("0.0.0.0", "unspecified"), ("224.0.0.1", "multicast")])
def test_a_name_that_points_into_somebodys_own_network_is_refused(address, label):
    n = net()
    for kind, port in (("web", 443), ("scan", 80), ("tls", 443)):
        ok, why = n.check(kind, host=H, address=address, port=port)
        assert not ok and f"is a {label} address" in why and "unless the manifest lists the address" in why


def test_a_private_address_the_manifest_lists_is_a_target():
    inside = NetScope({**BLOCK, "addresses": ["203.0.113.0/28", "10.20.0.0/24", "192.168.1.1"]}, ORIGINS)
    assert inside.check("scan", host=H, address="10.20.0.7", port=80) == (True, "in scope")
    assert inside.check("web", host=H, address="192.168.1.1", port=443) == (True, "in scope")
    assert inside.check("scan", address="10.20.0.7", port=80) == (True, "in scope")
    assert inside.check("scan", host=H, address="10.20.1.7", port=80)[0] is False     # next door is not listed
    assert special_address(parse_address("203.0.113.9")) is None                      # a documentation range is not private
    assert special_address(parse_address("8.8.8.8")) is None


REVIEWED_ADDRESSES = {
    "cloudflare": "172.67.1.1", "fastly": "151.101.1.1", "cloudfront": "13.32.0.1", "cloudfront2": "18.64.0.1",
    "akamai": "23.32.0.1", "google-lb": "34.117.59.81", "google": "142.250.1.1", "azure-frontdoor": "13.107.246.1",
    "github-pages": "185.199.108.153", "vercel": "76.76.21.21", "netlify": "75.2.60.5", "shopify": "23.227.38.32",
    "imperva": "45.60.0.1", "sucuri": "192.124.249.1", "aws-s3": "52.216.0.1", "aws-ec2-elb": "52.95.110.1",
    "heroku-router": "54.243.0.1", "digitalocean-app": "162.159.140.98"}
REVIEWED_NAMES = [
    "d1.cloudfront.net", "x.azureedge.net", "x.herokuapp.com", "x.elb.amazonaws.com", "x.github.io",
    "x.vercel-dns.com", "x.netlify.app", "x.fastly.net", "x.akamaiedge.net", "x.edgekey.net", "x.pages.dev",
    "x.wpengine.com", "x.myshopify.com", "x.azurewebsites.net", "x.cloudapp.azure.com", "x.s3.amazonaws.com",
    "x.googleusercontent.com", "x.trafficmanager.net", "x.incapdns.net", "x.squarespace.com"]


@pytest.mark.parametrize("label,address", sorted(REVIEWED_ADDRESSES.items()))
def test_every_reviewed_provider_address_is_recognised_and_not_scanned_through_a_name(label, address):
    owner = third_party(address)
    assert owner and owner["via"] == "its published address range", label
    ok, why = net().check("scan", host=H, address=address, port=443)
    assert not ok and owner["provider"] in why
    assert net().check("web", host=H, address=address, port=443) == (True, "in scope")
    assert net().check("web", address=address, port=443)[0] is False                  # never by bare address


@pytest.mark.parametrize("name", REVIEWED_NAMES)
def test_every_reviewed_provider_name_is_recognised(name):
    owner = third_party("198.51.100.9", [name])
    assert owner and name in owner["via"]
    assert net().check("scan", host=H, address="198.51.100.9", port=443, names=[name])[0] is False


def test_a_public_cloud_address_is_scanned_when_the_manifest_lists_it():
    assert third_party("54.243.0.1")["kind"] == "cloud" and third_party("13.32.0.1")["kind"] == "cdn"
    ok, why = net().check("scan", host=H, address="54.243.0.1", port=443)
    assert not ok and "must list it in network.addresses" in why
    listed = NetScope({**BLOCK, "addresses": ["203.0.113.0/28", "54.243.0.1", "13.32.0.1"]}, ORIGINS)
    assert listed.check("scan", host=H, address="54.243.0.1", port=443) == (True, "in scope")
    assert listed.check("scan", address="54.243.0.1", port=443) == (True, "in scope")
    ok, why = listed.check("scan", address="13.32.0.1", port=443)                     # a CDN stays shared, listed or not
    assert not ok and "network.shared_addresses" in why


def test_reverse_names_feed_the_guard_and_never_hold_a_lookup_up(monkeypatch):
    asked = []

    def by_address(address):
        asked.append(address)
        if address == "203.0.113.200":
            raise OSError("no name")
        return (f"a{len(asked)}.deploy.static.akamaitechnologies.com", [], [address])
    monkeypatch.setattr(netgate.socket, "gethostbyaddr", by_address)
    names = netgate.reverse_names(["198.51.100.9", "10.0.0.5", "127.0.0.1", "203.0.113.200", "169.254.169.254"])
    assert asked == ["198.51.100.9", "203.0.113.200"] or sorted(asked) == ["198.51.100.9", "203.0.113.200"]
    assert len(names) == 1 and third_party("198.51.100.9", names)["provider"] == "akamai"
    monkeypatch.setattr(netgate.socket, "gethostbyname_ex", lambda host: (host, [], ["198.51.100.9"]))
    monkeypatch.setattr(netgate.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("198.51.100.9", 0))])
    addresses, names = netgate.system_resolver("app.example.test")
    assert addresses == ["198.51.100.9"] and names[0].endswith("akamaitechnologies.com")
    monkeypatch.setattr(netgate.socket, "gethostbyaddr", lambda address: (netgate.time.sleep(5), "late.example.test"))
    began = netgate.time.monotonic()
    assert netgate.reverse_names(["198.51.100.9", "198.51.100.10"], wait=0.2) == []   # a silent resolver
    assert netgate.time.monotonic() - began < 2
