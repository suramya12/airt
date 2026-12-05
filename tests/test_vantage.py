"""The manifest's `vantages` section (airt/vantage.py): the positions AIRT may measure reach from. A vantage narrows
the scope and never widens it, an agent vantage carries the client's own authorization, and the approval popup names
each one. Nothing here sends a packet."""
import pytest

from airt import authz
from airt.common import OpError
from airt.netscope import NetScope
from airt.vantage import DEFAULT_PROBES, MAX_PROBES, MAX_VANTAGES, by_name, parse, popup_block

BLOCK = {"hosts": [], "addresses": ["203.0.113.0/28", "198.51.100.0/24"], "ports": ["22", "80", "443", "8000-8010"],
         "protocols": ["http", "tcp"], "exclude": {"addresses": ["203.0.113.5", "198.51.100.128/25"], "ports": ["8005"]}}
NET = NetScope(BLOCK, ["https://app.example.test:443"])
JUMP = {"name": "dmz-jump", "kind": "agent", "transport": "ssh", "address": "10.20.0.5",
        "authorization": "CR-2291 appendix B", "reach": {"targets": ["203.0.113.8/29"], "ports": [22, "8000-8002"]}}


def jump(**changes):
    return {**JUMP, **changes}


def reach(**changes):
    return jump(reach={**JUMP["reach"], **changes})


def refused(block, net=NET) -> str:
    with pytest.raises(OpError) as e:
        parse(block, net)
    assert e.value.code == "bad_manifest" and str(e.value).startswith("manifest vantages: ")
    return str(e.value)


def test_every_run_has_the_local_vantage_first_declared_or_not():
    for block in (None, "", [], {}):
        (only,) = parse(block, NET)
        assert only.name == "local" and only.is_local and only.max_probes == DEFAULT_PROBES
        assert only.targets == () and only.ports == () and only.authorization is None
    listed = parse([JUMP], NET)                                   # the local one is added, and comes first
    assert [v.name for v in listed] == ["local", "dmz-jump"]
    renamed = parse([JUMP, {"name": "office", "kind": "local", "note": "the  analyst's   laptop"}], NET)
    assert [v.name for v in renamed] == ["office", "dmz-jump"] and renamed[0].note == "the analyst's laptop"
    assert by_name(renamed, None).name == "office"                 # no name: the local one, whatever it is called


def test_an_agent_vantage_keeps_what_the_analyst_approved_and_nothing_wider():
    spot = by_name(parse([reach(max_probes=500)], NET), "dmz-jump")
    assert not spot.is_local and spot.transport == "ssh" and spot.address == "10.20.0.5"
    assert spot.authorization == "CR-2291 appendix B" and spot.max_probes == 500
    assert [str(n) for n in spot.targets] == ["203.0.113.8/29"] and spot.ports == (22, 8000, 8001, 8002)
    assert spot.covers("203.0.113.9") and spot.covers("203.0.113.9", 22) and spot.covers("203.0.113.15", "8001")
    assert not spot.covers("203.0.113.7", 22)                     # in the scope, outside this vantage's range
    assert not spot.covers("203.0.113.9", 443)                    # in the scope's ports, not in this vantage's
    assert not spot.covers("not an address") and not spot.covers(None, 22)
    shown = spot.describe()
    assert shown["targets"] == ["203.0.113.8/29"] and shown["target_addresses"] == 8 and shown["max_probes"] == 500


@pytest.mark.parametrize("block, needle", [
    ("dmz-jump", "must be a list"),
    ([["dmz-jump"]], "each entry must be a mapping"),
    ([jump(colour="red")], "unknown key(s) ['colour']"),
    ([jump(name="")], "needs a name"),
    ([jump(name="jump host!")], "letters, digits"),
    ([jump(kind="pivot")], "kind must be one of"),
    ([jump(transport="socks")], "transport must be one of"),
    ([jump(address="jump.corp.example.test")], "address must be one IP address"),
    ([jump(authorization="")], "authorization must name the client's own reference"),
    ([jump(authorization="x" * 121)], "authorization must name the client's own reference"),
    ([jump(reach=None)], "reach must be a mapping"),
    ([reach(rate=10)], "reach must be a mapping"),
    ([reach(targets=[])], "needs reach.targets"),
    ([reach(ports=[])], "needs reach.ports"),
    ([reach(max_probes=0)], f"from 1 to {MAX_PROBES}"),
    ([reach(max_probes=MAX_PROBES + 1)], f"from 1 to {MAX_PROBES}"),
    ([reach(max_probes=True)], f"from 1 to {MAX_PROBES}"),
    ([reach(max_probes="500")], f"from 1 to {MAX_PROBES}"),
    ([JUMP, jump(address="10.20.0.6")], "share a name"),
    ([JUMP, jump(name="second")], "share an address"),
    ([{"name": "a", "kind": "local"}, {"name": "b", "kind": "local"}], "only one position may be the machine"),
    ([{"name": "here", "kind": "local", "authorization": "CR-1"}], "takes no authorization"),
    ([{"name": "here", "kind": "local", "reach": {"targets": ["203.0.113.8/29"], "ports": [22]}}], "takes no reach"),
    ([jump(name=f"v{i}", address=f"10.20.0.{i}") for i in range(MAX_VANTAGES + 1)], "is the most one run may take"),
])
def test_a_malformed_vantage_is_refused_with_its_reason(block, needle):
    assert needle in refused(block)


@pytest.mark.parametrize("change, needle", [
    ({"targets": ["203.0.113.0/27"]}, "203.0.113.0/27 is not inside the manifest's network.addresses"),   # wider
    ({"targets": ["192.0.2.0/29"]}, "192.0.2.0/29 is not inside the manifest's network.addresses"),       # elsewhere
    ({"targets": ["203.0.113.8/29", "10.9.0.0/24"]}, "10.9.0.0/24 is not inside"),                        # one of two
    ({"targets": ["198.51.100.192/26"]}, "198.51.100.192/26 is inside an excluded range"),
    ({"targets": ["198.51.100.0/24", "198.51.100.0/24"] * 9}, "is the most one vantage may take"),
    ({"ports": [22, 3389]}, "reach.ports 3389 is outside the manifest's network.ports"),
    ({"ports": [8005]}, "reach.ports 8005 is outside the manifest's network.ports"),                      # excluded
    ({"ports": ["1-65"]}, "is the most one vantage may take"),
])
def test_a_vantage_never_widens_the_scope(change, needle):
    assert needle in refused([reach(**change)])


def test_a_manifest_with_no_address_ranges_takes_no_agent_vantage():
    bare = NetScope({**BLOCK, "addresses": []}, ["https://app.example.test:443"])
    assert "this manifest lists none" in refused([JUMP], bare)
    assert [v.name for v in parse(None, bare)] == ["local"]         # the local vantage needs no range


def test_an_exclusion_inside_a_vantages_range_still_stands():
    """A range that holds one excluded address is accepted: the run's scope check refuses that address at probe
    time. The vantage's own test says yes to it, so `covers` alone must never be the only check."""
    spot = by_name(parse([reach(targets=["203.0.113.0/29"])], NET), "dmz-jump")
    assert spot.covers("203.0.113.5", 22)
    ok, why = NET.check("scan", address="203.0.113.5", port=22)
    assert not ok and "203.0.113.5 is excluded" in why


def test_an_unknown_vantage_is_refused_by_name_and_no_name_means_local():
    listed = parse([JUMP], NET)
    assert by_name(listed, None).name == "local" and by_name(listed, "  ").name == "local"
    with pytest.raises(OpError) as e:
        by_name(listed, "nowhere")
    assert e.value.code == "unknown_vantage" and "this run measures from: local, dmz-jump" in str(e.value)


def test_the_popup_names_each_position_its_authorization_and_its_limits():
    class Scope:
        vantages = parse([reach(max_probes=500)], NET)

    block = popup_block(Scope.vantages)
    assert block["count"] == 2 and block["agents"] == 1
    assert block["lines"] == [
        "local (the machine AIRT runs on): the origins and addresses of this scope",
        "dmz-jump (ssh to 10.20.0.5, authorized by CR-2291 appendix B): measures 203.0.113.8/29 on ports "
        "22, 8000, 8001, 8002, at most 500 probes"]
    assert "never moves itself to a new position" in block["note"]
    text = authz.vantage_text(Scope)
    assert text.startswith(". MEASURES REACH FROM: local (") and all(line in text for line in block["lines"])
    assert "needs a scope amendment with the client's authorization" in text


def test_the_popup_says_nothing_extra_when_airt_measures_from_this_computer_only():
    class Scope:
        vantages = parse(None, NET)

    assert authz.vantage_text(Scope) == "" and authz.vantage_text(object()) == ""
    assert popup_block(Scope.vantages)["note"] == "AIRT measures reach from this computer only."
