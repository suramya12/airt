"""scan_ports and identify_service with IPv6 targets, and an address nmap did not report on."""
import pytest

from airt import netgate, ops
from airt.common import OpError
from airt.store import Store

from . import netlab
from .netlab import ADDRESS

V6 = "2001:db8:1::5"
DUAL = "dual.corp.example.test"
WITH_V6 = (('addresses: ["203.0.113.0/28"]', 'addresses: ["203.0.113.0/28", "2001:db8:1::/120"]'),)


def begin(workspace, monkeypatch, answers=netlab.nmap_answers):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, replace=WITH_V6)
    resolve = {**netlab.RESOLVE, DUAL: ([ADDRESS, V6], [])}
    monkeypatch.setattr(netgate, "system_resolver", lambda host: resolve.get(host, ([], [])))
    return run_id, netlab.gate(monkeypatch, answers)


def host_xml(address):
    kind = "ipv6" if ":" in address else "ipv4"
    return (f'<host><status state="up" reason="user-set"/><address addr="{address}" addrtype="{kind}"/><ports>'
            '<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https"/></port>'
            "</ports></host>")


def only(*reported):
    def answers(tool, args):
        return '<?xml version="1.0"?><nmaprun scanner="nmap">' + "".join(host_xml(a) for a in reported) + "</nmaprun>"
    return answers


def evidence_count(run_id):
    store = Store()
    try:
        return store.conn.execute("SELECT count(*) FROM evidence WHERE run_id=? AND adapter='scan_ports'",
                                  (run_id,)).fetchone()[0]
    finally:
        store.close()


def test_an_ipv6_target_is_scanned_with_dash_6(workspace, monkeypatch):
    run_id, g = begin(workspace, monkeypatch)
    out = ops.call("scan_ports", {"run_id": run_id, "target": V6})
    assert len(g.calls) == 1
    args = g.calls[0]["args"]
    assert args[:5] == ["-sT", "-Pn", "-n", "--unprivileged", "-6"] and args[-1] == V6
    assert out["addresses"] == [V6] and out["not_reported"] == []


def test_both_families_run_separately_and_the_ipv4_arguments_stay_as_they_were(workspace, monkeypatch):
    run_id, g = begin(workspace, monkeypatch, only(ADDRESS, V6))
    out = ops.call("scan_ports", {"run_id": run_id, "target": DUAL, "ports": "443"})
    first, second = (c["args"] for c in g.calls)
    assert first[:4] == ["-sT", "-Pn", "-n", "--unprivileged"] and "-6" not in first and first[-1] == ADDRESS
    assert second[:5] == ["-sT", "-Pn", "-n", "--unprivileged", "-6"] and second[-1] == V6
    assert [a for a in first if a != ADDRESS] == [a for a in second if a not in ("-6", V6)]
    assert sorted(o["address"] for o in out["open"]) == sorted([ADDRESS, V6]) and out["not_reported"] == []
    rec = netlab.record(out["evidence_id"])
    text = ops.call("get_evidence", {"evidence_id": rec["raw"]["id"]})["text"]
    assert "nmap run 1 of 2 (IPv4)" in text and "nmap run 2 of 2 (IPv6)" in text


def test_identify_service_passes_dash_6_for_an_ipv6_address(workspace, monkeypatch):
    run_id, g = begin(workspace, monkeypatch, only(V6))
    ops.call("scan_ports", {"run_id": run_id, "target": V6, "ports": "443"})
    ops.call("identify_service", {"run_id": run_id, "target": V6})
    args = g.calls[-1]["args"]
    assert "-sV" in args and args[args.index("--unprivileged") + 1] == "-6" and args[-1] == V6


def test_an_address_the_output_does_not_mention_is_not_marked_scanned(workspace, monkeypatch):
    run_id, g = begin(workspace, monkeypatch, only(ADDRESS))
    out = ops.call("scan_ports", {"run_id": run_id, "target": DUAL, "ports": "443"})
    assert out["not_reported"] == [V6]
    assert netlab.record(out["evidence_id"])["observation"]["not_reported"] == [V6]
    host = next(h for h in ops.call("inventory", {"run_id": run_id})["hosts"] if h["host"] == DUAL)
    scanned = {a["address"]: a["scanned"] for a in host["addresses"]}
    assert scanned == {ADDRESS: True, V6: False}


def test_output_that_names_none_of_the_addresses_asked_records_nothing(workspace, monkeypatch):
    run_id, g = begin(workspace, monkeypatch, only("203.0.113.9"))
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": V6, "ports": "443"})
    assert e.value.code == "bad_tool_output" and "none of the 1 addresses" in str(e.value)
    assert evidence_count(run_id) == 0
    inv = ops.call("inventory", {"run_id": run_id})
    assert not any(a.get("scanned") for h in inv["hosts"] for a in h["addresses"])


def test_an_ipv6_range_keeps_its_last_address_and_drops_only_the_subnet_s_first(workspace, monkeypatch):
    run_id, g = begin(workspace, monkeypatch)
    ops.call("scan_ports", {"run_id": run_id, "target": "2001:db8:1::f8/125", "ports": "443"})
    top = g.calls[-1]["args"]
    # IPv6 has no broadcast address: ::ff, the last address of the listed /120, is an ordinary host
    assert "2001:db8:1::ff" in top and sum(a.startswith("2001:db8:1::f") for a in top) == 8
    ops.call("scan_ports", {"run_id": run_id, "target": "2001:db8:1::/125", "ports": "443"})
    low = g.calls[-1]["args"]
    assert "2001:db8:1::" not in low and [a for a in low if a.startswith("2001:")] == [
        f"2001:db8:1::{n}" for n in range(1, 8)]
