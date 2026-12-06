"""The approval popup lists each recon power on its own line with its own tick box. A power the analyst leaves
unticked is refused for the whole run, and the refusal is logged. A scope amendment shows the popup again."""
import pytest

from airt import authz, netgate, ops, scope_amend
from airt.common import OpError
from airt.netscope import IN_SCOPE, UNAPPROVED
from airt.scope import load_manifest
from airt.store import Store

from . import netlab


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_popup_names_the_network_scope_and_each_power_separately(workspace, monkeypatch):
    ws, run_id, popup = netlab.start(workspace, monkeypatch)
    proposal = popup.seen[0]
    text = proposal["action"]
    assert "NETWORK SCOPE" in text and "*.corp.example.test" in text and "203.0.113.0/28" in text
    assert "16 addresses" in text and "NEVER touched" in text
    assert "payroll.corp.example.test" in text and "203.0.113.5" in text                # the exclusions are named
    assert "9 RECON POWERS" in text and "30" in text and "5000" in text                # the noise limit, in numbers
    assert [o["id"] for o in proposal["options"] if o.get("kind") != "switch"] == netlab.ALL_POWERS   # one tick box each
    labels = {o["id"]: o["label"] for o in proposal["options"]}
    assert "top100" in labels["port_scan"] and "20 packets per second" in labels["port_scan"]
    assert "16 listed addresses" in labels["port_scan"]
    assert "203.0.113.2" in labels["dns"] and "zone transfer" in labels["dns"]
    assert "crt.sh" in labels["passive_discovery"] and "nothing is sent to the target" in labels["passive_discovery"]
    assert "5" in labels["default_credentials"]
    assert len(set(labels.values())) == len(labels)
    status = ops.call("authz_status", {"run_id": run_id})
    assert status["authorized"] and sorted(status["powers"]["granted"]) == sorted(netlab.ALL_POWERS)
    assert status["powers"]["not_granted"] == [] and status["network"]["address_count"] == 16
    grants = netlab.events(run_id, "authorization.powers")
    assert len(grants) == 1 and sorted(grants[0]["granted"]) == sorted(netlab.ALL_POWERS) and grants[0]["not_granted"] == []


def test_an_unticked_power_is_refused_and_logged_while_the_others_work(workspace, monkeypatch):
    ws, run_id, popup = netlab.start(workspace, monkeypatch, untick=("port_scan", "default_credentials"))
    g = netlab.gate(monkeypatch)
    status = ops.call("authz_status", {"run_id": run_id})["powers"]
    assert sorted(status["not_granted"]) == ["default_credentials", "port_scan"] and "dns" in status["granted"]
    with pytest.raises(OpError) as e:
        ops.call("scan_ports", {"run_id": run_id, "target": netlab.HOST})
    assert e.value.code == "power_not_granted" and "did not grant port_scan" in str(e.value)
    assert code(lambda: ops.call("identify_service", {"run_id": run_id, "target": netlab.HOST})) == "power_not_granted"
    assert code(lambda: ops.call("check_default_credentials",
                                 {"run_id": run_id, "url": f"{ws.target}/"})) == "power_not_granted"
    assert g.calls == []                                                                # nothing ran
    blocked = [b for b in netlab.events(run_id, "scope.blocked") if b.get("code") == "power_not_granted"]
    assert {b["power"] for b in blocked} == {"port_scan", "default_credentials"}
    out = ops.call("resolve_dns", {"run_id": run_id, "name": "example.test"})           # a granted power still works
    assert out["records"] and [c["tool"] for c in g.calls][0] == "dig"


def test_no_record_of_the_ticks_means_no_power(workspace, monkeypatch):
    monkeypatch.setattr(authz, "record_grants", lambda *a, **k: [])                    # the approval, without the ticks
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    assert ops.call("authz_status", {"run_id": run_id})["powers"]["granted"] == []
    for op, args in (("scan_ports", {"target": netlab.HOST}), ("resolve_dns", {"name": "example.test"}),
                     ("discover_hosts", {"domain": "example.test"}), ("check_cloud_exposure", {})):
        assert code(lambda: ops.call(op, {"run_id": run_id, **args})) == "power_not_granted", op
    assert g.calls == []


def test_before_the_popup_nothing_is_granted(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, authorize=False)
    g = netlab.gate(monkeypatch)
    assert code(lambda: ops.call("scan_ports", {"run_id": run_id, "target": netlab.HOST})) == "active_not_authorized"
    status = ops.call("authz_status", {"run_id": run_id})
    assert not status["authorized"] and status["powers"]["granted"] == [] and "authorize_active" in status["next_action"]
    assert g.calls == []


def test_auto_mode_does_not_pre_approve_recon_powers(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, extra="active_testing: auto\n", authorize=False)
    netlab.gate(monkeypatch)
    scope = load_manifest(ws.manifest)
    assert scope.active_testing == "auto" and authz.needs_popup(scope)
    assert code(lambda: ops.call("scan_ports", {"run_id": run_id, "target": netlab.HOST})) == "active_not_authorized"
    assert ops.call("authz_status", {"run_id": run_id})["authorized"] is False


def test_a_decline_grants_nothing(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, authorize=False)
    out = ops.authorize_active_with_provider(netlab.Ticks(answer="declined"), run_id)
    assert out["status"] != "approved"
    assert code(lambda: ops.call("resolve_dns", {"run_id": run_id, "name": "example.test"})) == "active_not_authorized"
    assert netlab.events(run_id, "authorization.powers") == []


def test_a_manifest_without_the_power_cannot_be_talked_into_it(workspace, monkeypatch):
    ws = workspace()
    block = netlab.NETWORK.format(port=ws.port).replace("    cloud_checks: true\n", "")
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + block, encoding="utf-8")
    monkeypatch.setattr(netgate, "system_resolver", lambda host: netlab.RESOLVE.get(host, ([], [])))
    run_id = ops.call("start_engagement", netlab.start_args(ws))["run_id"]
    popup = netlab.Ticks()
    ops.authorize_active_with_provider(popup, run_id)
    assert "cloud_checks" not in [o["id"] for o in popup.seen[0]["options"]]
    with pytest.raises(OpError) as e:
        ops.call("check_cloud_exposure", {"run_id": run_id})
    assert e.value.code == "power_not_granted" and "does not ask for cloud_checks" in str(e.value)


# ----------------------------------------------------------------------------- scope amendment for hosts
def test_a_discovered_host_becomes_in_scope_only_through_the_popup(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, untick=("cloud_checks",))
    g = netlab.gate(monkeypatch)
    monkeypatch.setitem(netlab.RESOLVE, "new.example.test", (["203.0.113.13"], []))
    assert load_manifest(ws.manifest).net.host_state("new.example.test")[0] == UNAPPROVED
    assert code(lambda: ops.call("scan_ports", {"run_id": run_id, "target": "new.example.test"})) == "out_of_scope"
    req = ops.call("request_scope_amendment", {"run_id": run_id, "reason": "found in the certificate log",
                                               "hosts": ["new.example.test"], "ports": "9200"})
    assert req["hosts"] == ["new.example.test"] and req["ports"] == ["9200"] and "amend_scope" in req["command"]
    assert code(lambda: ops.call("scan_ports", {"run_id": run_id, "target": "new.example.test"})) == "out_of_scope"
    popup = netlab.Ticks()
    out = scope_amend.amend_scope_with_provider(popup, run_id, req["amendment_id"], authorization_ref="TICKET-7")
    assert out["status"] == "approved"
    text = popup.seen[0]["action"]
    assert "ADD hosts: new.example.test" in text and "ADD ports: 9200" in text and "TICKET-7" in text
    new_scope = load_manifest(out["manifest"])
    assert new_scope.net.host_state("new.example.test")[0] == IN_SCOPE and new_scope.net.port_allowed(9200)[0]
    status = ops.call("authz_status", {"run_id": run_id})                              # the ticks carry over
    assert status["authorized"] and status["powers"]["not_granted"] == ["cloud_checks"]
    scan = ops.call("scan_ports", {"run_id": run_id, "target": "new.example.test", "ports": "443,9200"})
    assert scan["addresses"] == ["203.0.113.13"] and g.addresses == ["203.0.113.13"]
    assert code(lambda: ops.call("check_cloud_exposure", {"run_id": run_id})) == "power_not_granted"
    ev = netlab.events(run_id, "scope.amended")[0]
    assert ev["added_hosts"] == ["new.example.test"] and ev["added_ports"] == ["9200"]


def test_an_amendment_cannot_add_what_the_manifest_excludes(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    for args, needle in (({"hosts": ["payroll.corp.example.test"]}, "payroll.corp.example.test"),
                         ({"addresses": ["203.0.113.5"]}, "203.0.113.5"),
                         ({"ports": "25"}, "25")):
        with pytest.raises(OpError) as e:
            ops.call("request_scope_amendment", {"run_id": run_id, "reason": "please", **args})
        assert e.value.code == "out_of_scope" and needle in str(e.value) and "excluded" in str(e.value)
    with pytest.raises(OpError) as e:                                                   # already covered: nothing to add
        ops.call("request_scope_amendment", {"run_id": run_id, "reason": "x", "hosts": ["dev.corp.example.test"]})
    assert e.value.code == "bad_input"
    store = Store()
    try:
        assert store.conn.execute("SELECT COUNT(*) FROM events WHERE type='scope.amended'").fetchone()[0] == 0
    finally:
        store.close()


def test_a_declined_amendment_changes_nothing(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    req = ops.call("request_scope_amendment", {"run_id": run_id, "reason": "more", "addresses": ["198.51.100.0/30"]})
    popup = netlab.Ticks(answer="declined")
    out = scope_amend.amend_scope_with_provider(popup, run_id, req["amendment_id"])
    assert out["status"] == "declined" and "(4 addresses)" in popup.seen[0]["action"]
    netlab.gate(monkeypatch)
    assert code(lambda: ops.call("scan_ports", {"run_id": run_id, "target": "198.51.100.1"})) == "out_of_scope"


# ----------------------------------------------------------------------------- names the workstation cannot resolve
ANSWER = ("lab.corp.example.test.\t300\tIN\tCNAME\tinner.corp.example.test.\n"
          "inner.corp.example.test.\t300\tIN\tA\t203.0.113.12\n")


def _asks(monkeypatch):
    """The gated container, stood in for: every command it is given, answered with ANSWER."""
    calls = []

    def run_gated(store, run_id, egress, command, timeout, rt=None):
        calls.append({"command": command, "rules": list(egress.rules)})
        return {"stdout": ANSWER, "firewall": {"dropped": 0}}
    monkeypatch.setattr(netgate, "runtime", lambda: object())
    monkeypatch.setattr(netgate, "run_gated", run_gated)
    return calls


def test_a_name_the_workstation_cannot_resolve_is_asked_from_the_manifests_resolver(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    calls = _asks(monkeypatch)
    scope, store = load_manifest(ws.manifest), Store()
    try:
        found = netgate.targets(store, run_id, scope, "scan", "lab.corp.example.test")
        assert [(t.host, t.address, t.names) for t in found] == [
            ("lab.corp.example.test", "203.0.113.12", ["inner.corp.example.test"])]
        assert len(calls) == 1 and "@203.0.113.2" in calls[0]["command"]
        assert calls[0]["rules"] == [("203.0.113.2", "udp", 53, 53), ("203.0.113.2", "tcp", 53, 53)]   # nothing else
        netgate.targets(store, run_id, scope, "scan", "lab.corp.example.test")
        assert len(calls) == 1                                                  # pinned: asked once per run
        netgate.targets(store, run_id, scope, "scan", "dev.corp.example.test")
        assert len(calls) == 1                                                  # the workstation knows this one
    finally:
        store.close()
    asked = netlab.events(run_id, "dns.asked")
    assert [(a["host"], a["resolver"], a["addresses"]) for a in asked] == [
        ("lab.corp.example.test", "203.0.113.2", ["203.0.113.12"])]


def test_the_manifests_resolver_is_not_asked_without_the_dns_power(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, untick=("dns",))
    calls = _asks(monkeypatch)
    scope, store = load_manifest(ws.manifest), Store()
    try:
        assert code(lambda: netgate.targets(store, run_id, scope, "scan", "lab.corp.example.test")) == "unresolved"
        assert calls == []
    finally:
        store.close()


def test_without_the_sealed_container_an_unknown_name_stays_unresolved(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)

    def no_container():
        raise OpError("network tools run only in the sealed container", "isolation_unavailable")
    monkeypatch.setattr(netgate, "runtime", no_container)
    monkeypatch.setattr(netgate, "run_gated", lambda *a, **k: pytest.fail("nothing may be run"))
    scope, store = load_manifest(ws.manifest), Store()
    try:
        assert code(lambda: netgate.targets(store, run_id, scope, "scan", "lab.corp.example.test")) == "unresolved"
    finally:
        store.close()


@pytest.mark.parametrize("power,operation,args", [
    ("tls_audit", "audit_tls", {"target": netlab.HOST}),
    ("web_probe", "probe_web", {"target": netlab.HOST, "ports": "80"})])
def test_tls_audits_and_web_probes_are_powers_the_popup_names(workspace, monkeypatch, power, operation, args):
    ws, run_id, popup = netlab.start(workspace, monkeypatch, untick=(power,))
    g = netlab.gate(monkeypatch)
    labels = {o["id"]: o["label"] for o in popup.seen[0]["options"]}
    assert "TLS handshakes" in labels["tls_audit"] and "sslscan" in labels["tls_audit"]
    assert "GET request" in labels["web_probe"] and "gated container" in labels["web_probe"]
    with pytest.raises(OpError) as e:
        ops.call(operation, {"run_id": run_id, **args})
    assert e.value.code == "power_not_granted" and f"did not grant {power}" in str(e.value) and g.calls == []
    blocked = [b for b in netlab.events(run_id, "scope.blocked") if b.get("code") == "power_not_granted"]
    assert [b["power"] for b in blocked] == [power]


@pytest.mark.parametrize("power,protocol", [("tls_audit", "tls"), ("web_probe", "http")])
def test_a_manifest_cannot_ask_for_a_power_whose_protocol_it_leaves_out(power, protocol):
    from airt.netscope import NetScope
    protocols = [p for p in ("http", "tls", "dns", "tcp") if p != protocol]
    with pytest.raises(OpError) as e:
        NetScope({"hosts": ["example.test"], "protocols": protocols, "recon": {power: True}}, [])
    assert e.value.code == "bad_manifest" and f"recon.{power} needs {protocol}" in str(e.value)
