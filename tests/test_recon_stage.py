"""Map hosts: AIRT's recon operations one host after another, in a fixed order. No network: bridge.invoke is replaced."""
import pytest

from airt import bridge, recon_stage

RUN = "RUN-20260101-000000-abcd"
ALL = {"dns", "port_scan", "tls_audit", "web_probe"}


def host(name, addresses=()):
    return {"host": name, "state": "in_scope", "addresses": [dict(a) for a in addresses]}


def address(ip, scanned=False, ports=(), **extra):
    return {"address": ip, "scanned": scanned, "ports": [dict(p) for p in ports], "third_party": None,
            "excluded": False, **extra}


class Fake:
    """Answers `inventory` with the hosts given and every other operation from `answers` (name -> result or
    OpError-like tuple), counting the calls."""

    def __init__(self, hosts, answers=None, refuse=None, resolved=None):
        self.hosts, self.calls, self.refuse, self.answers = hosts, [], refuse or {}, answers or {}
        self.resolved, self.listings = resolved, 0         # what the inventory shows once a name was resolved

    def __call__(self, name, args):
        if name == "inventory":
            assert args == {"run_id": RUN, "state": "in_scope"}
            self.listings += 1
            dns_done = any(c[0] == "resolve_dns" for c in self.calls) and "resolve_dns" not in self.refuse
            return True, {"hosts": self.resolved if self.resolved is not None and dns_done else self.hosts}
        self.calls.append((name, {k: v for k, v in args.items() if k != "run_id"}))
        assert args["run_id"] == RUN
        if name in self.refuse:
            return False, {"error": "no", "code": self.refuse[name]}
        if name in self.answers:
            return True, self.answers[name]
        return True, {}


FULL = {
    "resolve_dns": {"records": [{"type": "A", "name": "a.example.test", "data": "203.0.113.5"}]},
    "scan_ports": {"open": [{"address": "203.0.113.5", "port": 443}, {"address": "203.0.113.5", "port": 80},
                            {"address": "203.0.113.77", "port": 22}]},
    "identify_service": {"services": [{"address": "203.0.113.5", "port": 443, "tls": True},
                                      {"address": "203.0.113.5", "port": 80}]},
}


A_RESOLVED = [host("a.example.test", [address("203.0.113.5")])]
AB_RESOLVED = A_RESOLVED + [host("b.example.test", [address("203.0.113.6")])]


@pytest.fixture
def stage(monkeypatch):
    def start(fake, powers=ALL, named=()):
        monkeypatch.setattr(bridge, "invoke", fake)
        monkeypatch.setattr(recon_stage, "asked_powers", lambda run_id: set(powers))
        monkeypatch.setattr(recon_stage, "named_hosts", lambda run_id: list(named))
        events = []
        return events, lambda cancelled=lambda: False: recon_stage.map_hosts(RUN, events.append, cancelled)
    return start


def test_each_host_runs_dns_scan_identify_tls_web_in_that_order(stage):
    fake = Fake([host("a.example.test")], FULL, resolved=A_RESOLVED)
    events, run = stage(fake)
    out = run()
    assert fake.listings == 2                                # read again after DNS: the address comes from AIRT's record
    assert fake.calls == [("resolve_dns", {"name": "a.example.test"}), ("scan_ports", {"target": "203.0.113.5"}),
                          ("identify_service", {"target": "203.0.113.5"}),
                          ("audit_tls", {"target": "203.0.113.5", "port": 443}),
                          ("probe_web", {"target": "203.0.113.5"})]
    assert out == {"run_id": RUN, "hosts": 1, "steps_run": 5, "refused": 0, "stopped": None}
    assert [(e["host"], e["step"], e["ok"], e["code"]) for e in events] == [
        ("a.example.test", name, True, None) for name, _ in fake.calls]


def test_a_host_the_manifest_names_is_mapped_before_recon_recorded_it(stage):
    fake = Fake([host("seen.example.test", [address("203.0.113.9", scanned=True)])], FULL)
    events, run = stage(fake, named=["a.example.test", "seen.example.test"])
    out = run()
    assert out["hosts"] == 2                                             # the listed one once, the named one added
    assert ("resolve_dns", {"name": "a.example.test"}) in fake.calls
    assert [c for c in fake.calls if c[0] == "resolve_dns"] == [("resolve_dns", {"name": "a.example.test"})]


def test_hosts_that_dns_showed_are_mapped_in_the_same_press(stage):
    fake = Fake([host("a.example.test")], FULL, resolved=AB_RESOLVED)          # a zone transfer listed b as well
    out = stage(fake)[1]()
    assert out["hosts"] == 2 and fake.listings == 2
    assert [c[1]["target"] for c in fake.calls if c[0] == "scan_ports"] == ["203.0.113.5", "203.0.113.6"]
    assert [c for c in fake.calls if c[0] == "resolve_dns"] == [("resolve_dns", {"name": "a.example.test"})]


def test_the_inventory_is_read_once_when_nothing_was_resolved(stage):
    fake = Fake(A_RESOLVED, FULL)
    stage(fake)[1]()
    assert fake.listings == 1 and fake.calls[0][0] == "scan_ports"


def test_powers_the_manifest_does_not_ask_for_are_skipped(stage):
    fake = Fake([host("a.example.test")], FULL)
    _, run = stage(fake, {"dns", "web_probe"})
    run()
    assert [c[0] for c in fake.calls] == ["resolve_dns", "probe_web"]
    assert fake.calls[1] == ("probe_web", {"target": "a.example.test"})        # no port scan: the name is the target
    fake = Fake([host("a.example.test")], FULL)
    _, run = stage(fake, {"tls_audit"})
    run()
    assert fake.calls == [("audit_tls", {"target": "a.example.test"})]
    fake = Fake([host("a.example.test")], FULL)
    _, run = stage(fake, set())
    assert run()["steps_run"] == 0 and fake.calls == []


def test_finished_steps_are_skipped_on_a_second_press(stage):
    done = host("a.example.test", [address("203.0.113.5", True, [
        {"port": 443, "service_identified": True, "tls": True, "tls_audited": True, "http": {"title": "x"}}])])
    fake = Fake([done], FULL)
    _, run = stage(fake)
    assert run() == {"run_id": RUN, "hosts": 1, "steps_run": 0, "refused": 0, "stopped": None} and fake.calls == []
    half = host("a.example.test", [address("203.0.113.5", True, [
        {"port": 443, "service_identified": False}, {"port": 80, "service_identified": True, "http": {}}])])
    fake = Fake([half], FULL)
    _, run = stage(fake)
    run()
    assert [c[0] for c in fake.calls] == ["identify_service", "audit_tls"]       # scanned and probed already


def test_cdn_and_excluded_addresses_get_no_scan(stage):
    entry = host("a.example.test", [address("203.0.113.5", third_party="Some CDN"), address("203.0.113.6", excluded=True)])
    fake = Fake([entry], FULL)
    _, run = stage(fake)
    run()
    assert fake.calls == []


@pytest.mark.parametrize("code", ["active_not_authorized", "budget_exhausted", "run_not_active", "out_of_window"])
def test_a_hard_stop_ends_the_stage(stage, code):
    fake = Fake([host("a.example.test"), host("b.example.test")], FULL, refuse={"scan_ports": code},
                resolved=AB_RESOLVED)
    events, run = stage(fake)
    out = run()
    assert out["stopped"] == code and out["refused"] == 1 and out["hosts"] == 1
    assert [c[0] for c in fake.calls] == ["resolve_dns", "resolve_dns", "scan_ports"]
    assert events[-1] == {"host": "a.example.test", "step": "scan_ports", "ok": False, "code": code}


@pytest.mark.parametrize("code", ["power_not_granted", "out_of_scope", "bad_state", "target_unavailable"])
def test_a_soft_refusal_is_recorded_and_the_stage_goes_on(stage, code):
    fake = Fake([host("a.example.test"), host("b.example.test")], FULL, refuse={"resolve_dns": code})
    events, run = stage(fake)
    out = run()
    assert out["stopped"] is None and out["refused"] == 2 and out["hosts"] == 2
    assert [c[0] for c in fake.calls] == ["resolve_dns", "resolve_dns"]
    assert [e["code"] for e in events] == [code, code]


def test_cancel_stops_before_the_next_operation(stage):
    fake = Fake([host("a.example.test"), host("b.example.test")], FULL, resolved=AB_RESOLVED)
    events, _ = stage(fake)
    state = {"n": 0}

    def cancelled():
        state["n"] += 1
        return state["n"] > 2                      # two operations may start, the third is stopped

    out = recon_stage.map_hosts(RUN, events.append, cancelled)
    assert [c[0] for c in fake.calls] == ["resolve_dns", "resolve_dns"] and out["stopped"] == "cancelled"
    assert out["steps_run"] == 2
    out = recon_stage.map_hosts(RUN, events.append, lambda: True)
    assert out["steps_run"] == 0 and out["stopped"] == "cancelled" and len(fake.calls) == 2


def test_at_most_fifty_hosts_are_mapped(stage):
    fake = Fake([host(f"h{i}.example.test") for i in range(70)])
    _, run = stage(fake, {"dns"})
    out = run()
    assert out["hosts"] == 50 and len(fake.calls) == 50 and fake.calls[-1][1] == {"name": "h49.example.test"}


def test_events_carry_four_keys_and_no_response_body(stage):
    secret = {"records": [{"type": "A", "name": "x", "data": "203.0.113.5"}], "names": {"in_scope": ["leak.example.test"]},
              "body": "<html>secret</html>"}
    fake = Fake([host("a.example.test")], {**FULL, "resolve_dns": secret})
    events, run = stage(fake)
    run()
    assert events and all(set(e) == {"host", "step", "ok", "code"} for e in events)
    assert "leak" not in str(events) and "secret" not in str(events)


def test_an_inventory_failure_stops_with_its_code(monkeypatch):
    monkeypatch.setattr(bridge, "invoke", lambda name, args: (False, {"error": "gone", "code": "not_found"}))
    out = recon_stage.map_hosts(RUN, lambda e: None, lambda: False)
    assert out == {"run_id": RUN, "hosts": 0, "steps_run": 0, "refused": 0, "stopped": "not_found"}


def test_the_stage_names_only_the_recon_operations_it_may_run():
    import ast
    from pathlib import Path
    tree = ast.parse(Path(recon_stage.__file__).read_text(encoding="utf-8"))
    names = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert {"resolve_dns", "scan_ports", "identify_service", "audit_tls", "probe_web", "inventory"} <= names
    assert not names & {"discover_content", "scan_templates", "check_default_credentials", "check_cloud_exposure",
                        "guess_hosts", "authorize_active", "amend_scope", "decide"}
