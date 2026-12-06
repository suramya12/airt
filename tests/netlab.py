"""Shared helpers for the network-scope and recon tests: a manifest with a `network` block, a popup stand-in with
tick boxes, a resolver table and a stand-in for the gated container. Its answers are samples written by hand in each
tool's own output format, not recordings; the lab tests (tests/test_lab_live.py) run the real tools."""
import json
import re
from pathlib import Path

from airt import netgate, ops, recon
from airt.netscope import _providers
from airt.store import Store
from airt.trust.provider import TrustProvider

from .conftest import start_args

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "recon"
HOST, ADDRESS = "app.example.test", "203.0.113.10"
CDN_ADDRESS = str(next(n for n in _providers()[0]["nets"] if n.version == 4)[1])       # an address in a CDN's range
ALL_POWERS = ["passive_discovery", "dns", "port_scan", "tls_audit", "web_probe", "content_discovery",
              "default_credentials", "cloud_checks", "template_scan"]

NETWORK = """
network:
  hosts: ["*.corp.example.test", "app.example.test", "example.test"]
  addresses: ["203.0.113.0/28"]
  ports: ["1-1024", "6379", "8080", "8443", "{port}"]
  protocols: [http, tls, dns, tcp]
  exclude: {{hosts: ["payroll.corp.example.test"], addresses: ["203.0.113.5"], ports: ["25"]}}
  resolver: "203.0.113.2"
  recon:
    passive_discovery: true
    dns: true
    port_scan: {{profile: top100, rate: 20}}
    tls_audit: true
    web_probe: true
    content_discovery: true
    default_credentials: true
    cloud_checks: true
    template_scan: true
  noise: {{per_host_rate: 30, per_host_requests: 5000}}
"""

RESOLVE = {
    "app.example.test": ([ADDRESS], []),
    "example.test": ([ADDRESS], []),
    "dev.corp.example.test": (["203.0.113.12"], []),
    "ns1.corp.example.test": (["203.0.113.11"], []),
    "cdn.corp.example.test": ([CDN_ADDRESS], ["cdn.corp.example.test.cdn.cloudflare.net"]),
    "meta.corp.example.test": (["169.254.169.254"], []),
    "inside.corp.example.test": (["203.0.113.5"], []),
    "localhost": (["127.0.0.1"], []),
    "ctl.corp.example.test": (["203.0.113.13"], []),      # an origin on the target network, for a control pair
}


class Ticks(TrustProvider):
    """The approval popup with tick boxes: approves, leaving `untick` unticked. An option that starts off (the
    approval switch) stays off unless `tick` names it."""
    name = "ticks"

    def __init__(self, untick=(), answer="approved", tick=()):
        self.untick, self.tick, self.answer, self.seen = set(untick), set(tick), answer, []

    def available(self):
        return True

    def confirm(self, proposal):
        self.seen.append(proposal)
        return self.answer

    def confirm_options(self, proposal):
        self.seen.append(proposal)
        return self.answer, [o["id"] for o in proposal.get("options") or [] if o["id"] not in self.untick
                             and (o.get("default") is not False or o["id"] in self.tick)]


class Gate:
    """Stands in for the gated container: records every call and answers from fixtures. `answers` maps a tool name
    (or a callable taking tool and args) to the output text."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, ctx, tool, args, egress, timeout):
        self.calls.append({"tool": tool, "args": list(args), "groups": egress.groups(), "hosts": dict(egress.hosts),
                           "rate": egress.rate})
        answer = self.answers(tool, args) if callable(self.answers) else self.answers[tool]
        result = {"stdout": answer, "stderr": "", "exit_code": 0, "timed_out": False, "allowed": egress.summary(),
                  "rate": egress.rate, "firewall": {"dropped": 0, "accepted": 12, "exit": 0},
                  "container": {"image": "airt-runner:test", "network": "bridge"}}
        facts = {"name": tool, "version": f"{tool} fixture 1.0", "command": [tool, *args], "exit_code": 0,
                 "timed_out": False, "allowed": result["allowed"], "rate": egress.rate,
                 "firewall": result["firewall"], "source_address": "192.0.2.77", "container": result["container"],
                 "ts_utc": "2026-12-04T00:00:00Z"}
        return result, facts

    @property
    def addresses(self):
        return sorted({a for c in self.calls for group, _, _ in c["groups"] for a in group})


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _listing_every_address(xml: str, args) -> str:
    """nmap -Pn lists a <host> for every address it scanned, open ports or not: add one (no ports) for each address
    asked that the sample does not hold."""
    asked = args[args.index("-oX") + 2:] if "-oX" in args else []
    extra = "".join(f'<host><status state="up" reason="user-set"/><address addr="{a}" addrtype="'
                    f'{"ipv6" if ":" in a else "ipv4"}"/></host>\n' for a in asked if f'addr="{a}"' not in xml)
    return xml.replace("</nmaprun>", extra + "</nmaprun>")


def nmap_answers(tool, args):
    if tool == "nmap":
        if "-sV" in args:
            return fixture("nmap_service.xml")
        ports = args[args.index("-p") + 1]
        sample = fixture("nmap_control.xml") if ports == "8080" else fixture("nmap_scan.xml")
        return _listing_every_address(sample, args)
    if tool == "sslscan":
        return fixture("sslscan.xml")
    if tool == "dig":
        return fixture("dig_axfr.txt") if "AXFR" in args else fixture("dig.txt")
    raise AssertionError(f"unexpected tool {tool}")


def start(workspace, monkeypatch, untick=(), extra="", authorize=True, origin=None, replace=()):
    """A run on the demo manifest plus the network block, approved with every power ticked except `untick`.
    `origin` replaces the manifest's own origin (the demo app on loopback) and the run's target; `replace`
    is (old, new) pairs applied to the manifest text, each of which must match."""
    ws = workspace()
    text = ws.manifest.read_text(encoding="utf-8") + NETWORK.format(port=ws.port) + extra
    if origin:
        text = re.sub(r"^origins: .*$", f'origins: ["{origin}"]', text, count=1, flags=re.M)
    for old, new in replace:
        assert text.count(old) == 1, f"manifest does not hold {old!r} once"
        text = text.replace(old, new)
    ws.manifest.write_text(text, encoding="utf-8")
    monkeypatch.setattr(netgate, "system_resolver", lambda host: RESOLVE.get(host, ([], [])))
    monkeypatch.setattr(recon, "runner_problem", lambda: None)       # the tools are stand-ins: see gate()
    args = {**start_args(ws), **({"target_url": origin} if origin else {})}
    run_id = ops.call("start_engagement", args)["run_id"]
    popup = Ticks(untick)
    if authorize:
        out = ops.authorize_active_with_provider(popup, run_id)
        assert out["status"] == "approved", out
    return ws, run_id, popup


def gate(monkeypatch, answers=nmap_answers) -> Gate:
    g = Gate(answers)
    monkeypatch.setattr(recon, "gated", g)
    return g


def events(run_id, kind):
    store = Store()
    try:
        return [json.loads(r["payload_json"]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, kind))]
    finally:
        store.close()


def record(evidence_id: str) -> dict:
    return ops.call("get_evidence", {"evidence_id": evidence_id})["evidence"]
