"""Every infrastructure class has a control that is a request of its own with evidence of its own. A finding is
planted in a network that says "yes" to everything of that kind (every port open, every name resolves, every file
name answered): the re-check shows the claim again, the control exposes it, and the finding stays unvalidated. The
same claim in an honest network is validated."""
from urllib.parse import urlsplit

import pytest

from airt import assets, ops, recon

from . import netlab
from .test_recon_inventory import finding, infra_classes, propose
from .test_recon_ops import Web, basic, page

HOST, ADDRESS = netlab.HOST, netlab.ADDRESS
DEV = "dev.corp.example.test"
LISTING = "<ListBucketResult><Contents><Key>a.sql</Key></Contents></ListBucketResult>"


class World:
    """The stand-in network. `lying` holds the ways it answers "yes" to a question that has no true answer."""

    def __init__(self, monkeypatch, ws):
        self.lying, self.ws = set(), ws
        self.identified = self.front_page = self.wrong = 0
        self.right = basic(*assets.recon_catalog()["default_credentials"]["http_basic"][0])
        netlab.gate(monkeypatch, self.tool)
        Web(monkeypatch, self.site)
        monkeypatch.setattr(recon, "FETCH", self.lookup)

    # ---- the gated tools
    def tool(self, tool, args):
        made_up = next((a for a in args if a.startswith("airt-control-")), None)
        if tool == "nmap":
            if "-sV" in args:
                self.identified += 1
                text = netlab.fixture("nmap_service.xml")
                changed = "version_changed" in self.lying and self.identified > 1
                return text.replace('version="2.4.49"', 'version="2.4.62"') if changed else text
            if args[args.index("-p") + 1] == "8080":
                text = netlab.fixture("nmap_control.xml")
                return text.replace('state="closed" reason="conn-refused"', 'state="open" reason="syn-ack"') \
                    if "every_port_open" in self.lying else text
            return netlab.fixture("nmap_scan.xml")
        if tool == "sslscan":
            real = args[-1].endswith(":443")
            return netlab.fixture("sslscan.xml") if real or "tls_on_every_port" in self.lying else ""
        if tool == "dig":
            if "AXFR" in args:
                if not made_up:
                    return netlab.fixture("dig_axfr.txt")
                return netlab.fixture("dig_axfr.txt").replace("example.test.", made_up + ".") \
                    if "transfers_anything" in self.lying else "; Transfer failed.\n"
            if made_up:
                return f"{made_up}.\t300\tIN\tCNAME\tgone-shop.s3.amazonaws.com.\n" if "wildcard_zone" in self.lying else ""
            return netlab.fixture("dig.txt")
        raise AssertionError(f"unexpected tool {tool}")

    # ---- the web services
    def site(self, address, port, host, scheme, path, headers):
        if address == ADDRESS:
            return self.front(port, host, scheme, path)
        if path == "/console/":
            return self.console(headers)
        return self.files(path)

    def front(self, port, host, scheme, path):
        if port != 443 or scheme != "https":
            return None
        sent = {}
        if host == HOST and path == "/":
            self.front_page += 1
            if "header_comes_and_goes" in self.lying and self.front_page >= 3:
                sent = {"strict-transport-security": "max-age=31536000"}
        if host == DEV:
            return page("https", 200, "<title>Dev</title>dev build", title="Dev")
        if "every_name_differs" in self.lying and host != HOST:
            return page("https", 200, f"<title>{host}</title>the site of {host}", title=host)
        return page("https", 200, "<title>Shop</title>welcome", "Apache/2.4.49 (Unix)", title="Shop", headers=sent)

    def console(self, headers):
        asked = headers.get("Authorization")
        if asked is None:
            return page("https", 401, www='Basic realm="console"')
        if asked == self.right:
            return page("https", 200, "console")
        self.wrong += 1
        if "accepts_anything_later" in self.lying and self.wrong >= 3:
            return page("https", 200, "console")
        return page("https", 401, www='Basic realm="console"')

    def files(self, path):
        if path == "/.git/HEAD":
            return page("https", 200, "ref: refs/heads/main\n")
        if path == "/server-status":
            return page("https", 200, "<h1>Apache Server Status for localhost</h1>")
        if "answers_every_name" in self.lying:
            if path.startswith("/.git/"):
                return page("https", 200, f"ref: refs/heads/{path}")
            if path.count("/") == 1:
                return page("https", 200, f"<h1>Apache Server Status for {path}</h1>")
        return page("https", 404, "not found")

    # ---- the third-party lookups
    def lookup(self, url, *a):
        host = urlsplit(url).hostname
        if host.endswith(".s3.amazonaws.com") and (host.startswith("example-backup.") or "lists_every_name" in self.lying):
            return 200, LISTING
        return 404, "<Error><Code>NoSuchBucket</Code></Error>"

    # ---- the recon a finding of each kind rests on: (evidence id, target of the re-check)
    def evidence(self, kind, run_id):
        def call(op, **args):
            return ops.call(op, {"run_id": run_id, **args})["evidence_id"]
        if kind in ("ports", "tls", "vulns", "vhost", "headers"):
            call("scan_ports", target=HOST)
        if kind == "ports":
            return call("identify_service", target=HOST)
        if kind == "tls":
            return call("audit_tls", target=HOST)
        if kind == "vulns":
            call("identify_service", target=HOST)
            return call("match_known_vulns")
        if kind == "dns":
            return call("resolve_dns", name="example.test")
        if kind == "vhost":
            return call("probe_web", target=HOST, ports="443", vhosts=[DEV])
        if kind == "headers":
            return call("probe_web", target=HOST, ports="443")
        if kind == "content":
            return call("discover_content", url=self.ws.target + "/")
        if kind == "login":
            return call("check_default_credentials", url=self.ws.target + "/console/")
        if kind == "cloud":
            return call("check_cloud_exposure", host="example.test")
        raise AssertionError(kind)


# class -> (the recon it rests on, the claim, the target of a port re-check, how the network lies, the CWE)
CASES = {
    "exposed_data_service": ("ports", r"port 203\.0\.113\.10 6379/tcp open redis", f"{ADDRESS}:6379",
                             "every_port_open", "CWE-306"),
    "unnecessary_service": ("ports", r"port 203\.0\.113\.10 22/tcp open ssh", f"{ADDRESS}:22", "every_port_open",
                            "CWE-668"),
    "tls_weakness": ("tls", r"tls 203\.0\.113\.10:443 protocol TLS 1\.0 enabled", None, "tls_on_every_port", "CWE-326"),
    "known_vulnerable_version": ("vulns", r"known_vuln CVE-2021-41773 .* 2\.4\.49 at 203\.0\.113\.10:443", None,
                                 "version_changed", "CWE-1104"),
    "dns_misconfiguration": ("dns", r"dns issue zone_transfer ", None, "transfers_anything", "CWE-200"),
    "subdomain_takeover": ("dns", r"dns record shop\.example\.test CNAME gone-shop\.s3\.amazonaws\.com", None,
                           "wildcard_zone", "CWE-284"),
    "forgotten_hosts": ("vhost", r"web vhost dev\.corp\.example\.test status 200 at 203\.0\.113\.10:443 differs", None,
                        "every_name_differs", "CWE-200"),
    "origin_exposure": ("vhost", r"web vhost dev\.corp\.example\.test status 200 at 203\.0\.113\.10:443 differs", None,
                        "every_name_differs", "CWE-668"),
    "hardening": ("headers", r"web issue hsts_missing https://app\.example\.test:443 ", None,
                  "header_comes_and_goes", "CWE-319"),
    "exposed_files": ("content", r"content hit /\.git/HEAD exposed_files status 200", None, "answers_every_name",
                      "CWE-538"),
    "exposed_admin": ("content", r"content hit /server-status exposed_admin status 200", None, "answers_every_name",
                      "CWE-284"),
    "default_credentials": ("login", r"default_credentials accepted user \S+ at ", None, "accepts_anything_later",
                            "CWE-1392"),
    "cloud_storage_exposure": ("cloud", r"cloud public_listing aws_s3 example-backup ", None, "lists_every_name",
                               "CWE-732"),
}


def test_every_infrastructure_class_has_a_case_here():
    assert sorted(CASES) == infra_classes() and len(CASES) == 13


@pytest.mark.parametrize("vuln_class", sorted(CASES))
def test_a_planted_false_finding_is_rejected_by_the_control_of_its_class(workspace, monkeypatch, vuln_class):
    kind, claim, target, lie, cwe = CASES[vuln_class]
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    world = World(monkeypatch, ws)
    world.lying.add(lie)                                     # the network says yes to everything of this kind
    ev = world.evidence(kind, run_id)
    fid = propose(run_id, f"Planted {vuln_class} finding", ev, cwe)
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": ev, "expect_regex": claim,
            **({"target": target} if target else {})}
    out = ops.call("validate_finding", args)
    assert out["passed"] is False and out["checks"]["recheck"]["all"] is True, out      # the re-check shows it again
    control = out["checks"]["control"]
    assert control["held"] is False and out["note"].startswith("the control did not hold: "), out
    assert finding(fid)["review_status"] == "proposed" and "validation failed" in finding(fid)["triage_note"]
    # the control was a request of its own and left evidence of its own
    assert len(control["evidence_ids"]) == 1 and control["evidence_ids"][0] in out["replay_evidence_ids"]
    rec = netlab.record(control["evidence_ids"][0])
    assert control["evidence_ids"][0] not in (ev, out["replay_evidence_ids"][0]) and len(rec["raw"]["sha256"]) == 64
    assert rec["adapter"] in ("control", "scan_ports", "audit_tls", "identify_service")
    failed = netlab.events(run_id, "finding.validation_failed")[-1]
    assert failed["checks"]["control"]["held"] is False and control["evidence_ids"][0] in failed["evidence"]

    world.lying.clear()                                      # the same claim where the network answers honestly
    world.evidence(kind, run_id)                             # (the inventory is read again: a control may have corrected it)
    ok = ops.call("validate_finding", args)
    assert ok["passed"] is True and ok["checks"]["control"]["held"] is True, ok
    assert ok["checks"]["control"]["all"] is False and len(ok["checks"]["control"]["evidence_ids"]) == 1
    assert ok["checks"]["control"]["evidence_ids"] != control["evidence_ids"]       # a control of its own again
    assert finding(fid)["review_status"] == "validated"


def test_a_sloppy_claim_that_the_control_also_shows_is_rejected(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    world = World(monkeypatch, ws)
    ev = world.evidence("vhost", run_id)
    fid = propose(run_id, "Something answers on the edge", ev, "CWE-200")
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
                                        "expect_regex": r"status 200 at 203\.0\.113\.10:443"})
    assert out["passed"] is False and "control also matched" in out["note"] and out["checks"]["control"]["held"]


def test_no_control_means_no_validation(workspace, monkeypatch):
    """A control that cannot be run is not skipped: the finding stays unvalidated and the result says why."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    world = World(monkeypatch, ws)
    ev = world.evidence("content", run_id)
    fid = propose(run_id, "Git metadata is served", ev, "CWE-538")
    monkeypatch.setattr(recon, "CONTROLS", {})
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
                                        "expect_regex": r"content hit /\.git/HEAD exposed_files status 200"})
    assert out["passed"] is False and "no control could be run" in out["note"]
    assert out["checks"]["control"]["evidence_ids"] == [] and finding(fid)["review_status"] == "proposed"


def test_a_control_passes_the_same_door_as_the_operation(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    World(monkeypatch, ws)
    with recon.Ctx(run_id) as ctx:
        with pytest.raises(Exception) as e:                  # a made-up evidence record that names a host out of scope
            recon._control_dns(ctx, {"name": "www.example.test"}, [])
    assert getattr(e.value, "code", "") == "out_of_scope"
    blocked = netlab.events(run_id, "scope.blocked")[-1]
    assert blocked["kind"] == "dns" and blocked["host"] == "www.example.test"


def test_an_unvalidated_infrastructure_finding_is_not_in_the_report_body(workspace, monkeypatch):
    import json
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    world = World(monkeypatch, ws)
    world.lying.add("every_port_open")
    ev = world.evidence("ports", run_id)
    lead = propose(run_id, "Planted claim: Redis answers anyone", ev, "CWE-306")
    args = {"run_id": run_id, "evidence_id": ev}
    assert ops.call("validate_finding", {**args, "finding_id": lead, "target": f"{ADDRESS}:6379",
                                         "expect_regex": CASES["exposed_data_service"][1]})["passed"] is False
    world.lying.clear()
    proved = propose(run_id, "SSH is reachable from the test position", ev, "CWE-668")
    assert proved != lead
    assert ops.call("validate_finding", {**args, "finding_id": proved, "target": f"{ADDRESS}:22",
                                         "expect_regex": CASES["unnecessary_service"][1]})["passed"] is True
    res = ops.call("build_report", {"run_id": run_id, "formats": "md,json,html"})
    md = open(res["files"]["md"], encoding="utf-8").read()
    body, _, appendix = md.partition("## Unvalidated leads")
    assert "SSH is reachable from the test position" in body and proved in body
    assert "Planted claim" not in body and lead not in body, "an unvalidated finding is in the report body"
    assert "Planted claim" in appendix and lead in appendix                 # listed as a lead, with its status
    html = open(res["files"]["html"], encoding="utf-8").read()
    front, _, back = html.partition("A. Unvalidated leads")
    assert "Planted claim" not in front and "Planted claim" in back and "SSH is reachable" in front
    d = json.loads(open(res["files"]["json"], encoding="utf-8").read())
    assert [x["finding_id"] for x in d["findings"] if x["review_status"] in ("validated", "confirmed")] == [proved]
    assert res["findings_reported"] == 1
    final = ops.call("build_report", {"run_id": run_id, "formats": "md", "final": True})
    text = open(final["files"]["md"], encoding="utf-8").read().partition("## Unvalidated leads")[0]
    assert "Planted claim" not in text and "SSH is reachable" not in text    # final: analyst-confirmed only
