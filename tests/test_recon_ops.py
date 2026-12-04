"""The recon operations (airt/recon.py). For each: a scope refusal, the parse of sample tool output, and what
lands in the inventory and the evidence record. The gated container and the HTTP client that runs in it are
stand-ins here, and the samples are written by hand in each tool's format; the lab tests run the real tools."""
import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from airt import assets, ops, recon
from airt.common import OpError
from airt.scope import load_manifest

from . import netlab

HOST, ADDRESS = netlab.HOST, netlab.ADDRESS
_spec = importlib.util.spec_from_file_location("httpprobe", Path(__file__).resolve().parent.parent / "runner"
                                               / "httpprobe.py")
httpprobe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(httpprobe)


def refused(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


def page(scheme="http", status=200, body="", server="", headers=None, www="", location="", title=""):
    raw = body.encode("utf-8")
    return {"scheme": scheme, "status": status, "server": server, "powered_by": "", "location": location,
            "title": title, "length": len(raw), "body_sha256": hashlib.sha256(raw).hexdigest(),
            "www_authenticate": www, "headers": dict(headers or {}), "_body": body}


class Answer:
    """A page of the stand-in site in the shape the client's transcript reads."""
    version, reason = 11, ""

    def __init__(self, page):
        self.status, self.page = page.get("status"), page

    def getheaders(self):
        return [(k, str(v)) for k, v in (self.page.get("headers") or {}).items()]


class Web:
    """Stands in for the target behind the gated container: `answer(address, port, host, scheme, path, headers)`.
    The HTTP client's own batch logic (runner/httpprobe.py: order, stop rules, output lines) is the real one; only
    the sending is replaced. A request to an address or port the firewall plan does not allow fails the test."""

    def __init__(self, monkeypatch, answer):
        self.answer, self.calls, self.batches = answer, [], []
        inner = recon.gated

        def gated(ctx, tool, args, egress, timeout):
            if tool != "httpprobe":
                return inner(ctx, tool, args, egress, timeout)
            jobs_file = ctx.store.data_root / "workspace" / ctx.run_id / Path(args[-1]).name
            jobs = json.loads(jobs_file.read_text(encoding="utf-8"))
            allowed = {(a, port) for a, proto, lo, hi in egress.rules for port in range(lo, hi + 1) if proto == "tcp"}
            lines = []

            def send(job):
                assert (job["address"], job["port"]) in allowed, f"the firewall would drop {job}"
                headers = dict(job.get("headers") or {})
                self.calls.append({"address": job["address"], "port": job["port"], "host": job["host"],
                                   "scheme": job["scheme"], "path": job["path"], "headers": headers})
                r = self.answer(job["address"], job["port"], job["host"], job["scheme"], job["path"], headers)
                if r is None:
                    return None
                body = r.get("_body") or ""
                found = [(m.group(0)[:40] if (m := re.search(pattern, body)) else None)
                         for pattern in job.get("find") or []]
                return {**{k: v for k, v in r.items() if k != "_body"}, "found": found,
                        "contained": [needle in body for needle in job.get("contains") or []],
                        "transcript": httpprobe.transcript(job, httpprobe.request_headers(job), Answer(r),
                                                           body.encode())}
            httpprobe.run(jobs, send=send, write=lines.append)
            self.batches.append(len(jobs))
            result = {"stdout": "\n".join(lines), "stderr": "", "exit_code": 0, "timed_out": False,
                      "allowed": egress.summary(), "rate": egress.rate,
                      "firewall": {"dropped": 0, "accepted": 10 * len(lines), "exit": 0},
                      "container": {"image": "airt-runner:test", "network": "bridge (gated)"}}
            facts = {"name": tool, "version": "Python 3.12 (stand-in)", "command": ["python", *args], "exit_code": 0,
                     "timed_out": False, "allowed": result["allowed"], "rate": egress.rate,
                     "firewall": result["firewall"], "source_address": "192.0.2.77",
                     "container": result["container"], "ts_utc": "2026-12-04T00:00:00Z"}
            return result, facts
        monkeypatch.setattr(recon, "gated", gated)


def no_web(monkeypatch):
    return Web(monkeypatch, lambda *a: (_ for _ in ()).throw(AssertionError("a request was sent")))


def scanned(workspace, monkeypatch, **kw):
    ws, run_id, popup = netlab.start(workspace, monkeypatch, **kw)
    g = netlab.gate(monkeypatch)
    ops.call("scan_ports", {"run_id": run_id, "target": HOST})
    return ws, run_id, g


# ----------------------------------------------------------------------------- discover_hosts
def test_discover_hosts_sorts_names_by_scope_state(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g, web = netlab.gate(monkeypatch), no_web(monkeypatch)
    fetched = []
    monkeypatch.setattr(recon, "FETCH", lambda url, *a: (fetched.append(url), (200, netlab.fixture("crtsh.json")))[1])
    out = ops.call("discover_hosts", {"run_id": run_id, "domain": "example.test"})
    assert urlsplit(fetched[0]).hostname == "crt.sh" and len(fetched) == 4 and g.calls == [] and web.calls == []
    assert {"example.test", "dev.corp.example.test"} <= set(out["in_scope"])
    assert {"www.example.test", "staging.example.test"} <= set(out["discovered_unapproved"])
    assert out["out_of_scope"] == ["payroll.corp.example.test"]
    assert not any("other.invalid" in n for k in ("in_scope", "discovered_unapproved", "out_of_scope") for n in out[k])
    assert "request_scope_amendment" in out["next"]
    inv = ops.call("inventory", {"run_id": run_id, "state": "discovered_unapproved"})
    assert {"www.example.test", "staging.example.test"} <= {h["host"] for h in inv["hosts"]}
    assert all(h["state"] == "discovered_unapproved" and h["source"] == "certificate_transparency" for h in inv["hosts"])
    assert "no active traffic" in inv["note"] and inv["counts"]["out_of_scope"] == 1
    rec = netlab.record(out["evidence_id"])
    assert rec["author"] == "airt" and "host:dev.corp.example.test" in rec["covers"]
    assert "host:www.example.test" not in rec["covers"] and len(rec["raw"]["sha256"]) == 64
    # a found name is not an approved name: no traffic until the analyst amends the scope
    assert refused(lambda: ops.call("scan_ports", {"run_id": run_id, "target": "www.example.test"})).code == "out_of_scope"
    assert refused(lambda: ops.call("resolve_dns", {"run_id": run_id, "name": "www.example.test"})).code == "out_of_scope"
    assert g.calls == []


def test_discover_hosts_refuses_a_domain_outside_the_scope(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    monkeypatch.setattr(recon, "FETCH", lambda *a: (_ for _ in ()).throw(AssertionError("a lookup was sent")))
    e = refused(lambda: ops.call("discover_hosts", {"run_id": run_id, "domain": "other.invalid"}))
    assert e.code == "out_of_scope" and "will not look up its subdomains" in str(e)
    assert refused(lambda: ops.call("discover_hosts", {"run_id": run_id, "domain": "payroll.corp.example.test"})).code \
        == "out_of_scope"
    assert netlab.events(run_id, "scope.blocked")[-1]["host"] == "payroll.corp.example.test"
    assert refused(lambda: ops.call("discover_hosts", {"run_id": run_id, "domain": "bad name"})).code == "bad_input"


# ----------------------------------------------------------------------------- resolve_dns
def test_resolve_dns_reads_records_and_names_the_gaps(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    out = ops.call("resolve_dns", {"run_id": run_id, "name": "example.test"})
    first, second = g.calls
    assert first["tool"] == "dig" and first["args"][0] == "@203.0.113.2"                 # the manifest's resolver
    assert sorted((a, proto) for group, proto, _ in first["groups"] for a in group) == \
        [("203.0.113.2", "tcp"), ("203.0.113.2", "udp")]
    assert all(spans == [(53, 53)] for _, _, spans in first["groups"])
    assert "_dmarc.example.test" in first["args"]
    assert second["args"][:3] == ["@203.0.113.11", "example.test", "AXFR"]               # only the in-scope name server
    assert g.addresses == ["203.0.113.11", "203.0.113.2"]
    by_ns = {t["name_server"]: t for t in out["zone_transfer"]}
    assert by_ns["ns1.corp.example.test"]["succeeded"] is True and by_ns["ns1.corp.example.test"]["records"] >= 4
    assert by_ns["ns.provider.invalid"] == {"name_server": "ns.provider.invalid", "attempted": False,
                                            "reason": "the name server is not in scope"}
    ids = [i["id"] for i in out["issues"]]
    assert {"dmarc_missing", "zone_transfer", "dangling_cname"} <= set(ids) and "spf_missing" not in ids
    assert out["dangling"] == [{"name": "shop.example.test", "cname": "gone-shop.s3.amazonaws.com",
                                "provider": "AWS S3 website"}]
    assert out["mail"]["spf"].startswith("v=spf1") and out["mail"]["dmarc"] is None
    assert {"internal.example.test", "vpn.example.test"} <= set(out["names"]["discovered_unapproved"])
    rec = netlab.record(out["evidence_id"])
    assert rec["tool"]["name"] == "dig" and rec["tool"]["command"][0] == "dig" and rec["covers"] == ["host:example.test"]
    assert "AXFR example.test @203.0.113.11" in rec["observation"]["output_excerpt"]
    inv = ops.call("inventory", {"run_id": run_id})
    apex = next(h for h in inv["hosts"] if h["host"] == "example.test")
    assert apex["state"] == "in_scope" and [a["address"] for a in apex["addresses"]] == [ADDRESS]
    cov = ops.call("coverage_status", {"run_id": run_id})
    assert cov["complete"] is False


def test_resolve_dns_refuses_names_outside_the_scope(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    for name, needle in (("www.example.test", "not listed in the scope"), ("payroll.corp.example.test", "excluded"),
                         ("other.invalid", "not listed in the scope")):
        e = refused(lambda: ops.call("resolve_dns", {"run_id": run_id, "name": name}))
        assert e.code == "out_of_scope" and needle in str(e)
    assert g.calls == [] and len(netlab.events(run_id, "scope.blocked")) == 3


# ----------------------------------------------------------------------------- scan_ports
def test_scan_ports_builds_the_command_line_itself(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    out = ops.call("scan_ports", {"run_id": run_id, "target": HOST})
    call = g.calls[0]
    args = call["args"]
    assert args[:4] == ["-sT", "-Pn", "-n", "--unprivileged"] and args[-1] == ADDRESS and HOST not in args
    assert not any(a in args or a.startswith("--script") for a in ("-sS", "-sU", "-O", "-A", "-sC"))
    assert args[args.index("--max-rate") + 1] == "20" and call["rate"] == 20           # the approved rate
    spec = recon._port_list(args[args.index("-p") + 1])
    assert 25 not in spec and 3306 not in spec and 22 in spec and 6379 in spec          # cut to the manifest's ports
    assert len(spec) == out["ports_scanned"]
    assert out["profile"] == "top100" and out["ports_left_out"] > 0
    assert out["ports_scanned"] + out["ports_left_out"] == 100
    assert [group for group, _, _ in call["groups"]] == [[ADDRESS]] and call["hosts"] == {HOST: ADDRESS}
    assert sorted(o["port"] for o in out["open"]) == [22, 80, 443, 6379]
    rec = netlab.record(out["evidence_id"])
    assert rec["covers"] == [f"host:{HOST}"] + [f"svc:{ADDRESS}:{p}" for p in (22, 80, 443, 6379)]
    inv = ops.call("inventory", {"run_id": run_id, "state": "in_scope"})
    host = next(h for h in inv["hosts"] if h["host"] == HOST)
    addr = host["addresses"][0]
    assert addr["scanned"] and addr["scan_profile"] == "top100" and [p["port"] for p in addr["ports"]] == [22, 80, 443, 6379]
    assert len(host["recon_gaps"]) == 4 and all("identify_service" in gap for gap in host["recon_gaps"])
    assert inv["counts"]["open_ports"] == 4 and inv["recon_complete"] is False


def test_scan_ports_limits(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    e = refused(lambda: ops.call("scan_ports", {"run_id": run_id, "target": HOST, "profile": "top1000"}))
    assert e.code == "power_not_granted" and "wider than the approved top100" in str(e)
    e = refused(lambda: ops.call("scan_ports", {"run_id": run_id, "target": HOST, "ports": "25,3306"}))
    assert e.code == "out_of_scope" and "none of the requested ports" in str(e)
    assert refused(lambda: ops.call("scan_ports", {"run_id": run_id, "target": HOST, "ports": "80;rm"})).code == "bad_input"
    assert refused(lambda: ops.call("scan_ports", {"run_id": run_id, "target": HOST, "profile": "all"})).code == "bad_input"
    assert g.calls == []
    out = ops.call("scan_ports", {"run_id": run_id, "target": ADDRESS, "ports": "22,25,443"})
    assert g.calls[0]["args"][g.calls[0]["args"].index("-p") + 1] == "22,443" and out["ports_left_out"] == 1
    assert out["target"] == ADDRESS and netlab.record(out["evidence_id"])["covers"][0].startswith("svc:")


# ----------------------------------------------------------------------------- identify_service
def test_identify_service_gives_each_service_its_classes(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    e = refused(lambda: ops.call("identify_service", {"run_id": run_id, "target": HOST}))
    assert e.code == "bad_state" and "run scan_ports first" in str(e)
    ops.call("scan_ports", {"run_id": run_id, "target": HOST})
    e = refused(lambda: ops.call("identify_service", {"run_id": run_id, "target": HOST, "ports": "8080"}))
    assert e.code == "bad_input" and "not found open" in str(e)
    out = ops.call("identify_service", {"run_id": run_id, "target": HOST})
    args = g.calls[-1]["args"]
    assert "-sV" in args and args[args.index("-p") + 1] == "22,80,443,6379" and args[-1] == ADDRESS
    by_port = {s["port"]: s for s in out["services"]}
    assert by_port[22]["product"] == "OpenSSH" and by_port[22]["version"] == "7.4"
    assert "exposed_admin" in by_port[22]["classes"] and "known_vulnerable_version" in by_port[22]["classes"]
    assert "exposed_data_service" in by_port[6379]["classes"]
    assert by_port[443]["tls"] is True and "tls_weakness" in by_port[443]["classes"]
    assert by_port[80]["web"] and "tls_weakness" not in by_port[80]["classes"]
    assert by_port[80]["product"] == "Apache httpd" and by_port[80]["version"] == "2.4.49"
    host = next(h for h in ops.call("inventory", {"run_id": run_id})["hosts"] if h["host"] == HOST)
    assert host["recon_gaps"] == [f"{ADDRESS}:443: TLS port not audited (audit_tls)"]
    assert refused(lambda: ops.call("identify_service", {"run_id": run_id, "target": "new.example.test"})).code \
        == "out_of_scope"


# ----------------------------------------------------------------------------- audit_tls
def test_audit_tls_reports_what_the_scan_shows(workspace, monkeypatch):
    ws, run_id, g = scanned(workspace, monkeypatch)
    out = ops.call("audit_tls", {"run_id": run_id, "target": HOST})
    call = g.calls[-1]
    assert call["tool"] == "sslscan" and call["args"] == ["--no-colour", "--xml=-", f"--sni-name={HOST}", f"{ADDRESS}:443"]
    assert [(group, spans) for group, _, spans in call["groups"]] == [([ADDRESS], [(443, 443)])]
    audit = out["audits"][0]
    ids = {i["id"] for i in audit["issues"]}
    assert {"weak_protocol", "weak_cipher", "certificate_expired", "certificate_self_signed",
            "certificate_name_mismatch"} <= ids
    assert "DES-CBC3-SHA" in audit["weak_ciphers"] and audit["answered"] is True
    inv = ops.call("inventory", {"run_id": run_id})
    states = {h["host"]: h["state"] for h in inv["hosts"]}
    assert states["legacy.example.test"] == "discovered_unapproved"          # names on the certificate are leads
    assert states["old.corp.example.test"] == "in_scope"
    port = next(p for h in inv["hosts"] if h["host"] == HOST for p in h["addresses"][0]["ports"] if p["port"] == 443)
    assert port["tls_audited"] and "certificate_expired" in port["tls_issues"]


def test_audit_tls_refusals(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    e = refused(lambda: ops.call("audit_tls", {"run_id": run_id, "target": HOST, "port": 25}))
    assert e.code == "out_of_scope" and "port 25 is excluded" in str(e)
    assert refused(lambda: ops.call("audit_tls", {"run_id": run_id, "target": "198.51.100.7"})).code == "out_of_scope"
    assert refused(lambda: ops.call("audit_tls", {"run_id": run_id, "target": HOST, "port": "https"})).code == "bad_input"
    assert g.calls == []
    out = ops.call("audit_tls", {"run_id": run_id, "target": "cdn.corp.example.test"})   # by name: a normal handshake
    assert out["audits"][0]["address"] == netlab.CDN_ADDRESS and g.calls[0]["args"][2] == "--sni-name=cdn.corp.example.test"


# ----------------------------------------------------------------------------- probe_web
def web_answers(address, port, host, scheme, path, headers):
    assert address in (ADDRESS, "203.0.113.12")
    if port == 443 and scheme == "https":
        if host == "dev.corp.example.test":
            return page("https", 200, "<title>Dev</title>dev build", "Apache/2.4.49 (Unix)", title="Dev")
        return page("https", 200, "<title>Shop</title>welcome", "Apache/2.4.49 (Unix)", title="Shop",
                    headers={"x-frame-options": "DENY"})
    if port == 80 and scheme == "http":
        return page("http", 200, "<title>Shop</title>welcome", "Apache/2.4.49 (Unix)", title="Shop")
    return None


def test_probe_web_finds_services_and_asks_before_testing_new_origins(workspace, monkeypatch):
    ws, run_id, g = scanned(workspace, monkeypatch)
    web = Web(monkeypatch, web_answers)
    out = ops.call("probe_web", {"run_id": run_id, "target": HOST, "vhosts": ["dev.corp.example.test"]})
    assert {c["address"] for c in web.calls} == {ADDRESS} and {c["port"] for c in web.calls} == {22, 80, 443, 6379}
    by_port = {s["port"]: s for s in out["services"]}
    assert sorted(by_port) == [80, 443] and by_port[443]["scheme"] == "https" and by_port[80]["scheme"] == "http"
    assert {"hsts_missing", "content_security_policy_missing"} <= {i["id"] for i in by_port[443]["issues"]}
    assert "x_frame_options_missing" not in {i["id"] for i in by_port[443]["issues"]}
    assert "no_https_redirect" in {i["id"] for i in by_port[80]["issues"]}
    assert by_port[443]["vhosts"] == [{"host": "dev.corp.example.test", "status": 200, "title": "Dev",
                                       "length": len("<title>Dev</title>dev build"), "differs_from_default": True}]
    assert by_port[80]["vhosts"][0]["differs_from_default"] is False
    assert out["needs_approval"] == [f"http://{HOST}:80", f"https://{HOST}:443"]
    assert "request_scope_amendment" in out["next"] and "headers" not in by_port[443]
    inv = ops.call("inventory", {"run_id": run_id})
    assert inv["counts"]["web_services"] == 2 and all(w["in_manifest"] is False for w in inv["web_services"])
    # a name that answers with its own site on a scanned address is accounted for, DNS record or not
    dev = next(h for h in inv["hosts"] if h["host"] == "dev.corp.example.test")
    assert dev["recon_gaps"] == [] and dev["addresses"] == [] and dev["virtual_host_at"] == f"{ADDRESS}:443"
    # a web service found this way is not testable with the application classes until its origin is approved
    assert load_manifest(ws.manifest).check_url(f"https://{HOST}/")[0] is False


def test_probe_web_refusals(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    web = no_web(monkeypatch)
    e = refused(lambda: ops.call("probe_web", {"run_id": run_id, "target": HOST, "vhosts": ["www.example.test"]}))
    assert e.code == "out_of_scope" and "www.example.test" in str(e)
    assert refused(lambda: ops.call("probe_web", {"run_id": run_id, "target": "new.example.test"})).code == "out_of_scope"
    assert refused(lambda: ops.call("probe_web", {"run_id": run_id, "target": HOST, "ports": "25"})).code == "out_of_scope"
    assert refused(lambda: ops.call("probe_web", {"run_id": run_id, "target": "meta.corp.example.test"})).code \
        == "out_of_scope"
    assert web.calls == []


# ----------------------------------------------------------------------------- discover_content
def content_site(soft_404=None):
    def answer(address, port, host, scheme, path, headers):
        assert (address, host) == ("127.0.0.1", "localhost")
        if soft_404 is not None:
            return page(scheme, 200, soft_404)
        if path == "/.git/HEAD":
            return page(scheme, 200, "ref: refs/heads/main\n")
        if path == "/robots.txt":
            return page(scheme, 200, "User-agent: *\nDisallow: /private\n")
        if path == "/config.json":
            return page(scheme, 200, "<html>sign in</html>")             # a 200 without the file's signature
        return page(scheme, 404, "not found")
    return answer


def test_discover_content_counts_only_a_file_with_its_signature(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    web = Web(monkeypatch, content_site())
    out = ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})
    assert [h["path"] for h in out["hits"]] == ["/.git/HEAD", "/robots.txt"]
    assert out["hits"][0]["class"] == "exposed_files" and out["hits"][0]["signature"] == "ref: refs/"
    paths = [c["path"] for c in web.calls]
    assert paths[0].startswith("/airt-") and len(paths) == out["paths_checked"] + 1     # the random-name baseline first
    assert not any(p.startswith("/admin") for p in paths)                              # the manifest's path_deny holds
    assert len(paths) < len(assets.recon_catalog()["content"]) + 1
    rec = netlab.record(out["evidence_id"])
    assert "heads/main" not in json.dumps(rec) and "Disallow" not in json.dumps(rec)   # contents are never stored
    assert rec["observation"]["not_found_baseline"] == {"status": 404, "length": 9}
    assert rec["covers"] == [f"svc:127.0.0.1:{ws.port}"]


def test_discover_content_on_a_site_that_answers_200_to_everything(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    Web(monkeypatch, content_site(soft_404="<html>welcome</html>"))
    assert ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})["hits"] == []
    Web(monkeypatch, content_site(soft_404="ref: refs/heads/x <?php [core] <configuration PHP Version"))
    out = ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})
    assert out["hits"] == [] and "No listed file" in out["next"]                        # same page as the baseline


def test_discover_content_refusals(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, untick=("content_discovery",))
    web = no_web(monkeypatch)
    assert refused(lambda: ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})).code \
        == "power_not_granted"
    assert web.calls == []


def test_discover_content_stays_inside_the_manifest_urls(workspace, monkeypatch):
    ws2, run2, _ = netlab.start(workspace, monkeypatch)
    web = no_web(monkeypatch)
    for url in (f"https://{HOST}/", ws2.target + "/admin/", "ftp://localhost/", f"https://localhost:{ws2.port + 1}/"):
        assert refused(lambda: ops.call("discover_content", {"run_id": run2, "url": url})).code == "out_of_scope", url
    assert web.calls == []


# ----------------------------------------------------------------------------- match_known_vulns
def test_match_known_vulns_reads_the_inventory_and_sends_nothing(workspace, monkeypatch):
    ws, run_id, g = scanned(workspace, monkeypatch)
    ops.call("identify_service", {"run_id": run_id, "target": HOST})
    before = len(g.calls)
    web = no_web(monkeypatch)
    monkeypatch.setattr(recon, "FETCH", lambda *a: (_ for _ in ()).throw(AssertionError("a lookup was sent")))
    out = ops.call("match_known_vulns", {"run_id": run_id})
    assert len(g.calls) == before and web.calls == []
    apache = [lead for lead in out["leads"] if lead["cve"] == "CVE-2021-41773"]
    assert sorted(lead["port"] for lead in apache) == [80, 443]
    assert all(lead["host"] == HOST and lead["version"] == "2.4.49" and lead["confirm"] for lead in apache)
    assert all(lead["version_evidence"] for lead in apache)
    assert not any(lead["cve"] == "CVE-2024-6387" for lead in out["leads"])            # OpenSSH 7.4 is outside that range
    assert out["versions_checked"] >= 4 and "not a vulnerability database" in out["note"]
    assert ops.call("match_known_vulns", {"run_id": run_id, "target": "203.0.113.99"})["versions_checked"] == 0
    assert recon.known_vulns("OpenSSH", "9.6p1")[0]["cve"] == "CVE-2024-6387" and recon.known_vulns("OpenSSH", "9.8") == []


# ----------------------------------------------------------------------------- check_cloud_exposure
def cloud_answers(urls):
    def answer(url, *a):
        urls.append(url)
        if "//example-backup.s3.amazonaws.com/" in url:
            return 200, "<ListBucketResult><Contents><Key>a.sql</Key></Contents><Contents><Key>b</Key></Contents></ListBucketResult>"
        if "//example-dev.s3.amazonaws.com/" in url:
            return 403, "<Error><Code>AccessDenied</Code></Error>"
        return 404, "<Error><Code>NoSuchBucket</Code></Error>"
    return answer


def test_check_cloud_exposure_asks_the_provider_never_the_target(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g, web, urls = netlab.gate(monkeypatch), no_web(monkeypatch), []
    monkeypatch.setattr(recon, "FETCH", cloud_answers(urls))
    out = ops.call("check_cloud_exposure", {"run_id": run_id, "host": "example.test"})
    hosts = {urlsplit(u).hostname for u in urls}
    assert all(h.endswith((".s3.amazonaws.com", ".blob.core.windows.net")) or h == "storage.googleapis.com" for h in hosts)
    assert not any("example.test" in h for h in hosts) and g.calls == [] and web.calls == []
    assert out["candidates_tried"] == 30 and len(urls) == 90
    assert [(s["name"], s["provider"], s["verdict"], s["keys_listed"]) for s in out["public"]] == \
        [("example-backup", "aws_s3", "public_listing", 2)]
    assert {(s["name"], s["verdict"]) for s in out["storage"]} == {("example-backup", "public_listing"),
                                                                   ("example-dev", "exists_private")}
    assert "confirm the owner" in out["note"]
    rec = netlab.record(out["evidence_id"])
    assert rec["covers"] == ["host:example.test"] and "a.sql" in rec["observation"]["output_excerpt"]
    e = refused(lambda: ops.call("check_cloud_exposure", {"run_id": run_id, "host": "www.example.test"}))
    assert e.code == "out_of_scope"


# ----------------------------------------------------------------------------- check_default_credentials
def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def login_site(accept=None, open_access=False, lockout_at=None):
    seen = {"n": 0}

    def answer(address, port, host, scheme, path, headers):
        auth = headers.get("Authorization")
        if auth is None:
            return page(scheme, 401, "sign in", www='Basic realm="console"')
        seen["n"] += 1
        if lockout_at and seen["n"] >= lockout_at:
            return page(scheme, 429, "too many attempts")
        if open_access or auth == accept:
            return page(scheme, 200, "console")
        return page(scheme, 401, "sign in", www='Basic realm="console"')
    return answer


def test_default_credentials_stop_at_the_first_success_and_prove_it_with_a_control(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    pairs = assets.recon_catalog()["default_credentials"]["http_basic"]
    web = Web(monkeypatch, login_site(accept=basic(*pairs[1])))
    out = ops.call("check_default_credentials", {"run_id": run_id, "url": ws.target + "/console/"})
    assert [a["attempt"] for a in out["attempts"]] == [1, 2] and out["accepted"]["user"] == pairs[1][0]
    assert out["control"] == {"status": 401, "refused": True} and out["stopped"] is None
    assert len(web.calls) == 1 + 2 + 1                               # the question, two attempts, the control
    text = json.dumps(netlab.record(out["evidence_id"]))
    assert all(basic(*pair) not in text for pair in pairs) and '"password"' not in text
    assert "Authorization: Basic" not in text and "Authorization: " in text      # named, the value withheld
    inv = ops.call("inventory", {"run_id": run_id})
    port = next(p for h in inv["hosts"] for a in h["addresses"] for p in a["ports"] if p["port"] == ws.port)
    assert port["default_login"] is True


def test_default_credentials_reject_open_access_and_respect_lockout(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    url = ws.target + "/console/"
    Web(monkeypatch, login_site(open_access=True))
    out = ops.call("check_default_credentials", {"run_id": run_id, "url": url})
    assert out["accepted"] is None and out["control"]["refused"] is False and "random password" in out["stopped"]
    web = Web(monkeypatch, login_site(lockout_at=2))
    out = ops.call("check_default_credentials", {"run_id": run_id, "url": url})
    assert out["accepted"] is None and "lockout signal after attempt 2" in out["stopped"] and len(out["attempts"]) == 2
    assert len(web.calls) == 3                                       # it stopped: no third attempt
    web = Web(monkeypatch, login_site())
    out = ops.call("check_default_credentials", {"run_id": run_id, "url": url})
    assert out["accepted"] is None and len(out["attempts"]) == 5 and len(web.calls) == 6      # the fixed limit
    Web(monkeypatch, lambda *a: page("https", 200, "open page"))
    assert refused(lambda: ops.call("check_default_credentials", {"run_id": run_id, "url": url})).code == "not_applicable"
    web = no_web(monkeypatch)
    assert refused(lambda: ops.call("check_default_credentials", {"run_id": run_id, "url": f"https://{HOST}/"})).code \
        == "out_of_scope"
    assert web.calls == []


def test_discover_content_on_a_virtual_host_goes_to_the_named_address(workspace, monkeypatch):
    """A site that exists only as a Host header on a server: the request goes to the address given, with the
    name of the URL, and both must be in scope."""
    ws, run_id, _ = netlab.start(workspace, monkeypatch)

    def answer(address, port, host, scheme, path, headers):
        assert (address, host) == (ADDRESS, "localhost")
        if path.endswith("/.env"):
            return page(scheme, 200, "APP_ENV=staging\nAPP_DEBUG=true\n", "nginx")
        return page(scheme, 404, "not here", "nginx")
    web = Web(monkeypatch, answer)
    out = ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/", "address": ADDRESS})
    assert [h["path"] for h in out["hits"]] == ["/.env"] and out["hits"][0]["class"] == "exposed_files"
    assert {c["address"] for c in web.calls} == {ADDRESS} and len(web.calls) == out["paths_checked"] + 1
    from airt import infra_validate                       # a re-check of this evidence asks the same server again
    seen = {"operation": "discover_content", "base": "http://old.example.test/", "address": ADDRESS}
    assert infra_validate._narrow({**seen, "virtual_host": True}, None)[1] == {"url": seen["base"], "address": ADDRESS}
    assert infra_validate._narrow({**seen, "virtual_host": False}, None)[1] == {"url": seen["base"]}
    web = no_web(monkeypatch)
    for bad in ("203.0.113.5", "198.51.100.9", "not-an-address"):
        e = refused(lambda: ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/", "address": bad}))
        assert e.code in ("out_of_scope", "bad_input"), (bad, e.code)
    assert web.calls == []


# ----------------------------------------------------------------------------- HTTP only from the gated container
def test_airts_own_process_has_no_http_client_for_targets():
    source = (Path(recon.__file__)).read_text(encoding="utf-8")
    for needle in ("http.client", "create_connection", "wrap_socket", "import ssl", "PROBE("):
        assert needle not in source, needle
    assert not hasattr(recon, "http_probe") and not hasattr(recon, "PROBE")
    assert recon.catalog_tool("httpprobe")["args"] == ["/opt/airt/httpprobe.py"]
    dockerfile = (Path(__file__).resolve().parent.parent / "runner" / "Dockerfile").read_text(encoding="utf-8")
    assert "httpprobe.py /opt/airt/" in dockerfile


@pytest.mark.parametrize("operation", ["probe_web", "discover_content", "check_default_credentials"])
def test_every_http_request_of_recon_goes_through_the_gate_and_is_kept_raw(workspace, monkeypatch, operation):
    ws, run_id, g = scanned(workspace, monkeypatch)
    site = {"probe_web": web_answers, "discover_content": content_site(),
            "check_default_credentials": login_site()}[operation]
    web = Web(monkeypatch, site)
    args = {"probe_web": {"target": HOST, "ports": "80"},
            "discover_content": {"url": ws.target + "/"},
            "check_default_credentials": {"url": ws.target + "/console/"}}[operation]
    out = ops.call(operation, {"run_id": run_id, **args})
    rec = netlab.record(out["evidence_id"])
    assert rec["tool"]["name"] == "httpprobe" and rec["tool"]["container"]["network"] == "bridge (gated)"
    assert rec["tool"]["firewall"]["dropped"] == 0 and rec["tool"]["firewall"]["accepted"] > 0
    there = {c["address"] for c in web.calls}
    assert len(there) == 1 and all(there & set(line.split()) or any(a in line for a in there)
                                   for line in rec["tool"]["allowed"]) and rec["tool"]["allowed"]
    assert len(rec["raw"]["sha256"]) == 64 and rec["raw"]["id"]                      # the request and response heads
    raw = ops.call("get_evidence", {"evidence_id": rec["raw"]["id"]})
    text = json.dumps(raw)
    assert "GET /" in text and "request 1 of" in text and "Basic " not in text       # no credential in the record
    assert list((ws.data / "workspace" / run_id).glob(".airt-probe-*")) == []       # the job file is removed


def test_a_client_that_sends_nothing_is_an_error_not_a_clean_result(workspace, monkeypatch):
    ws, run_id, g = scanned(workspace, monkeypatch)
    inner = recon.gated

    def silent(ctx, tool, args, egress, timeout):
        result, facts = inner(ctx, "nmap", ["-p", "80"], egress, timeout)
        return {**result, "stdout": "not a result line", "exit_code": 1, "stderr": "python: cannot open file"}, facts
    monkeypatch.setattr(recon, "gated", silent)
    err = refused(lambda: ops.call("probe_web", {"run_id": run_id, "target": HOST, "ports": "80"}))
    assert err.code == "tool_unavailable" and "sent nothing" in str(err)


# ----------------------------------------------------------------------------- third-party lookups: a fixed list
@pytest.mark.parametrize("url", [
    "http://crt.sh/?q=example.test", "https://crt.sh.evil.test/", "https://evil.test/crt.sh", "https://crt.sh:8443/",
    "https://user@crt.sh/", "https://storage.googleapis.com@evil.test/", "https://x.s3.amazonaws.com.evil.test/",
    "https://s3.amazonaws.com/", "https://169.254.169.254/latest/", "https://app.example.test/", "file:///etc/hosts",
    "https://[::1]/", "https://x_y.blob.core.windows.net/", "", None])
def test_a_lookup_goes_only_to_the_fixed_services(url):
    assert not recon.lookup_allowed(url)
    assert refused(lambda: recon.fetch(url)).code == "out_of_scope"                 # refused before anything is sent


def test_every_lookup_url_in_the_catalog_is_on_the_fixed_list_and_a_redirect_is_not_followed():
    from airt import assets
    cat = assets.recon_catalog()
    urls = [s["url"].format(domain="example.test") for s in cat["passive_sources"].values()]
    urls += [s["url"].format(name="example-backup") for s in cat["cloud"]["providers"].values()]
    assert len(urls) == 7 and all(recon.lookup_allowed(u) for u in urls)
    assert recon._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.test/") is None


@pytest.mark.parametrize("operation,section", [("discover_hosts", "passive_sources"), ("check_cloud_exposure", "cloud")])
def test_an_edited_catalog_cannot_point_a_lookup_somewhere_else(workspace, monkeypatch, operation, section):
    import copy
    from airt import assets
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    cat = copy.deepcopy(assets.recon_catalog())
    if section == "cloud":
        cat["cloud"]["providers"]["aws_s3"]["url"] = "https://{name}.storage.evil.test/"
    else:
        cat["passive_sources"] = {"other": {"url": "https://lookup.evil.test/?q={domain}", "what": "another place"}}
    monkeypatch.setattr(assets, "recon_catalog", lambda: cat)
    sent = []
    monkeypatch.setattr(recon, "FETCH", lambda url, *a: (sent.append(url), (404, ""))[1])
    args = {"domain": "example.test"} if operation == "discover_hosts" else {"host": "example.test"}
    e = refused(lambda: ops.call(operation, {"run_id": run_id, **args}))
    assert e.code == "out_of_scope" and "not one of AIRT's lookup services" in str(e) and sent == []
    assert [b["kind"] for b in netlab.events(run_id, "scope.blocked")][-1] == "lookup"


# ----------------------------------------------------------------------------- every record keeps what it read
def test_every_recon_evidence_record_names_its_raw_output_by_hash(workspace, monkeypatch):
    from airt.store import Store
    ws, run_id, g = scanned(workspace, monkeypatch)
    monkeypatch.setattr(recon, "FETCH", lambda url, *a: (200, netlab.fixture("crtsh.json")) if
                        urlsplit(url).hostname == "crt.sh" else cloud_answers([])(url))
    ops.call("discover_hosts", {"run_id": run_id, "domain": "example.test"})
    ops.call("resolve_dns", {"run_id": run_id, "name": "example.test"})
    ops.call("identify_service", {"run_id": run_id, "target": HOST})
    ops.call("audit_tls", {"run_id": run_id, "target": HOST})
    Web(monkeypatch, web_answers)
    ops.call("probe_web", {"run_id": run_id, "target": HOST, "ports": "80"})
    Web(monkeypatch, content_site())
    ops.call("discover_content", {"run_id": run_id, "url": ws.target + "/"})
    ops.call("match_known_vulns", {"run_id": run_id})
    ops.call("check_cloud_exposure", {"run_id": run_id, "host": "example.test"})
    Web(monkeypatch, login_site())
    ops.call("check_default_credentials", {"run_id": run_id, "url": ws.target + "/console/"})
    store = Store()
    try:
        rows = [dict(r) for r in store.conn.execute("SELECT id, adapter FROM evidence WHERE run_id=?", (run_id,))]
    finally:
        store.close()
    operations = {"discover_hosts", "resolve_dns", "scan_ports", "identify_service", "audit_tls", "probe_web",
                  "discover_content", "match_known_vulns", "check_cloud_exposure", "check_default_credentials"}
    records = [r for r in rows if r["adapter"] in operations]
    assert {r["adapter"] for r in records} == operations                             # all ten ran
    raw_ids = {r["id"] for r in rows if r["adapter"].endswith(".raw")}
    for r in records:
        rec = netlab.record(r["id"])
        assert len(rec["raw"]["sha256"]) == 64 and rec["raw"]["bytes"] > 0, r["adapter"]
        assert rec["raw"]["id"] in raw_ids, r["adapter"]
        ops.call("get_evidence", {"evidence_id": rec["raw"]["id"]})                  # the file is there and intact
    with recon.Ctx(run_id) as ctx:
        assert refused(lambda: ctx.save("probe_web", {"operation": "probe_web"}, None, [])).code == "internal_error"
        for silent in ("", "  \n"):                              # a tool that printed nothing still leaves a raw record
            kept = ctx.save("probe_web", {"operation": "probe_web"}, silent, [])
            assert netlab.record(kept if isinstance(kept, str) else kept["id"])["raw"]["bytes"] > 0
