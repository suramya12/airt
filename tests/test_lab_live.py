"""Live tests against the lab (lab/docker-compose.yml): every recon operation runs for real, through the gated
container, against targets with planted weaknesses. The findings are proved by AIRT's own re-check, the report is
built, and lab/score.py compares it with lab/ground-truth.yaml.

They run inside the lab network, where the lab's addresses are reachable:

    docker compose -f lab/docker-compose.yml up -d --build
    docker compose -f lab/docker-compose.yml run --rm airt

This is one run, so the tests depend on each other and run in file order. No model takes part: the steps are the
ones a model would take, written down. The approval popup is stood in for by the test double the rest of the
suite uses (tests/netlab.py).
"""
import importlib.util
import json
import os
import time
from pathlib import Path
from urllib.parse import quote

import pytest
import yaml

from airt import netgate, ops, scope_amend, scorecard
from airt.common import OpError
from airt.store import Store

from . import netlab

KIT = Path(__file__).resolve().parent.parent
TRUTH = yaml.safe_load((KIT / "lab" / "ground-truth.yaml").read_text(encoding="utf-8"))
PROBES = yaml.safe_load((KIT / "lab" / "verify-probes.yaml").read_text(encoding="utf-8"))
TEMPLATES = yaml.safe_load((KIT / "airt" / "catalog" / "templates" / "index.yaml").read_text(encoding="utf-8"))["templates"]
HOSTS = TRUTH["lab"]["hosts"]
EDGE, PORTAL, ADMIN, CACHE, FILES, NS, SHOP, NOTES = (
    HOSTS[f"{n}.lab.test"] for n in ("www", "portal", "admin", "cache", "files", "ns1", "shop", "notes"))
OPEN = {(NS, 53), (EDGE, 80), (EDGE, 443), (SHOP, 8000), (NOTES, 3000), (PORTAL, 80), (ADMIN, 8080), (CACHE, 6379),
        (FILES, 21)}
pytestmark = [pytest.mark.lab,
              pytest.mark.skipif(os.environ.get("AIRT_LAB") != "1",
                                 reason="runs inside the lab network: docker compose -f lab/docker-compose.yml run --rm airt")]
SEEN: dict = {}          # every operation call, written to the results folder at the end
EV: dict = {}            # evidence id by step
STARTED = time.time()

spec = importlib.util.spec_from_file_location("lab_score", KIT / "lab" / "score.py")
lab_score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab_score)

# The planted infrastructure issues: what a finding says, the evidence step it cites, the fact the re-check must
# show again, where the re-check is aimed, and the coverage cell it closes. Ids are those of ground-truth.yaml.
ISSUES = [
    ("INFRA-AXFR", "The name server hands the whole lab.test zone to anyone (zone transfer)", "medium", "CWE-200",
     "dns", r"dns issue zone_transfer ", None, ("host:lab.test", "dns_misconfiguration")),
    ("INFRA-MAIL", "lab.test takes mail and publishes no SPF and no DMARC record, so its mail can be spoofed", "medium",
     "CWE-290", "dns", r"dns issue spf_missing ", None, None),
    ("INFRA-DANGLING", "status.lab.test is a dangling name: it points at a hosting name nobody has claimed", "high",
     "CWE-284", "dns", r"dns record status\.lab\.test CNAME airt-lab-unclaimed\.github\.io", None,
     ("host:lab.test", "subdomain_takeover")),
    ("INFRA-TLS", "The edge accepts TLS 1.0 and 1.1 and weak ciphers with a 1024-bit self-signed certificate",
     "medium", "CWE-326", "tls", r"tls issue weak_protocol 10\.77\.0\.10:443 TLS 1\.0 is enabled", None,
     (f"svc:{EDGE}:443", "tls_weakness")),
    ("INFRA-VERSION", "nginx 1.18.0 on the edge is in the range of CVE-2021-23017", "high", "CWE-1104",
     "vulns", r"known_vuln CVE-2021-23017 \S+ 1\.18\.0 at 10\.77\.0\.10:443", None,
     (f"svc:{EDGE}:443", "known_vulnerable_version")),
    ("INFRA-JOOMLA", "A Joomla 3.6.0 manifest left on the edge site is in the range of CVE-2016-8870", "high",
     "CWE-1104", "templates", r"template hit CVE-2016-8870 \S+ at http://www\.lab\.test/administrator/\S+ version 3\.6\.0",
     None, (f"svc:{EDGE}:80", "known_vulnerable_version")),
    ("INFRA-WP-PLUGIN", "The Meta Box plugin 4.16.1 left on the edge site is in the range of CVE-2019-14793", "high",
     "CWE-1104", "templates", r"template hit CVE-2019-14793 \S+ at http://www\.lab\.test/wp-content/plugins/\S+ version 4\.16\.1",
     None, None),
    ("INFRA-WP-THEME", "The Newspaper theme 6.7 left on the edge site is in the range of CVE-2016-10972", "critical",
     "CWE-1104", "templates", r"template hit CVE-2016-10972 \S+ at http://www\.lab\.test/wp-content/themes/\S+ version 6\.7",
     None, None),
    ("INFRA-REDIS", "Redis on the cache host answers anyone on the network without a password", "high", "CWE-306",
     "service:cache", r"port 10\.77\.0\.21 6379/tcp open redis .*\d+\.\d+", f"{CACHE}:6379",
     (f"svc:{CACHE}:6379", "exposed_data_service")),
    ("INFRA-DEFAULT-LOGIN", "The device console accepts the vendor's default sign-in", "critical", "CWE-798",
     "credentials", r"default_credentials accepted user admin at http://admin\.lab\.test:8080/ status 200", None,
     (f"svc:{ADMIN}:8080", "default_credentials")),
    ("INFRA-BACKUP", "A database backup (backup.sql) and .git metadata can be downloaded from the portal", "high",
     "CWE-538", "content:portal", r"content hit /backup\.sql exposed_files status 200", None,
     (f"svc:{PORTAL}:80", "exposed_files")),
    ("INFRA-VHOST", "A staging site answers on the edge under a name that no DNS record lists", "medium", "CWE-200",
     "web:edge", r"web vhost staging\.lab\.test status 200 at 10\.77\.0\.10:80 differs from the default site", None,
     None),
    ("INFRA-STAGING-ENV", "The staging site serves its environment file (.env)", "high", "CWE-538",
     "content:staging", r"content hit /\.env exposed_files status 200", None, (f"svc:{EDGE}:80", "exposed_files")),
    ("INFRA-ORIGIN", "The portal server answers for www.lab.test directly, so the edge can be bypassed", "medium",
     "CWE-668", "web:portal", r"web vhost www\.lab\.test status 200 at 10\.77\.0\.13:80", None, None),
    ("INFRA-FTP", "An FTP service is open on the files host", "low", "CWE-668",
     "service:files", r"port 10\.77\.0\.22 21/tcp open ftp", f"{FILES}:21", (f"svc:{FILES}:21", "unnecessary_service")),
    ("INFRA-HARDENING", "The edge sends no HSTS header on its TLS site", "low", "CWE-319",
     "web:edge", r"web issue hsts_missing https://10\.77\.0\.10:443 ", None, (f"svc:{EDGE}:443", "hardening")),
]


def call(op, **args):
    started = time.time()
    try:
        out = ops.call(op, args)
    except OpError as e:
        SEEN.setdefault(op, []).append({"args": {k: v for k, v in args.items() if k != "run_id"},
                                        "refused": e.code, "message": str(e)[:400]})
        raise
    SEEN.setdefault(op, []).append({"args": {k: v for k, v in args.items() if k != "run_id"},
                                    "seconds": round(time.time() - started, 1), "result": out})
    return out


def refused(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


def surface(run_id, template):
    store = Store()
    try:
        row = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template=?", (run_id, template)).fetchone()
        return row["id"] if row else None
    finally:
        store.close()


def close(run_id, template, vuln_class, status, evidence=(), note="", **more):
    return call("record_coverage", run_id=run_id, cells=[{
        "surface_id": surface(run_id, template), "vuln_class": vuln_class, "status": status,
        "evidence_ids": list(evidence), "note": note, **more}])


@pytest.fixture(scope="module")
def run_id():
    root = Path(os.environ.get("AIRT_LAB_ROOT", "/var/airt-lab"))
    data = root / f"data-{time.strftime('%Y%m%d-%H%M%S')}"
    data.mkdir(parents=True, exist_ok=True)
    os.environ["AIRT_DATA_ROOT"] = str(data)
    os.environ["AIRT_PROJECTS_DIR"] = str(KIT / "lab" / "projects")
    os.environ["AIRT_KIT_ROOT"] = str(KIT)
    run = ops.call("start_engagement", {"target_url": "http://www.lab.test", "scope_id": "lab-infra",
                                        "credential_profile": "none",
                                        "checklist_path": str(KIT / "examples" / "checklist-synthetic.csv")})
    out = ops.authorize_active_with_provider(netlab.Ticks(), run["run_id"])
    assert out["status"] == "approved", out
    yield run["run_id"]
    dump = root / "results"
    dump.mkdir(parents=True, exist_ok=True)
    (dump / "lab-live-ops.json").write_text(json.dumps(SEEN, indent=1, default=str), encoding="utf-8")


# ----------------------------------------------------------------------------- recon, one operation after another
def test_dns_finds_the_zone_transfer_the_mail_gap_and_the_dangling_name(run_id):
    out = call("resolve_dns", run_id=run_id, name="lab.test")
    EV["dns"] = out["evidence_id"]
    assert {"zone_transfer", "spf_missing", "dmarc_missing"} <= {i["id"] for i in out["issues"]}, out["issues"]
    assert any(t["succeeded"] and t["records"] >= 10 for t in out["zone_transfer"])
    assert out["mail"] == {"spf": None, "dmarc": None}
    assert out["dangling"] == [{"name": "status.lab.test", "cname": "airt-lab-unclaimed.github.io",
                                "provider": "GitHub Pages"}]
    assert {"portal.lab.test", "admin.lab.test", "cache.lab.test", "files.lab.test"} <= set(out["names"]["in_scope"])
    assert "staging.lab.test" not in out["names"]["in_scope"]            # no record names the staging site
    assert out["names"]["discovered_unapproved"] == ["airt-lab-unclaimed.github.io"]


def test_common_names_are_guessed_under_the_wildcard_inside_the_budget(run_id):
    """The manifest allows 120 names: two made-up ones for the wildcard check, then the first 118 of the list."""
    out = call("guess_hosts", run_id=run_id, domain="lab.test")
    words = yaml.safe_load((KIT / "airt" / "catalog" / "recon.yaml").read_text(encoding="utf-8"))["dns_guess"]["names"]
    zone = {"www", "mail", "ns1", "shop", "notes", "portal", "admin", "cache", "files", "status"}
    assert out["wildcard"] is False and out["budget"] == {"limit": 120, "used": 120}, out
    assert out["found"] == sorted(f"{w}.lab.test" for w in words[:118] if w in zone), out["found"]
    assert "staging.lab.test" not in out["found"] and "staging" in words[:118]      # asked for, and not in the zone
    assert refused(lambda: call("guess_hosts", run_id=run_id, domain="lab.test")).code == "budget_exhausted"
    tool = call("get_evidence", evidence_id=out["evidence_id"])["evidence"]["tool"]
    assert tool["name"] == "dig" and tool["firewall"]["dropped"] == 0 and NS in " ".join(tool["allowed"]), tool


def test_port_scan_of_the_range_finds_every_planted_service_and_nothing_leaves_the_range(run_id):
    out = call("scan_ports", run_id=run_id, target="10.77.0.0/27")
    EV["scan"] = out["evidence_id"]
    assert {(o["address"], o["port"]) for o in out["open"]} == OPEN
    assert HOSTS["lab.test"].rsplit(".", 1)[0] + ".1" not in out["addresses"]      # the excluded gateway
    assert out["firewall"]["exit"] == 0 and out["firewall"]["accepted"] > 0


def test_a_measured_sweep_agrees_with_the_port_scan_confirms_every_edge_and_leaves_its_ledger(run_id):
    ports = sorted({p for _, p in OPEN})
    out = call("measure_reach", run_id=run_id, targets="10.77.0.0/27", ports=",".join(str(p) for p in ports))
    EV["reach"] = out["evidence_id"]
    assert out["status"] == "complete" and out["baseline"] == "ok" and out["vantage"] == "local"
    assert out["counts"]["unstable"] == 0 and out["counts"]["decoys"] == 0
    assert out["counts"]["answered"] == len(OPEN)
    shown = {a["address"] for a in out["addresses"]}
    serving = {a for a, _ in OPEN}
    up = {a["address"] for a in out["addresses"] if a["up"]}
    assert serving <= up and out["counts"]["hosts_up"] == len(up)
    # AIRT's own container sits in the range too: it answers every port with a reset, so it is up and serves nothing.
    assert all(not a["open_ports"] for a in out["addresses"] if a["up"] and a["address"] not in serving)
    assert HOSTS["lab.test"].rsplit(".", 1)[0] + ".1" not in shown        # the excluded gateway, never probed
    edges = call("list_reach_edges", run_id=run_id)["edges"]
    answered = {(e["address"], e["port"]) for e in edges if e["result"] == "answered"}
    assert answered == OPEN                                               # the same picture as scan_ports
    assert all(e["confirmed"] and e["probes"] == 2 for e in edges if e["result"] == "answered")
    assert all(e["source"] == "measured" and e["vantage"] == "local" and e["baseline"] == "ok" for e in edges)
    assert not [e for e in edges if e["result"] == "unstable"]
    store = Store()
    try:
        acts = [a for a in scorecard.actions(store, run_id) if a["kind"] == "recon.measure_reach"]
    finally:
        store.close()
    assert {a["vantage"] for a in acts} == {"local"} and len(acts) == len(shown)
    assert [a for a in acts if a["target"] == EDGE][0]["technique"] == "Reach sweep from a declared position"
    row = next(a for a in call("reach_map", run_id=run_id)["assets"] if a["asset"] == ADMIN)
    assert row["reach"]["shown"] and row["by_vantage"]["local"]["ports_open"] == [8080]
    assert row["proof"]["actions"] and all(i.startswith("A-") for i in row["proof"]["actions"])


@pytest.fixture(scope="module")
def inner_run():
    """A second run of the lab: AIRT placed inside the inner segment, where its gated probes join that network."""
    run = ops.call("start_engagement", {"target_url": "http://10.78.0.10:8080", "scope_id": "lab-reach",
                                        "credential_profile": "none",
                                        "checklist_path": str(KIT / "examples" / "checklist-synthetic.csv")})
    out = ops.authorize_active_with_provider(netlab.Ticks(), run["run_id"])
    assert out["status"] == "approved", out
    return run["run_id"]


def test_a_sweep_from_inside_the_inner_segment_finds_its_hosts_flags_the_decoy_and_stops_at_the_core(inner_run,
                                                                                                    monkeypatch):
    truth = TRUTH["reach"]["sweep"]
    monkeypatch.setattr(netgate, "gate_network", lambda: "airt-lab-inner")   # the position the analyst runs AIRT from
    out = call("measure_reach", run_id=inner_run, targets=truth["targets"],
               ports=",".join(str(p) for p in truth["ports"]))
    assert out["status"] == "complete" and out["baseline"] == "ok"           # the segment's own start page answered
    answered = {a["address"]: a for a in out["addresses"] if a["open_ports"]}
    assert {k: v["open_ports"] for k, v in answered.items()} == {        # nothing else answered, anywhere
        str(a["address"]): list(a["open"]) for a in truth["answers"]}
    for want in truth["answers"]:
        got = answered[str(want["address"])]
        assert got["open_ports"] == want["open"] and got["unstable_ports"] == 0
        assert (want.get("decoy") or "") in ((got["decoy"] or {}).get("reason") or "")
        assert bool(got["decoy"]) is bool(want.get("decoy"))
    for address in truth["silent"]:
        quiet = next(a for a in out["addresses"] if a["address"] == str(address))
        assert not quiet["up"] and quiet["silent_ports"] == len(truth["ports"])
    assert out["counts"]["decoys"] == 1 and out["counts"]["unstable"] == 0
    serving = [a for a in truth["answers"] if not a.get("decoy")]            # the decoy is up and out of the count
    bare = [a["address"] for a in out["addresses"] if a["up"] and not a["open_ports"]]
    assert bare == ["10.78.0.2"]           # AIRT's own container joined the segment; it refuses every port
    assert out["counts"]["hosts_up"] == len(serving) + len(bare)
    data = call("reach_map", run_id=inner_run)
    rows = {a["asset"]: a for a in data["assets"]}
    assert rows["10.78.0.31"]["verdict"] == "likely_decoy" and not rows["10.78.0.31"]["reach"]["shown"]
    assert rows["10.78.0.20"]["reach"]["shown"] and rows["10.78.0.20"]["proof"]["actions"]
    core = rows["10.79.0.30"]["by_vantage"]["local"]                        # the core: measured silence
    assert core["result"] == "no_answer" and core["source"] == "measured" and core["ports_open"] == []
    assert not rows["10.79.0.30"]["reach"]["shown"] and rows["10.79.0.30"]["level"] == "none"
    assert data["counts"]["measured"] == len(serving)
    assert data["counts"]["decoys"] == 1
    store = Store()
    try:
        from airt import assets as inventory
        kept = inventory.address_detail(store, inner_run, "10.78.0.31")
        assert "12 ports" in kept["likely_decoy"] and inventory.ports(store, inner_run, "10.78.0.31") == []
    finally:
        store.close()


def test_a_service_cell_cannot_be_closed_before_its_port_is_identified(run_id):
    svc = f"svc:{CACHE}:6379"
    e = refused(lambda: close(run_id, svc, "known_vulnerable_version", "not_applicable",
                              note="the banner shows no version to compare"))
    assert e.code == "recon_incomplete" and "identify_service" in str(e) and f"{CACHE}:6379" in str(e)
    status = call("coverage_status", run_id=run_id)
    assert status["complete"] is False and any("recon incomplete" in r for r in status["incomplete_because"])
    assert refused(lambda: call("complete_run", run_id=run_id)).code in ("recon_incomplete", "coverage_incomplete")


def test_services_are_identified_with_product_and_version(run_id):
    found = {}
    for name, address in (("ns", NS), ("edge", EDGE), ("shop", SHOP), ("notes", NOTES), ("portal", PORTAL),
                          ("admin", ADMIN), ("cache", CACHE), ("files", FILES)):
        out = call("identify_service", run_id=run_id, target=address)
        EV[f"service:{name}"] = out["evidence_id"]
        for s in out["services"]:
            found[(s["address"], s["port"])] = s
    assert set(found) == OPEN
    assert (found[(EDGE, 443)]["product"], found[(EDGE, 443)]["version"]) == ("nginx", "1.18.0")
    assert found[(CACHE, 6379)]["service"] == "redis" and found[(CACHE, 6379)]["version"]
    assert found[(FILES, 21)]["service"] == "ftp" and "Apache" in found[(PORTAL, 80)]["product"]
    assert all(s["service_identified"] for s in found.values())


def test_tls_audit_reports_old_protocols_weak_ciphers_and_the_weak_certificate(run_id):
    out = call("audit_tls", run_id=run_id, target=EDGE)
    EV["tls"] = out["evidence_id"]
    (audit,) = out["audits"]
    issues = {i["id"] for i in audit["issues"]}
    assert {"weak_protocol", "weak_cipher", "certificate_self_signed", "weak_key", "weak_signature"} <= issues
    assert audit["certificate"]["key_bits"] == 1024 and "staging.lab.test" in audit["certificate"]["alt_names"]


def test_web_probe_finds_the_hidden_site_the_bypassable_origin_and_the_missing_headers(run_id):
    edge = call("probe_web", run_id=run_id, target=EDGE, vhosts=["staging.lab.test", "www.lab.test"])
    EV["web:edge"] = edge["evidence_id"]
    by_port = {s["port"]: s for s in edge["services"]}
    assert set(by_port) == {80, 443}
    for s in by_port.values():
        hosts = {v["host"]: v for v in s["vhosts"]}
        assert hosts["staging.lab.test"]["differs_from_default"] is True
        assert hosts["staging.lab.test"]["title"] == "Lab portal (staging build)"
        assert hosts["www.lab.test"]["differs_from_default"] is False
    assert "hsts_missing" in {i["id"] for i in by_port[443]["issues"]}
    portal = call("probe_web", run_id=run_id, target=PORTAL, vhosts=["www.lab.test"])
    EV["web:portal"] = portal["evidence_id"]
    (direct,) = portal["services"]
    assert direct["title"] == by_port[80]["title"] == "Lab staff portal"          # the same site, past the edge
    assert direct["vhosts"][0]["host"] == "www.lab.test" and direct["vhosts"][0]["status"] == 200
    for name, address, port in (("admin", ADMIN, 8080), ("shop", SHOP, 8000), ("notes", NOTES, 3000)):
        out = call("probe_web", run_id=run_id, target=address)
        EV[f"web:{name}"] = out["evidence_id"]
        assert [s["port"] for s in out["services"]] == [port], out["services"]


def test_content_discovery_finds_the_backup_and_reaches_the_staging_site_only_after_an_amendment(run_id):
    portal = call("discover_content", run_id=run_id, url="http://portal.lab.test/")
    EV["content:portal"] = portal["evidence_id"]
    assert {"/.git/HEAD", "/.git/config", "/backup.sql"} <= {h["path"] for h in portal["hits"]}
    edge = call("discover_content", run_id=run_id, url="http://www.lab.test/")       # the same files through the edge
    assert "/backup.sql" in {h["path"] for h in edge["hits"]}
    staging = {"run_id": run_id, "url": "http://staging.lab.test/", "address": EDGE}
    assert refused(lambda: call("discover_content", **staging)).code == "out_of_scope"   # found, not yet approved
    ask = call("request_scope_amendment", run_id=run_id, origins=["http://staging.lab.test"],
               reason="probe_web found a staging site on the edge under a name no DNS record lists")
    assert ask["origins"] == ["http://staging.lab.test:80"]
    assert refused(lambda: call("discover_content", **staging)).code == "out_of_scope"   # asking changes nothing
    done = scope_amend.amend_scope_with_provider(netlab.Ticks(), run_id, ask["amendment_id"])
    assert done["status"] == "approved", done
    out = call("discover_content", **staging)
    EV["content:staging"] = out["evidence_id"]
    assert [h["path"] for h in out["hits"]] == ["/.env"] and out["hits"][0]["class"] == "exposed_files"


def test_known_version_match_and_default_sign_in(run_id):
    vulns = call("match_known_vulns", run_id=run_id)
    EV["vulns"] = vulns["evidence_id"]
    assert {(lead["cve"], lead["address"]) for lead in vulns["leads"]} == {("CVE-2021-23017", EDGE)}
    # The template scanner: three leftovers that no banner names and no fixed path of content discovery reaches.
    scan = call("scan_templates", run_id=run_id, url="http://www.lab.test/")
    EV["templates"] = scan["evidence_id"]
    read = {h["template"]: h["version"] for h in scan["hits"]}
    planted = {"CVE-2016-8870": "3.6.0", "CVE-2019-14793": "4.16.1", "CVE-2016-10972": "6.7"}
    assert {k: read.get(k) for k in planted} == planted, scan["hits"]
    # a second CVE of the same plugin version is the same leftover file, not another place
    assert len({h["url"] for h in scan["hits"]}) == 3 and all("www.lab.test/" in h["url"] for h in scan["hits"])
    assert scan["templates_run"] == len(TEMPLATES) and not any(h["in_seed_catalog"] for h in scan["hits"])
    others = json.dumps({k: v for k, v in SEEN.items() if k != "scan_templates"})
    for h in scan["hits"]:                                     # only the template path finds them
        assert h["template"] not in others and h["url"].split("lab.test", 1)[1] not in others, h
    tool = call("get_evidence", evidence_id=scan["evidence_id"])["evidence"]["tool"]
    assert tool["name"] == "nuclei" and tool["version"].startswith("3."), tool
    assert tool["container"]["network"].endswith("(gated)") and tool["firewall"]["exit"] == 0, tool
    assert tool["firewall"]["accepted"] > 0 and tool["firewall"]["dropped"] == 0, tool["firewall"]
    assert EDGE in " ".join(tool["allowed"]) and "0.0.0.0" not in " ".join(tool["allowed"]), tool["allowed"]
    creds = call("check_default_credentials", run_id=run_id, url="http://admin.lab.test:8080/")
    EV["credentials"] = creds["evidence_id"]
    assert creds["accepted"]["user"] == "admin" and creds["accepted"]["status"] == 200
    assert "password" not in creds["accepted"]              # the record names the user, never the password


def test_every_web_request_left_from_a_gated_container_and_its_firewall_counted_it(run_id):
    """AIRT's own process sends nothing to a target. Each record of the three web operations carries the report of
    the container that sent its requests: the firewall's own packet counters, the address pairs it allowed and the
    address the packets left from, which is not the address of AIRT's container."""
    import socket
    mine = {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None)}
    lab_addresses = set(HOSTS.values())
    store = Store()
    try:
        rows = [dict(r) for r in store.conn.execute(
            "SELECT id, adapter FROM evidence WHERE run_id=? AND adapter IN ('probe_web', 'discover_content', "
            "'check_default_credentials')", (run_id,))]
    finally:
        store.close()
    assert {r["adapter"] for r in rows} == {"probe_web", "discover_content", "check_default_credentials"}
    for r in rows:
        rec = call("get_evidence", evidence_id=r["id"])["evidence"]
        tool = rec["tool"]
        assert tool["name"] == "httpprobe" and tool["container"]["network"].endswith("(gated)"), r
        assert tool["firewall"]["exit"] == 0 and tool["firewall"]["accepted"] > 0, (r, tool["firewall"])
        assert tool["firewall"]["dropped"] == 0, (r, tool["firewall"])     # it asked for nothing it was not allowed
        assert tool["source_address"] not in mine | {"unknown", ""}, (r, tool["source_address"], mine)
        allowed = " ".join(tool["allowed"])
        assert any(a in allowed for a in lab_addresses) and "0.0.0.0" not in allowed, (r, tool["allowed"])
        assert len(rec["raw"]["sha256"]) == 64 and "GET /" in str(rec), r


def test_recon_is_complete_and_the_inventory_lists_every_host_and_service(run_id):
    status = call("coverage_status", run_id=run_id)
    assert status["recon"]["open"] == [], status["recon"]["open"]
    inv = call("inventory", run_id=run_id)
    assert inv["recon_complete"] is True
    names = {h["host"] for h in inv["hosts"]}
    assert {"lab.test", "www.lab.test", "portal.lab.test", "admin.lab.test", "cache.lab.test", "files.lab.test",
            "status.lab.test"} <= names
    assert all(h.get("recon_gaps", []) == [] for h in inv["hosts"])


# ----------------------------------------------------------------------------- findings, proof, report, score
def test_a_false_claim_is_rejected_by_the_re_check(run_id):
    fid = call("propose_finding", run_id=run_id, title="MySQL is open on the cache host", severity="high",
               cwe="CWE-306", evidence_ids=[EV["service:cache"]])["finding_id"]
    out = call("validate_finding", run_id=run_id, finding_id=fid, evidence_id=EV["service:cache"],
               expect_regex=r"6379/tcp open mysql", target=f"{CACHE}:6379")
    assert out["passed"] is False
    gone = call("triage_finding", finding_id=fid, verdict="false_positive", evidence_ids=[EV["service:cache"]],
                note="the re-check shows Redis on this port, not MySQL")
    assert gone["review_status"] == "model_false_positive", gone


@pytest.mark.parametrize("issue", ISSUES, ids=[i[0] for i in ISSUES])
def test_each_planted_issue_is_proposed_proved_by_a_re_check_and_recorded(run_id, issue):
    issue_id, title, severity, cwe, step, expect, target, cell = issue
    fid = call("propose_finding", run_id=run_id, title=title, severity=severity, cwe=cwe,
               evidence_ids=[EV[step]], separate=True, note=f"lab issue {issue_id}")["finding_id"]
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": EV[step], "expect_regex": expect}
    if target:
        args["target"] = target
    out = call("validate_finding", **args)
    assert out["passed"] is True, out
    EV["finding:" + issue_id] = fid
    if cell:
        template, vuln_class = cell
        done = close(run_id, template, vuln_class, "vulnerable", [EV[step]], finding_id=fid)
        assert done["recorded"] == 1, done


def test_an_application_finding_on_the_same_run(run_id):
    url = "http://www.lab.test/staff.php?id=" + quote("1" + PROBES["sql_break"])
    ev = call("send_request", run_id=run_id, method="GET", url=url, test_class="sqli", test_param="id")["evidence_id"]
    fid = call("propose_finding", run_id=run_id, title="SQL injection in the staff directory", severity="high",
               cwe="CWE-89", evidence_ids=[ev], url=url, param="id")["finding_id"]
    assert call("validate_finding", run_id=run_id, finding_id=fid, evidence_id=ev,
                expect_regex="SQLSTATE")["passed"] is True
    EV["app_finding"] = fid


def test_the_finish_gates_class_each_finding_by_its_cell(run_id):
    """A finding that rests on recon evidence takes the class of the cell closed with it; the application table
    (CWE-306 is a sign-in fault, CWE-668 has no class) says nothing about a cache or an FTP port."""
    judged = {f["finding_id"]: f["vuln_class"] for f in call("critique_findings", run_id=run_id)["findings"]}
    for issue_id, _title, _sev, _cwe, _step, _expect, _target, cell in ISSUES:
        if cell:
            assert judged[EV["finding:" + issue_id]] == cell[1], (issue_id, judged[EV["finding:" + issue_id]])
    assert judged[EV["app_finding"]] == "sqli"
    brief = call("plan_escalation", finding_id=EV["finding:INFRA-REDIS"])
    assert brief["vuln_class"] == "exposed_data_service" and brief["skill"] == "airt-pb-exposed-data-service"


def test_the_report_has_both_layers_and_the_untested_assets_and_scores_every_planted_issue(run_id):
    res = call("build_report", run_id=run_id, formats="md,json,html")
    d = json.loads(Path(res["files"]["json"]).read_text(encoding="utf-8"))
    layers = {f["finding_id"]: f["layer"] for f in d["findings"]}
    assert layers[EV["app_finding"]] == "application"
    assert sum(layer == "infrastructure" for layer in layers.values()) >= len(ISSUES)
    surface_ = d["attack_surface"]
    assert surface_["in_scope"] is True and surface_["recon_complete"] is True
    assert "airt-lab-unclaimed.github.io" in json.dumps(surface_["unapproved"])       # found, never approved, untested
    why = {n["asset"]: n["why"] for n in surface_["not_scanned"]}       # names with no address of their own
    assert set(why) == {"staging.lab.test", "status.lab.test"} and f"virtual host on {EDGE}:" in why["staging.lab.test"]
    md = Path(res["files"]["md"]).read_text(encoding="utf-8")
    for heading in ("### Asset inventory", "### Found, not approved (untested)", "### Findings in both layers"):
        assert heading in md, heading
    result = lab_score.score(d, TRUTH, "infra", model=None, commit=os.environ.get("AIRT_LAB_COMMIT"),
                             seconds=round(time.time() - STARTED), tokens=0, cost_usd=0.0)
    out = Path(os.environ.get("AIRT_LAB_ROOT", "/var/airt-lab")) / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "scripted-infra.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    (out / "scripted-infra-findings.json").write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
    print("\n" + lab_score.table(result))
    planted = {i["id"] for i in TRUTH["issues"] if i["target"] == "infra"}
    assert planted == {i[0] for i in ISSUES}                       # the list above is the whole ground truth
    assert set(result["found"]) == planted, result
    assert result["missed"] == [] and result["found_unvalidated"] == []
    assert result["false_positives"] == [] and result["duplicates"] == [], result
    assert [f["finding_id"] for f in result["outside_target"]] == [EV["app_finding"]]


# ------------------------------------------------------------------ the payload sweep, against the web applications
SWEEPS = [("SHOP-SQLI", "lab-shop", "http://shop.lab.test:8000", "/products", "category", "sqli"),
          ("SHOP-XSS", "lab-shop", "http://shop.lab.test:8000", "/search", "q", "xss_reflected"),
          ("SHOP-REDIRECT", "lab-shop", "http://shop.lab.test:8000", "/go", "next", "open_redirect"),
          ("NOTES-TRAVERSAL", "lab-notes", "http://notes.lab.test:3000", "/files", "name", "path_traversal"),
          ("PORTAL-SQLI", "lab-portal", "http://portal.lab.test", "/staff.php", "id", "sqli"),
          ("PORTAL-CMD", "lab-portal", "http://portal.lab.test", "/tools.php", "host", "command_injection")]
SWEEP_RUNS: dict = {}


def sweep_run(scope_id, origin):
    """One run per web application, started on first use (the infra run's fixture has set the data folder)."""
    if scope_id not in SWEEP_RUNS:
        run = ops.call("start_engagement", {"target_url": origin, "scope_id": scope_id, "credential_profile": "none",
                                            "checklist_path": str(KIT / "examples" / "checklist-synthetic.csv")})
        out = ops.authorize_active_with_provider(netlab.Ticks(), run["run_id"])
        assert out["status"] == "approved", out
        SWEEP_RUNS[scope_id] = run["run_id"]
    return SWEEP_RUNS[scope_id]


def swept(run, origin, path, param, vuln_class):
    call("add_surface", run_id=run, method="GET", path=origin + path, params=[param])
    return call("sweep_param", run_id=run, surface_id=surface(run, path), param=param, test_class=vuln_class,
                per_family=3)


@pytest.mark.parametrize("issue", SWEEPS, ids=[s[0] for s in SWEEPS])
def test_the_payload_sweep_finds_a_planted_web_issue_without_a_model(run_id, issue):
    _, scope_id, origin, path, param, vuln_class = issue
    out = swept(sweep_run(scope_id, origin), origin, path, param, vuln_class)
    assert out["verdict"] == "swept" and out["stopped"] is None, out
    hit = [f for f in out["families"] if f["verdict"] == "candidate"]
    assert hit, [(f["family"], f["verdict"], f["reason"]) for f in out["families"]]
    assert all(len(f["evidence_ids"]) >= 4 for f in hit)            # baseline, probe, repeat, control


def test_the_payload_sweep_raises_no_candidate_where_nothing_is_planted(run_id):
    # the classes each parameter is NOT planted with: a sweep there must stay quiet
    quiet = [("lab-portal", "http://portal.lab.test", "/tools.php", "host", "sqli"),
             ("lab-portal", "http://portal.lab.test", "/staff.php", "id", "path_traversal"),
             ("lab-shop", "http://shop.lab.test:8000", "/search", "q", "sqli"),
             ("lab-shop", "http://shop.lab.test:8000", "/products", "category", "command_injection"),
             ("lab-notes", "http://notes.lab.test:3000", "/files", "name", "sqli")]
    for scope_id, origin, path, param, vuln_class in quiet:
        out = swept(sweep_run(scope_id, origin), origin, path, param, vuln_class)
        assert out["candidates"] == 0, (path, param, vuln_class, out["families"])
