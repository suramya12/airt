"""Finding host names: the passive sources of discover_hosts, and guess_hosts with its wildcard check and its
per-run budget. The answers of the sources and of the resolver are written by hand here; nothing is looked up."""
import json
from urllib.parse import urlsplit

import pytest

from airt import assets, authz, ops, recon, recon_parse
from airt.common import OpError
from airt.scope import load_manifest

from . import netlab

pytestmark = pytest.mark.unit
BASE = "corp.example.test"


def refused(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


# ----------------------------------------------------------------------------- reading a source's answer
def test_names_are_read_from_json_values_and_from_plain_lines():
    answer = json.dumps([{"dns_names": ["*.dev.example.test", "a.example.test\nb.example.test"]},
                         {"note": "notexample.test example.test.evil.invalid www.example.test."}])
    assert recon_parse.names_in(answer, "example.test") == [
        "a.example.test", "b.example.test", "dev.example.test", "www.example.test"]
    lines = "www.example.test,203.0.113.4\nMAIL.Example.Test,203.0.113.5\nerror check your search parameter"
    assert recon_parse.names_in(lines, "example.test") == ["mail.example.test", "www.example.test"]
    assert recon_parse.names_in("", "example.test") == [] and recon_parse.names_in("[]", "example.test") == []
    assert recon_parse.names_in("x.example.test", "other.test") == []


# ----------------------------------------------------------------------------- discover_hosts: more than one source
def sources(down=()):
    """Stand-in for the lookups: each source lists a name of its own; the ones in `down` do not answer."""
    asked = []

    def fetch(url, *a):
        host = urlsplit(url).hostname
        asked.append(host)
        if host in down:
            raise OpError(f"cannot reach {host} (TimeoutError)", "tool_unavailable")
        if host == "crt.sh":
            return 200, netlab.fixture("crtsh.json")
        if host == "api.certspotter.com":
            return 200, json.dumps([{"id": "1", "dns_names": ["vpn.corp.example.test", "*.corp.example.test"]}])
        if host == "api.hackertarget.com":
            return 200, "api.corp.example.test,203.0.113.9\nwww.example.test,203.0.113.10\n"
        if host == "otx.alienvault.com":
            return 200, json.dumps({"passive_dns": [{"hostname": "old.corp.example.test", "address": "203.0.113.7"},
                                                    {"hostname": "elsewhere.invalid", "address": "198.51.100.1"}]})
        raise AssertionError(f"unexpected lookup {url}")
    return fetch, asked


def test_every_source_adds_names_and_each_name_keeps_where_it_came_from(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch)
    fetch, asked = sources()
    monkeypatch.setattr(recon, "FETCH", fetch)
    out = ops.call("discover_hosts", {"run_id": run_id, "domain": "example.test"})
    assert asked == ["crt.sh", "api.certspotter.com", "api.hackertarget.com", "otx.alienvault.com"] and g.calls == []
    assert {"vpn.corp.example.test", "api.corp.example.test", "old.corp.example.test",
            "dev.corp.example.test"} <= set(out["in_scope"])
    assert not any("invalid" in n for key in ("in_scope", "discovered_unapproved", "out_of_scope") for n in out[key])
    rec = netlab.record(out["evidence_id"])
    listed = {s["source"]: (s["status"], s["names"]) for s in rec["observation"]["sources"]}
    assert set(listed) == {"crtsh", "certspotter", "hackertarget", "otx"}
    assert all(status == 200 and names >= 1 for status, names in listed.values()), listed
    hosts = {h["host"]: h["source"] for h in ops.call("inventory", {"run_id": run_id})["hosts"]}
    assert hosts["vpn.corp.example.test"] == "certificate_transparency"
    assert hosts["api.corp.example.test"] == hosts["old.corp.example.test"] == "passive_dns"
    assert hosts["dev.corp.example.test"] == "certificate_transparency"          # the first source that listed it


def test_a_source_that_does_not_answer_is_skipped_and_named(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    fetch, asked = sources(down=("crt.sh", "otx.alienvault.com"))
    monkeypatch.setattr(recon, "FETCH", fetch)
    out = ops.call("discover_hosts", {"run_id": run_id, "domain": "example.test"})
    assert len(asked) == 4 and "vpn.corp.example.test" in out["in_scope"]
    used = {s["source"]: s for s in netlab.record(out["evidence_id"])["observation"]["sources"]}
    assert used["crtsh"]["status"] is None and "cannot reach crt.sh" in used["crtsh"]["error"]
    assert used["certspotter"]["status"] == 200 and used["otx"]["names"] == 0


def test_no_source_at_all_is_an_error_not_an_empty_result(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    fetch, _ = sources(down=("crt.sh", "api.certspotter.com", "api.hackertarget.com", "otx.alienvault.com"))
    monkeypatch.setattr(recon, "FETCH", fetch)
    e = refused(lambda: ops.call("discover_hosts", {"run_id": run_id, "domain": "example.test"}))
    assert e.code == "tool_unavailable" and netlab.events(run_id, "recon.discover_hosts") == []


def test_the_sources_are_a_fixed_list_and_the_popup_names_them(workspace, monkeypatch):
    for url in (s["url"].format(domain="example.test") for s in assets.recon_catalog()["passive_sources"].values()):
        assert recon.lookup_allowed(url), url
    for url in ("https://api.certspotter.com.evil.test/", "http://api.hackertarget.com/hostsearch/?q=x",
                "https://evil.test/otx.alienvault.com", "https://otx.alienvault.com:8443/", "https://certspotter.com/"):
        assert not recon.lookup_allowed(url), url
    ws, run_id, popup = netlab.start(workspace, monkeypatch)
    label = {o["id"]: o["label"] for o in popup.seen[0]["options"]}["passive_discovery"]
    for service in ("crt.sh", "Cert Spotter", "HackerTarget", "AlienVault OTX"):
        assert service in label, service
    assert "nothing is sent to the target" in label


# ----------------------------------------------------------------------------- guess_hosts
def guessing(monkeypatch, names=12):
    monkeypatch.setattr(netlab, "NETWORK", netlab.NETWORK.replace(
        "    dns: true\n", "    dns: {{guess_names: %d}}\n" % names))


def resolver(exists=("www", "mail"), wildcard=False):
    def answers(tool, args):
        assert tool == "dig" and args[0] == "@203.0.113.2" and "AXFR" not in args
        asked = [a for a in args[1:] if a.endswith("." + BASE)]
        assert args.count("A") == len(asked)
        return "".join(f"{n}. 300 IN A 203.0.113.12\n" for n in asked
                       if wildcard or n.split(".")[0] in exists)
    return answers


def test_names_are_guessed_from_the_fixed_list_inside_the_budget(workspace, monkeypatch):
    guessing(monkeypatch, 12)
    ws, run_id, popup = netlab.start(workspace, monkeypatch)
    label = {o["id"]: o["label"] for o in popup.seen[0]["options"]}["dns"]
    assert "Name guessing" in label and "up to 12 common host names" in label
    g = netlab.gate(monkeypatch, resolver())
    out = ops.call("guess_hosts", {"run_id": run_id, "domain": BASE})
    assert out["found"] == [f"mail.{BASE}", f"www.{BASE}"] and out["wildcard"] is False
    assert out["asked"] == 12 and out["budget"] == {"limit": 12, "used": 12}       # two made-up names and ten guesses
    first, second = g.calls
    control = [a for a in first["args"] if a.endswith(BASE)]
    assert len(control) == 2 and all(n.startswith("airt-control-") for n in control)
    words = assets.recon_catalog()["dns_guess"]["names"]
    assert [a for a in second["args"] if a.endswith(BASE)] == [f"{w}.{BASE}" for w in words[:10]]
    assert {c["tool"] for c in g.calls} == {"dig"} and g.addresses == ["203.0.113.2"]     # the resolver, nothing else
    rec = netlab.record(out["evidence_id"])
    assert rec["covers"] == [f"host:mail.{BASE}", f"host:www.{BASE}"] and rec["observation"]["list"]["to"] == 10
    hosts = {h["host"]: h for h in ops.call("inventory", {"run_id": run_id})["hosts"]}
    assert hosts[f"www.{BASE}"]["source"] == "name_guess" and hosts[f"www.{BASE}"]["state"] == "in_scope"
    e = refused(lambda: ops.call("guess_hosts", {"run_id": run_id, "domain": BASE}))
    assert e.code == "budget_exhausted" and "12 of 12" in str(e) and len(g.calls) == 2


def test_a_second_call_goes_on_where_the_first_stopped(workspace, monkeypatch):
    guessing(monkeypatch, 30)
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    words = assets.recon_catalog()["dns_guess"]["names"]
    monkeypatch.setitem(assets.recon_catalog()["dns_guess"], "names", words[:20])
    g = netlab.gate(monkeypatch, resolver(exists=(words[19],)))
    ops.call("guess_hosts", {"run_id": run_id, "domain": BASE})
    assert refused(lambda: ops.call("guess_hosts", {"run_id": run_id, "domain": BASE})).code == "bad_input"
    asked = [a for c in g.calls for a in c["args"] if a.endswith(BASE) and not a.startswith("airt-control-")]
    assert asked == [f"{w}.{BASE}" for w in words[:20]] and len(set(asked)) == 20


def test_a_zone_that_answers_every_name_is_not_guessed(workspace, monkeypatch):
    guessing(monkeypatch, 50)
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch, resolver(wildcard=True))
    out = ops.call("guess_hosts", {"run_id": run_id, "domain": BASE})
    assert out["wildcard"] is True and out["found"] == [] and out["asked"] == 2 and len(g.calls) == 1
    assert "answers every name" in out["next"]
    assert refused(lambda: ops.call("guess_hosts", {"run_id": run_id, "domain": BASE})).code == "bad_input"
    assert len(g.calls) == 1


def test_guessing_is_off_until_the_manifest_asks_for_it_and_stays_under_a_wildcard(workspace, monkeypatch):
    ws, run_id, popup = netlab.start(workspace, monkeypatch)                   # dns: true, no guess_names
    g = netlab.gate(monkeypatch, resolver())
    e = refused(lambda: ops.call("guess_hosts", {"run_id": run_id, "domain": BASE}))
    assert e.code == "power_not_granted" and "guess_names" in str(e)
    assert "Name guessing" not in {o["id"]: o["label"] for o in popup.seen[0]["options"]}["dns"]
    assert g.calls == []


def test_guessing_refusals(workspace, monkeypatch):
    guessing(monkeypatch, 12)
    ws, run_id, _ = netlab.start(workspace, monkeypatch, untick=("dns",))
    g = netlab.gate(monkeypatch, resolver())
    assert refused(lambda: ops.call("guess_hosts", {"run_id": run_id, "domain": BASE})).code == "power_not_granted"
    assert g.calls == []


def test_guessing_only_under_an_in_scope_wildcard(workspace, monkeypatch):
    guessing(monkeypatch, 12)
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch, resolver())
    for domain in ("example.test", "app.example.test", "other.invalid", "payroll.corp.example.test"):
        e = refused(lambda: ops.call("guess_hosts", {"run_id": run_id, "domain": domain}))
        assert e.code == "out_of_scope" and "wildcard" in str(e), domain
    assert g.calls == []


@pytest.mark.parametrize("value, word", [("{{guess_names: 5000}}", "between 0 and"), ("{{guess_names: many}}", "whole"),
                                         ("{{brute: 5}}", "guess_names")])
def test_the_manifest_cannot_ask_for_more_than_the_cap(workspace, monkeypatch, value, word):
    ws = workspace()
    block = netlab.NETWORK.replace("    dns: true\n", f"    dns: {value}\n").format(port=ws.port)
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + block, encoding="utf-8")
    with pytest.raises(Exception, match=word):
        load_manifest(str(ws.manifest))
    assert authz is not None
