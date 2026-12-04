"""scripts/refresh_third_party.py: the parsers, the guard against a broken published list, and the rewrite that
touches one `cidrs` block and nothing else. No network: the published lists are small samples."""
import datetime
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("refresh_third_party", ROOT / "scripts" / "refresh_third_party.py")
rtp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rtp)
CATALOG = (ROOT / "airt" / "catalog" / "third-party.yaml").read_text(encoding="utf-8")


def published(catalog=CATALOG, **override):
    """Answers that say exactly what the catalog holds, unless a provider is overridden."""
    have = {p: override.get(p, rtp.current(catalog, p)) for p in rtp.SOURCES}
    v4 = [c for c in have["cloudflare"] if ":" not in c]
    v6 = [c for c in have["cloudflare"] if ":" in c]
    amazon = [(c, s) for p, s in (("cloudfront", "CLOUDFRONT"), ("aws_load_balancer", "GLOBALACCELERATOR"),
                                  ("aws", "AMAZON")) for c in have[p]]
    answers = {
        "https://www.cloudflare.com/ips-v4": "\n".join(v4) + "\n",
        "https://www.cloudflare.com/ips-v6": "\n".join(v6) + "\n",
        "https://api.fastly.com/public-ip-list": json.dumps({
            "addresses": [c for c in have["fastly"] if ":" not in c],
            "ipv6_addresses": [c for c in have["fastly"] if ":" in c], "other": ["192.0.2.0/24"]}),
        rtp.AWS: json.dumps({
            "prefixes": [{"ip_prefix": c, "service": s} for c, s in amazon if ":" not in c],
            "ipv6_prefixes": [{"ipv6_prefix": c, "service": s} for c, s in amazon if ":" in c]}),
        rtp.GOOGLE: json.dumps({"prefixes": [{"ipv6Prefix" if ":" in c else "ipv4Prefix": c}
                                             for c in have["google"]]}),
        rtp.AZURE_PAGE: f'<a href="{AZURE_FILE}">Download</a>',
        AZURE_FILE: json.dumps({"values": [
            {"name": "AzureFrontDoor.Frontend", "properties": {"addressPrefixes": have["azure_front_door"]}},
            {"name": "AzureCloud", "properties": {"addressPrefixes": ["192.0.2.0/24"]}}]}),
        rtp.IMPERVA: json.dumps({"ipRanges": [c for c in have["imperva"] if ":" not in c],
                                 "ipv6Ranges": [c for c in have["imperva"] if ":" in c]}),
    }
    return answers.__getitem__


AZURE_FILE = "https://download.microsoft.com/download/7/1/d/00000000-0000/ServiceTags_Public_20310203.json"


def test_every_source_is_a_provider_of_the_catalog_and_the_catalog_names_the_script():
    doc = yaml.safe_load(CATALOG)
    assert set(rtp.SOURCES) <= set(doc["providers"])
    assert "scripts/refresh_third_party.py" in CATALOG
    for provider in rtp.SOURCES:                         # the reader of the script agrees with the YAML parser
        assert rtp.current(CATALOG, provider) == [str(c) for c in doc["providers"][provider]["cidrs"]]


def test_an_unchanged_published_list_changes_nothing():
    after, changes, failed = rtp.refresh(CATALOG, published())
    assert changes == {} and failed == {} and after == CATALOG
    assert set(rtp.SOURCES) == {"cloudflare", "fastly", "cloudfront", "aws_load_balancer", "azure_front_door",
                                "imperva", "aws", "google"}          # the ones that publish their address space


def test_a_new_range_rewrites_one_block_and_keeps_the_rest():
    grown = rtp.current(CATALOG, "fastly") + ["203.0.113.0/24", "2001:db8:2::/48", "203.0.113.0/24"]
    after, changes, failed = rtp.refresh(CATALOG, published(fastly=grown))
    assert changes["fastly"] == {"added": ["2001:db8:2::/48", "203.0.113.0/24"], "removed": []}
    assert set(changes) == {"fastly"}
    doc, was = yaml.safe_load(after), yaml.safe_load(CATALOG)
    pages = [str(c) for c in doc["providers"]["fastly"]["cidrs"]]
    assert pages.count("203.0.113.0/24") == 1 and pages.index("203.0.113.0/24") < pages.index("2001:db8:2::/48")
    assert "192.0.2.0/24" not in pages                    # the other lists of the same answer are not taken
    for name, p in was["providers"].items():              # every other key of every provider is as it was
        for key, value in p.items():
            if not (key == "cidrs" and name in changes):
                assert doc["providers"][name][key] == value, (name, key)
    assert [ln for ln in after.splitlines() if ln.startswith("#")] == [ln for ln in CATALOG.splitlines()
                                                                         if ln.startswith("#")]
    assert max(len(ln) for ln in after.splitlines()) <= 120
    assert yaml.safe_load(rtp.stamp(after, "2031-02"))["snapshot"] == "2031-02"


def test_a_provider_that_cannot_be_reached_keeps_its_ranges_and_the_others_are_refreshed():
    grown = rtp.current(CATALOG, "fastly") + ["203.0.113.0/24"]
    answers = published(fastly=grown)

    def get(url):
        if "cloudflare" in url:
            raise OSError("certificate verify failed")
        return answers(url)
    after, changes, failed = rtp.refresh(CATALOG, get)
    assert set(failed) == {"cloudflare"} and "www.cloudflare.com/ips-v4" in failed["cloudflare"]
    assert set(changes) == {"fastly"}
    assert rtp.current(after, "cloudflare") == rtp.current(CATALOG, "cloudflare")


def test_a_broken_published_list_is_refused():
    with pytest.raises(ValueError, match="not written"):
        rtp.refresh(CATALOG, published(cloudflare=rtp.current(CATALOG, "cloudflare")[:3]))
    with pytest.raises(ValueError, match="whole address space"):
        rtp.clean(["0.0.0.0/0"])
    with pytest.raises(ValueError):
        rtp.clean(["not-an-address"])
    with pytest.raises(KeyError):
        rtp.rewrite(CATALOG, "no_such_provider", ["203.0.113.0/24"])


def test_amazons_one_file_feeds_three_providers_and_is_fetched_once():
    answers, asked = published(), []

    def get(url):
        asked.append(url)
        return answers(url)
    after, changes, failed = rtp.refresh(CATALOG, get)
    assert changes == {} and failed == {} and asked.count(rtp.AWS) == 1
    doc = json.dumps({"prefixes": [{"ip_prefix": "203.0.113.0/25", "service": "CLOUDFRONT"},
                                   {"ip_prefix": "203.0.113.128/25", "service": "EC2"},
                                   {"ip_prefix": "198.51.100.0/24", "service": "GLOBALACCELERATOR"}],
                      "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/48", "service": "CLOUDFRONT"}]})
    assert rtp.aws("CLOUDFRONT")(lambda url: doc) == ["203.0.113.0/25", "2001:db8::/48"]
    assert rtp.aws("GLOBALACCELERATOR")(lambda url: doc) == ["198.51.100.0/24"]
    assert rtp.aws(None)(lambda url: doc) == ["198.51.100.0/24", "203.0.113.0/24", "2001:db8::/48"]     # merged


def test_a_download_page_that_no_longer_names_the_file_stops_the_refresh():
    answers = published()
    with pytest.raises(ValueError, match="ServiceTags_Public"):
        rtp.refresh(CATALOG, lambda url: "<html>moved</html>" if url == rtp.AZURE_PAGE else answers(url))


def test_the_snapshot_date_says_how_old_the_catalog_is():
    doc = yaml.safe_load(CATALOG)
    assert datetime.date.fromisoformat(doc["snapshot"])                  # a full date, not a month
    today = datetime.date(2031, 3, 10)
    assert rtp.age_days(rtp.stamp(CATALOG, "2031-03-10"), today) == 0
    assert rtp.age_days(rtp.stamp(CATALOG, "2031-02-07"), today) == 31
    assert rtp.age_days(rtp.stamp(CATALOG, "2031-02"), today) == 37       # a month counts from its first day
    with pytest.raises(ValueError):
        rtp.age_days("providers: {}")


def test_a_curated_range_is_checked_against_the_registry_that_holds_it():
    doc = yaml.safe_load(CATALOG)
    curated = {name: p for name, p in doc["providers"].items() if p.get("owner")}
    assert {"akamai", "sucuri"} <= set(curated) and not set(curated) & set(rtp.SOURCES)
    for name, p in doc["providers"].items():                             # every range has a feed or an owner
        assert not p["cidrs"] or name in rtp.SOURCES or p.get("owner") or name == "github_pages", name

    def registry(owner_of):
        def get(url):
            assert url.startswith(rtp.RDAP)
            address = url[len(rtp.RDAP):]
            return json.dumps({"name": "NET", "startAddress": address, "endAddress": "255.255.255.255"
                               if ":" not in address else "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                               "entities": [{"handle": "H", "vcardArray": ["vcard", [["fn", {}, "text",
                                                                                      owner_of(address)]]]}]})
        return get
    names = {"akamai": "Akamai Technologies, Inc.", "sucuri": "Sucuri", "vercel": "Vercel, Inc",
             "shopify": "Shopify, Inc."}

    def true_owner(address):
        for name, p in curated.items():
            if any(address == str(c).split("/")[0] for c in p["cidrs"]):
                return names[name]
        return "Somebody Else"
    assert rtp.check_owners(CATALOG, registry(true_owner)) == []
    wrong = rtp.check_owners(CATALOG, registry(lambda address: "Somebody Else"))
    assert len(wrong) == sum(len(p["cidrs"]) for p in curated.values()) and "does not match" in wrong[0]

    def down(url):
        raise OSError("timed out")
    assert all("could not be looked up" in line for line in rtp.check_owners(CATALOG, down))
    covers, _ = rtp.registered_to("203.0.113.0/24", lambda url: json.dumps(
        {"name": "X", "startAddress": "203.0.113.0", "endAddress": "203.0.113.127"}))
    assert covers is False                                                # half the range is somebody else's
