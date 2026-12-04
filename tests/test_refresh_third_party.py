"""scripts/refresh_third_party.py: the parsers, the guard against a broken published list, and the rewrite that
touches one `cidrs` block and nothing else. No network: the published lists are small samples."""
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
    answers = {
        "https://www.cloudflare.com/ips-v4": "\n".join(v4) + "\n",
        "https://www.cloudflare.com/ips-v6": "\n".join(v6) + "\n",
        "https://api.fastly.com/public-ip-list": json.dumps({
            "addresses": [c for c in have["fastly"] if ":" not in c],
            "ipv6_addresses": [c for c in have["fastly"] if ":" in c], "other": ["192.0.2.0/24"]}),
    }
    return answers.__getitem__


def test_every_source_is_a_provider_of_the_catalog_and_the_catalog_names_the_script():
    doc = yaml.safe_load(CATALOG)
    assert set(rtp.SOURCES) <= set(doc["providers"])
    assert "scripts/refresh_third_party.py" in CATALOG
    for provider in rtp.SOURCES:                         # the reader of the script agrees with the YAML parser
        assert rtp.current(CATALOG, provider) == [str(c) for c in doc["providers"][provider]["cidrs"]]


def test_an_unchanged_published_list_changes_nothing():
    after, changes, failed = rtp.refresh(CATALOG, published())
    assert changes == {} and failed == {} and after == CATALOG
    assert set(rtp.SOURCES) == {"cloudflare", "fastly"}     # the two that publish their whole address space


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
