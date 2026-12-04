"""Refresh the address ranges in airt/catalog/third-party.yaml from the lists the providers publish.

Usage: python scripts/refresh_third_party.py                fetch, rewrite the `cidrs` of each provider, set `snapshot`
       python scripts/refresh_third_party.py --check        fetch and compare only; exit 1 when the file is out of date
       python scripts/refresh_third_party.py --max-age 30   no network: exit 1 when `snapshot` is older than 30 days
       python scripts/refresh_third_party.py --no-owners    skip the network-owner lookups
Exit 2 when a provider's list could not be fetched (its ranges are kept), a published list looks broken, or a
curated range no longer belongs to its provider.

Two kinds of provider:
- One that publishes its address space as a machine-readable list (SOURCES): Cloudflare, Fastly, Amazon (CloudFront,
  Global Accelerator and the whole of AWS), Google, Azure Front Door, Imperva. The script replaces that provider's
  `cidrs: [...]` block and nothing else; comments and every other key are kept.
- One that publishes none (Akamai, Sucuri and the other entries with an `owner:` key). Its ranges are curated by
  hand, and the script asks the address registries (RDAP) who each range is registered to. A range whose owner no
  longer matches `owner:` is reported and left for a person to remove.
Review the diff before committing it; a provider that suddenly publishes an empty or tiny list is refused rather
than written.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import ssl
import sys
import urllib.request
from pathlib import Path
from typing import Callable

import yaml

CATALOG = Path(__file__).resolve().parent.parent / "airt" / "catalog" / "third-party.yaml"
WIDTH = 118
TIMEOUT = 60
AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/goog.json"
AZURE_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
AZURE_FILE = re.compile(r"https://download\.microsoft\.com/download/[^\"'<> ]+/ServiceTags_Public_\d+\.json")
IMPERVA = "https://my.imperva.com/api/integration/v1/ips?resp_format=json"
RDAP = "https://rdap.org/ip/"
Get = Callable[[str], str]


def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def collapse(cidrs: list[str]) -> list[str]:
    """The same address space in the fewest ranges: a long published list shrinks to what the catalog can carry."""
    nets = [ipaddress.ip_network(str(c).strip(), strict=False) for c in cidrs]
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses([n for n in nets if n.version == v])]


def cloudflare(get: Get) -> list[str]:
    return _lines(get("https://www.cloudflare.com/ips-v4")) + _lines(get("https://www.cloudflare.com/ips-v6"))


def fastly(get: Get) -> list[str]:
    d = json.loads(get("https://api.fastly.com/public-ip-list"))
    return list(d.get("addresses") or []) + list(d.get("ipv6_addresses") or [])


def aws(service: str | None) -> Callable[[Get], list[str]]:
    """The ranges Amazon publishes for one service, or for all of AWS when service is None."""
    def parse(get: Get) -> list[str]:
        d = json.loads(get(AWS))
        rows = [(p.get("ip_prefix") or p.get("ipv6_prefix"), p.get("service"))
                for p in (d.get("prefixes") or []) + (d.get("ipv6_prefixes") or [])]
        return collapse([c for c, s in rows if c and (service is None or s == service)])
    return parse


def google(get: Get) -> list[str]:
    d = json.loads(get(GOOGLE))
    return collapse([p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in d.get("prefixes") or []
                     if p.get("ipv4Prefix") or p.get("ipv6Prefix")])


def azure_front_door(get: Get) -> list[str]:
    """Microsoft publishes the service tags as a weekly file whose address changes; the download page names it."""
    m = AZURE_FILE.search(get(AZURE_PAGE))
    if not m:
        raise ValueError("azure_front_door: the download page no longer names a ServiceTags_Public file")
    tags = {v.get("name"): v for v in json.loads(get(m.group(0))).get("values") or []}
    return collapse(list((tags.get("AzureFrontDoor.Frontend") or {}).get("properties", {}).get("addressPrefixes") or []))


def imperva(get: Get) -> list[str]:
    d = json.loads(get(IMPERVA))
    return list(d.get("ipRanges") or []) + list(d.get("ipv6Ranges") or [])


SOURCES: dict[str, Callable[[Get], list[str]]] = {
    "cloudflare": cloudflare,
    "fastly": fastly,
    "cloudfront": aws("CLOUDFRONT"),
    "aws_load_balancer": aws("GLOBALACCELERATOR"),
    "azure_front_door": azure_front_door,
    "imperva": imperva,
    "aws": aws(None),
    "google": google,
}


def clean(cidrs: list[str]) -> list[str]:
    """Valid networks only, without duplicates, IPv4 before IPv6, in the order the provider gave them."""
    seen, out = set(), []
    for raw in cidrs:
        net = ipaddress.ip_network(str(raw).strip(), strict=False)     # a bad entry stops the refresh: ValueError
        if net.prefixlen == 0:
            raise ValueError(f"refusing the whole address space ({raw})")
        if net not in seen:
            seen.add(net)
            out.append(net)
    return [str(n) for n in out if n.version == 4] + [str(n) for n in out if n.version == 6]


def block(cidrs: list[str]) -> str:
    """The `cidrs:` flow list as the catalog writes it: IPv6 quoted, wrapped at WIDTH, continuation lines aligned."""
    items = [f'"{c}"' if ":" in c else c for c in cidrs]
    lines, cur = [], "    cidrs: ["
    for i, item in enumerate(items):
        piece = item + ("," if i < len(items) - 1 else "]")
        if len(cur) + len(piece) + 1 > WIDTH and not cur.endswith("["):
            lines.append(cur.rstrip())
            cur = "            "
        cur += piece + " "
    if not items:
        cur += "]"
    return "\n".join(lines + [cur.rstrip()])


def current(text: str, provider: str) -> list[str]:
    m = _block_rx(provider).search(text)
    if not m:
        raise KeyError(f"provider '{provider}' has no cidrs block in the catalog")
    return [c.strip().strip('"') for c in m.group(2).replace("\n", " ").split(",") if c.strip()]


def _block_rx(provider: str) -> re.Pattern:
    return re.compile(rf"(?ms)(^  {re.escape(provider)}:\n(?:    (?!cidrs:)[^\n]*\n)*?)    cidrs: \[(.*?)\]")


def rewrite(text: str, provider: str, cidrs: list[str]) -> str:
    """The catalog text with that provider's `cidrs` replaced. Everything else, comments included, is untouched."""
    rx = _block_rx(provider)
    if not rx.search(text):
        raise KeyError(f"provider '{provider}' has no cidrs block in the catalog")
    return rx.sub(lambda m: m.group(1) + block(cidrs), text, count=1)


def stamp(text: str, day: str) -> str:
    return re.sub(r'(?m)^snapshot: "[^"]*"', f'snapshot: "{day}"', text, count=1)


def age_days(text: str, today: datetime.date | None = None) -> int:
    """Days since `snapshot`. A snapshot that names only a month counts from its first day."""
    m = re.search(r'(?m)^snapshot: "(\d{4})-(\d{2})(?:-(\d{2}))?"', text)
    if not m:
        raise ValueError("the catalog has no snapshot date")
    then = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3) or 1))
    return ((today or datetime.date.today()) - then).days


def _tls() -> ssl.SSLContext:
    """Certificate checks stay on. Where the system store lacks an issuer (Python on Windows), use certifi's."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "airt-refresh-third-party", "Accept": "*/*"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=_tls()) as resp:      # noqa: S310 (fixed https URLs)
        return resp.read(80_000_000).decode("utf-8", "replace")


def refresh(text: str, get: Get = fetch) -> tuple[str, dict, dict]:
    """(new catalog text, {provider: {added, removed}}, {provider: why its list could not be fetched}). A list that
    shrinks to under half is refused. A provider that cannot be reached keeps its ranges; the others are refreshed."""
    changes: dict = {}
    failed: dict = {}
    seen: dict[str, str] = {}
    asked: list[str] = []

    def once(url: str) -> str:                      # Amazon's file feeds three providers: fetch it once
        asked.append(url)
        if url not in seen:
            seen[url] = get(url)
        return seen[url]

    for provider, source in SOURCES.items():
        del asked[:]
        try:
            new = clean(source(once))
        except OSError as e:
            failed[provider] = f"{', '.join(dict.fromkeys(asked))}: {e}"
            continue
        old = current(text, provider)
        if not new or (old and len(new) * 2 < len(old)):
            raise ValueError(f"{provider}: the published list has {len(new)} ranges, the catalog has {len(old)}; "
                             "not written. Check the source by hand")
        if set(new) != set(old):
            changes[provider] = {"added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new))}
            text = rewrite(text, provider, new)
    return text, changes, failed


def registered_to(cidr: str, get: Get = fetch) -> tuple[bool, str]:
    """(the registration covers the whole range, the names on it) from the address registry that holds the range."""
    net = ipaddress.ip_network(cidr)
    d = json.loads(get(RDAP + str(net.network_address)))
    try:
        covers = (ipaddress.ip_address(d["startAddress"]) <= net.network_address
                  and net.broadcast_address <= ipaddress.ip_address(d["endAddress"]))
    except (KeyError, ValueError):
        covers = False
    names = [str(d.get("name") or ""), str(d.get("handle") or "")]
    for entity in d.get("entities") or []:
        names.append(str(entity.get("handle") or ""))
        for item in (entity.get("vcardArray") or [None, []])[1]:
            if item and item[0] in ("fn", "org"):
                names.append(str(item[3]))
    return covers, " | ".join(n for n in names if n)


def check_owners(text: str, get: Get = fetch) -> list[str]:
    """One line per curated range that is no longer registered to its provider, or could not be looked up."""
    problems = []
    for provider, spec in (yaml.safe_load(text).get("providers") or {}).items():
        owner = spec.get("owner")
        if not owner or provider in SOURCES:
            continue
        for cidr in spec.get("cidrs") or []:
            try:
                covers, names = registered_to(str(cidr), get)
            except (OSError, ValueError) as e:
                problems.append(f"{provider}: {cidr} could not be looked up ({e})")
                continue
            if not covers or not re.search(owner, names):
                problems.append(f"{provider}: {cidr} is registered to '{names}', which does not match '{owner}'"
                                + ("" if covers else " (the registration does not cover the whole range)"))
    return problems


def main(argv: list[str]) -> int:
    check = "--check" in argv
    before = CATALOG.read_text(encoding="utf-8")
    if "--max-age" in argv:
        limit = int(argv[argv.index("--max-age") + 1])
        days = age_days(before)
        print(f"third-party.yaml snapshot is {days} day(s) old (limit {limit})")
        if days > limit:
            print("refresh it: python scripts/refresh_third_party.py")
        return 1 if days > limit else 0
    try:
        after, changes, failed = refresh(before)
    except (ValueError, KeyError) as e:
        print(f"refresh failed: {e}", file=sys.stderr)
        return 2
    for provider, why in failed.items():
        print(f"{provider}: not fetched, ranges kept ({why})", file=sys.stderr)
    for provider, c in changes.items():
        print(f"{provider}: +{len(c['added'])} -{len(c['removed'])}")
        for a in c["added"][:20]:
            print(f"  + {a}")
        for r in c["removed"][:20]:
            print(f"  - {r}")
    wrong = [] if "--no-owners" in argv else check_owners(after)
    for line in wrong:
        print(line, file=sys.stderr)
    trouble = 2 if failed or wrong else 0
    if not changes:
        print("third-party.yaml address ranges are current" + (" for the providers that answered" if failed else ""))
    if check:
        if changes:
            print("third-party.yaml is out of date: run python scripts/refresh_third_party.py")
        return 1 if changes else trouble
    if not trouble or changes:                       # the date says when every list was last compared in full
        after = stamp(after, datetime.date.today().isoformat()) if not trouble else after
        if after != before:
            CATALOG.write_text(after, encoding="utf-8", newline="")
            print(f"wrote {CATALOG.relative_to(CATALOG.parent.parent.parent)}; review the diff and run the tests")
    return trouble


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
