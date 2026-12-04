"""Refresh the address ranges in airt/catalog/third-party.yaml from the lists the providers publish.

Usage: python scripts/refresh_third_party.py            fetch, rewrite the `cidrs` of each provider, set `snapshot`
       python scripts/refresh_third_party.py --check    fetch and compare only; exit 1 when the file is out of date
Exit 2 when a provider's list could not be fetched (its ranges are kept) or a published list looks broken.

Only the providers that publish their whole address space as a short machine-readable list are touched (Cloudflare,
Fastly). CloudFront's list runs to hundreds of ranges and GitHub publishes single Pages addresses, not the range
they sit in, so those two and the rest are recognised by name or by the curated range and stay as they are. Comments and every other key are kept: the script
replaces one `cidrs: [...]` block per provider and nothing else. Review the diff before committing it; a provider
that suddenly publishes an empty or tiny list is refused rather than written.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import sys
import urllib.request
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "airt" / "catalog" / "third-party.yaml"
WIDTH = 118
TIMEOUT = 30


def _lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def cloudflare(v4: str, v6: str) -> list[str]:
    return _lines(v4) + _lines(v6)


def fastly(doc: str) -> list[str]:
    d = json.loads(doc)
    return list(d.get("addresses") or []) + list(d.get("ipv6_addresses") or [])


SOURCES = {
    "cloudflare": (("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"), cloudflare),
    "fastly": (("https://api.fastly.com/public-ip-list",), fastly),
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


def stamp(text: str, month: str) -> str:
    return re.sub(r'(?m)^snapshot: "[^"]*"', f'snapshot: "{month}"', text, count=1)


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "airt-refresh-third-party", "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:      # noqa: S310 (fixed https URLs above)
        return resp.read(8_000_000).decode("utf-8")


def refresh(text: str, get=fetch) -> tuple[str, dict, dict]:
    """(new catalog text, {provider: {added, removed}}, {provider: why its list could not be fetched}). A list that
    shrinks to under half is refused. A provider that cannot be reached keeps its ranges; the others are refreshed."""
    changes, failed = {}, {}
    for provider, (urls, parse) in SOURCES.items():
        try:
            answers = [get(u) for u in urls]
        except OSError as e:
            failed[provider] = f"{', '.join(urls)}: {e}"
            continue
        new = clean(parse(*answers))
        old = current(text, provider)
        if not new or (old and len(new) * 2 < len(old)):
            raise ValueError(f"{provider}: the published list has {len(new)} ranges, the catalog has {len(old)}; "
                             "not written. Check the source by hand")
        if set(new) != set(old):
            changes[provider] = {"added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new))}
            text = rewrite(text, provider, new)
    return text, changes, failed


def main(argv: list[str]) -> int:
    check = "--check" in argv
    before = CATALOG.read_text(encoding="utf-8")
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
    if not changes:
        print("third-party.yaml address ranges are current" + (" for the providers that answered" if failed else ""))
        return 2 if failed else 0
    if check:
        print("third-party.yaml is out of date: run python scripts/refresh_third_party.py")
        return 1
    after = stamp(after, datetime.date.today().strftime("%Y-%m"))
    CATALOG.write_text(after, encoding="utf-8", newline="")
    print(f"wrote {CATALOG.relative_to(CATALOG.parent.parent.parent)}; review the diff and run the tests")
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
