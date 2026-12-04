#!/usr/bin/env python3
"""Write the SHA-256 of every published file of each pinned package into requirements.lock.

  python scripts/lock_hashes.py            look the hashes up on PyPI and rewrite the lock file
  python scripts/lock_hashes.py --check    offline: fail unless every pin carries at least one hash

A lock file with hashes puts pip into hash-checking mode: `pip install --require-hashes -r requirements.lock`
refuses a file whose digest is not listed, and refuses any package that is not pinned here. The hashes cover
every wheel and the source archive of the pinned version, so the same lock file installs on Windows, macOS and
Linux. Run this after changing a pin; review the diff like any other change.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "requirements.lock"
PIN = re.compile(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)\s*(;[^\\]*)?")
HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})")


def pins(text: str) -> list[dict]:
    """One entry per pinned package: {name, version, marker, hashes}. Hash lines continue the pin above them."""
    out: list[dict] = []
    for line in text.splitlines():
        m = PIN.match(line)
        if m:
            out.append({"name": m.group(1), "version": m.group(2), "marker": (m.group(3) or "").strip(),
                        "hashes": HASH.findall(line)})
        elif out and line.lstrip().startswith("--hash="):
            out[-1]["hashes"] += HASH.findall(line)
    return out


def published(name: str, version: str) -> list[str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "lock-hashes"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        files = json.load(r)["urls"]
    digests = sorted({f["digests"]["sha256"] for f in files if not f.get("yanked")})
    if not digests:
        raise SystemExit(f"{name}=={version}: PyPI lists no file")
    return digests


def render(entries: list[dict]) -> str:
    lines = []
    for e in entries:
        head = f"{e['name']}=={e['version']}" + (f" {e['marker']}" if e["marker"] else "")
        lines.append(head + " \\")
        lines += [f"    --hash=sha256:{h}" + (" \\" if i < len(e["hashes"]) - 1 else "")
                  for i, h in enumerate(e["hashes"])]
    return "\n".join(lines) + "\n"


def check(text: str) -> list[str]:
    return [f"{e['name']}=={e['version']} has no --hash=sha256:" for e in pins(text) if not e["hashes"]]


def main(argv: list[str]) -> int:
    text = LOCK.read_text(encoding="utf-8")
    if "--check" in argv:
        gaps = check(text)
        for g in gaps:
            print("requirements.lock:", g)
        print(f"requirements.lock: {len(pins(text))} pins" + ("" if gaps else ", each with its hashes"))
        return 1 if gaps else 0
    entries = pins(text)
    for e in entries:
        e["hashes"] = published(e["name"], e["version"])
        print(f"{e['name']}=={e['version']}: {len(e['hashes'])} file(s)")
    LOCK.write_text(render(entries), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
