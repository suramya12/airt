#!/usr/bin/env python3
"""Rebuild the template allow list (airt/catalog/templates/) from a checkout of the public template collection.

    git clone --depth 1 --branch <tag> https://github.com/projectdiscovery/nuclei-templates <folder>
    python scripts/refresh_templates.py <folder> --tag <tag>
    python scripts/refresh_templates.py --check          # CI: the folder is exactly its index, every file passes

It reads http/cves of the checkout, keeps the templates that are plain known-version checks (airt/templates.py
`why_not` holds the rules), copies them unchanged and writes index.yaml with the SHA-256 of each. Nothing is
downloaded by this script, and nothing outside the rules can enter the folder: `--check` applies the same rules to
what is committed.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airt import templates  # noqa: E402

REPOSITORY = "projectdiscovery/nuclei-templates"
HEAD = """# The allow list of the template scanner. Written by scripts/refresh_templates.py; do not edit by hand.
# Each file in this folder is an unchanged copy from the collection named under `source` (MIT, see LICENSE.md).
"""


def select(checkout: Path) -> list[tuple[Path, dict, bytes]]:
    kept = []
    for path in sorted((checkout / "http" / "cves").rglob("*.yaml")):
        data = path.read_bytes()
        try:
            doc = yaml.safe_load(data.decode("utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            continue
        if templates.why_not(doc) is None:
            kept.append((path, doc, data))
    return kept


def commit_of(checkout: Path) -> str:
    p = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ""


def refresh(checkout: Path, tag: str) -> int:
    kept = select(checkout)
    if not kept:
        print(f"{checkout}: no template passes the rules (is it a checkout of {REPOSITORY}?)")
        return 1
    templates.DIR.mkdir(parents=True, exist_ok=True)
    for old in templates.DIR.glob("*.yaml"):
        old.unlink()
    rows = []
    for path, doc, data in kept:
        (templates.DIR / path.name).write_bytes(data)
        rows.append(templates.describe(doc, path.name, data))
    licence = checkout / "LICENSE.md"
    if licence.is_file():
        (templates.DIR / "LICENSE.md").write_bytes(licence.read_bytes())
    index = {"source": {"repository": REPOSITORY, "tag": tag, "commit": commit_of(checkout), "license": "MIT"},
             "rules": templates.RULES, "templates": rows}
    templates.INDEX.write_text(HEAD + yaml.safe_dump(index, sort_keys=False, width=120, allow_unicode=True),
                               encoding="utf-8", newline="\n")
    print(f"{len(rows)} templates from {REPOSITORY} {tag} -> {templates.DIR.relative_to(ROOT).as_posix()}")
    return 0


def main(argv: list[str]) -> int:
    if "--check" in argv:
        wrong = templates.problems()
        for line in wrong:
            print("airt/catalog/templates/" + line)
        if not wrong:
            print(f"template allow list: {len(templates.index().get('templates') or [])} templates, each under its "
                  "hash and inside the rules")
        return 1 if wrong else 0
    if len(argv) != 3 or argv[1] != "--tag":
        print(__doc__)
        return 2
    return refresh(Path(argv[0]), argv[2])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
