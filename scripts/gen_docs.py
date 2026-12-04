"""Generate the operation table in docs/OPERATIONS.md from the op registry, and the pinned-versions table in
docs/TOOLS.md from the Dockerfile, the tool catalogs and the lockfile.

Usage: python scripts/gen_docs.py            rewrite both tables between their markers
       python scripts/gen_docs.py --check    exit 1 when a file differs from its generated table

Operation names, exposure (passive, active, human_only) and the first sentence of the doc string come from
airt/ops.py. The hand-written columns ("What it does", "Traffic", "Tested") come from scripts/op_notes.yaml;
an op without an entry there gets its own row with its doc sentence, "None" and "Unit tests".
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TARGET = ROOT / "docs" / "OPERATIONS.md"
NOTES = ROOT / "scripts" / "op_notes.yaml"
START, END = "<!-- ops:start -->", "<!-- ops:end -->"
HEADER = ["Operation", "What it does", "Exposure", "Traffic", "Tested"]
ORDER = ("passive", "active", "human_only")


def registry() -> dict:
    from airt import ops
    return ops.OPS


def label(o) -> str:
    return "human_only" if o.human_only else o.exposure


def first_sentence(doc: str) -> str:
    text = " ".join((doc or "").split())
    parts = re.split(r"(?<!e\.g\.)(?<!i\.e\.)(?<=[.!?])\s", text)
    first = parts[0] if parts else ""
    if first.isupper() and len(parts) > 1:          # "HUMAN ONLY." says nothing alone: add the next sentence
        first = f"{first} {parts[1]}"
    return first


def cell(text: str) -> str:
    return str(text).replace("|", "\\|").strip()


def load_groups() -> list[dict]:
    return (yaml.safe_load(NOTES.read_text(encoding="utf-8")) or {}).get("groups") or []


def exposure_cell(group: dict, reg: dict) -> str:
    if group.get("exposure"):
        return str(group["exposure"])
    labels = {n: label(reg[n]) for n in group["ops"]}
    kinds = sorted(set(labels.values()), key=ORDER.index)
    if len(kinds) == 1:
        return kinds[0]
    return "; ".join(f"{k}: " + ", ".join(f"`{n}`" for n, v in labels.items() if v == k) for k in kinds)


def rows(reg: dict | None = None, groups: list[dict] | None = None) -> list[list[str]]:
    reg = registry() if reg is None else reg
    groups = load_groups() if groups is None else groups
    out, listed = [], set()
    for g in groups:
        missing = [n for n in g.get("ops", []) if n not in reg]
        if missing:
            raise SystemExit(f"op_notes.yaml names ops that are not registered: {missing}")
        dup = [n for n in g.get("ops", []) if n in listed]
        if dup:
            raise SystemExit(f"op_notes.yaml lists an op twice: {dup}")
        listed.update(g.get("ops", []))
        name = g.get("name") or ", ".join(f"`{n}`" for n in g["ops"])
        out.append([name, g["what"], exposure_cell(g, reg), g["traffic"], g["tested"]])
    for n in sorted(set(reg) - listed):
        out.append([f"`{n}`", first_sentence(reg[n].doc), label(reg[n]), "None", "Unit tests"])
    return out


def table(reg: dict | None = None, groups: list[dict] | None = None) -> str:
    lines = ["| " + " | ".join(HEADER) + " |", "|" + "---|" * len(HEADER)]
    lines += ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows(reg, groups)]
    return "\n".join(lines)


def render(readme_text: str, reg: dict | None = None, groups: list[dict] | None = None) -> str:
    if readme_text.count(START) != 1 or readme_text.count(END) != 1:
        raise SystemExit(f"docs/OPERATIONS.md needs exactly one {START} and one {END}")
    head, rest = readme_text.split(START, 1)
    _, tail = rest.split(END, 1)
    return f"{head}{START}\n\n{table(reg, groups)}\n\n{END}{tail}"


# ----------------------------------------------------------------------------- pinned versions (docs/TOOLS.md)
PINS_TARGET = ROOT / "docs" / "TOOLS.md"
PINS_START, PINS_END = "<!-- pins:start -->", "<!-- pins:end -->"


def pins_rows() -> list[list[str]]:
    from airt import toolbelt
    base = re.search(r"(?m)^ARG PYTHON_BASE=(\S+)@(sha256:[0-9a-f]{64})$",
                     (ROOT / "runner" / "Dockerfile").read_text(encoding="utf-8"))
    if not base:
        raise SystemExit("runner/Dockerfile does not pin PYTHON_BASE by digest")
    recon_file = yaml.safe_load((ROOT / "airt" / "catalog" / "recon.yaml").read_text(encoding="utf-8"))
    recon, day = recon_file["tools"], str(recon_file["apt_snapshot"])[:8]
    catalog = yaml.safe_load((ROOT / "airt" / "catalog" / "toolbelt.yaml").read_text(encoding="utf-8"))["tools"]
    lock = [ln for ln in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines()
            if "==" in ln and not ln.lstrip().startswith("#")]
    out = [[f"Base image `{base.group(1)}`", f"`{base.group(2)}`", "`runner/Dockerfile`"]]
    for name, pin in toolbelt.PIP_PINS.items():
        out.append([f"`{name}`", pin.split("==")[1] + " (PyPI)", "`airt/toolbelt.py` (`PIP_PINS`)"])
    for name, spec in toolbelt.RELEASES.items():
        out.append([f"`{name}`", f"{spec['tag']} (GitHub release of {spec['repo']}, checked against the SHA-256 "
                                 "committed with the pin)", "`airt/toolbelt.py`, `runner/fetch_tools.py` (`RELEASES`)"])
    for name, spec in recon.items():
        out.append([f"`{name}`", f"Debian package `{spec['apt']['package']}` {spec['apt']['version']} (exact), from "
                                 f"the Debian archive of {day[:4]}-{day[4:6]}-{day[6:]}", "`airt/catalog/recon.yaml`"])
    listed = set(toolbelt.PIP_PINS) | set(toolbelt.RELEASES) | set(recon)
    for name in catalog:
        if name not in listed:
            out.append([f"`{name}`", "not installed by AIRT: the analyst installs it on the host", "-"])
    out.append(["Python packages of AIRT", f"{len(lock)} exact pins, every file with its SHA-256", "`requirements.lock`"])
    return out


def pins_table() -> str:
    head = ["Tool", "Version", "Pinned in"]
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
                     + ["| " + " | ".join(cell(c) for c in r) + " |" for r in pins_rows()])


def render_pins(text: str) -> str:
    if text.count(PINS_START) != 1 or text.count(PINS_END) != 1:
        raise SystemExit(f"docs/TOOLS.md needs exactly one {PINS_START} and one {PINS_END}")
    head, rest = text.split(PINS_START, 1)
    _, tail = rest.split(PINS_END, 1)
    return f"{head}{PINS_START}\n\n{pins_table()}\n\n{PINS_END}{tail}"


def main(argv: list[str]) -> int:
    status = 0
    for target, make, what in ((TARGET, render, "op table"), (PINS_TARGET, render_pins, "pinned-versions table")):
        text = target.read_text(encoding="utf-8")
        new = make(text)
        name = f"docs/{target.name} {what}"
        if "--check" in argv:
            if new != text:
                print(f"{name} is stale: run python scripts/gen_docs.py")
                status = 1
            else:
                print(f"{name} is current")
        elif new != text:
            target.write_text(new, encoding="utf-8", newline="\n")
            print(f"{name} updated")
        else:
            print(f"{name} already current")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
