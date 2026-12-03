"""Generate the operation table in docs/OPERATIONS.md from the op registry.

Usage: python scripts/gen_docs.py            rewrite the table between the ops markers in docs/OPERATIONS.md
       python scripts/gen_docs.py --check    exit 1 when docs/OPERATIONS.md differs from the generated table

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


def main(argv: list[str]) -> int:
    text = TARGET.read_text(encoding="utf-8")
    new = render(text)
    if "--check" in argv:
        if new != text:
            print("docs/OPERATIONS.md op table is stale: run python scripts/gen_docs.py")
            return 1
        print("docs/OPERATIONS.md op table is current")
        return 0
    if new != text:
        TARGET.write_text(new, encoding="utf-8", newline="\n")
        print("docs/OPERATIONS.md op table updated")
    else:
        print("docs/OPERATIONS.md op table already current")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
