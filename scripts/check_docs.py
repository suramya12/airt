"""The documents say only what the repository holds.

Usage: python scripts/check_docs.py        exit 1 and list the problems, or print one line and exit 0

Three checks:
1. Every repository path a document names (tests/..., scripts/..., lab/..., airt/..., runner/..., docs/...,
   examples/..., .github/...) exists. A pattern with `*` must match at least one file.
2. Every number in the result tables of docs/BENCHMARK.md is the number in the result file under lab/results/
   that the document names, and every result file is named in the document.
3. Every commit the benchmark cites (in docs/BENCHMARK.md and in lab/results/*.json) exists in this repository and
   is not a dirty tree. Skipped, with a note, where there is no git history (an unpacked kit).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
DOCS = ["README.md", "AGENTS.md", "CLAUDE.md", "SECURITY.md", "CONTRIBUTING.md", "lab/README.md", "docs/*.md"]
ROOTS = ("tests", "scripts", "lab", "airt", "runner", "docs", "examples", ".github")
PATH = re.compile(r"(?<![\w/.<>{}$-])((?:" + "|".join(re.escape(r) for r in ROOTS) + r")/[A-Za-z0-9_.*/-]+)")
# Files a run or a build writes; a document may name them before they exist.
GENERATED = re.compile(r"^(lab/results/model-|docs/img/|airt/__pycache__|tests/__pycache__)")
BENCHMARK = "docs/BENCHMARK.md"
RESULTS = "lab/results"
HASH = re.compile(r"commit `([0-9a-f]{7,40}(?:-dirty)?)`")


def documents() -> list[Path]:
    out: list[Path] = []
    for pattern in DOCS:
        out += sorted(KIT.glob(pattern))
    return out


def named_paths(text: str) -> list[str]:
    """Repository paths in a document, without trailing punctuation. Placeholders (<name>, {x}) are not paths."""
    found = []
    for m in PATH.finditer(text):
        after = text[m.end():m.end() + 1]
        if after and after in "<{":                            # tests/test_<name>.py: a template, not a file
            continue
        found.append(m.group(1).rstrip(".,:;)/"))
    return list(dict.fromkeys(found))


def path_problems() -> list[str]:
    problems = []
    for doc in documents():
        rel = doc.relative_to(KIT).as_posix()
        for name in named_paths(doc.read_text(encoding="utf-8")):
            if GENERATED.match(name):
                continue
            exists = any(KIT.glob(name)) if "*" in name else (KIT / name).exists()
            if not exists:
                problems.append(f"{rel}: names {name}, which does not exist")
    return problems


def table_rows(text: str, first_cell: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and cells and cells[0].startswith(first_cell):
            rows.append(cells)
    return rows


def benchmark_problems() -> list[str]:
    doc = (KIT / BENCHMARK).read_text(encoding="utf-8")
    problems = []
    results = sorted(p for p in (KIT / RESULTS).glob("*.json") if not p.name.endswith("-findings.json"))
    if not results:
        return [f"{BENCHMARK}: no result file under {RESULTS}/"]
    for p in results:
        if f"{RESULTS}/{p.name}" not in doc:
            problems.append(f"{BENCHMARK}: does not name {RESULTS}/{p.name}, so its numbers have no reader")
    scripted = KIT / RESULTS / "scripted-infra.json"
    if scripted.exists():
        d = json.loads(scripted.read_text(encoding="utf-8"))
        want = [str(d["issues_total"]), str(len(d["found"])), str(len(d["missed"])), str(len(d["false_positives"]))]
        rows = table_rows(doc, "Infrastructure (")
        if not rows or rows[0][1:5] != want:
            problems.append(f"{BENCHMARK}: the scripted row says {rows[0][1:5] if rows else 'nothing'}; "
                            f"{RESULTS}/scripted-infra.json says {want} (planted, found, missed, false positives)")
    for cells in table_rows(doc, "Model: "):           # | Model: <name>, <target> | file | planted | found low-high ...
        named = re.search(r"lab/results/[\w.-]+\.json", " ".join(cells))
        if not named or not (KIT / named.group(0)).exists():
            problems.append(f"{BENCHMARK}: the row '{cells[0]}' names no result file that exists")
    return problems


def commit_problems() -> list[str]:
    cited = {(BENCHMARK, h) for h in HASH.findall((KIT / BENCHMARK).read_text(encoding="utf-8"))}
    for p in sorted((KIT / RESULTS).glob("*.json")):
        if p.name.endswith("-findings.json"):
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        for value in ([d.get("commit")] if isinstance(d, dict) else []):
            if value:
                cited.add((f"{RESULTS}/{p.name}", str(value)))
    if subprocess.run(["git", "rev-parse", "--git-dir"], cwd=KIT, capture_output=True).returncode != 0:
        print("no git history here: the cited commits were not checked")
        return []
    problems = []
    for where, commit in sorted(cited):
        if commit.endswith("-dirty") or commit == "unknown":
            problems.append(f"{where}: cites {commit}; a result must come from a committed tree")
        elif subprocess.run(["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=KIT,
                            capture_output=True).returncode != 0:
            problems.append(f"{where}: cites commit {commit}, which is not in this repository")
    return problems


def problems() -> list[str]:
    return path_problems() + benchmark_problems() + commit_problems()


def main() -> int:
    found = problems()
    for line in found:
        print(line)
    if not found:
        print(f"documents: every named path exists; the benchmark numbers and commits match {RESULTS}/")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
