#!/usr/bin/env python3
"""Coverage floors for the modules that enforce scope. Run it after the unit tests: it reads the coverage data they
left (.coverage) and fails when one of these modules is below its floor.

    python -m pytest -q -m unit --cov
    python scripts/check_coverage.py

The floor of the whole tree is `fail_under` in pyproject.toml. These modules get a higher one of their own, because
a line of them that no test runs is a scope check nobody has seen work.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLOORS = {"airt/netscope.py": 90, "airt/netgate.py": 90, "airt/guard.py": 90}


def measured(data_file: Path) -> dict[str, float | None]:
    """Percent of statements run for each module with a floor; None when the data holds nothing for it."""
    import coverage
    cov = coverage.Coverage(data_file=str(data_file))
    cov.load()
    known = {Path(f).resolve() for f in cov.get_data().measured_files()}
    out: dict[str, float | None] = {}
    for rel in FLOORS:
        path = (ROOT / rel).resolve()
        if path not in known:
            out[rel] = None
            continue
        _, statements, _, missing, _ = cov.analysis2(str(path))
        out[rel] = 100.0 * (len(statements) - len(missing)) / max(1, len(statements))
    return out


def below(found: dict[str, float | None]) -> list[str]:
    out = []
    for rel, floor in FLOORS.items():
        got = found.get(rel)
        if got is None:
            out.append(f"{rel}: no coverage data (run the unit tests with --cov first)")
        elif got < floor:
            out.append(f"{rel}: {got:.1f}% of its statements are tested, the floor is {floor}%")
    return out


def main(argv: list[str]) -> int:
    found = measured(Path(argv[0]) if argv else ROOT / ".coverage")
    problems = below(found)
    for line in problems:
        print(line)
    if not problems:
        print("coverage floors hold: " + ", ".join(f"{rel} {got:.1f}%" for rel, got in found.items()
                                                   if got is not None))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
