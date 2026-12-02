"""Offline reference lookup for common web assessment taxonomies."""
from __future__ import annotations

from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

import yaml

from . import redact

CATALOG = Path(__file__).resolve().parent / "catalog"


@lru_cache(maxsize=1)
def _entries() -> tuple[dict, ...]:
    rules = yaml.safe_load((CATALOG / "coverage-rules.yaml").read_text(encoding="utf-8"))
    cwe_classes = {str(k): v for k, v in rules.get("cwe_class", {}).items()}
    wstg_classes = rules.get("wstg", {})
    result = []
    for kind in ("cwe", "wstg", "attack"):
        path = CATALOG / "reference" / f"{kind}.yaml"
        for item in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            entry = {"type": kind, **item}
            if kind == "cwe":
                entry["airt_class"] = cwe_classes.get(entry["id"][4:], "")
            elif kind == "wstg":
                ident = entry["id"]
                cls = wstg_classes.get(ident, "")
                if not cls:
                    cls = next((value for pattern, value in wstg_classes.items()
                                if "*" in pattern and fnmatchcase(ident, pattern)), "")
                entry["airt_class"] = cls
                entry["cwes"] = [f"CWE-{number}" for number, value in cwe_classes.items()
                                 if cls and value == cls]
            result.append(entry)
    return tuple(result)


def cwe_name(cwe) -> str:
    """Return the catalog name for a numeric or prefixed CWE identifier."""
    ident = str(cwe or "").strip().upper()
    if ident.isdigit():
        ident = "CWE-" + ident
    return next((item["name"] for item in _entries()
                 if item["type"] == "cwe" and item["id"] == ident), "")


def lookup_reference(query) -> dict:
    """Find up to ten IDs or case-insensitive keyword matches offline."""
    query = str(query or "").strip()
    needle = query.casefold()
    ident = ("CWE-" + query if query.isdigit() else query).casefold()
    entries = _entries()
    exact = [item for item in entries if item["id"].casefold() == ident]
    words = needle.split()
    matches = exact or ([item for item in entries if all(w in " ".join(
        str(item.get(key, "")) for key in ("id", "name", "title", "summary")
    ).casefold() for w in words)] if words else [])
    return redact.scrub({"query": query, "matches": matches[:10]})
