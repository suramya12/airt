"""Row -> check mapping. Exact normalized title or alias only; category never selects."""
from __future__ import annotations

import re
import string
from functools import lru_cache
from pathlib import Path

import yaml

from ..common import OpError

CATALOG = Path(__file__).resolve().parent.parent / "catalog"
_PUNCT = string.punctuation + string.whitespace

UNMAPPED_REASON = "no registered check; needs analyst triage"


def normalize_title(title: str) -> str:
    return re.sub(r"\s+", " ", (title or "").casefold()).strip(_PUNCT)


@lru_cache(maxsize=1)
def load_checks() -> dict:
    checks = {}
    for f in sorted((CATALOG / "checks").glob("*.yaml")):
        d = yaml.safe_load(f.read_text(encoding="utf-8"))
        checks[d["id"]] = d
    return checks


@lru_cache(maxsize=None)
def _title_list(name: str) -> tuple[str, tuple[str, ...]]:
    d = yaml.safe_load((CATALOG / f"{name}.yaml").read_text(encoding="utf-8"))
    return d.get("needs", ""), tuple(normalize_title(t) for t in d.get("titles", []))


# keyword in a normalized specialist title -> heading in the airt-playbooks skill
PLAYBOOKS = (("nosql", None), ("sql injection", "SQL injection"), ("xss", "Reflected/stored XSS"),
             ("local file inclusion", "Path traversal / LFI"), ("remote file inclusion", "Path traversal / LFI"),
             ("ssrf", "SSRF"))


def playbook_for(title: str) -> str | None:
    n = normalize_title(title)
    return next((name for key, name in PLAYBOOKS if key in n), None)     # NoSQL is not SQL: no playbook


def load_project_aliases(project_dir: Path) -> dict:
    f = Path(project_dir) / "aliases.yaml"
    if not f.is_file():
        return {}
    d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
    return d.get("aliases") or {}


def _index(project_aliases: dict | None) -> dict[str, str]:
    checks = load_checks()
    idx: dict[str, str] = {}

    def add(title, cid):
        n = normalize_title(title)
        if n in idx and idx[n] != cid:
            raise OpError(f"title '{title}' maps to both '{idx[n]}' and '{cid}'", "alias_conflict")
        idx[n] = cid

    for cid, d in checks.items():
        match = d.get("match") or {}
        for t in list(match.get("titles") or []) + list(match.get("aliases") or []):
            add(t, cid)
    for cid, titles in (project_aliases or {}).items():
        if cid not in checks:
            raise OpError(f"project alias refers to unknown check '{cid}'", "bad_aliases")
        for t in titles or []:
            add(t, cid)
    return idx


def classify(rows: list[dict], project_aliases: dict | None = None) -> dict[str, dict]:
    """row_id -> {route: live|artifact|specialist|unmapped, check_id, check_version, reason, needs}."""
    idx = _index(project_aliases)
    checks = load_checks()
    spec_needs, spec_titles = _title_list("specialist")
    art_needs, art_titles = _title_list("artifact")
    out = {}
    for r in rows:
        n = normalize_title(r["title"])
        cid = idx.get(n)
        if cid:
            d = checks[cid]
            out[r["row_id"]] = {
                "route": d["kind"],
                "check_id": cid,
                "check_version": d["version"],
                "reason": None,
                "needs": None,
            }
        elif n in spec_titles:
            out[r["row_id"]] = {"route": "specialist", "check_id": None, "check_version": None,
                                "reason": "routed to specialist review", "needs": spec_needs}
        elif n in art_titles:
            out[r["row_id"]] = {"route": "artifact", "check_id": None, "check_version": None,
                                "reason": "needs analyst-supplied evidence", "needs": art_needs}
        else:
            out[r["row_id"]] = {"route": "unmapped", "check_id": None, "check_version": None,
                                "reason": UNMAPPED_REASON, "needs": "analyst triage"}
    return out


def summarize(mappings: dict[str, dict]) -> dict:
    s = {"total": len(mappings), "executable": 0, "artifact": 0, "specialist": 0, "unmapped": 0}
    for m in mappings.values():
        key = "executable" if m["route"] == "live" else m["route"]
        s[key] = s.get(key, 0) + 1        # e.g. "not_applicable" appears only when present
    return s
