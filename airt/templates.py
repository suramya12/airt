"""Known-version templates: the allow list of the template scanner.

AIRT runs the pinned template scanner (nuclei, in the gated container) with the template files in
airt/catalog/templates/ and no others. Each file is an unchanged copy from the public collection named in
index.yaml, listed there with its SHA-256, and each passes `why_not`: one HTTP GET block with at most three fixed
paths under the base URL; no header, body, payload, variable or second protocol; a version comparison; a CVE id.
Such a template reads a version from a page anyone may fetch and compares it. It sends nothing a browser would not.

A file that is not in the index, whose hash differs, or that is no longer such a template is refused: by `stage`
before a run, and by `python scripts/refresh_templates.py --check` in CI.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import yaml

from .common import OpError, sha256_bytes

DIR = Path(__file__).resolve().parent / "catalog" / "templates"
INDEX = DIR / "index.yaml"
MAX_PATHS = 3
SAFE_PATH = re.compile(r"\{\{BaseURL\}\}/[A-Za-z0-9/_.\-]*")
REFUSED_TAGS = {"intrusive", "dos", "fuzz", "fuzzing", "brute-force", "bruteforce", "oast", "oob", "headless"}
TOP_KEYS = {"id", "info", "http"}
HTTP_KEYS = {"method", "path", "matchers", "matchers-condition", "extractors", "redirects", "max-redirects",
             "host-redirects", "stop-at-first-match"}
RULES = ("one HTTP GET block, 1 to 3 fixed paths under the base URL, no header, body, payload or variable, "
         "a version comparison, a CVE id, no tag that marks an intrusive check")


def why_not(doc: Any) -> str | None:
    """None when the template is a plain known-version check; otherwise the first rule it breaks."""
    if not isinstance(doc, dict) or not isinstance(doc.get("info"), dict) or not doc.get("id"):
        return "it has no id or no info block"
    extra = set(doc) - TOP_KEYS
    if extra:
        return "it uses more than plain HTTP requests: " + ", ".join(sorted(str(k) for k in extra))
    info = doc["info"]
    tags = {t.strip().lower() for t in str(info.get("tags") or "").split(",")}
    if tags & REFUSED_TAGS:
        return "it is tagged " + ", ".join(sorted(tags & REFUSED_TAGS))
    if not cves(doc):
        return "it names no CVE"
    blocks = doc.get("http")
    if not isinstance(blocks, list) or len(blocks) != 1 or not isinstance(blocks[0], dict):
        return "it does not have exactly one HTTP block"
    block = blocks[0]
    extra = set(block) - HTTP_KEYS
    if extra:
        return "its request sets " + ", ".join(sorted(str(k) for k in extra))
    if str(block.get("method") or "GET").upper() != "GET":
        return "its request is not a GET"
    paths = block.get("path")
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_PATHS:
        return f"it does not ask for 1 to {MAX_PATHS} paths"
    for p in paths:
        if not SAFE_PATH.fullmatch(str(p)) or ".." in str(p):
            return f"the path {str(p)[:80]!r} is not a fixed path under the base URL"
    if not block.get("matchers"):
        return "it has no matcher"
    text = json.dumps(block)
    if "interactsh" in text:
        return "it calls out to another server"
    if "compare_versions(" not in text:
        return "it does not compare a version"
    return None


def cves(doc: dict) -> list[str]:
    found = ((doc.get("info") or {}).get("classification") or {}).get("cve-id")
    items = found if isinstance(found, list) else [found] if found else []
    return [str(c).upper() for c in items if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,}", str(c))]


def describe(doc: dict, file: str, data: bytes) -> dict:
    """The index row of one template."""
    info = doc["info"]
    return {"id": str(doc["id"]), "file": file, "sha256": sha256_bytes(data), "cve": cves(doc),
            "severity": str(info.get("severity") or "unknown").lower(), "name": str(info.get("name") or "")[:160],
            "paths": [str(p).split("}}", 1)[1] for p in doc["http"][0]["path"]]}


def index() -> dict:
    return yaml.safe_load(INDEX.read_text(encoding="utf-8")) or {}


def problems() -> list[str]:
    """Everything that is wrong with the template folder. Empty when the folder is exactly the index."""
    out: list[str] = []
    rows = index().get("templates") or []
    listed = {str(r["file"]) for r in rows}
    for path in sorted(DIR.glob("*.yaml")):
        if path.name != INDEX.name and path.name not in listed:
            out.append(f"{path.name}: not in index.yaml")
    for r in rows:
        path = DIR / str(r["file"])
        if path.parent != DIR or not path.is_file():
            out.append(f"{r['file']}: listed in index.yaml, not in the folder")
            continue
        data = path.read_bytes()
        if sha256_bytes(data) != r["sha256"]:
            out.append(f"{r['file']}: its SHA-256 is not the one in index.yaml")
            continue
        try:
            doc = yaml.safe_load(data.decode("utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError):
            out.append(f"{r['file']}: not readable as YAML")
            continue
        why = why_not(doc)
        if why:
            out.append(f"{r['file']}: not a plain known-version check: {why}")
        elif describe(doc, str(r["file"]), data) != {k: r.get(k) for k in ("id", "file", "sha256", "cve", "severity",
                                                                          "name", "paths")}:
            out.append(f"{r['file']}: its index row is stale (run scripts/refresh_templates.py)")
    return out


def stage(work: Path, only: list[str] | None = None) -> tuple[Path, list[dict]]:
    """Copy the verified templates (all, or the ids in `only`) into the run's work folder: the gated container
    sees that folder and nothing else of the kit. Returns the folder and the index rows. Refuses when the
    template folder is not exactly the index."""
    wrong = problems()
    if wrong:
        raise OpError("the template allow list does not hold, nothing was run: " + "; ".join(wrong[:3]), "bad_config")
    rows = [r for r in index().get("templates") or [] if only is None or r["id"] in only]
    if not rows:
        raise OpError("the template allow list has no such template", "bad_config")
    folder = work / ("templates-" + sha256_bytes(" ".join(r["sha256"] for r in rows).encode())[:12])
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    folder.chmod(0o755)                                # the tool's user in the container is not the one who copies
    for r in rows:
        shutil.copyfile(DIR / str(r["file"]), folder / str(r["file"]))
        (folder / str(r["file"])).chmod(0o644)
    return folder, rows


def _version(doc: dict, body: str) -> str:
    """What the template's own extractor reads from the answer (the scanner keeps that value to itself)."""
    for ex in doc["http"][0].get("extractors") or []:
        if ex.get("type") != "regex":
            continue
        for rx in ex.get("regex") or []:
            try:
                m = re.search(str(rx), body)
            except re.error:
                continue
            if m:
                group = int(ex.get("group") or 0)
                return str(m.group(group if group <= (m.re.groups or 0) else 0))[:40]
    return ""


def parse(output: str, rows: list[dict], origin: str) -> tuple[list[dict], int]:
    """(hits, lines that were not a result) from the scanner's JSON lines. A line counts only when it names a
    template of the allow list and a URL of the origin that was scanned."""
    by_id = {str(r["id"]): r for r in rows}
    hits, other = [], 0
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            other += bool(line)
            continue
        try:
            item = json.loads(line)
        except ValueError:
            other += 1
            continue
        row = by_id.get(str(item.get("template-id") or ""))
        at = str(item.get("matched-at") or "")
        if row is None or not (at == origin or at.startswith(origin.rstrip("/") + "/")):
            other += 1
            continue
        doc = yaml.safe_load((DIR / str(row["file"])).read_text(encoding="utf-8"))
        answer = str(item.get("response") or "")
        body = answer.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in answer else answer
        hits.append({"template": row["id"], "cve": row["cve"], "severity": row["severity"], "name": row["name"],
                     "url": at[:300], "version": _version(doc, body), "template_sha256": row["sha256"]})
    seen, unique = set(), []
    for h in hits:
        if (h["template"], h["url"]) not in seen:
            seen.add((h["template"], h["url"]))
            unique.append(h)
    return unique, other
