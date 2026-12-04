"""Build the distributable AIRT kit from an explicit allowlist.

Usage: python scripts/build_release.py [--out dist]
Only files matched by ALLOW are shipped. DENY patterns are a second guard. The build fails if
a shipped text file contains a developer-specific path or a denied file sneaks in.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import sys
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airt import __version__  # noqa: E402

ALLOW = [
    "AGENTS.md", "CLAUDE.md", "README.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "LICENSE", ".gitignore", ".gitattributes",
    "requirements-api.txt", "requirements-dev.txt", ".claude/settings.json", ".codex/hooks.json", ".codex/config.toml", ".claude/skills/*/SKILL.md", "docs/img/*", "airt.ps1", "airt.cmd", "airt.sh", "setup.ps1", "setup.sh",
    "requirements.lock", "pyproject.toml", "config.example.yaml", "docker-compose.yml",
    ".agents/skills/*/SKILL.md",
    "airt/**/*.py", "airt/**/*.yaml", "airt/**/*.html", "airt/**/*.md",
    "demo/app.py", "demo/seed.json",
    "projects/demo/**/*.yaml",
    "examples/*",
    "docs/*.md",
    "tests/*.py", "tests/fixtures/*.json", "tests/fixtures/recon/*",
    "scripts/*.py", "scripts/op_notes.yaml", "scripts/payload_sources.yaml",
    "lab/**/*",
    "runner/Dockerfile", "runner/*.py",
]
DENY = [
    "config.yaml", "*.db", "*.db-*", "*.log", "*.pem", "*.key", "*.crt", ".venv/*", "*/__pycache__/*",
    "demo/.cert/*", "*/profiles/*", "*/evidence/*", "*trust-key*", "*authorization-record*", ".pytest_tmp/*",
]
# Paths that must never appear inside shipped text (developer machine specifics).
LEAK_PATTERNS = [re.compile(r"[A-Za-z]:\\Users\\(?!<)", re.I), re.compile(r"Z:\\work", re.I),
                 re.compile(r"(?<![#\w])/home/(?!<)\w+"), re.compile(r"(?<![#\w])/Users/(?!<)\w+")]
TEXT_SUFFIXES = {".py", ".md", ".yaml", ".yml", ".ps1", ".sh", ".txt", ".csv", ".json", ".toml", ".lock", ""}


def _match(rel: str, patterns: list[str]) -> bool:
    for p in patterns:
        if fnmatch.fnmatch(rel, p):
            return True
        if "/**/" in p and fnmatch.fnmatch(rel, p.replace("/**/", "/")):
            return True
    return False


def collect() -> list[str]:
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if _match(rel, ALLOW) and not _match(rel, DENY):
            files.append(rel)
    return sorted(files)


def check_leaks(files: list[str]) -> list[str]:
    problems = []
    for rel in files:
        if Path(rel).suffix not in TEXT_SUFFIXES or rel == "scripts/build_release.py":
            continue
        text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
        for pat in LEAK_PATTERNS:
            m = pat.search(text)
            if m:
                problems.append(f"{rel}: developer-specific path {m.group(0)!r}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "dist"))
    a = ap.parse_args()
    files = collect()
    problems = check_leaks(files)
    for must in ("AGENTS.md", "airt.ps1", "airt.cmd", "airt.sh", "setup.ps1", "setup.sh", "requirements.lock"):
        if must not in files:
            problems.append(f"required file missing: {must}")
    # Every git-tracked file of the package and the runner must ship (a missing data file breaks the kit).
    try:
        tracked = subprocess.run(["git", "ls-files", "airt", "runner"], cwd=ROOT, capture_output=True,
                                 text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        tracked = []
    for rel in tracked:
        if "__pycache__" not in rel and rel not in files:
            problems.append(f"tracked package file not shipped: {rel}")
    if not any(f.startswith(".agents/skills/") for f in files):
        problems.append("no skills collected")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    name = f"airt-kit-{__version__}"
    zpath = out / f"{name}.zip"
    manifest = []
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in files:
            data = (ROOT / rel).read_bytes()
            info = zipfile.ZipInfo(f"{name}/{rel}", date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if rel.endswith(".sh") else 0o644) << 16
            z.writestr(info, data)
            manifest.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
        z.writestr(f"{name}/RELEASE-MANIFEST.json", json.dumps({"version": __version__, "files": manifest}, indent=1))
    digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
    (out / f"{name}.zip.sha256").write_text(f"{digest}  {zpath.name}\n", encoding="utf-8")
    print(json.dumps({"archive": str(zpath), "sha256": digest, "files": len(files)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
