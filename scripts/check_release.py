"""Release checks that need no network: the version is written the same everywhere, the changelog has its entry,
the runner image and the workflow actions are pinned, and the lockfile is complete for this platform.

Usage: python scripts/check_release.py              exit 1 and one line per problem
       python scripts/check_release.py --tag v2.1.0 also require that the tag is v<version>
       python scripts/check_release.py --notes      print the first CHANGELOG.md entry (the release notes)
       python scripts/check_release.py --ci FILE    FILE is GitHub's list of check runs for the tagged commit:
                                                    fail unless the CI gate ("All checks") passed on it

The version bump rule (CONTRIBUTING.md): major for a change that breaks a manifest, an operation's arguments or a
report field; minor for new operations, classes or manifest keys; patch for fixes. One version, four places:
airt/__init__.py, pyproject.toml, the README badge and the first heading of CHANGELOG.md.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
USES = re.compile(r"(?m)^\s*-?\s*uses:\s*(\S+)")


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def versions() -> dict[str, str | None]:
    def find(rel: str, pattern: str) -> str | None:
        m = re.search(pattern, _read(rel), re.M)
        return m.group(1) if m else None
    return {"airt/__init__.py": find("airt/__init__.py", r'^__version__ = "([^"]+)"'),
            "pyproject.toml": find("pyproject.toml", r'^version = "([^"]+)"'),
            "README.md badge": find("README.md", r"badge/version-([0-9.]+)-"),
            "CHANGELOG.md first entry": find("CHANGELOG.md", r"^## (\d+\.\d+\.\d+) \(\d{4}-\d{2}-\d{2}\)")}


def lock_names(rel: str = "requirements.lock") -> dict[str, str]:
    out = {}
    for line in _read(rel).splitlines():
        line = line.split("#")[0].strip()
        if "==" in line:
            name, rest = line.split("==", 1)
            out[re.sub(r"[-_.]+", "-", name.strip().lower())] = rest.split(";")[0].strip()
    return out


def lock_gaps() -> list[str]:
    """Packages that a locked package needs on this platform and that the lock does not pin."""
    from importlib import metadata

    from packaging.requirements import Requirement
    lock, gaps = lock_names(), []
    for name in lock:
        try:
            needs = metadata.requires(name) or []
        except metadata.PackageNotFoundError:
            continue                                    # a pin for another platform or Python version
        for text in needs:
            req = Requirement(text)
            if req.marker is not None and not req.marker.evaluate({"extra": ""}):
                continue
            dep = re.sub(r"[-_.]+", "-", req.name.lower())
            if dep not in lock:
                gaps.append(f"requirements.lock: {name} needs {dep}, which is not pinned")
    return sorted(set(gaps))


def unpinned_actions() -> list[str]:
    out = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for ref in USES.findall(path.read_text(encoding="utf-8")):
            if ref.startswith("./"):
                continue
            if not re.search(r"@[0-9a-f]{40}$", ref):
                out.append(f".github/workflows/{path.name}: {ref} is not pinned to a commit")
    return out


def problems(tag: str | None = None) -> list[str]:
    found = versions()
    out = [f"{where}: no version found" for where, v in found.items() if not v]
    distinct = {v for v in found.values() if v}
    if len(distinct) > 1:
        out.append("the version differs: " + ", ".join(f"{k} {v}" for k, v in found.items()))
    version = found["airt/__init__.py"] or ""
    if not SEMVER.match(version):
        out.append(f"version {version!r} is not MAJOR.MINOR.PATCH")
    if tag is not None and tag != f"v{version}":
        out.append(f"the tag is {tag}, the version is {version}: the tag must be v{version}")
    if not re.search(r"(?m)^ARG PYTHON_BASE=\S+@sha256:[0-9a-f]{64}$", _read("runner/Dockerfile")):
        out.append("runner/Dockerfile: the base image is not pinned by digest")
    return out + unpinned_actions() + lock_gaps()


def notes() -> str:
    """The newest changelog entry, without its heading."""
    parts = re.split(r"(?m)^## ", _read("CHANGELOG.md"))
    return parts[1].split("\n", 1)[1].strip() + "\n" if len(parts) > 1 else ""


CI_GATE = "All checks"


def ci_problems(check_runs: dict) -> list[str]:
    """A release is built only from a commit whose newest run of the CI gate passed."""
    runs = [r for r in (check_runs.get("check_runs") or []) if r.get("name") == CI_GATE]
    if not runs:
        return [f"CI: this commit has no '{CI_GATE}' run. Push it to main, let CI finish, then tag"]
    newest = max(runs, key=lambda r: str(r.get("started_at") or ""))
    if newest.get("status") != "completed":
        return [f"CI: '{CI_GATE}' is still {newest.get('status')} on this commit. Tag again when it has passed"]
    if newest.get("conclusion") != "success":
        return [f"CI: '{CI_GATE}' ended with {newest.get('conclusion')} on this commit. No release from a red commit"]
    return []


def main(argv: list[str]) -> int:
    if "--notes" in argv:
        sys.stdout.write(notes())
        return 0
    if "--ci" in argv[:-1]:
        import json
        found = ci_problems(json.loads(Path(argv[argv.index("--ci") + 1]).read_text(encoding="utf-8")))
        for line in found:
            print(line)
        if not found:
            print(f"CI passed on this commit ('{CI_GATE}')")
        return 1 if found else 0
    tag = argv[argv.index("--tag") + 1] if "--tag" in argv[:-1] else None
    found = problems(tag)
    for line in found:
        print(line)
    if not found:
        print(f"release checks pass for {versions()['airt/__init__.py']}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
