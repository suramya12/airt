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
            out[re.sub(r"[-_.]+", "-", name.strip().lower())] = rest.split(";")[0].strip(" \\")
    return out


def supply_chain() -> list[str]:
    """Everything a build pulls is named exactly: Python packages by hash, images by digest, system packages by
    version from one dated archive. One line for each place that names something loosely."""
    import yaml
    out = []
    # 1. every pin of the lock carries its hashes, and every install from the lock checks them
    for pin in re.split(r"(?<!\\)\n", _read("requirements.lock")):
        if "==" in pin.split("#")[0] and "--hash=sha256:" not in pin:
            out.append(f"requirements.lock: {pin.split('==')[0].strip()} has no hash (run scripts/lock_hashes.py)")
    users = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "setup.ps1", ROOT / "setup.sh",
             ROOT / "lab" / "airt.Dockerfile"]
    for path in users:
        for n, line in enumerate(_read(path.relative_to(ROOT).as_posix()).splitlines(), 1):
            if "pip install" in line and "requirements.lock" in line and "--require-hashes" not in line:
                out.append(f"{path.relative_to(ROOT).as_posix()}:{n}: installs from requirements.lock without "
                           "--require-hashes")
    # 2. every image of the lab is pinned by digest (a later build stage is named by its alias)
    for path in sorted([*(ROOT / "lab").rglob("Dockerfile"), *(ROOT / "lab").glob("*.Dockerfile"),
                        ROOT / "lab" / "docker-compose.yml"]):
        text = _read(path.relative_to(ROOT).as_posix())
        stages = set(re.findall(r"(?im)^FROM\s+\S+\s+AS\s+(\S+)", text))
        for image in re.findall(r"(?m)^FROM\s+(\S+)", text) + re.findall(r"(?m)^\s+image:\s*(\S+)", text):
            if image not in stages and not re.search(r"@sha256:[0-9a-f]{64}$", image):
                out.append(f"{path.relative_to(ROOT).as_posix()}: {image} is not pinned by digest")
    # 3. the system packages of the runner image: exact versions from one dated archive
    recon = yaml.safe_load(_read("airt/catalog/recon.yaml"))
    if not re.fullmatch(r"\d{8}T\d{6}Z", str(recon.get("apt_snapshot") or "")):
        out.append("airt/catalog/recon.yaml: apt_snapshot is not a snapshot.debian.org day (YYYYMMDDTHHMMSSZ)")
    for name, tool in recon["tools"].items():
        version = str(tool["apt"]["version"])
        if not re.fullmatch(r"[0-9][0-9A-Za-z.+~:-]*", version):
            out.append(f"airt/catalog/recon.yaml: {name} is pinned to {version!r}, which is not one exact version")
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


def template_allow_list() -> list[str]:
    """The scanner's templates are exactly the committed index, and each is a plain version check."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from airt import templates
    return ["airt/catalog/templates/" + line for line in templates.problems()]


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
    return out + unpinned_actions() + lock_gaps() + supply_chain() + template_allow_list()


def notes() -> str:
    """The newest released changelog entry (an "Unreleased" section is skipped), without its heading."""
    parts = [p for p in re.split(r"(?m)^## ", _read("CHANGELOG.md")) if not p.startswith("Unreleased")]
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
