"""Release and supply chain: one version in four places, a complete lockfile, pinned actions, a base image pinned by
digest, tool releases pinned by tag, a generated table of every pin, and a kit that ships what CI needs."""
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

from airt import __version__, toolbelt

KIT = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, KIT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ck = load("check_release")
gen = load("gen_docs")
build = load("build_release")


def workflow(name):
    return yaml.safe_load((KIT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def steps_text(wf):
    return "\n".join(str(s.get("run") or s.get("uses") or "") for job in wf["jobs"].values() for s in job["steps"])


def test_the_release_checks_pass_on_this_tree():
    assert ck.problems() == []
    assert ck.problems(f"v{__version__}") == []
    assert set(ck.versions().values()) == {__version__}


def test_a_tag_that_is_not_the_version_fails(capsys):
    (line,) = ck.problems("v0.0.1")
    assert "the tag must be v" + __version__ in line
    assert ck.main(["--tag", "v0.0.1"]) == 1 and "v0.0.1" in capsys.readouterr().out
    assert ck.main(["--tag", f"v{__version__}"]) == 0


def test_a_version_written_differently_in_one_place_fails(monkeypatch):
    real = ck._read

    def read(rel):
        text = real(rel)
        return text.replace(f'version = "{__version__}"', 'version = "9.9.9"') if rel == "pyproject.toml" else text
    monkeypatch.setattr(ck, "_read", read)
    out = ck.problems()
    assert any("the version differs" in x and "pyproject.toml 9.9.9" in x for x in out)


def test_a_changelog_without_the_entry_fails(monkeypatch):
    real = ck._read
    monkeypatch.setattr(ck, "_read", lambda rel: "# Changelog\n" if rel == "CHANGELOG.md" else real(rel))
    assert "CHANGELOG.md first entry: no version found" in ck.problems()


def test_a_base_image_without_a_digest_fails(monkeypatch):
    real = ck._read

    def read(rel):
        text = real(rel)
        return text.replace("@sha256:", "-") if rel == "runner/Dockerfile" else text
    monkeypatch.setattr(ck, "_read", read)
    assert "runner/Dockerfile: the base image is not pinned by digest" in ck.problems()


def test_an_action_named_by_tag_fails(tmp_path, monkeypatch):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "x.yml").write_text("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n"
                                  "      - uses: actions/setup-python@" + "a" * 40 + "  # v5\n"
                                  "      - uses: ./local-action\n", encoding="utf-8")
    monkeypatch.setattr(ck, "ROOT", tmp_path)
    assert ck.unpinned_actions() == [".github/workflows/x.yml: actions/checkout@v4 is not pinned to a commit"]


def loosened(monkeypatch, rel, old, new):
    """The release checks on a tree where one file names something loosely."""
    real = ck._read
    assert old in real(rel), (rel, old)
    monkeypatch.setattr(ck, "_read", lambda r: real(r).replace(old, new) if r == rel else real(r))
    return ck.supply_chain()


def test_everything_a_build_pulls_is_named_exactly():
    assert ck.supply_chain() == []
    lock = (KIT / "requirements.lock").read_text(encoding="utf-8")
    assert len(ck.lock_names()) >= 25 and lock.count("--hash=sha256:") > 10 * len(ck.lock_names())


@pytest.mark.parametrize("rel, old, new, line", [
    ("requirements.lock", "--hash=sha256:", "--no-hash:", "requirements.lock: PyYAML has no hash"),
    (".github/workflows/ci.yml", "--require-hashes -r requirements.lock", "-r requirements.lock",
     ".github/workflows/ci.yml:31: installs from requirements.lock without --require-hashes"),
    ("setup.ps1", "--require-hashes", "", "setup.ps1:59: installs from requirements.lock without --require-hashes"),
    ("setup.sh", "--require-hashes", "", "setup.sh:41: installs from requirements.lock without --require-hashes"),
    ("lab/airt.Dockerfile", "--require-hashes", "",
     "lab/airt.Dockerfile:10: installs from requirements.lock without --require-hashes"),
    ("lab/airt.Dockerfile", "python:3.12-slim@sha256:", "python:3.12-slim#",
     "lab/airt.Dockerfile: python:3.12-slim#"),
    ("lab/infra/edge/Dockerfile", "@sha256:", "#", "lab/infra/edge/Dockerfile: nginx:1.18.0#"),
    ("lab/docker-compose.yml", "redis:7.4-alpine@sha256:", "redis:7.4-alpine#",
     "lab/docker-compose.yml: redis:7.4-alpine#"),
    ("airt/catalog/recon.yaml", "7.95+dfsg-3", "7.9*",
     "airt/catalog/recon.yaml: nmap is pinned to '7.9*', which is not one exact version"),
    ("airt/catalog/recon.yaml", "apt_snapshot:", "apt_day:", "airt/catalog/recon.yaml: apt_snapshot is not a"),
])
def test_one_loose_name_fails_the_release_checks(monkeypatch, rel, old, new, line):
    found = loosened(monkeypatch, rel, old, new)
    assert any(x.startswith(line) for x in found), found
    assert set(found) <= set(ck.problems())


def test_the_lockfile_pins_everything_a_locked_package_needs(monkeypatch):
    from importlib import metadata

    from packaging.requirements import Requirement
    assert ck.lock_gaps() == []
    lock = ck.lock_names()
    assert len(lock) >= 25 and all(v for v in lock.values())
    # take one real dependency out of the lock: the check names it
    for name in lock:
        try:
            needs = [Requirement(t) for t in metadata.requires(name) or []]
        except metadata.PackageNotFoundError:
            continue
        deps = [ck.re.sub(r"[-_.]+", "-", r.name.lower()) for r in needs
                if r.marker is None or r.marker.evaluate({"extra": ""})]
        deps = [d for d in deps if d in lock]
        if deps:
            break
    else:
        pytest.fail("no locked package with a locked dependency")
    short = {k: v for k, v in lock.items() if k != deps[0]}
    monkeypatch.setattr(ck, "lock_names", lambda rel="requirements.lock": short)
    assert f"requirements.lock: {name} needs {deps[0]}, which is not pinned" in ck.lock_gaps()


def test_every_dev_tool_is_pinned_exactly():
    lines = [x.strip() for x in (KIT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    assert lines and all("==" in x for x in lines)
    names = {x.split("==")[0].lower() for x in lines}
    assert {"pytest", "pytest-cov", "ruff", "mypy", "types-pyyaml", "coverage"} <= names


def test_the_pinned_versions_table_is_the_generated_one():
    text = (KIT / "docs" / "TOOLS.md").read_text(encoding="utf-8")
    assert gen.render_pins(text) == text, "docs/TOOLS.md is stale: run python scripts/gen_docs.py"
    table = text[text.index(gen.PINS_START):text.index(gen.PINS_END)]
    for tool, spec in toolbelt.RELEASES.items():
        assert tool in table and spec["tag"] in table
    assert "sha256:" in table and "nmap" in table and f"{len(ck.lock_names())} exact pins, every file" in table


def test_every_tool_download_is_one_pinned_file_of_one_named_release(tmp_path):
    for tool, spec in toolbelt.RELEASES.items():
        assert set(spec["assets"]) == {"windows-amd64", "linux-amd64", "macos-arm64", "macos-amd64"}, tool
        for name, digest in spec["assets"].values():
            assert len(digest) == 64 and set(digest) <= set("0123456789abcdef"), name      # a committed SHA-256
            assert spec["tag"].lstrip("v") in name                                         # of the named release
    spec, seen = toolbelt.RELEASES["ffuf"], []

    def fetch(url):
        seen.append(url)
        return b"not the pinned file"
    with pytest.raises(ValueError, match="checksum mismatch"):
        toolbelt.install_release("ffuf", tmp_path / "tools", fetch=fetch, plat="windows-amd64", log=lambda *_: None)
    name = spec["assets"]["windows-amd64"][0]
    assert seen == [f"https://github.com/ffuf/ffuf/releases/download/{spec['tag']}/{name}"]   # never "latest"
    assert not (tmp_path / "tools").exists() or not list((tmp_path / "tools").iterdir())


def test_the_kit_ships_what_a_clean_checkout_needs_to_test_and_release():
    files = set(build.collect())
    for rel in ("requirements.lock", "requirements-dev.txt", "pyproject.toml", "CHANGELOG.md", "SECURITY.md",
                "CONTRIBUTING.md", "scripts/build_release.py", "scripts/check_release.py", "scripts/gen_docs.py",
                "scripts/sync_skills.py", "scripts/op_notes.yaml", "runner/Dockerfile", "runner/fetch_tools.py",
                "tests/conftest.py", "tests/netlab.py", "tests/test_release.py", "tests/fixtures/recon/nmap_scan.xml",
                ".claude/settings.json", ".codex/hooks.json", ".codex/config.toml", "docs/TOOLS.md", "docs/GUARD.md"):
        assert rel in files, rel
    assert not [f for f in files if build._match(f, build.DENY)]
    assert not [f for f in files if f.startswith((".venv/", "dist/", "data/")) or f.endswith((".db", ".pem", ".key"))]
    assert build.check_leaks(sorted(files)) == []


def test_ci_scans_dependencies_and_secrets_and_gates_on_every_job():
    wf = workflow("ci.yml")
    jobs = wf["jobs"]
    assert set(jobs["required"]["needs"]) == set(jobs) - {"required"}
    text = steps_text(wf)
    assert "pip-audit" in text and "requirements.lock" in text and "requirements-dev.txt" in text
    assert "gitleaks/gitleaks-action@" in text and "scripts/check_release.py" in text
    assert "scripts/gen_docs.py --check" in text and "scripts/sync_skills.py --check" in text
    # the linter with security rules, hash-checked installs, the floors of the enforcement modules, the image scan
    assert "python -m ruff check" in text and "pyflakes" not in text
    assert text.count("pip install --require-hashes -r requirements.lock") == 4
    assert text.index("pytest -q -m unit -n auto --cov") < text.index("python scripts/check_coverage.py")
    tests = [s for j in jobs.values() for s in j["steps"] if "pytest" in str(s.get("run", "")) and "-m lab" not in str(s.get("run", ""))]
    assert tests and all(s.get("timeout-minutes") == 10 for s in tests)      # no test step runs past ten minutes
    scan = "\n".join(str(s.get("run", "")) + str(s.get("env", "")) for s in jobs["firewall"]["steps"])
    assert scan.index("airt.runner build") < scan.index("docker save airt-runner:1")
    assert ck.re.search(r"aquasec/trivy:[0-9.]+@sha256:[0-9a-f]{64}", scan) and "--severity CRITICAL --exit-code 1" in scan
    assert "docker.sock" not in scan                             # the scanner reads a saved image, not the daemon


def test_the_enforcement_modules_have_a_coverage_floor_of_their_own():
    cov = load("check_coverage")
    assert cov.FLOORS == {"airt/netscope.py": 90, "airt/netgate.py": 90, "airt/guard.py": 90}
    assert cov.below({"airt/netscope.py": 93.0, "airt/netgate.py": 98.1, "airt/guard.py": 90.0}) == []
    assert cov.below({"airt/netscope.py": 93.0, "airt/netgate.py": 89.9, "airt/guard.py": None}) == [
        "airt/netgate.py: 89.9% of its statements are tested, the floor is 90%",
        "airt/guard.py: no coverage data (run the unit tests with --cov first)"]
    ruff = (KIT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'select = ["F", "S"]' in ruff                         # the security rules are on for the product code


def test_the_release_workflow_builds_from_a_tag_with_one_command_and_attaches_the_artifacts():
    wf = workflow("release.yml")
    trigger = wf.get("on") or wf.get(True)                      # YAML reads a bare "on" as a boolean
    assert trigger == {"push": {"tags": ["v*"]}}
    text = steps_text(wf)
    assert 'scripts/check_release.py --tag "$GITHUB_REF_NAME"' in text
    assert "python scripts/build_release.py --out release" in text
    assert "anchore/sbom-action@" in text and "cyclonedx-json" in text and "airt.runner build --with-tools" in text
    assert "gh release create" in text and "release/*" in text and "check_release.py --notes" in text
    gate, build_step = text.index("check_release.py --ci check-runs.json"), text.index("build_release.py")
    assert gate < build_step and "commits/$GITHUB_SHA/check-runs" in text       # no build from a commit CI did not pass
    assert wf["permissions"] == {"contents": "write", "checks": "read"}


def test_a_release_is_refused_unless_the_ci_gate_passed_on_the_commit(tmp_path, capsys):
    def run(name="All checks", status="completed", conclusion="success", started="2031-01-01T10:00:00Z"):
        return {"name": name, "status": status, "conclusion": conclusion, "started_at": started}
    assert ck.ci_problems({"check_runs": [run(), run(name="Unit (ubuntu-latest, Python 3.11)")]}) == []
    assert "has no 'All checks' run" in ck.ci_problems({"check_runs": [run(name="Lint")]})[0]
    assert "has no 'All checks' run" in ck.ci_problems({})[0]
    assert "still in_progress" in ck.ci_problems({"check_runs": [run(status="in_progress", conclusion=None)]})[0]
    assert "ended with failure" in ck.ci_problems({"check_runs": [run(conclusion="failure")]})[0]
    rerun = [run(conclusion="failure"), run(started="2031-01-01T11:00:00Z")]
    assert ck.ci_problems({"check_runs": rerun}) == []                        # the newest run is the one that counts
    assert ck.ci_problems({"check_runs": [run(), run(conclusion="failure", started="2031-01-02T00:00:00Z")]})
    f = tmp_path / "check-runs.json"
    f.write_text(json.dumps({"check_runs": [run(conclusion="cancelled")]}), encoding="utf-8")
    assert ck.main(["--ci", str(f)]) == 1 and "ended with cancelled" in capsys.readouterr().out
    f.write_text(json.dumps({"check_runs": [run()]}), encoding="utf-8")
    assert ck.main(["--ci", str(f)]) == 0


def test_the_lab_workflow_runs_nightly_by_hand_and_when_the_lab_or_recon_code_changes():
    wf = workflow("lab.yml")
    trigger = wf.get("on") or wf.get(True)
    assert "schedule" in trigger and "workflow_dispatch" in trigger
    assert trigger["push"]["branches"] == ["main"] and "lab/**" in trigger["push"]["paths"]
    ci = steps_text(workflow("ci.yml"))
    assert "airt.runner build" in ci and "-m lab -rs tests/test_netgate_firewall.py" in ci   # the firewall, every push


def test_release_notes_are_the_newest_changelog_entry():
    notes = ck.notes()
    assert notes.strip() and not notes.startswith("## ") and "\n## " not in notes
    first = [p for p in (KIT / "CHANGELOG.md").read_text(encoding="utf-8").split("\n## ")[1:]
             if not p.startswith("Unreleased")][0]
    assert first.startswith(__version__) and notes.strip() in first


def test_the_documents_name_only_what_the_repository_holds(tmp_path, monkeypatch):
    docs = load("check_docs")
    assert docs.path_problems() == [] and docs.benchmark_problems() == []
    assert "scripts/check_docs.py" in steps_text(workflow("ci.yml"))
    text = ("Covered by tests/test_release.py, `scripts/gen_docs.py --check` and tests/test_p12a_*.py; see "
            "lab/results/model-infra-x-1.json, tests/test_<name>.py and https://example.test/docs/x.md.")
    assert docs.named_paths(text) == ["tests/test_release.py", "scripts/gen_docs.py", "tests/test_p12a_*.py",
                                      "lab/results/model-infra-x-1.json"]
    kit = tmp_path / "kit"
    (kit / "docs").mkdir(parents=True)
    (kit / "lab" / "results").mkdir(parents=True)
    (kit / "tests").mkdir()
    (kit / "tests" / "test_real.py").write_text("", encoding="utf-8")
    (kit / "README.md").write_text("See tests/test_real.py, tests/test_gone.py and tests/test_p9_*.py.", encoding="utf-8")
    result = {"commit": "abc1234-dirty", "issues_total": 13, "found": [1] * 12, "missed": [1], "false_positives": []}
    (kit / "lab" / "results" / "scripted-infra.json").write_text(json.dumps(result), encoding="utf-8")
    (kit / "docs" / "BENCHMARK.md").write_text(
        "| Infrastructure (5 targets) | 13 | 13 | 0 | 0 |\nRan on commit `0000000`.\n", encoding="utf-8")
    monkeypatch.setattr(docs, "KIT", kit)
    found = docs.path_problems()
    assert len(found) == 2 and "tests/test_gone.py" in found[0] and "tests/test_p9_*.py" in found[1]
    found = docs.benchmark_problems()
    assert any("does not name lab/results/scripted-infra.json" in line for line in found)
    assert any("['13', '12', '1', '0']" in line for line in found)             # the doc claims 13 found, the file 12
    subprocess_free = docs.commit_problems()                                   # tmp_path is no git repository
    assert subprocess_free == [] or all("cites" in line for line in subprocess_free)
