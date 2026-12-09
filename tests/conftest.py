import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

# The suite is often started from a Claude Code or Codex shell. Those clients mark the commands they start, and
# AIRT then asks for its harness guard (airt/guard.py). Tests are host-neutral; the guard tests set these themselves.
for _name in [k for k in os.environ if k in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AIRT_GUARD",
                                             "AIRT_GUARD_SHELL_ALLOW") or k.startswith(("CODEX_SANDBOX", "CODEX_THREAD",
                                                                                        "CODEX_SESSION"))]:
    os.environ.pop(_name)

KIT = Path(__file__).resolve().parent.parent
PY = sys.executable
SYNTHETIC = KIT / "examples" / "checklist-synthetic.csv"


# Protected tests that only run where the host shell is PowerShell. The sealed-runner tests cover /bin/sh.
WINDOWS_ONLY = ("tests/test_autonomy.py::test_autonomous_shell_through_scope_proxy",)


def pytest_runtest_logreport(report):
    """On GitHub Actions, name each failing test in an annotation: the job log needs a sign-in, annotations do not."""
    if report.failed and os.environ.get("GITHUB_ACTIONS") == "true":
        path, line, _ = report.location
        tail = str(report.longrepr)[-900:].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
        sys.__stdout__.write(f"\n::error file={path},line={(line or 0) + 1},title={report.nodeid} ({report.when})::"
                             f"{tail}\n")
        sys.__stdout__.flush()


@pytest.fixture(scope="session", autouse=True)
def hints_catalog_read_from_the_kit():
    """airt.hints checks hints.yaml once per process against the skill folders of the kit and keeps the result.
    Some tests point AIRT_KIT_ROOT at an empty temp folder (the provider settings live under the kit root). The
    first of them to ask for a lens failed the check (bad_catalog: "not a skill directory of this kit") whenever no
    earlier test of its worker had loaded the catalog. Which test comes first depends on how the files fall into
    shards and workers, so the failure came and went with every new test file. Load it here, from the real kit."""
    from airt import hints
    old = os.environ.get("AIRT_KIT_ROOT")
    os.environ["AIRT_KIT_ROOT"] = str(KIT)
    try:
        hints.catalog()
    finally:
        if old is None:
            os.environ.pop("AIRT_KIT_ROOT", None)
        else:
            os.environ["AIRT_KIT_ROOT"] = old


class _Shard:
    """AIRT_TEST_SHARD=i/n keeps the i-th of n groups of test files. The groups are built after the -m filter, by
    giving each file (largest first) to the lightest group, so the jobs of one CI matrix take about the same time
    and together run every test once."""

    def __init__(self, index: int, total: int):
        self.index, self.total = index, total

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, config, items):
        counts: dict[str, int] = {}
        for item in items:
            counts[item.nodeid.split("::")[0]] = counts.get(item.nodeid.split("::")[0], 0) + 1
        load = [0] * self.total
        group: dict[str, int] = {}
        for name in sorted(counts, key=lambda n: (-counts[n], n)):
            lightest = load.index(min(load))
            group[name] = lightest
            load[lightest] += counts[name]
        keep = [i for i in items if group[i.nodeid.split("::")[0]] == self.index - 1]
        drop = [i for i in items if group[i.nodeid.split("::")[0]] != self.index - 1]
        if drop:
            config.hook.pytest_deselected(items=drop)
            items[:] = keep


def pytest_configure(config):
    shard = os.environ.get("AIRT_TEST_SHARD", "")
    if shard:
        index, total = (int(x) for x in shard.split("/"))
        if not 1 <= index <= total:
            raise pytest.UsageError(f"AIRT_TEST_SHARD={shard}: expected i/n with 1 <= i <= n")
        config.pluginmanager.register(_Shard(index, total), "airt-shard")


def pytest_collection_modifyitems(items):
    """Every test is `unit` unless it says otherwise: `live` starts the bundled demo app and a real Chromium,
    `lab` needs Docker, ZAP or a lab target. CI runs unit and live on every push and lab nightly."""
    for item in items:
        if not any(m.name in ("live", "lab") for m in item.iter_markers()):
            item.add_marker(pytest.mark.unit)
        if sys.platform != "win32" and item.nodeid.endswith(WINDOWS_ONLY):
            item.add_marker(pytest.mark.skip(reason="the command in this test is PowerShell; the test file is "
                                                    "protected and is not edited"))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout=20.0):
    end = time.time() + timeout
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as raw:
                with ctx.wrap_socket(raw):
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"demo app did not start on port {port}")


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """Factory: temp data root + temp projects dir (demo manifest rewritten for a free port);
    optionally starts the demo app for a build."""
    procs = []

    def make(build=None, demo_idle=3, policy_idle=5):
        port = free_port()
        data = tmp_path / "data root"          # a space on purpose
        data.mkdir(exist_ok=True)
        projects = tmp_path / "projects"
        shutil.copytree(KIT / "projects" / "demo", projects / "demo")
        mf = projects / "demo" / "engagements" / "demo-local.yaml"
        text = mf.read_text(encoding="utf-8").replace("8443", str(port))
        text = text.replace("session_timeout_idle_s: 25", f"session_timeout_idle_s: {policy_idle}")
        mf.write_text(text, encoding="utf-8")
        issued = tmp_path / "issued.log"
        issued.write_text("")
        monkeypatch.setenv("AIRT_DATA_ROOT", str(data))
        monkeypatch.setenv("AIRT_PROJECTS_DIR", str(projects))
        monkeypatch.setenv("AIRT_KIT_ROOT", str(KIT))
        monkeypatch.setenv("PYTHONPATH", str(KIT))
        if build:
            env = dict(os.environ, DEMO_ISSUED_LOG=str(issued))
            p = subprocess.Popen([PY, str(KIT / "demo" / "app.py"), "--port", str(port), "--build", build,
                                  "--idle-timeout", str(demo_idle)], env=env, cwd=str(KIT),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(p)
            wait_port(port)
        return SimpleNamespace(port=port, data=data, projects=projects, issued=issued, build=build,
                               target=f"https://localhost:{port}", manifest=mf)

    yield make
    for p in procs:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()


def start_args(ws, checklist=SYNTHETIC):
    return {"target_url": ws.target, "scope_id": "demo-local", "credential_profile": "demo-local",
            "checklist_path": str(checklist)}
