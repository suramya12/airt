"""Live sealed-runner checks against a real Docker engine. Skipped unless AIRT_LIVE_DOCKER=1 and the
airt-runner image is built (`.\\setup.ps1 -Runner`). Proves the boundary with real containers, not argv."""
import os

import pytest

from airt import ops, runner

from . import test_sealed_runner as base
from .test_sealed_runner import code, sh, start

site = base.site          # re-export the fixture for this module

pytestmark = [pytest.mark.lab,
              pytest.mark.skipif(os.environ.get("AIRT_LIVE_DOCKER") != "1", reason="set AIRT_LIVE_DOCKER=1")]

AUTONOMY = "mode: full, max_shell_commands: 20, shell_timeout_s: 120, isolation: required"
CONNECT = "import socket,sys\ntry:\n socket.create_connection((sys.argv[1], 443), 5); print('LEAK')\nexcept OSError as e:\n print('BLOCKED', e)\n"


@pytest.fixture
def live(monkeypatch):
    monkeypatch.setenv("AIRT_RUNNER_MODE", "docker")
    if not runner.find_docker():
        pytest.skip("docker not found")


def test_live_selftest_sealed_commands_and_cleanup(workspace, live, site, tmp_path):
    ws = workspace()
    run_id = start(ws, site, AUTONOMY)
    assert code(lambda: sh(run_id)) == "selftest_required"          # required isolation: no self-test, no command

    st = ops.call("runner_selftest", {"run_id": run_id})
    assert st["passed"] is True, st["checks"]

    out = sh(run_id, "id -u; ls -d /work; cat /proc/1/cgroup >/dev/null && echo container")
    assert out["isolation"] == "docker" and out["exit_code"] == 0
    assert out["output"].split()[0] == "1000"                         # not root

    leak = sh(run_id, "python - 1.1.1.1 <<'EOF'\n" + CONNECT + "EOF\n")
    assert "BLOCKED" in leak["output"] and "LEAK" not in leak["output"]  # a program ignoring the proxy gets nowhere
    named = sh(run_id, "python - example.com <<'EOF'\n" + CONNECT + "EOF\n")
    assert "BLOCKED" in named["output"] and "LEAK" not in named["output"]

    via_proxy = sh(run_id, "python -c \"import urllib.request;print(urllib.request.urlopen("
                           f"'http://127.0.0.1:{site}/').status)\"")
    assert via_proxy["output"].strip().endswith("200")                # in scope, through the relay and scope proxy
    blocked = sh(run_id, "python -c \"import urllib.request\ntry:\n urllib.request.urlopen('http://example.com/')\n"
                         "except Exception as e: print('REFUSED', getattr(e, 'code', e))\"")
    assert "REFUSED 403" in blocked["output"]                         # out of scope: AIRT's block page

    ro = sh(run_id, "touch /etc/x 2>&1 || echo READONLY; touch /work/ok && echo WORK_OK")
    assert "READONLY" in ro["output"] and "WORK_OK" in ro["output"]

    tools = sh(run_id, "ls /opt/airt/tools")
    assert all(t in tools["output"] for t in ("ffuf", "nuclei", "katana", "dalfox"))

    ops.call("runner_cleanup", {"run_id": run_id})
    binary = runner.find_docker()
    left = runner.docker(binary, runner.argv("ps_run", run_id=run_id)).stdout.strip()
    nets = runner.docker(binary, ["network", "ls", "--filter", f"name={runner.network_name(run_id)}",
                                  "--format", "{{.Name}}"]).stdout.strip()
    assert left == "" and nets == "", (left, nets)                    # nothing of the run stays behind
