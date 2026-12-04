"""P9 (1.0.0): the sealed container runner for run_shell. There is no Docker on the build machine, so every test runs
against a fake `docker` executable placed first on PATH (a Python script behind a .cmd/sh shim). It records each
argument list to a file and simulates `version`, `image inspect`, `network create/inspect/rm/connect/ls`, `run`
(relay and command containers), `exec`, `kill`, `rm` and `ps`. For the self-test probes that go through the proxy it
runs the real runner/probe.py on this computer against the real scope proxy, so the AIRT side is exercised for real;
only "a container cannot reach the internet" is scripted (FAKE_SELFTEST)."""
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from airt import coverage, ops, runner, toolbelt
from airt.common import OpError
from airt.proxy import ScopeProxy
from airt.scope import load_manifest
from airt.store import Store

from .conftest import KIT, PY, free_port, start_args
from .test_authz import authorize
from .test_sessions_burp_handoff import point_at_site

FAKE = r'''
import json, os, subprocess, sys, time
from pathlib import Path

D = Path(os.environ["FAKE_DOCKER_DIR"])
args = sys.argv[1:]
with open(D / "calls.jsonl", "a", encoding="utf-8") as f:
    f.write(json.dumps(args) + "\n")
sp = D / "state.json"
st = json.loads(sp.read_text()) if sp.exists() else {"networks": {}, "containers": {}}


def save():
    sp.write_text(json.dumps(st))


def fail(msg, rc=1):
    print(msg, file=sys.stderr)
    sys.exit(rc)


def val(flag):
    return args[args.index(flag) + 1]


cmd = args[0] if args else ""
if cmd == "version":
    if os.environ.get("FAKE_DOWN"):
        fail("error during connect: Cannot connect to the Docker daemon at npipe:////./pipe/docker_engine")
    print("27.0.1")
elif cmd == "image":
    if os.environ.get("FAKE_NOIMAGE"):
        fail("Error response from daemon: No such image: " + args[-1])
    print("sha256:" + os.environ.get("FAKE_IMAGE_ID", "imageid1"))
elif cmd == "network":
    sub = args[1]
    name = args[-1]
    if sub == "inspect":
        if name == "bridge":
            print("172.17.0.1 ")
        elif name in st["networks"]:
            print("false" if os.environ.get("FAKE_NET_OPEN") else ("true" if st["networks"][name]["internal"] else "false"))
        else:
            fail("Error: No such network: " + name)
    elif sub == "create":
        st["networks"][name] = {"internal": "--internal" in args, "label": val("--label")}
        save()
        print("netid")
    elif sub == "rm":
        if name not in st["networks"]:
            fail("Error: No such network: " + name)
        del st["networks"][name]
        save()
    elif sub == "connect":
        c = st["containers"].get(args[-1])
        if not c:
            fail("Error: No such container: " + args[-1])
        c["networks"].append(args[-2])
        save()
    elif sub == "ls":
        print("\n".join(st["networks"]))
elif cmd == "run":
    name = val("--name")
    image = os.environ.get("FAKE_IMAGE", "airt-runner:1")
    command = args[args.index(image) + 1:]
    label = val("--label").split("=", 1)[1]
    if "-d" in args:                                           # the relay
        up = val("--upstream")
        st["containers"][name] = {"label": label, "upstream": int(up.rsplit(":", 1)[1]), "networks": [val("--network")]}
        save()
        print("relayid")
    else:                                                      # a command container
        env = {}
        for i, a in enumerate(args):
            if a == "-e":
                k, _, v = args[i + 1].partition("=")
                env[k] = v
        relay = env["HTTP_PROXY"].split("//")[1].split(":")[0]
        c = st["containers"].get(relay)
        if not c or val("--network") not in c["networks"]:
            fail("docker: could not reach " + relay, 125)
        if command[:3] == ["python", "-I", "/opt/airt/probe.py"]:
            mode = os.environ.get("FAKE_SELFTEST", "")
            if command[3] == "tcp":
                leak = (mode == "leak_tcp" and command[4] == "1.1.1.1") or (mode == "leak_dns" and command[4] == "example.com")
                print("AIRT_PROBE_RESULT " + json.dumps({"connected": True} if leak else {"connected": False, "error": "OSError"}))
            elif mode == "no_block" and "invalid" in command[4]:
                print("AIRT_PROBE_RESULT " + json.dumps({"status": 200, "blocked": None}))
            else:
                e = dict(os.environ, HTTP_PROXY="http://127.0.0.1:%d" % c["upstream"])
                sys.exit(subprocess.run([sys.executable, "-I", os.environ["FAKE_PROBE"], *command[3:]], env=e).returncode)
        elif os.environ.get("FAKE_RUN_SLEEP"):
            end = time.time() + 20
            while time.time() < end and not (D / ("killed-" + name)).exists():
                time.sleep(0.05)
            sys.exit(137)
        else:
            print("FAKE-CONTAINER " + " ".join(command))
            sys.exit(int(os.environ.get("FAKE_RUN_EXIT", "0")))
elif cmd == "exec":
    sys.exit(1 if os.environ.get("FAKE_RELAY_DOWN") else 0)
elif cmd == "kill":
    (D / ("killed-" + args[1])).write_text("x")
    print(args[1])
elif cmd == "rm":
    for n in args[2:]:
        st["containers"].pop(n, None)
    save()
elif cmd == "ps":
    flt = val("--filter").split("=", 1)[1:]
    want = flt[0].split("=", 1)[1] if len(flt) == 1 and "=" in flt[0] else None
    print("\n".join(n for n, c in st["containers"].items() if want is None or c["label"] == want))
elif cmd == "build":
    print("built")
else:
    fail("fake docker: unknown command " + cmd, 2)
'''


class Fake:
    def __init__(self, state: Path):
        self.state = state

    def calls(self) -> list[list[str]]:
        p = self.state / "calls.jsonl"
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []

    def kinds(self) -> list[str]:
        out = []
        for a in self.calls():
            if a[:3] == ["network", "inspect", "--format"] and a[-1] == "bridge":
                continue                                                  # only asked on Linux
            out.append(" ".join(a[:2]) if a[0] in ("network", "image") else a[0] + (" -d" if "-d" in a else ""))
        return out

    def runs(self) -> list[list[str]]:
        return [a for a in self.calls() if a[0] == "run" and "--rm" in a]

    def containers(self) -> dict:
        p = self.state / "state.json"
        return json.loads(p.read_text())["containers"] if p.exists() else {}

    def networks(self) -> dict:
        p = self.state / "state.json"
        return json.loads(p.read_text())["networks"] if p.exists() else {}


@pytest.fixture
def fake(tmp_path, monkeypatch):
    binary, state = tmp_path / "fakebin", tmp_path / "fakestate"
    binary.mkdir()
    state.mkdir()
    (binary / "fakedocker.py").write_text(FAKE, encoding="utf-8")
    if sys.platform == "win32":
        (binary / "docker.cmd").write_bytes(f'@echo off\r\n"{PY}" "{binary / "fakedocker.py"}" %*\r\n'.encode())
    else:
        shim = binary / "docker"
        shim.write_text(f'#!/bin/sh\nexec "{PY}" "{binary / "fakedocker.py"}" "$@"\n')
        shim.chmod(0o755)
    monkeypatch.setenv("PATH", str(binary) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("FAKE_DOCKER_DIR", str(state))
    monkeypatch.setenv("FAKE_PROBE", str(KIT / "runner" / "probe.py"))
    monkeypatch.setenv("AIRT_RUNNER_MODE", "docker")
    monkeypatch.delenv("AIRT_RUNNER_DOCKER", raising=False)
    monkeypatch.setattr(runner, "bind_address", lambda binary_, cfg: "127.0.0.1")     # Linux would ask docker
    return Fake(state)


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"hello from the target"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def start(ws, port, autonomy="mode: full, max_shell_commands: 20, shell_timeout_s: 60"):
    point_at_site(ws, port)
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nautonomy: {" + autonomy + "}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=f"http://127.0.0.1:{port}"))["run_id"]
    authorize(run_id)
    return run_id


def sh(run_id, command="echo hi", **kw):
    return ops.call("run_shell", {"run_id": run_id, "command": command, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def events(ws, run_id, type_):
    s = Store(ws.data)
    try:
        return [json.loads(r["payload_json"]) for r in s.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, type_))]
    finally:
        s.close()


# ---------------------------------------------------------------- the argv the real docker binary would get
def test_command_container_argv_has_the_security_flags_and_only_the_work_mount(tmp_path, monkeypatch):
    monkeypatch.delenv("AIRT_RUNNER_MODE", raising=False)
    cfg = runner.config()
    a = runner.argv("run", cfg, run_id="RUN-1", name="airt-cmd-x", network="airt-sealed-abc", work=str(tmp_path / "w d"),
                    proxy_url="http://airt-relay-abc-1:3128", command=["/bin/sh", "-c", "id"])
    assert a[:2] == ["run", "--rm"]
    pairs = {a[i]: a[i + 1] for i in range(len(a) - 1)}
    assert pairs["--network"] == "airt-sealed-abc" and a.count("--network") == 1
    assert pairs["--cap-drop"] == "ALL" and pairs["--security-opt"] == "no-new-privileges"
    assert "--read-only" in a and pairs["--tmpfs"] == "/tmp" and pairs["--user"] == "1000:1000"
    assert pairs["--pids-limit"] == "512" and pairs["--memory"] == "2g" and pairs["--cpus"] == "2"
    assert pairs["--pull"] == "never" and pairs["-w"] == "/work"
    assert a.count("-v") == 1 and a[a.index("-v") + 1] == f"{tmp_path / 'w d'}:/work"
    assert "-p" not in a and "--publish" not in a and "-P" not in a and "--privileged" not in a
    assert not any("docker.sock" in x or "--volumes-from" in x for x in a)
    env = [a[i + 1] for i in range(len(a) - 1) if a[i] == "-e"]
    assert {e.split("=")[0] for e in env} <= {"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY",
                                              "all_proxy", "NO_PROXY", "no_proxy", "PYTHONIOENCODING", "HOME"}
    assert "NO_PROXY=" in env and "HTTP_PROXY=http://airt-relay-abc-1:3128" in env
    assert a[-4:] == ["airt-runner:1", "/bin/sh", "-c", "id"]


def test_network_and_relay_argv_and_no_pull_or_build_by_default():
    cfg = {**runner.DEFAULTS, "cpus": "2"}
    net = runner.argv("network_create", cfg, run_id="RUN-1", network="airt-sealed-x")
    assert "--internal" in net and net[:2] == ["network", "create"]
    relay = runner.argv("relay_run", cfg, run_id="RUN-1", name="airt-relay-x", upstream_port=4321)
    assert relay[relay.index("--upstream") + 1] == "host.docker.internal:4321"
    assert relay[relay.index("--add-host") + 1] == "host.docker.internal:host-gateway"
    assert "--pull" in relay and relay[relay.index("--pull") + 1] == "never" and "-p" not in relay
    assert "--cap-drop" in relay and "--read-only" in relay
    for kind in ("version", "image_inspect", "network_inspect", "network_ls", "ps_all"):
        assert not {"pull", "build"} & set(runner.argv(kind, cfg, network="n"))
    with pytest.raises(ValueError):
        runner.argv("nonsense", cfg)


def test_proxy_never_listens_on_all_interfaces():
    scope = load_manifest(KIT / "projects" / "demo" / "engagements" / "demo-local.yaml")
    for bad in ("0.0.0.0", "", "::"):
        with pytest.raises(OpError):
            ScopeProxy(scope, bind=bad)
    with ScopeProxy(scope) as px:
        assert px.url.startswith("http://127.0.0.1:")
        assert px._srv.server_address[0] == "127.0.0.1"


# ---------------------------------------------------------------- docker mode, end to end through the fake
def test_docker_mode_runs_the_command_in_the_sealed_container(workspace, fake, site):
    ws = workspace()
    run_id = start(ws, site)
    out = sh(run_id, "echo hi", purpose="demo")
    assert out["isolation"] == "docker" and out["exit_code"] == 0
    assert "FAKE-CONTAINER /bin/sh -c echo hi" in out["output"]
    kinds = fake.kinds()
    assert kinds[:3] == ["version", "image inspect", "network inspect"] and "network create" in kinds
    assert kinds.index("network create") < kinds.index("run -d") < kinds.index("network connect") < kinds.index("exec") \
        < kinds.index("run") < len(kinds) - 1 and kinds[-1] == "rm"
    net = [a for a in fake.calls() if a[:2] == ["network", "create"]][0]
    assert "--internal" in net
    (run,) = fake.runs()
    pairs = {run[i]: run[i + 1] for i in range(len(run) - 1)}
    assert pairs["--network"] == net[-1] and pairs["--cap-drop"] == "ALL" and pairs["--user"] == "1000:1000"
    assert "-p" not in run and "--publish" not in run and run.count("-v") == 1
    work = ws.data / "workspace" / run_id
    assert run[run.index("-v") + 1] == f"{work}:/work"
    # the relay forwards to this call's scope proxy port and nothing else
    ev = Store(ws.data)
    try:
        rec = json.loads((ws.data / ev.conn.execute("SELECT path FROM evidence WHERE id=?", (out["evidence_id"],))
                          .fetchone()[0]).read_text(encoding="utf-8"))
    finally:
        ev.close()
    obs = rec["observation"]
    assert obs["isolation"] == "docker" and obs["container"]["network"] == net[-1]
    (relay,) = [a for a in fake.calls() if a[0] == "run" and "-d" in a]
    assert relay[relay.index("--upstream") + 1] == f"host.docker.internal:{obs['container']['proxy_port']}"
    assert relay[relay.index("--network") + 1] == "bridge"
    proxy_env = [run[i + 1] for i in range(len(run) - 1) if run[i] == "-e" and run[i + 1].startswith("HTTP_PROXY=")][0]
    assert proxy_env == f"HTTP_PROXY=http://{obs['container']['relay']}:3128"
    assert fake.containers() == {}                                      # the relay was removed after the call
    assert [e["isolation"] for e in events(ws, run_id, "shell.run")] == ["docker"]


def test_docker_mode_refuses_powershell_and_cmd(workspace, fake, site):
    ws = workspace()
    run_id = start(ws, site)
    for shell in ("powershell", "cmd"):
        assert code(lambda: sh(run_id, "echo hi", shell=shell)) == "bad_input"
    assert fake.runs() == []


def test_toolbelt_argv_resolves_to_the_container_path(workspace, fake, site, monkeypatch):
    ws = workspace()
    run_id = start(ws, site)
    monkeypatch.setattr(toolbelt, "find", lambda name: None)              # nothing is installed on this computer
    url = f"http://127.0.0.1:{site}/FUZZ"
    out = ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": ["ffuf", "-u", url, "-rate", "500"]})
    assert out["isolation"] == "docker" and out["toolbelt"]["tool"] == "ffuf"
    (run,) = fake.runs()
    image = run.index("airt-runner:1")
    inner = run[image + 1:]
    assert inner[0] == "/opt/airt/tools/ffuf" and inner[1:3] == ["-u", url]
    assert "-noninteractive" in inner and inner[inner.index("-rate") + 1] == "20"            # clamped to tool_rate_max
    proxy = inner[inner.index("-x") + 1]
    assert proxy.startswith("http://airt-relay-") and proxy.endswith(":3128")
    # the same refusals as host mode
    assert code(lambda: ops.call("run_shell", {"run_id": run_id, "shell": "none",
                                               "argv": ["ffuf", "-u", url, "-x", "http://evil:8080"]})) == "tool_flag_forbidden"
    assert code(lambda: ops.call("run_shell", {"run_id": run_id, "shell": "none",
                                               "argv": ["ffuf", "-u", "http://not-in-scope.example/FUZZ"]})) == "out_of_scope"
    assert code(lambda: sh(run_id, "ffuf -u " + url)) == "use_argv"
    # a tool the image does not carry is unavailable, not run on the host
    assert code(lambda: ops.call("run_shell", {"run_id": run_id, "shell": "none",
                                               "argv": ["sslscan", f"127.0.0.1:{site}"]})) == "tool_unavailable"
    assert len(fake.runs()) == 1


def test_toolbelt_work_placeholder_is_the_container_work_folder(workspace, fake, site):
    ws = workspace()
    run_id = start(ws, site)
    ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": ["sqlmap", "-u", f"http://127.0.0.1:{site}/?id=1"]})
    (run,) = fake.runs()
    assert "--output-dir=/work/sqlmap" in run and str(ws.data) not in " ".join(run[run.index("airt-runner:1"):])


def test_timeout_issues_docker_kill(workspace, fake, site, monkeypatch):
    monkeypatch.setenv("FAKE_RUN_SLEEP", "1")
    ws = workspace()
    run_id = start(ws, site)
    out = sh(run_id, "sleep 99", timeout_s=2)
    assert out["timed_out"] is True and out["isolation"] == "docker"
    kills = [a for a in fake.calls() if a[0] == "kill"]
    (run,) = fake.runs()
    assert len(kills) == 1 and kills[0][1] == run[run.index("--name") + 1]
    assert fake.containers() == {}


def test_command_exit_code_is_passed_through(workspace, fake, site, monkeypatch):
    monkeypatch.setenv("FAKE_RUN_EXIT", "3")
    ws = workspace()
    assert sh(start(ws, site))["exit_code"] == 3


# ---------------------------------------------------------------- fail closed
def break_docker(monkeypatch, how, tmp_path):
    if how == "missing":
        monkeypatch.setenv("PATH", str(tmp_path / "empty"))
        monkeypatch.setattr(runner, "WINDOWS_DOCKER", str(tmp_path / "nothing" / "docker.exe"))
        monkeypatch.setattr(runner, "windows_user_docker", lambda: None)
    elif how == "daemon":
        monkeypatch.setenv("FAKE_DOWN", "1")
    elif how == "image":
        monkeypatch.setenv("FAKE_NOIMAGE", "1")


@pytest.mark.parametrize("how", ["missing", "daemon", "image"])
@pytest.mark.parametrize("required", [True, False])
def test_docker_mode_that_is_not_usable_runs_nothing_on_the_host(workspace, fake, site, monkeypatch, tmp_path, how, required):
    marker = tmp_path / "ran-on-host"
    ws = workspace()
    run_id = start(ws, site, "mode: full, max_shell_commands: 20, shell_timeout_s: 60"
                   + (", isolation: required" if required else ""))
    break_docker(monkeypatch, how, tmp_path)
    write = f"open({str(marker)!r}, 'w').write('x')"
    for kwargs in ({"command": f"{PY} -c \"{write}\""}, {"shell": "none", "argv": [PY, "-c", write]}):
        assert code(lambda: ops.call("run_shell", {"run_id": run_id, **kwargs})) == "isolation_unavailable"
    assert not marker.exists() and events(ws, run_id, "shell.run") == [] and fake.runs() == []


def test_an_existing_network_with_a_route_out_is_refused(workspace, fake, site):
    ws = workspace()
    run_id = start(ws, site)
    (fake.state / "state.json").write_text(json.dumps({"networks": {runner.network_name(run_id): {"internal": False}},
                                                       "containers": {}}))
    assert code(lambda: sh(run_id)) == "isolation_unavailable" and fake.runs() == []
    assert fake.containers() == {} and not [a for a in fake.calls() if a[:2] == ["network", "create"]]


def test_required_isolation_with_host_mode_refuses(workspace, site, monkeypatch, tmp_path):
    monkeypatch.delenv("AIRT_RUNNER_MODE", raising=False)
    marker = tmp_path / "ran-on-host"
    ws = workspace()
    run_id = start(ws, site, "mode: full, isolation: required")
    write = f"open({str(marker)!r}, 'w').write('x')"
    assert code(lambda: ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": [PY, "-c", write]})) \
        == "isolation_unavailable"
    assert not marker.exists()


def test_manifest_isolation_value_is_validated(workspace, site):
    ws = workspace()
    point_at_site(ws, site)
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nautonomy: {mode: full, isolation: maybe}\n",
                           encoding="utf-8")
    assert code(lambda: load_manifest(ws.manifest)) == "bad_manifest"


def test_required_isolation_needs_a_passing_selftest_from_the_last_24_hours(workspace, fake, site, monkeypatch):
    ws = workspace()
    run_id = start(ws, site, "mode: full, max_shell_commands: 20, shell_timeout_s: 60, isolation: required")
    assert code(lambda: sh(run_id)) == "selftest_required" and fake.runs() == []
    st = ops.call("runner_selftest", {"run_id": run_id})
    assert st["passed"] is True and st["evidence_id"]
    assert sh(run_id)["isolation"] == "docker"
    monkeypatch.setattr(runner, "SELFTEST_MAX_AGE_S", -1)                  # "older than 24 hours"
    assert code(lambda: sh(run_id)) == "selftest_required"
    monkeypatch.setattr(runner, "SELFTEST_MAX_AGE_S", 24 * 3600)
    monkeypatch.setenv("FAKE_IMAGE_ID", "rebuilt")                          # a different image than the one tested
    assert code(lambda: sh(run_id)) == "selftest_required"


@pytest.mark.parametrize("mode,failed", [("leak_tcp", "direct_tcp_to_ip_fails"), ("leak_dns", "direct_tcp_to_name_fails"),
                                         ("no_block", "out_of_scope_url_gets_airt_403")])
def test_a_failed_selftest_blocks_required_runs(workspace, fake, site, monkeypatch, mode, failed):
    monkeypatch.setenv("FAKE_SELFTEST", mode)
    ws = workspace()
    run_id = start(ws, site, "mode: full, max_shell_commands: 20, shell_timeout_s: 60, isolation: required")
    st = ops.call("runner_selftest", {"run_id": run_id})
    assert st["passed"] is False and [c["name"] for c in st["checks"] if not c["passed"]] == [failed]
    assert "NOT sealed" in st["next_action"]
    before = len(fake.runs())
    assert code(lambda: sh(run_id)) == "isolation_unavailable" and len(fake.runs()) == before == 4
    assert events(ws, run_id, "runner.selftest")[-1]["failed"] == [failed]


def test_selftest_runs_four_checks_through_the_real_scope_proxy(workspace, fake, site):
    ws = workspace()
    run_id = start(ws, site)
    st = ops.call("runner_selftest", {"run_id": run_id})
    assert st["passed"] is True
    assert [c["name"] for c in st["checks"]] == ["direct_tcp_to_ip_fails", "direct_tcp_to_name_fails",
                                                 "out_of_scope_url_gets_airt_403", "in_scope_target_through_proxy_works"]
    assert "1.1.1.1:443" in st["checks"][0]["detail"] and "status 403" in st["checks"][2]["detail"]
    assert "status 200" in st["checks"][3]["detail"]
    probes = [a[a.index("airt-runner:1") + 1:] for a in fake.runs()]
    assert [p[3:] for p in probes][:2] == [["tcp", "1.1.1.1", "443"], ["tcp", "example.com", "443"]]
    assert probes[2][3:] == ["http", "http://airt-selftest-blocked.invalid/"] and probes[3][3] == "http"
    for run in fake.runs():                                                # same sealed flags as any command
        assert "--internal" not in run and "--cap-drop" in run and "-p" not in run
    assert events(ws, run_id, "runner.selftest")[-1]["passed"] is True
    s = Store(ws.data)
    try:                                                                   # the self-test does not spend the run's budget
        assert s.get_run(run_id)["requests_used"] == 0
    finally:
        s.close()
    assert fake.containers() == {}


def test_selftest_needs_autonomy_approval_and_docker_mode(workspace, fake, site, monkeypatch):
    ws = workspace()
    run_id = start(ws, site)
    monkeypatch.delenv("AIRT_RUNNER_MODE")
    assert code(lambda: ops.call("runner_selftest", {"run_id": run_id})) == "isolation_unavailable"
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace("mode: full", "mode: 'off'"), encoding="utf-8")
    run2 = ops.call("start_engagement", dict(start_args(ws), target_url=f"http://127.0.0.1:{site}"))["run_id"]
    assert code(lambda: ops.call("runner_selftest", {"run_id": run2})) == "active_not_authorized"
    authorize(run2)
    assert code(lambda: ops.call("runner_selftest", {"run_id": run2})) == "autonomy_off"



# ---------------------------------------------------------------- clean-up
def test_cleanup_removes_relays_and_the_network(workspace, fake, site):
    ws = workspace()
    run_id = start(ws, site)
    rt = runner.runtime()
    left = runner.Sealed(rt, run_id, 9999)
    left.__enter__()                                                     # a relay that was never removed (crash)
    assert fake.networks() and fake.containers()
    out = ops.call("runner_cleanup", {"run_id": run_id})
    assert out["containers_removed"] == [left.relay] and out["network_removed"] is True
    assert fake.networks() == {} and fake.containers() == {}
    assert events(ws, run_id, "runner.cleanup")
    assert ops.call("runner_cleanup", {"run_id": run_id})["network_removed"] is False       # idempotent


def test_stop_and_complete_run_clean_up(workspace, fake, site, monkeypatch):
    ws = workspace()
    run_id = start(ws, site)
    sh(run_id)
    assert fake.networks()
    monkeypatch.setattr(coverage, "status_data", lambda *a, **k: {"complete": True, "hard_stop": None,
                                                                     "incomplete_because": []})
    ops.call("complete_run", {"run_id": run_id})
    assert fake.networks() == {} and [a for a in fake.calls() if a[:2] == ["network", "rm"]]
    run2 = ops.call("start_engagement", dict(start_args(ws), target_url=f"http://127.0.0.1:{site}"))["run_id"]
    authorize(run2)
    sh(run2)
    assert fake.networks()
    ops.call("stop", {"run_id": run2})
    assert fake.networks() == {}


def test_host_mode_never_calls_docker(workspace, fake, site, monkeypatch):
    monkeypatch.delenv("AIRT_RUNNER_MODE")
    ws = workspace()
    run_id = start(ws, site)
    out = ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": [PY, "-c", "print('on the host')"]})
    assert out["exit_code"] == 0 and "on the host" in out["output"] and out["isolation"] == "host"
    ops.call("stop", {"run_id": run_id})
    assert fake.calls() == []                                              # not even for clean-up
    assert events(ws, run_id, "shell.run")[0]["isolation"] == "host"


def test_report_states_the_isolation_mode(workspace, fake, site, monkeypatch):
    ws = workspace()
    run_id = start(ws, site)
    out = ops.call("build_report", {"run_id": run_id, "formats": "md,json"})
    assert "no shell commands were run" in Path(out["files"]["md"]).read_text(encoding="utf-8")
    sh(run_id)
    out = ops.call("build_report", {"run_id": run_id, "formats": "md,json,html"})
    assert json.loads(Path(out["files"]["json"]).read_text(encoding="utf-8"))["autonomous_activity"][
        "shell_isolation"].startswith("docker: all 1 commands ran in a sealed container")
    assert "run_shell isolation: docker" in Path(out["files"]["md"]).read_text(encoding="utf-8")
    assert "Shell isolation" in Path(out["files"]["html"]).read_text(encoding="utf-8")
    monkeypatch.delenv("AIRT_RUNNER_MODE")
    ops.call("run_shell", {"run_id": run_id, "shell": "none", "argv": [PY, "-c", "pass"]})
    out = ops.call("build_report", {"run_id": run_id, "formats": "json"})
    assert json.loads(Path(out["files"]["json"]).read_text(encoding="utf-8"))["autonomous_activity"][
        "shell_isolation"].startswith("mixed: 1 commands in a sealed container, 1 on the host")


# ---------------------------------------------------------------- configuration, discovery, doctor, build
def test_config_defaults_validation_and_environment(monkeypatch):
    monkeypatch.delenv("AIRT_RUNNER_MODE", raising=False)
    monkeypatch.setattr(runner, "load_config", lambda: {})
    assert runner.config() == {"mode": "host", "image": "airt-runner:1", "memory": "2g", "cpus": "2", "pids": 512,
                               "docker": ""}
    monkeypatch.setattr(runner, "load_config", lambda: {"runner": {"mode": "docker", "memory": "512m", "cpus": 1.5,
                                                                    "pids": 100, "image": "x/y:2"}})
    cfg = runner.config()
    assert (cfg["mode"], cfg["memory"], cfg["cpus"], cfg["pids"], cfg["image"]) == ("docker", "512m", "1.5", 100, "x/y:2")
    monkeypatch.setenv("AIRT_RUNNER_MODE", "host")
    assert runner.config()["mode"] == "host"
    for bad in ({"mode": "podman"}, {"memory": "lots"}, {"cpus": 0}, {"pids": 3}, {"image": "-v /:/host"}):
        monkeypatch.delenv("AIRT_RUNNER_MODE", raising=False)
        monkeypatch.setattr(runner, "load_config", lambda bad=bad: {"runner": bad})
        assert code(runner.config) == "bad_config"


def test_docker_binary_is_found_in_config_then_path_then_the_windows_default(tmp_path, monkeypatch):
    cfg = {**runner.DEFAULTS}
    exe = tmp_path / "mydocker.exe"
    exe.write_text("x")
    assert runner.WINDOWS_DOCKER == "C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe"
    assert runner.find_docker({**cfg, "docker": str(exe)}) == str(exe)
    assert runner.find_docker({**cfg, "docker": str(tmp_path / "nope.exe")}) is None
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    default = tmp_path / "Docker" / "docker.exe"
    default.parent.mkdir()
    default.write_text("x")
    monkeypatch.setattr(runner, "WINDOWS_DOCKER", str(default))
    # PATH is empty from here on; the real which() needs the Windows API once sys.platform says win32
    monkeypatch.setattr(runner.shutil, "which", lambda *a, **k: None)
    monkeypatch.setattr(sys, "platform", "win32")
    assert runner.find_docker(cfg) == str(default)
    monkeypatch.setattr(runner, "WINDOWS_DOCKER", str(tmp_path / "absent.exe"))   # per-user Docker Desktop install
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    user = tmp_path / "local" / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe"
    user.parent.mkdir(parents=True)
    user.write_text("x")
    assert runner.find_docker(cfg) == str(user)
    monkeypatch.setattr(sys, "platform", "linux")
    assert runner.find_docker(cfg) is None


def test_doctor_reports_the_runner(workspace, fake, site, monkeypatch):
    ws = workspace()
    run_id = start(ws, site)
    ops.call("runner_selftest", {"run_id": run_id})
    left = runner.Sealed(runner.runtime(), run_id, 1)
    left.__enter__()
    store = Store(ws.data)
    try:
        entries = {e["name"]: e for e in runner.doctor_entries(store)}
    finally:
        store.close()
    assert all(entries[k]["ok"] for k in ("runner", "runner:docker", "runner:daemon", "runner:image", "runner:selftest"))
    assert entries["runner:leftovers"]["ok"] is False and run_id in entries["runner:leftovers"]["detail"]
    monkeypatch.setenv("FAKE_DOWN", "1")
    assert {e["name"]: e["ok"] for e in runner.doctor_entries()}["runner:daemon"] is False
    monkeypatch.delenv("AIRT_RUNNER_MODE")
    (host,) = runner.doctor_entries()
    assert host["ok"] is True and "mode host" in host["detail"]
    doc = ops.call("doctor", {})
    assert any(e["name"] == "runner" for e in doc["optional"])


def test_build_calls_docker_build_with_the_dockerfile(fake, monkeypatch):
    assert runner.main(["build", "--with-tools"]) == 0
    (call,) = [a for a in fake.calls() if a[0] == "build"]
    assert call[:3] == ["build", "-t", "airt-runner:1"] and call[3] == "-f" and call[4].endswith("Dockerfile")
    assert "WITH_TOOLS=1" in call and any(x.startswith("PIP_PINS=sqlmap==") for x in call)
    assert Path(call[-1]) == KIT / "runner" and (KIT / "runner" / "Dockerfile").is_file()
    assert runner.main(["build"]) == 0 and "WITH_TOOLS=0" in [a for a in fake.calls() if a[0] == "build"][-1]


# ---------------------------------------------------------------- the files that go into the image
def test_relay_script_forwards_to_its_one_upstream_and_nothing_else():
    got = []
    echo = socket.socket()
    echo.bind(("127.0.0.1", 0))
    echo.listen(5)

    def serve():
        while True:
            try:
                c, _ = echo.accept()
            except OSError:
                return
            data = c.recv(4096)
            got.append(data)
            c.sendall(b"UP:" + data)
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    port = free_port()
    relay = subprocess.Popen([PY, str(KIT / "runner" / "relay.py"), "--listen", f"127.0.0.1:{port}",
                              "--upstream", f"127.0.0.1:{echo.getsockname()[1]}"])
    try:
        for _ in range(50):
            if subprocess.run([PY, str(KIT / "runner" / "relay.py"), "--probe", f"127.0.0.1:{port}"]).returncode == 0:
                break
            time.sleep(0.1)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:     # a client asking for another host
            s.sendall(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n")
            assert s.recv(4096) == b"UP:CONNECT evil.example:443 HTTP/1.1\r\n\r\n"
        assert [g for g in got if g] == [b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n"]            # handed over verbatim, never dialled
    finally:
        relay.kill()
        relay.wait()
        echo.close()
    for bad in (["--listen", "0.0.0.0:3128"], ["--listen", "0.0.0.0:3128", "--upstream", "evil/path:80"],
                ["--listen", "x", "--upstream", "h:1"]):
        assert subprocess.run([PY, str(KIT / "runner" / "relay.py"), *bad], capture_output=True).returncode == 2


def test_probe_script_reports_blocked_and_unreachable():
    scope = load_manifest(KIT / "projects" / "demo" / "engagements" / "demo-local.yaml")
    with ScopeProxy(scope) as px:
        env = dict(os.environ, HTTP_PROXY=px.url)
        out = subprocess.run([PY, "-I", str(KIT / "runner" / "probe.py"), "http", "http://other.invalid/"], env=env,
                             capture_output=True, text=True).stdout
    res = runner._probe_result(out)
    assert res["status"] == 403 and res["blocked"]
    closed = subprocess.run([PY, "-I", str(KIT / "runner" / "probe.py"), "tcp", "127.0.0.1", str(free_port())],
                            capture_output=True, text=True).stdout
    assert runner._probe_result(closed)["connected"] is False
    assert runner._probe_result("no marker here") is None


def load_fetch_tools():
    spec = importlib.util.spec_from_file_location("fetch_tools", KIT / "runner" / "fetch_tools.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_image_tool_download_mirrors_the_toolbelt_installer():
    ft = load_fetch_tools()
    assert set(ft.RELEASES) == set(toolbelt.RELEASES) and ft.ALLOWED_HOSTS == toolbelt.ALLOWED_HOSTS
    assert ft.DOWNLOAD == toolbelt.DOWNLOAD
    for name, spec in toolbelt.RELEASES.items():
        assert ft.RELEASES[name]["repo"] == spec["repo"]
        assert ft.RELEASES[name]["tag"] == spec["tag"] and spec["tag"].startswith("v")     # one named release
        assert ft.RELEASES[name]["assets"] == {"linux-amd64": spec["assets"]["linux-amd64"]}   # same file, same hash
    import hashlib
    blob = b"binary"
    digest = hashlib.sha256(blob).hexdigest()
    for fn in (ft.check_digest, toolbelt.check_digest):
        assert fn(blob, "tool.zip", digest) == digest
        with pytest.raises(ValueError, match="checksum mismatch"):
            fn(blob, "tool.zip", "0" * 64)
    with pytest.raises(ValueError):
        ft.fetch("https://evil.example/x")
    with pytest.raises(ValueError):
        ft.fetch("http://github.com/x")
    for name in toolbelt.catalog():                                       # every container path is in the image tools dir
        path = toolbelt.catalog()[name].get("container_path")
        assert path is None or path == f"/opt/airt/tools/{name}"
    assert {n for n, s in toolbelt.catalog().items() if s.get("container_path")} == \
        set(toolbelt.RELEASES) | set(toolbelt.PIP_PINS)


def test_dockerfile_is_non_root_has_the_scripts_and_pins_nothing_it_cannot_build():
    text = (KIT / "runner" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 1000:1000" in text and "ARG PYTHON_BASE=python:3.12-slim" in text and "ARG WITH_TOOLS=0" in text
    assert "COPY relay.py probe.py fetch_tools.py /opt/airt/" in text and "/opt/airt/tools" in text
    assert "socat" not in text and "curl" not in text
    assert "COPY netgate.py httpprobe.py /opt/airt/" in text and 'ARG RECON_PINS=""' in text
    # only the pinned recon packages, each at one exact version, from one dated archive
    assert text.count("apt-get install") == 1 and "apt-get install -y --no-install-recommends $RECON_PINS" in text
    assert 'ARG APT_SNAPSHOT=""' in text and "snapshot.debian.org/archive/${suite% *}/$APT_SNAPSHOT" in text
    pins = runner.recon_pins().split()
    assert [p.split("=")[0] for p in pins] == ["nmap", "sslscan", "bind9-dnsutils", "iptables", "iproute2"]
    for p in pins:
        version = p.split("=", 1)[1]
        assert version[0].isdigit() and version[-1].isdigit() and not set(version) & set("*?[]<>"), p   # no pattern
    day = runner.apt_snapshot()
    assert len(day) == 16 and day[:8].isdigit() and day[8] == "T" and day.endswith("Z")
    assert runner.RELAY_SCRIPT == "/opt/airt/relay.py" and runner.PROBE_SCRIPT == "/opt/airt/probe.py"


def test_setup_scripts_have_the_runner_switch():
    ps = (KIT / "setup.ps1").read_text(encoding="utf-8")
    sh_ = (KIT / "setup.sh").read_text(encoding="utf-8")
    assert "[switch]$Runner" in ps and "airt.runner build" in ps and "AIRT_RUNNER" in ps
    assert "--runner" in sh_ and "airt.runner build" in sh_ and "AIRT_RUNNER" in sh_
    cfg = (KIT / "config.example.yaml").read_text(encoding="utf-8")
    assert "# runner:" in cfg and "mode: docker" in cfg and "isolation: required" in cfg
