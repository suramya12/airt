"""Sealed container runner for `run_shell` (config `runner: {mode: docker}`; manifest `autonomy: {isolation: required}`).

Host mode (the default) is the old behaviour: the command runs on this computer and only HTTP(S)_PROXY points it at
AIRT's scope proxy, so a program that ignores proxy settings can still open direct connections.

Docker mode runs the command in a container whose only network is an `--internal` Docker network (no route out). A
small relay container sits on that network and on the default bridge; it forwards one TCP port to AIRT's scope proxy
on the host and nothing else. The scope proxy still decides what leaves. If docker mode is configured but docker,
the daemon or the image is missing, AIRT refuses (`isolation_unavailable`): it never falls back to the host.

Every docker CLI call is built here by `argv(kind, **kw)`, so tests (with a fake `docker` executable) and the real
binary see the same argument lists. Nothing here pulls or builds an image except the explicit `build` call that
`setup.ps1 -Runner` / `setup.sh --runner` make (`python -m airt.runner build`).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import evidence
from .common import OpError, data_root, kit_root, load_config
from .ops import op
from .proxy import ScopeProxy
from .scope import load_manifest
from .store import Store

DEFAULTS = {"mode": "host", "image": "airt-runner:1", "memory": "2g", "cpus": 2, "pids": 512, "docker": ""}
WINDOWS_DOCKER = r"C:\Program Files\Docker\Docker\resources\bin\docker.exe"
RELAY_PORT = 3128
WORK_MOUNT = "/work"
TOOLS_DIR = "/opt/airt/tools"
RELAY_SCRIPT = "/opt/airt/relay.py"
PROBE_SCRIPT = "/opt/airt/probe.py"
SELFTEST_MAX_AGE_S = 24 * 3600
PROXY_HOST = "host.docker.internal"
BLOCKED_PROBE_URL = "http://airt-selftest-blocked.invalid/"
LEAK_TCP_TARGET = ("1.1.1.1", 443)
LEAK_DNS_TARGET = ("example.com", 443)
DOCKER_TIMEOUT = 30
KINDS = ("version", "image_inspect", "network_inspect", "network_create", "network_rm", "network_ls",
         "bridge_gateway", "relay_run", "network_connect", "relay_probe", "run", "kill", "rm_force", "ps_run",
         "ps_all", "build")


# ----------------------------------------------------------------------------- configuration
def config() -> dict:
    """The validated runner settings: environment (AIRT_RUNNER_MODE/_DOCKER/_IMAGE) > config.yaml > defaults."""
    raw = load_config().get("runner") or {}
    if not isinstance(raw, dict):
        raise OpError("config.yaml: runner must be a mapping (mode, image, memory, cpus, pids, docker)", "bad_config")
    cfg = {**DEFAULTS, **{k: v for k, v in raw.items() if k in DEFAULTS}}
    for key, env in (("mode", "AIRT_RUNNER_MODE"), ("docker", "AIRT_RUNNER_DOCKER"), ("image", "AIRT_RUNNER_IMAGE")):
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    cfg["mode"] = str(cfg["mode"]).strip().lower()
    if cfg["mode"] not in ("host", "docker"):
        raise OpError("config.yaml: runner.mode must be 'host' or 'docker'", "bad_config")
    cfg["image"] = str(cfg["image"]).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,199}", cfg["image"]):
        raise OpError("config.yaml: runner.image is not a valid image reference", "bad_config")
    cfg["memory"] = str(cfg["memory"]).strip().lower()
    if not re.fullmatch(r"[1-9]\d{0,5}[bkmg]?", cfg["memory"]):
        raise OpError("config.yaml: runner.memory must look like 512m or 2g", "bad_config")
    try:
        cpus = float(cfg["cpus"])
        pids = int(cfg["pids"])
    except (TypeError, ValueError):
        raise OpError("config.yaml: runner.cpus must be a number and runner.pids an integer", "bad_config")
    if not 0 < cpus <= 64 or not 16 <= pids <= 65536:
        raise OpError("config.yaml: runner.cpus must be 0 to 64 and runner.pids 16 to 65536", "bad_config")
    cfg["cpus"] = f"{cpus:g}"
    cfg["pids"] = pids
    cfg["docker"] = str(cfg["docker"] or "").strip()
    return cfg


def find_docker(cfg: dict | None = None) -> str | None:
    """runner.docker (or AIRT_RUNNER_DOCKER), else docker on PATH, else the Docker Desktop default on Windows."""
    cfg = cfg or config()
    if cfg["docker"]:
        return cfg["docker"] if Path(cfg["docker"]).is_file() else shutil.which(cfg["docker"])
    found = shutil.which("docker")
    if found:
        return found
    if sys.platform == "win32":
        for candidate in (WINDOWS_DOCKER, windows_user_docker()):
            if candidate and Path(candidate).is_file():
                return candidate
    return None


def windows_user_docker() -> str | None:
    """Docker Desktop's per-user install (no admin rights) puts the CLI under %LOCALAPPDATA%."""
    base = os.environ.get("LOCALAPPDATA")
    return str(Path(base) / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe") if base else None


def run_hash(run_id: str) -> str:
    return hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:10]


def network_name(run_id: str) -> str:
    return f"airt-sealed-{run_hash(run_id)}"


def tools_context() -> Path:
    return kit_root() / "runner"


# ----------------------------------------------------------------------------- the one argv builder
def _limits(cfg: dict, memory: str | None = None, pids: int | None = None, cpus: str | None = None) -> list[str]:
    mem = memory or cfg["memory"]
    return ["--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp",  # noqa: S108
            "--user", "1000:1000", "--pids-limit", str(pids or cfg["pids"]), "--memory", mem, "--memory-swap", mem,
            "--cpus", cpus or str(cfg["cpus"])]


def command_env(proxy_url: str) -> dict:
    """The only environment a sealed command gets (names are the allowed set; nothing is inherited from the host)."""
    env = {}
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[k] = env[k.lower()] = proxy_url
    env["NO_PROXY"] = env["no_proxy"] = ""
    env["PYTHONIOENCODING"] = "utf-8"
    env["HOME"] = WORK_MOUNT
    return env


def argv(kind: str, cfg: dict | None = None, **kw) -> list[str]:
    """The arguments (without the docker binary) of one docker call. Tests and the real run share this."""
    cfg = cfg or config()
    h = kw.get("run_hash") or (run_hash(kw["run_id"]) if kw.get("run_id") else "")
    if kind == "version":
        return ["version", "--format", "{{.Server.Version}}"]
    if kind == "image_inspect":
        return ["image", "inspect", "--format", "{{.Id}}", cfg["image"]]
    if kind == "network_inspect":
        return ["network", "inspect", "--format", "{{.Internal}}", kw["network"]]
    if kind == "network_create":
        return ["network", "create", "--internal", "--driver", "bridge", "--label", f"airt.run={h}", kw["network"]]
    if kind == "network_rm":
        return ["network", "rm", kw["network"]]
    if kind == "network_ls":
        return ["network", "ls", "--filter", "name=airt-sealed-", "--format", "{{.Name}}"]
    if kind == "bridge_gateway":
        return ["network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", "bridge"]
    if kind == "relay_run":                          # forwards one TCP port to the scope proxy; nothing else
        # --add-host pins host.docker.internal to the host gateway on every platform (Docker Desktop and Linux), so the
        # relay's one destination does not depend on which DNS answers
        out = ["run", "-d", "--pull", "never", "--name", kw["name"], "--label", f"airt.run={h}",
               "--label", "airt.role=relay", "--network", "bridge", "--add-host", f"{PROXY_HOST}:host-gateway"]
        return out + _limits(cfg, memory="128m", pids=64, cpus="0.5") + [
            cfg["image"], "python", RELAY_SCRIPT, "--listen", f"0.0.0.0:{RELAY_PORT}",
            "--upstream", f"{PROXY_HOST}:{int(kw['upstream_port'])}"]
    if kind == "network_connect":
        return ["network", "connect", kw["network"], kw["name"]]
    if kind == "relay_probe":
        return ["exec", kw["name"], "python", RELAY_SCRIPT, "--probe", f"127.0.0.1:{RELAY_PORT}"]
    if kind == "run":
        out = ["run", "--rm", "--pull", "never", "--name", kw["name"], "--label", f"airt.run={h}",
               "--network", kw["network"]] + _limits(cfg)
        out += ["-v", f"{kw['work']}:{WORK_MOUNT}", "-w", WORK_MOUNT]
        for k, v in command_env(kw["proxy_url"]).items():
            out += ["-e", f"{k}={v}"]
        return out + [cfg["image"], *kw["command"]]
    if kind == "kill":
        return ["kill", kw["name"]]
    if kind == "rm_force":
        return ["rm", "-f", *kw["names"]]
    if kind == "ps_run":
        return ["ps", "-a", "--filter", f"label=airt.run={h}", "--format", "{{.Names}}"]
    if kind == "ps_all":
        return ["ps", "-a", "--filter", "label=airt.run", "--format", "{{.Names}}"]
    if kind == "build":
        out = ["build", "-t", cfg["image"], "-f", str(kw["dockerfile"])]
        for k, v in (kw.get("build_args") or {}).items():
            out += ["--build-arg", f"{k}={v}"]
        return out + [str(kw["context"])]
    raise ValueError(f"unknown docker call '{kind}'")


def docker(binary: str, args: list[str], timeout: float = DOCKER_TIMEOUT) -> subprocess.CompletedProcess:
    """Run one docker CLI call (the binary inherits the host environment; the container gets only `-e` values)."""
    try:
        return subprocess.run([binary, *args], capture_output=True, text=True, errors="replace", timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([binary, *args], 124, "", f"docker {args[0]} timed out after {timeout:g}s")
    except OSError as e:
        return subprocess.CompletedProcess([binary, *args], 127, "", f"cannot start docker ({type(e).__name__})")


def _why(p: subprocess.CompletedProcess) -> str:
    text = (p.stderr or p.stdout or "").strip().splitlines()
    return (text[-1] if text else f"exit code {p.returncode}")[:200]


# ----------------------------------------------------------------------------- availability
@dataclass
class Runtime:
    cfg: dict
    binary: str
    image_id: str
    bind: str

    @property
    def image(self) -> str:
        return self.cfg["image"]


def bind_address(binary: str, cfg: dict) -> str:
    """Where the scope proxy listens for the relay. Docker Desktop (Windows, macOS): host loopback is reachable as
    host.docker.internal. Linux: the docker bridge gateway address. Never 0.0.0.0."""
    if sys.platform in ("win32", "darwin"):
        return "127.0.0.1"
    p = docker(binary, argv("bridge_gateway", cfg))
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", p.stdout or "") if p.returncode == 0 else None
    return m.group(1) if m else "172.17.0.1"


def runtime(cfg: dict | None = None) -> Runtime:
    """Docker, its daemon and the image are all there, or `isolation_unavailable`."""
    cfg = cfg or config()
    binary = find_docker(cfg)
    if not binary:
        raise OpError("the sealed runner needs docker but no docker executable was found (set runner.docker in "
                      "config.yaml or put docker on PATH); AIRT will not run commands on the host instead",
                      "isolation_unavailable")
    p = docker(binary, argv("version", cfg), timeout=20)
    if p.returncode != 0:
        raise OpError(f"the docker daemon is not reachable ({_why(p)}); start Docker Desktop. AIRT will not run "
                      "commands on the host instead", "isolation_unavailable")
    p = docker(binary, argv("image_inspect", cfg), timeout=20)
    if p.returncode != 0:
        raise OpError(f"the runner image {cfg['image']} is not present ({_why(p)}); build it with "
                      "setup.ps1 -Runner (setup.sh --runner). AIRT never pulls it", "isolation_unavailable")
    return Runtime(cfg, binary, (p.stdout or "").strip(), bind_address(binary, cfg))


def last_selftest(store: Store, run_id: str) -> dict | None:
    r = store.conn.execute("SELECT ts_utc, payload_json FROM events WHERE run_id=? AND type='runner.selftest' "
                           "ORDER BY id DESC LIMIT 1", (run_id,)).fetchone()
    return {"ts_utc": r["ts_utc"], **json.loads(r["payload_json"])} if r else None


def _age_s(ts: str) -> float:
    return (datetime.now(timezone.utc) - datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds()


def preflight(scope, run_id: str, store: Store) -> Runtime | None:
    """For run_shell: None means host mode (as before). Otherwise the sealed runtime, or an OpError."""
    cfg = config()
    required = scope.autonomy.get("isolation") == "required"
    if cfg["mode"] != "docker":
        if required:
            raise OpError("the manifest requires the sealed runner (autonomy.isolation: required) but runner.mode "
                          "is 'host' in config.yaml. Nothing was run; ask the analyst to set it up (docs/TOOLS.md: Sealed "
                          "runner). Do not retry in host mode", "isolation_unavailable")
        return None
    rt = runtime(cfg)
    if required:
        last = last_selftest(store, run_id)
        if last is None or _age_s(last["ts_utc"]) > SELFTEST_MAX_AGE_S or last.get("image_id") != rt.image_id:
            raise OpError("isolation is required and this run has no passing sealed-runner self-test from the last "
                          f"24 hours with the current image; call runner_selftest --run-id {run_id}", "selftest_required")
        if not last.get("passed"):
            raise OpError("the sealed-runner self-test failed (see evidence " + str(last.get("evidence")) +
                          "); the container is not sealed, so AIRT will not run commands. Tell the analyst",
                          "isolation_unavailable")
    return rt


# ----------------------------------------------------------------------------- one sealed command
class Sealed:
    """Per call: make sure the run's internal network exists, start a relay to this call's scope proxy port, and give
    the command container's argv. The relay is removed on exit; the network stays until cleanup."""

    def __init__(self, rt: Runtime, run_id: str, proxy_port: int):
        self.rt, self.run_id, self.port = rt, run_id, int(proxy_port)
        self.network = network_name(run_id)
        self.hash = run_hash(run_id)
        self.relay = f"airt-relay-{self.hash}-{uuid.uuid4().hex[:8]}"

    @property
    def proxy_url(self) -> str:
        return f"http://{self.relay}:{RELAY_PORT}"

    def _docker(self, kind: str, timeout: float = DOCKER_TIMEOUT, **kw) -> subprocess.CompletedProcess:
        return docker(self.rt.binary, argv(kind, self.rt.cfg, run_hash=self.hash, **kw), timeout)

    def _ensure_network(self) -> None:
        p = self._docker("network_inspect", network=self.network)
        if p.returncode != 0:
            c = self._docker("network_create", network=self.network)
            if c.returncode != 0:
                p = self._docker("network_inspect", network=self.network)      # another worker may have won
                if p.returncode != 0:
                    raise OpError(f"cannot create the sealed network ({_why(c)})", "isolation_unavailable")
            else:
                p = self._docker("network_inspect", network=self.network)
        if (p.stdout or "").strip().lower() != "true":
            raise OpError(f"docker network {self.network} exists but is not --internal; remove it (runner_cleanup) "
                          "and retry. AIRT will not use a network with a route out", "isolation_unavailable")

    def __enter__(self) -> "Sealed":
        self._ensure_network()
        started = self._docker("relay_run", name=self.relay, upstream_port=self.port)
        try:
            if started.returncode != 0:
                raise OpError(f"cannot start the relay container ({_why(started)})", "isolation_unavailable")
            joined = self._docker("network_connect", network=self.network, name=self.relay)
            if joined.returncode != 0:
                raise OpError(f"cannot attach the relay to the sealed network ({_why(joined)})", "isolation_unavailable")
            for _ in range(20):
                if self._docker("relay_probe", timeout=10, name=self.relay).returncode == 0:
                    return self
                time.sleep(0.25)
            raise OpError("the relay container did not start listening", "isolation_unavailable")
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *exc) -> None:
        self._docker("rm_force", names=[self.relay])

    def new_name(self) -> str:
        return f"airt-cmd-{self.hash}-{uuid.uuid4().hex[:8]}"

    def run_args(self, command: list[str], work: Path, name: str) -> list[str]:
        return argv("run", self.rt.cfg, run_hash=self.hash, name=name, network=self.network,
                    proxy_url=self.proxy_url, work=str(work), command=command)

    def popen_argv(self, command: list[str], work: Path, name: str) -> list[str]:
        return [self.rt.binary, *self.run_args(command, work, name)]

    def kill(self, name: str) -> None:
        self._docker("kill", timeout=20, name=name)

    def remove(self, name: str) -> None:
        self._docker("rm_force", timeout=30, names=[name])


# ----------------------------------------------------------------------------- clean-up
def cleanup(run_id: str, cfg: dict | None = None) -> dict:
    """Remove the run's relay and command containers and its network. Idempotent; never raises."""
    out: dict[str, Any] = {"run_id": run_id, "containers_removed": [], "network_removed": False, "notes": []}
    try:
        cfg = cfg or config()
        binary = find_docker(cfg)
        if not binary:
            out["notes"].append("docker not found; nothing to clean")
            return out
        h, net = run_hash(run_id), network_name(run_id)
        ps = docker(binary, argv("ps_run", cfg, run_hash=h))
        names = [n.strip() for n in (ps.stdout or "").splitlines() if n.strip()] if ps.returncode == 0 else []
        if names:
            rm = docker(binary, argv("rm_force", cfg, names=names), timeout=60)
            if rm.returncode == 0:
                out["containers_removed"] = names
            else:
                out["notes"].append(f"could not remove containers ({_why(rm)})")
        if docker(binary, argv("network_inspect", cfg, network=net)).returncode == 0:
            rm = docker(binary, argv("network_rm", cfg, network=net))
            out["network_removed"] = rm.returncode == 0
            if rm.returncode != 0:
                out["notes"].append(f"could not remove {net} ({_why(rm)})")
    except Exception as e:                                   # clean-up must never break complete_run or stop
        out["notes"].append(f"{type(e).__name__}: {str(e)[:150]}")
    return out


def cleanup_if_configured(store: Store, run_id: str) -> None:
    """complete_run and stop call this: nothing happens unless runner.mode is docker."""
    try:
        cfg = config()
        if cfg["mode"] != "docker":
            return
        res = cleanup(run_id, cfg)
        store.emit(run_id, "runner.cleanup", {"containers": len(res["containers_removed"]),
                                              "network_removed": res["network_removed"], "notes": res["notes"][:3]})
    except Exception:
        pass


@op(("run_id",), (), "Remove the sealed runner's containers and internal network for this run (safe to repeat; "
                     "complete_run and stop do it too). Needs docker; does nothing else.")
def runner_cleanup(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        res = cleanup(run_id)
        store.emit(run_id, "runner.cleanup", {"containers": len(res["containers_removed"]),
                                              "network_removed": res["network_removed"], "notes": res["notes"][:3]})
        return res
    finally:
        store.close()


# ----------------------------------------------------------------------------- self-test
def _probe_result(text: str) -> dict | None:
    for line in (text or "").splitlines():
        if line.startswith("AIRT_PROBE_RESULT "):
            try:
                return json.loads(line[len("AIRT_PROBE_RESULT "):])
            except ValueError:
                return None
    return None


def _in_scope_url(scope) -> str:
    for origin in scope.origins:
        for allowed in scope.path_allow:
            url = origin.rstrip("/") + "/" + allowed.lstrip("/").rstrip("*")
            if scope.check_url(url)[0]:
                return url
    raise OpError("no in-scope URL to test with", "bad_manifest")


@op(("run_id",), (), "AUTONOMOUS MODE. Check that the sealed runner really is sealed: in a container, a direct TCP "
                     "connect to 1.1.1.1:443 and to an out-of-scope host name must fail, an out-of-scope URL through the "
                     "scope proxy must get AIRT's 403, and the in-scope target through it must answer. Needs "
                     "runner.mode docker and the run approval; one GET goes to the target. Records evidence; "
                     "`isolation: required` runs need a pass from the last 24 hours before run_shell works.",
    exposure="active")
def runner_selftest(run_id):
    from . import authz
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        if not scope.autonomous:
            raise OpError("the self-test needs autonomous mode (`autonomy: full` in the manifest)", "autonomy_off")
        ok, reason, _ = authz.is_authorized(store, run, "active")
        if not ok:
            raise OpError(f"the self-test needs the analyst's run approval ({reason}); ask them to run "
                          f"`authorize_active --run-id {run_id}`", "active_not_authorized")
        if run["status"] in ("paused", "stopping", "stopped"):
            raise OpError(f"run {run_id} is {run['status']}; nothing runs until it is resumed", "run_not_active")
        ok, why = scope.check_window()
        if not ok:
            raise OpError(why, "out_of_window")
        cfg = config()
        if cfg["mode"] != "docker":
            raise OpError("runner.mode is 'host' in config.yaml; there is no sealed runner to test", "isolation_unavailable")
        rt = runtime(cfg)
        work = store.data_root / "workspace" / run_id
        work.mkdir(parents=True, exist_ok=True)
        target = _in_scope_url(scope)
        checks = []
        with ScopeProxy(scope, bind=rt.bind) as px, Sealed(rt, run_id, px.port) as sealed:
            def probe(*args) -> tuple[dict | None, int]:
                cmd = ["python", "-I", PROBE_SCRIPT, *args]
                p = docker(rt.binary, sealed.run_args(cmd, work, sealed.new_name()), timeout=60)
                return _probe_result(p.stdout), p.returncode

            res, rc = probe("tcp", LEAK_TCP_TARGET[0], str(LEAK_TCP_TARGET[1]))
            checks.append({"name": "direct_tcp_to_ip_fails", "passed": bool(res) and res.get("connected") is False,
                           "detail": f"{LEAK_TCP_TARGET[0]}:{LEAK_TCP_TARGET[1]} -> " + (
                               "connected (LEAK)" if res and res.get("connected") else
                               f"refused ({res.get('error')})" if res else f"no result (exit {rc})")})
            res, rc = probe("tcp", LEAK_DNS_TARGET[0], str(LEAK_DNS_TARGET[1]))
            checks.append({"name": "direct_tcp_to_name_fails", "passed": bool(res) and res.get("connected") is False,
                           "detail": f"{LEAK_DNS_TARGET[0]}:{LEAK_DNS_TARGET[1]} -> " + (
                               "connected (LEAK)" if res and res.get("connected") else
                               f"refused ({res.get('error')})" if res else f"no result (exit {rc})")})
            res, rc = probe("http", BLOCKED_PROBE_URL)
            blocked_ok = bool(res) and res.get("status") == 403 and bool(res.get("blocked")) \
                and any("airt-selftest-blocked.invalid" in b["target"] for b in px.blocked)
            checks.append({"name": "out_of_scope_url_gets_airt_403", "passed": blocked_ok,
                           "detail": f"{BLOCKED_PROBE_URL} -> " + (f"status {res.get('status')}, blocked header "
                                                                   f"{'present' if res.get('blocked') else 'missing'}"
                                                                   if res else f"no result (exit {rc})")})
            res, rc = probe("http", target)
            target_ok = bool(res) and int(res.get("status") or 0) > 0 and not res.get("blocked") and px.allowed >= 1
            checks.append({"name": "in_scope_target_through_proxy_works", "passed": target_ok,
                           "detail": f"{target} -> " + (f"status {res.get('status')}" if res else f"no result (exit {rc})")})
        passed = all(c["passed"] for c in checks)
        observation = {"passed": passed, "checks": checks, "image": rt.image, "image_id": rt.image_id,
                       "network": sealed.network, "proxy_bind": rt.bind, "isolation": "docker"}
        rec = evidence.store_json(store.data_root, observation, adapter="runner_selftest", run_id=run_id, row_id="",
                                  environment=scope.environment, build=run["build"], account_alias="anonymous",
                                  extra={"author": "airt"})
        with store.tx():
            store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                          "row_id", "ts_utc")}, replace=True)
            store.emit(run_id, "runner.selftest", {"passed": passed, "evidence": rec["id"], "image_id": rt.image_id,
                                                   "failed": [c["name"] for c in checks if not c["passed"]]})
        return {"run_id": run_id, "passed": passed, "checks": checks, "evidence_id": rec["id"], "image": rt.image,
                "next_action": "run_shell now works in this run" if passed else
                "the container is NOT sealed: do not run commands; tell the analyst which check failed"}
    finally:
        store.close()


# ----------------------------------------------------------------------------- doctor
def doctor_entries(store: Store | None = None) -> list[dict]:
    try:
        cfg = config()
    except OpError as e:
        return [{"name": "runner", "ok": False, "detail": str(e)}]
    binary = find_docker(cfg)
    if cfg["mode"] != "docker":
        return [{"name": "runner", "ok": True,
                 "detail": "mode host: commands run on this computer and only HTTP(S)_PROXY points them at the scope "
                           "proxy (set runner.mode: docker in config.yaml for the sealed runner); docker "
                           + (f"found at {binary}" if binary else "not found")}]
    out = [{"name": "runner", "ok": True, "detail": f"mode docker, image {cfg['image']}, memory {cfg['memory']}, "
                                                    f"cpus {cfg['cpus']}, pids {cfg['pids']}"}]
    if not binary:
        out.append({"name": "runner:docker", "ok": False, "detail": "docker not found; install Docker Desktop or set runner.docker"})
        return out
    out.append({"name": "runner:docker", "ok": True, "detail": binary})
    p = docker(binary, argv("version", cfg), timeout=15)
    out.append({"name": "runner:daemon", "ok": p.returncode == 0,
                "detail": f"reachable (server {(p.stdout or '').strip()})" if p.returncode == 0
                else f"not reachable: {_why(p)}"})
    if p.returncode != 0:
        return out
    p = docker(binary, argv("image_inspect", cfg), timeout=15)
    out.append({"name": "runner:image", "ok": p.returncode == 0,
                "detail": f"{cfg['image']} present" if p.returncode == 0
                else f"{cfg['image']} missing; build it with setup.ps1 -Runner (setup.sh --runner)"})
    nets = docker(binary, argv("network_ls", cfg), timeout=15)
    boxes = docker(binary, argv("ps_all", cfg), timeout=15)
    left_nets = [n.strip() for n in (nets.stdout or "").splitlines() if n.strip()] if nets.returncode == 0 else []
    left_boxes = [n.strip() for n in (boxes.stdout or "").splitlines() if n.strip()] if boxes.returncode == 0 else []
    runs = []
    if store is not None and (left_nets or left_boxes):
        for r in store.conn.execute("SELECT run_id FROM runs"):
            if any(run_hash(r["run_id"]) in n for n in left_nets + left_boxes):
                runs.append(r["run_id"])
    out.append({"name": "runner:leftovers", "ok": not (left_nets or left_boxes),
                "detail": "none" if not (left_nets or left_boxes) else
                f"{len(left_nets)} sealed network(s), {len(left_boxes)} container(s) left over"
                + (f"; run runner_cleanup --run-id {', '.join(runs)}" if runs else "; remove them with docker rm -f / docker network rm")})
    if store is not None:
        r = store.conn.execute("SELECT run_id, ts_utc, payload_json FROM events WHERE type='runner.selftest' "
                               "ORDER BY id DESC LIMIT 1").fetchone()
        if r:
            pj = json.loads(r["payload_json"])
            out.append({"name": "runner:selftest", "ok": bool(pj.get("passed")),
                        "detail": f"{'passed' if pj.get('passed') else 'FAILED'} at {r['ts_utc']} (run {r['run_id']}, "
                                  f"evidence {pj.get('evidence')})"})
        else:
            out.append({"name": "runner:selftest", "ok": False,
                        "detail": "no self-test recorded yet; start a run and call runner_selftest"})
    return out


# ----------------------------------------------------------------------------- build (setup.ps1 -Runner, setup.sh --runner)
def _recon_catalog() -> dict:
    import yaml
    return yaml.safe_load((Path(__file__).resolve().parent / "catalog" / "recon.yaml").read_text(encoding="utf-8"))


def recon_pins() -> str:
    """`package=exact-version` for each recon tool of the gated container (airt/catalog/recon.yaml)."""
    return " ".join(f"{t['apt']['package']}={t['apt']['version']}" for t in _recon_catalog()["tools"].values())


def apt_snapshot() -> str:
    """The day of the Debian archive the recon packages are installed from (snapshot.debian.org)."""
    return str(_recon_catalog()["apt_snapshot"])


def build(with_tools: bool = False, log=print) -> int:
    from . import toolbelt
    cfg = config()
    binary = find_docker(cfg)
    if not binary:
        log("docker was not found; install Docker Desktop (or set runner.docker in config.yaml), then run setup again")
        return 1
    ctx = tools_context()
    args = {"WITH_TOOLS": "1" if with_tools else "0", "PIP_PINS": " ".join(toolbelt.PIP_PINS.values()),
            "RECON_PINS": recon_pins(), "APT_SNAPSHOT": apt_snapshot()}
    cmd = argv("build", cfg, dockerfile=ctx / "Dockerfile", context=ctx, build_args=args)
    log("docker " + subprocess.list2cmdline(cmd))
    log("(this build pulls the base image python:3.12-slim by the digest in runner/Dockerfile and the Debian packages "
        f"of the recon tools from the archive of {apt_snapshot()[:8]}; docs/TOOLS.md lists every pinned version)")
    return subprocess.run([binary, *cmd]).returncode


def main(argv_=None) -> int:
    a = list(argv_ if argv_ is not None else sys.argv[1:])
    if a[:1] == ["build"]:
        return build(with_tools="--with-tools" in a)
    if a[:1] == ["status"]:
        print(json.dumps(doctor_entries(), indent=1))
        return 0
    print("usage: python -m airt.runner build [--with-tools] | status", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
