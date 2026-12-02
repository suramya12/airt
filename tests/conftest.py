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

KIT = Path(__file__).resolve().parent.parent
PY = sys.executable
SYNTHETIC = KIT / "examples" / "checklist-synthetic.csv"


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
