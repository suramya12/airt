"""doctor (chat clients, scanner port probing), fixtures only on request for Burp and newman,
ZAP plugin-id mapping, and the setup / launcher scripts."""
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from airt import findings, ops
from airt.adapters import http as scanner_http
from airt.common import OpError

from .conftest import KIT, start_args
from .test_authz import authorize


def serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def handler(routes):
    """routes: path prefix -> (status, content-type, body)."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            for prefix, (code, ctype, body) in routes.items():
                if self.path.startswith(prefix):
                    break
            else:
                code, ctype, body = 404, "text/plain", "not found"
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return H


@pytest.fixture
def scanners(monkeypatch):
    """Fake local scanner listeners; PORTS is pointed at them."""
    servers = {
        "zap_open": serve(handler({"/JSON/core/view/version": (200, "application/json", '{"version":"2.17.1"}')})),
        "zap_key": serve(handler({"/JSON/": (400, "application/json", '{"code":"bad_api_key","message":"Bad API key"}')})),
        "burp_proxy": serve(handler({"/": (200, "text/html", "<html><title>Burp Suite Community Edition</title></html>")})),
        "burp_rest": serve(handler({"/v0.1/": (200, "application/json", "{}")})),
        "other": serve(handler({})),
    }
    ports = {k: s.server_address[1] for k, s in servers.items()}
    with socket_free_port() as closed:
        ports["closed"] = closed
    monkeypatch.setattr(scanner_http, "PORTS", tuple(ports.values()))
    yield ports
    for s in servers.values():
        s.shutdown()
        s.server_close()


class socket_free_port:
    def __enter__(self):
        import socket
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        return self.s.getsockname()[1]

    def __exit__(self, *a):
        self.s.close()


def test_identify_names_each_tool(scanners):
    got = {r["port"]: r for r in scanner_http.probe_scanners()}
    assert got[scanners["zap_open"]]["tool"] == "zap" and got[scanners["zap_open"]]["api_key_required"] is False
    assert got[scanners["zap_key"]]["tool"] == "zap" and got[scanners["zap_key"]]["api_key_required"] is True
    assert "API key required" in got[scanners["zap_key"]]["detail"]
    assert got[scanners["burp_proxy"]]["tool"] == "burp_proxy"
    assert got[scanners["burp_rest"]]["tool"] == "burp_rest"
    assert got[scanners["other"]]["tool"] == "unknown"
    assert scanners["closed"] not in got
    assert scanner_http.PORTS != (8080, 8081, 8090, 8888, 1337)          # patched for this test only


def test_default_probe_ports():
    import importlib
    assert importlib.reload(scanner_http).PORTS == (8080, 8081, 8090, 8888, 1337)


def fake_cli(tmp_path, name, output):
    exe = tmp_path / ("%s.cmd" % name if os.name == "nt" else name)
    exe.write_text(f"@echo {output}\r\n" if os.name == "nt" else f"#!/bin/sh\necho '{output}'\n", encoding="utf-8")
    exe.chmod(0o755)
    return exe


def test_doctor_lists_all_chat_clients_and_scanners(scanners, tmp_path, monkeypatch, workspace):
    workspace()
    fake_cli(tmp_path, "codex", "Logged in using ChatGPT")
    fake_cli(tmp_path, "claude", "2.0")
    fake_cli(tmp_path, "newman", "6.2.1")                 # a real newman can take longer than the probe allows
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("AIRT_ZAP_ADDR", "http://127.0.0.1:9")                     # configured address is dead
    monkeypatch.setenv("AIRT_BURP_ADDR", "http://127.0.0.1:9")
    monkeypatch.delenv("AIRT_ADAPTER_FIXTURES", raising=False)
    out = ops.call("doctor", {})
    chat = next(c for c in out["checks"] if c["name"] == "chat_client")
    assert chat["ok"] and chat["clients"][0].startswith("codex (") and "claude code" in chat["clients"]
    assert len(chat["clients"]) >= 2 and all(c in chat["detail"] for c in chat["clients"])
    opt = {o["name"]: o for o in out["optional"]}
    assert str(scanners["zap_open"]) in opt["zap"]["detail"] and "set zap.addr" in opt["zap"]["detail"]
    assert opt["zap"]["mode"] == "unavailable" and not opt["zap"]["ok"]
    assert "Burp REST API found" in opt["burp"]["detail"] and str(scanners["burp_rest"]) in opt["burp"]["detail"]
    ports = opt["scanner_ports"]
    assert ports["ok"] and {r["tool"] for r in ports["found"]} == {"zap", "burp_proxy", "burp_rest", "unknown"}
    assert "newman not installed" in opt["postman"]["detail"] or opt["postman"]["ok"]
    assert "burp_community" not in opt                                           # a REST API was found as well


def test_doctor_reports_burp_community_when_only_the_proxy_answers(tmp_path, monkeypatch, workspace):
    workspace()
    proxy = serve(handler({"/": (200, "text/html", "Burp Suite Community Edition")}))
    try:
        monkeypatch.setattr(scanner_http, "PORTS", (proxy.server_address[1],))
        monkeypatch.setenv("PATH", str(tmp_path))                                # no newman, no CLI clients
        monkeypatch.setenv("AIRT_ZAP_ADDR", "http://127.0.0.1:9")
        monkeypatch.setenv("AIRT_BURP_ADDR", "http://127.0.0.1:9")
        out = ops.call("doctor", {})
    finally:
        proxy.shutdown()
        proxy.server_close()
    opt = {o["name"]: o for o in out["optional"]}
    assert "Burp Community detected (proxy only): no scanner API" in opt["burp_community"]["detail"]
    assert "npm i -g newman" in opt["postman"]["detail"] and "collection" in opt["postman"]["detail"]
    assert "start ZAP" in opt["zap"]["detail"]


# ---- fixtures only on request (Burp, newman)
def test_burp_and_newman_need_fixture_opt_in(workspace, tmp_path, monkeypatch):
    ws = workspace()
    monkeypatch.delenv("AIRT_ADAPTER_FIXTURES", raising=False)
    monkeypatch.setenv("AIRT_BURP_ADDR", "http://127.0.0.1:9")
    monkeypatch.setenv("PATH", str(tmp_path))                                    # no newman
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    collection = tmp_path / "c.json"
    collection.write_text("{}", encoding="utf-8")
    for name, extra in (("burp_scan", {}), ("newman_run", {"collection_path": str(collection)})):
        with pytest.raises(OpError) as err:
            ops.call(name, {"run_id": run_id, **extra})
        assert err.value.code == "tool_unavailable", name
    assert "AIRT_BURP_ADDR" in str(_err(lambda: ops.call("burp_scan", {"run_id": run_id})))
    assert "npm i -g newman" in str(_err(lambda: ops.call("newman_run", {"run_id": run_id,
                                                                         "collection_path": str(collection)})))
    out = ops.call("burp_scan", {"run_id": run_id, "allow_fixture": True})
    assert out["mode"] == "fixture"
    out = ops.call("newman_run", {"run_id": run_id, "collection_path": str(collection), "allow_fixture": "true"})
    assert out["mode"] == "fixture"


def _err(fn):
    with pytest.raises(OpError) as err:
        fn()
    return err.value


# ---- ZAP plugin ids -> checklist checks
def test_zap_plugin_mapping():
    expect = {"10035": "hsts", "10010": "cookie-httponly", "10011": "cookie-secure",
              "10015": "cache-control", "10049": "cache-control"}
    for ref, check in expect.items():
        assert findings.check_for(ref, None) == check
    for ref in ("10020", "10021", "10038", "10055", "10054", "10036", "10037", "10202"):
        assert findings.check_for(ref, None) is None       # no catalog check covers these; not force-mapped
    data = yaml.safe_load((KIT / "airt" / "catalog" / "findings-map.yaml").read_text(encoding="utf-8"))
    from airt.checklist import mapping
    assert set(data["by_tool_ref"].values()) <= set(mapping.load_checks())


# ---- setup and launcher scripts
def test_setup_scripts_document_and_honour_the_new_switches():
    ps = (KIT / "setup.ps1").read_text(encoding="utf-8")
    for text in ("[switch]$NoIntegrate", "[switch]$Portable", "AIRT_NO_INTEGRATE", "AIRT_PORTABLE",
                 "PLAYWRIGHT_BROWSERS_PATH", ".browsers", "PIP_NO_CACHE_DIR", "data_root", ".data"):
        assert text in ps, text
    assert ps.index("$env:PLAYWRIGHT_BROWSERS_PATH") < ps.index("playwright install chromium")
    sh = (KIT / "setup.sh").read_text(encoding="utf-8")
    for text in ("AIRT_NO_INTEGRATE", "AIRT_PORTABLE", "PLAYWRIGHT_BROWSERS_PATH", "PIP_NO_CACHE_DIR", "data_root"):
        assert text in sh, text
    assert (KIT / "airt.ps1").read_text(encoding="utf-8").count("PLAYWRIGHT_BROWSERS_PATH") == 1
    assert 'PLAYWRIGHT_BROWSERS_PATH="$kit/.browsers"' in (KIT / "airt.sh").read_text(encoding="utf-8")
    ignored = (KIT / ".gitignore").read_text(encoding="utf-8").split()
    assert {".browsers/", ".data/", ".pt/", ".codex-specs/"} <= set(ignored)


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh not available")
def test_shell_scripts_parse():
    for name in ("setup.sh", "airt.sh"):
        assert subprocess.run(["sh", "-n", str(KIT / name)], capture_output=True).returncode == 0, name


@pytest.mark.skipif(sys.platform != "win32", reason="PowerShell parser check is Windows only")
def test_powershell_scripts_parse():
    ps = shutil.which("powershell")
    # PowerShell treats bare paths after -Command as code. Pass only the parser expression.
    script = ("foreach ($f in 'setup.ps1', 'airt.ps1') { $e = $null; "
              "[void][System.Management.Automation.Language.Parser]::ParseFile("
              "[IO.Path]::GetFullPath($f), [ref]$null, [ref]$e); "
              "if ($e) { $e | ForEach-Object { $_.Message }; exit 1 } }")
    run = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", script],
                         cwd=KIT, capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh not available")
def test_portable_setup_sh_writes_data_root(tmp_path):
    kit = tmp_path / "kit"
    kit.mkdir()
    for name in ("setup.sh", "airt.sh", "requirements.lock", "requirements-api.txt"):
        shutil.copy(KIT / name, kit / name)
    (kit / ".venv" / "bin").mkdir(parents=True)
    py = kit / ".venv" / "bin" / "python"
    py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    py.chmod(0o755)
    env = dict(os.environ, AIRT_PORTABLE="1", AIRT_NO_INTEGRATE="1", AIRT_NO_API="1")
    subprocess.run(["sh", str(kit / "setup.sh")], env=env, capture_output=True, check=True)
    cfg = yaml.safe_load((kit / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["data_root"].endswith("/kit/.data")
    subprocess.run(["sh", str(kit / "setup.sh")], env=env, capture_output=True, check=True)     # idempotent
    assert (kit / "config.yaml").read_text(encoding="utf-8").count("data_root") == 1
