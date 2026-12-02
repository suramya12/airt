"""Loopback HTTP UI. The fragment unlocks the page; APIs accept only an Authorization header."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import bridge, chat_workers, redact, review_chat as chat
from ..common import OpError, data_root, load_config
from ..providers import PRESETS, _backend, remove_key, save_settings
from ..providers.client import Provider

BOOT_SCRIPT = """(async () => {
  const token = location.hash.slice(1) || sessionStorage.getItem('airt-token');
  if (!token) return;
  const res = await fetch('/app', {headers: {Authorization: 'Bearer ' + token}});
  if (!res.ok) return;
  sessionStorage.setItem('airt-token', token);
  history.replaceState(null, '', '/');
  const html = await res.text();
  document.open(); document.write(html); document.close();
})()"""
BOOT = ('<!doctype html><meta charset="utf-8"><title>AIRT</title>'
        '<p>Open the local chat link printed in the AIRT terminal.</p><script>' + BOOT_SCRIPT + '</script>')
MAX_BODY = 128 * 1024


def _hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def _public_settings():
    cfg = load_config().get("chat") or {}
    return {k: cfg[k] for k in ("provider", "base_url", "model", "max_usd", "max_tokens_per_session",
                                "max_usd_per_run", "max_tokens_per_run", "workers") if k in cfg}


def png(chat_id, evidence_id):
    run_id = chat.transcript(chat_id)[0]["run_id"]
    row = chat.evidence_record(run_id, evidence_id)
    digest = row["sha256"]
    if row["kind"] == "png" and re.fullmatch(r"[a-f0-9]{64}", digest):
        root = data_root().resolve()
        path = root / "evidence" / digest[:2] / (digest + ".png")
        if (path == path.resolve() == (root / row["path"]).resolve() and path.is_file()
                and path.stat().st_size <= 32 * 1024 * 1024):
            data = path.read_bytes()
            if data.startswith(b"\x89PNG\r\n\x1a\n") and hashlib.sha256(data).hexdigest() == digest:
                return data
    raise OpError("PNG unavailable in this run.", "not_found")


def _open_folder(run_id):
    root = data_root().resolve()
    folder = root / "exports" / run_id
    if not chat.RUN_ID.fullmatch(run_id) or folder != folder.resolve() or not folder.is_dir():
        raise OpError("Build the report first.", "not_found")
    if os.name == "nt":
        os.startfile(str(folder))
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(folder)])
    return {"message": "Opened report folder."}


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.token = secrets.token_urlsafe(32)
        self.lock = threading.RLock()
        self.page = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
        js = re.search(r"<script>(.*?)</script>", self.page, re.S)[1]
        css = re.search(r"<style>(.*?)</style>", self.page, re.S)[1]
        self.csp = ("default-src 'none'; connect-src 'self'; img-src blob:; "
                    f"style-src {_hash(css)}; script-src {_hash(BOOT_SCRIPT)} {_hash(js)}; "
                    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        super().__init__(("127.0.0.1", 0), Handler)
        self.host = f"127.0.0.1:{self.server_port}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def headers_for(self, code, mime, size=None):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", self.server.csp)
        if size is not None:
            self.send_header("Content-Length", str(size))
        self.end_headers()

    def respond(self, code, payload, mime="application/json"):
        if mime == "application/json":
            payload = json.dumps(redact.scrub(payload), allow_nan=False)
        data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
        self.headers_for(code, mime, len(data))
        self.wfile.write(data)

    def permitted(self):
        origins = self.headers.get_all("Origin", [])
        if (self.headers.get_all("Host", []) != [self.server.host]
                or origins not in ([], ["http://" + self.server.host])):
            self.respond(403, {"error": "Local origin required."})
            return False
        auth = self.headers.get_all("Authorization", [])
        if len(auth) == 1 and hmac.compare_digest(auth[0].encode(), ("Bearer " + self.server.token).encode()):
            return True
        if self.command == "GET" and self.path == "/":
            self.respond(401, BOOT, "text/html; charset=utf-8")
        else:
            self.respond(401, {"error": "Local chat token required."})
        return False

    def do_GET(self):
        self.handle_api(False)

    def do_POST(self):
        self.handle_api(True)

    def handle_api(self, post):
        if not self.permitted():
            return
        try:
            if not post:
                if self.path in ("/app", "/"):
                    self.respond(200, self.server.page, "text/html; charset=utf-8")
                    return
                if self.path == "/state":
                    with self.server.lock:
                        self.respond(200, {"chat": _public_settings(), "presets": PRESETS, "runs": chat.runs(),
                                           "chats": chat.list_chats(), "keychain": _backend() is not None})
                    return
                parts = self.path.split("/")
                if len(parts) == 3 and parts[1] == "sessions":
                    with self.server.lock:
                        self.respond(200, chat.transcript(parts[2]))
                    return
                if len(parts) == 3 and parts[1] == "spend":
                    with self.server.lock:
                        run_id = chat.transcript(parts[2])[0]["run_id"]
                        self.respond(200, {"spend": chat.run_spend_view(run_id),
                                           "workers": chat_workers.workers_view(parts[2])})
                    return
                if len(parts) == 4 and parts[1] == "evidence":
                    self.respond(200, png(parts[2], parts[3]), "image/png")
                    return
                raise OpError("Unknown route.", "not_found")
            if self.headers.get_content_type() != "application/json":
                self.respond(415, {"error": "JSON required."})
                return
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or self.headers.get("Transfer-Encoding") or not lengths[0].isdigit():
                self.respond(400, {"error": "Invalid request length."})
                return
            size = int(lengths[0])
            if size > MAX_BODY:
                self.respond(413, {"error": "Request too large."})
                return
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError
            with self.server.lock:
                if self.path == "/chat":
                    self.stream_chat(body)
                else:
                    self.respond(200, self.action(body))
        except OpError as exc:
            self.respond(404 if exc.code == "not_found" else 400, {"error": str(exc), "code": exc.code})
        except (ValueError, TypeError, KeyError, RecursionError):
            self.respond(400, {"error": "Invalid request."})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self.respond(500, {"error": "Local operation failed."})

    def action(self, body):
        if self.path in ("/settings", "/models"):
            key = body.get("key", "")
            if not isinstance(key, str):
                raise ValueError
            redact.register(key)
            config = {k: body.get(k, "") for k in ("provider", "base_url", "model")}
            if self.path == "/models":
                return {"models": Provider(config, key).models(test_key=True)}
            return save_settings(**config, key=key)
        if self.path == "/remove-key":
            return remove_key(body["provider"])
        if self.path == "/sessions":
            return {"id": chat.new_chat(body.get("run_id", ""))}
        if self.path == "/panel":
            run_id = chat.transcript(body["id"])[0]["run_id"]
            action = body.get("action", "status")
            if not run_id:
                raise OpError("Choose a run for this chat.", "wrong_run")
            if action == "open_folder":
                return _open_folder(run_id)
            if action == "build_report":
                ok, result = bridge.invoke("build_report", {"run_id": run_id})
            elif action in {"status", "waiting", "list_findings", "coverage_status"}:
                ok, result = chat.review_op(run_id, action, {})
            else:
                raise OpError("Unknown panel action.", "not_found")
            if not ok:
                raise OpError(result["error"], result["code"])
            return result
        raise OpError("Unknown route.", "not_found")

    def stream_chat(self, body):
        chat_id, text = body["id"], body["text"]
        chat.chat_path(chat_id)
        self.headers_for(200, "application/x-ndjson; charset=utf-8")
        connected = True

        def emit(event):
            nonlocal connected
            if connected:
                try:
                    self.wfile.write((json.dumps(redact.scrub(event)) + "\n").encode())
                    self.wfile.flush()
                except OSError:
                    connected = False
            return connected

        try:
            chat.send(chat_id, text, emit)
        except OpError as exc:
            emit({"type": "error", "text": str(exc)})
        except Exception:
            emit({"type": "error", "text": "Chat interrupted. Reopen the session to review saved messages."})


def serve():
    with LocalServer() as server:
        link = f"http://{server.host}/#{server.token}"
        print(f"Local AIRT chat (Ctrl+C to close)\n{link}", flush=True)
        webbrowser.open(link)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
