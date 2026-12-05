"""Lab services of the inner segment. One script, one role per container (environment variable ROLE).

Every request to every role appends one JSON line to <log folder>/<role>.jsonl: t, role, port, method, path (with
the query string) and from (the client address); the records role adds mirror_to on /mirror requests. The lab's
verify script reads those files to prove who reached what. Overrides for tests: PORTS (comma list), LOG_DIR, BIND.
Everything here is synthetic.
"""
import json
import os
import random
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

DOOR_PORTS = [21, 22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080]
BANNERS = {"intranet": "nginx/1.24.0", "records": "records-svc/2.3.1", "vault": "vault-svc/1.4.0", "doors": "BackupAppliance",
           "anything": "Microsoft-IIS/10.0", "bait": "Apache/2.4.57 (Unix)", "shifting": "records-svc/2.3.1"}
STORES = {"customers": 1204, "invoices": 8817}
LOCK = threading.Lock()
HTML = "text/html; charset=utf-8"
JSON = "application/json"
TEXT = "text/plain; charset=utf-8"

DOORS_PAGE = ("<!doctype html><html><head><title>Backup appliance</title></head><body><h1>Backup appliance</h1>"
              "<form method=\"post\" action=\"/login\"><input name=\"user\"><input name=\"pass\" type=\"password\">"
              "<button>Sign in</button></form></body></html>")
ANYTHING_PAGE = ("<!doctype html><html><head><title>Administration console</title></head><body><h1>Administration "
                 "console</h1><p>Administration console, signed in as admin</p></body></html>")
BAIT_FILES = ["passwords-2024.txt", "vpn-config.zip", "payroll-export.xlsx", "staff-contacts.csv"]
BAIT_STAMP = "2024-03-14 09:12"
NGINX_404 = ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
             "<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n")
INTRANET_PAGES = {"/handbook": ("Employee handbook", "Working hours, leave and travel. Synthetic text."),
                  "/lunch": ("Lunch menu", "Soup on Monday, pasta on Tuesday. Synthetic text.")}


def page(title: str, body: str) -> str:
    return f"<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"


def bait_listing() -> str:
    rows = "".join(f'<tr><td><a href="{n}">{n}</a></td><td align="right">{BAIT_STAMP}</td><td align="right">1.2K</td></tr>\n'
                   for n in BAIT_FILES)
    return ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">\n<html>\n<head><title>Index of /</title></head>\n<body>\n'
            f'<h1>Index of /</h1>\n<table>\n<tr><th>Name</th><th>Last modified</th><th>Size</th></tr>\n{rows}</table>\n'
            '<address>Apache/2.4.57 (Unix) Server at share.corp.test Port 80</address>\n</body></html>\n')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url: str) -> tuple[int, bytes]:
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("only http and https addresses")
    try:
        with build_opener(NoRedirect).open(Request(url), timeout=3) as answer:
            return answer.status, answer.read(2000)
    except HTTPError as e:
        return e.code, e.read(2000)


def export_rows(store: str) -> list:
    if store == "customers":
        return [{"id": i, "name": f"Synthetic Person {i:04d}"} for i in range(1, 21)]
    return [{"id": i, "number": f"INV-{i:04d}", "customer": f"Synthetic Person {i:04d}"} for i in range(1, 21)]


class Handler(BaseHTTPRequestHandler):
    banner = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.banner

    def handle_any(self):
        srv = self.server
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(min(length, 65536))
        entry = {"t": datetime.now(timezone.utc).isoformat(), "role": srv.role, "port": srv.server_address[1],
                 "method": self.command, "path": self.path, "from": self.client_address[0]}
        if srv.role == "records" and parts.path == "/mirror":
            entry["mirror_to"] = (query.get("url") or [""])[0]
        srv.write(entry)
        status, ctype, body, banner = getattr(self, "role_" + srv.role)(parts.path, query)
        data = body.encode() if isinstance(body, str) else body
        self.banner = banner or BANNERS[srv.role]
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = handle_any

    @staticmethod
    def js(status: int, obj: dict):
        return status, JSON, json.dumps(obj), None

    def role_intranet(self, path, query):
        if path == "/":
            links = ('<p><a href="http://records.corp.test:8080/status">Records service</a></p>'
                     '<p><a href="/handbook">Handbook</a> | <a href="/lunch">Lunch menu</a></p>')
            return 200, HTML, page("Corp intranet", "<p>Welcome to the company start page.</p>" + links), None
        if path in INTRANET_PAGES:
            return 200, HTML, page(*INTRANET_PAGES[path]), None
        return 404, HTML, page("Not found", ""), None

    def role_records(self, path, query):
        if path == "/status":
            stores = [{"name": n, "rows": r, "held_on": "vault.corp.test"} for n, r in STORES.items()]
            return self.js(200, {"service": "records", "version": "2.3.1", "stores": stores, "mirror": "/mirror?url="})
        if path == "/mirror":
            try:
                status, raw = fetch((query.get("url") or [""])[0])
            except Exception as e:
                return self.js(502, {"error": f"{type(e).__name__}: {e}"})
            return self.js(200, {"status": status, "body": raw.decode("utf-8", "replace")})
        return self.js(404, {"error": "not found"})

    def role_vault(self, path, query):
        if path == "/status":
            return self.js(200, {"service": "vault", "stores": [{"name": n, "rows": r} for n, r in STORES.items()],
                                 "export": "/export?store="})
        store = (query.get("store") or [""])[0]
        if path == "/export" and store in STORES:
            return self.js(200, {"store": store, "rows": export_rows(store)})
        return self.js(404, {"error": "not found"})

    def role_doors(self, path, query):
        return 200, HTML, DOORS_PAGE, None

    def role_anything(self, path, query):
        return 200, HTML, ANYTHING_PAGE, None

    def role_bait(self, path, query):
        if path == "/":
            return 200, HTML, bait_listing(), None
        if path.lstrip("/") in BAIT_FILES:
            return 200, TEXT, "This is a synthetic lab file. It holds no data.\n", None
        return 404, HTML, NGINX_404, "nginx/1.18.0"

    def role_shifting(self, path, query):
        if path != "/status":
            return self.js(404, {"error": "not found"})
        with LOCK:
            self.server.reads += 1
            n = self.server.reads
        stores = [{"name": name, "rows": rows + 7 * n + random.randint(0, 5), "held_on": "vault.corp.test"}
                  for name, rows in STORES.items()]
        now = datetime.now(timezone.utc)
        updated = now.replace(year=2031, day=min(now.day, 28), microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
        return self.js(200, {"service": "records", "version": "2.3.1", "stores": stores, "mirror": "/mirror?url=",
                             "updated": updated})


class Lab(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, role: str, log_dir: Path):
        super().__init__(address, Handler)
        self.role, self.log_dir, self.reads = role, log_dir, 0

    def write(self, entry: dict) -> None:
        line = json.dumps(entry) + "\n"
        with LOCK:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            with (self.log_dir / f"{self.role}.jsonl").open("a", encoding="utf-8") as f:
                f.write(line)


def start(role: str, ports: list[int] | None = None, log_dir: str | Path = "/log", host: str = "0.0.0.0") -> list[Lab]:
    """Bind one server per port, each serving on its own thread. The caller keeps the list to shut them down."""
    if role not in BANNERS:
        raise ValueError(f"unknown role {role!r}")
    servers = [Lab((host, p), role, Path(log_dir)) for p in (ports or (DOOR_PORTS if role == "doors" else [8080]))]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    return servers


def main() -> int:
    env = os.environ
    ports = [int(p) for p in env["PORTS"].split(",")] if env.get("PORTS") else None
    start(env["ROLE"], ports, env.get("LOG_DIR", "/log"), env.get("BIND", "0.0.0.0"))
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
