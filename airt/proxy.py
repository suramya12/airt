"""Scope proxy: a local HTTP/HTTPS forward proxy that lets traffic out only to the manifest's scope.

Shell commands and pentest tools run in autonomous mode get HTTP_PROXY/HTTPS_PROXY pointing here.
- Plain HTTP: the full URL is checked (origin, path_allow/path_deny, window). Responses that
  redirect out of scope are passed back unchanged, but the next request to that place is refused.
- HTTPS (CONNECT): only host:port is visible without decrypting, so the check is the origin.
- A host that resolves to an address the manifest excludes is refused, and the connection goes only to an
  address that passed the check.
  Paths inside an allowed origin are not visible here (documented limit). An open tunnel is closed once the
  engagement window ends.
- Upstream mode (`upstream="http://127.0.0.1:8080"`, used when Burp chaining is on): the scope check
  below still runs first; only a request that passes is handed on. CONNECT is forwarded as CONNECT to
  the upstream proxy and absolute-URI HTTP requests are forwarded to it, so the analyst sees them in
  Burp's history. A request that fails the check never reaches the upstream.
- Binds to 127.0.0.1 by default; the sealed runner (airt/runner.py) passes the docker bridge gateway on Linux. Never 0.0.0.0.
- Everything else, and any refusal, gets a 403 with an X-AIRT-Blocked header; every decision is
  logged as an event. Tools that ignore proxy settings bypass this (documented limit on Windows).
"""
from __future__ import annotations

import select
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from .common import OpError
from .scope import ExcludedAddress, checked_connect, origin_of

TUNNEL_IDLE_S = 120


class _Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class ScopeProxy:
    def __init__(self, scope, on_event=None, max_requests: int | None = None, upstream: str | None = None,
                 bind: str = "127.0.0.1"):
        if bind in ("", "0.0.0.0", "::", "0:0:0:0:0:0:0:0"):  # noqa: S104
            raise OpError("the scope proxy never listens on all interfaces", "bad_input")
        self.scope, self.on_event = scope, on_event or (lambda kind, data: None)
        up = urlsplit(upstream) if upstream else None
        self.upstream = (up.hostname, up.port or 8080) if up else None
        self.max_requests, self.count = max_requests, 0
        self.allowed, self.blocked = 0, []
        self._lock = threading.Lock()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _deny(self, target, why):
                proxy._record(False, self.command, target, why)
                body = f"AIRT scope proxy blocked this request: {why}\n".encode()
                self.send_response(403, "Blocked by AIRT scope")
                self.send_header("X-AIRT-Blocked", why[:200])
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def do_CONNECT(self):
                host, _, port = self.path.rpartition(":")
                target = f"https://{host.strip('[]')}:{port or 443}"
                ok, why = proxy.check(target, connect=True)
                if not ok:
                    return self._deny(self.path, why)
                try:
                    up = proxy._dial(host.strip("[]"), int(port or 443))
                    if proxy.upstream:
                        _upstream_connect(up, self.path)
                except ExcludedAddress as e:
                    return self._deny(self.path, str(e))
                except OSError as e:
                    return self._deny(self.path, f"upstream unreachable ({type(e).__name__})")
                except OpError as e:
                    return self._deny(self.path, str(e))
                proxy._record(True, "CONNECT", self.path, "in scope (origin)" + (", via upstream proxy" if proxy.upstream else ""))
                self.send_response(200, "Connection Established")
                self.end_headers()
                self.close_connection = True
                _pipe(self.connection, up, lambda: proxy.scope.check_window()[0])

            def _forward(self):
                url = self.path
                if not url.lower().startswith("http://"):
                    return self._deny(url, "only absolute http:// URLs or CONNECT are proxied")
                ok, why = proxy.check(url)
                if not ok:
                    return self._deny(url, why)
                p = urlsplit(url)
                try:
                    up = proxy._dial(p.hostname or "", p.port or 80)
                except ExcludedAddress as e:
                    return self._deny(url, str(e))
                except OSError as e:
                    return self._deny(url, f"upstream unreachable ({type(e).__name__})")
                proxy._record(True, self.command, url, "in scope" + (", via upstream proxy" if proxy.upstream else ""))
                path = url if proxy.upstream else (p.path or "/") + (f"?{p.query}" if p.query else "")
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                lines = [f"{self.command} {path} HTTP/1.1"]
                for k, v in self.headers.items():
                    if k.lower() not in ("proxy-connection", "proxy-authorization", "connection", "keep-alive"):
                        lines.append(f"{k}: {v}")
                lines.append("Connection: close")
                up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
                self.close_connection = True
                _pipe(self.connection, up)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward

        self._srv = _Server((bind, 0), Handler)
        self.port = self._srv.server_address[1]
        self.url = f"http://{bind}:{self.port}"
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def check(self, url: str, connect: bool = False) -> tuple[bool, str]:
        if connect:
            o = origin_of(url)
            if o is None or (o not in self.scope.origins and o not in self.scope.idps):
                return False, f"origin {o or url} not in approved scope"
        else:
            ok, why = self.scope.check_url(url)
            if not ok:
                return False, why
        excluded = self.scope.excluded_address(url)
        if excluded:
            return False, excluded
        ok, why = self.scope.check_window()
        if not ok:
            return False, why
        with self._lock:
            if self.max_requests is not None and self.count >= self.max_requests:
                return False, "request budget exhausted"
            self.count += 1
        return True, "in scope"

    def _dial(self, host: str, port: int) -> socket.socket:
        """Connect to the upstream proxy, or to the target at an address the manifest does not exclude."""
        if self.upstream:
            return socket.create_connection(self.upstream, timeout=15)
        if self.scope.net.ex_nets:
            return checked_connect(self.scope)((host, port), 15)
        return socket.create_connection((host, port), timeout=15)

    def _record(self, allowed, method, target, why):
        with self._lock:
            if allowed:
                self.allowed += 1
            else:
                self.blocked.append({"method": method, "target": str(target)[:300], "reason": why})
        self.on_event("allowed" if allowed else "blocked", {"method": method, "target": str(target)[:300], "reason": why})

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()


def _upstream_connect(up: socket.socket, target: str) -> None:
    """Ask the upstream proxy for a tunnel to host:port; OpError if it does not answer 200."""
    up.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("latin-1"))
    head = b""
    while not head.endswith(b"\r\n\r\n") and len(head) < 8192:
        ch = up.recv(1)
        if not ch:
            break
        head += ch
    parts = head.split(b" ", 2)
    if len(parts) < 2 or parts[1] != b"200":
        up.close()
        raise OpError(f"upstream proxy refused the tunnel ({parts[1].decode('latin-1') if len(parts) > 1 else 'no answer'})")


def _pipe(a: socket.socket, b: socket.socket, still_open=None) -> None:
    """Relay both ways until a side closes or idles out; with still_open, stop (checked once a second) when it says no."""
    socks = [a, b]
    last_data = last_check = time.monotonic()
    try:
        while True:
            r, _, x = select.select(socks, [], socks, 1.0 if still_open else TUNNEL_IDLE_S)
            now = time.monotonic()
            if x:
                break
            if still_open and now - last_check >= 1.0:
                last_check = now
                if not still_open():
                    break
            if not r:
                if still_open and now - last_data < TUNNEL_IDLE_S:
                    continue
                break
            last_data = now
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
