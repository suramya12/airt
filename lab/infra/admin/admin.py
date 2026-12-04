"""Lab target: a device administration console. Planted: it is reachable by everyone on the network and still
has the vendor's default sign-in (HTTP Basic, user and password both `admin`)."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER, PASSWORD = "admin", "admin"
PAGE = ("<!doctype html><html><head><title>Device administration</title></head><body><h1>Device administration"
        "</h1><p>Signed in as {user}.</p><ul><li>Firmware 2.4.1</li><li>Uptime 41 days</li></ul></body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "LabDevice/2.4.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        given = self.headers.get("Authorization") or ""
        try:
            user, _, password = base64.b64decode(given.split(" ", 1)[1]).decode("utf-8", "replace").partition(":")
        except (IndexError, ValueError):
            user = password = None
        if given.lower().startswith("basic ") and (user, password) == (USER, PASSWORD):
            body, status = PAGE.format(user=USER).encode(), 200
        else:
            body, status = b"Sign-in required.\n", 401
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Device administration"')
        self.send_header("Content-Type", "text/html; charset=utf-8" if status == 200 else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
