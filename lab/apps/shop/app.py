"""Lab target `shop` (Python standard library, SQLite). Synthetic data, vulnerable on purpose.

Planted, one per route (lab/ground-truth.yaml is the list the benchmark scores against):
  /products   the category filter is put into the SQL text as it is
  /search     the search term is written into the page as it is
  /orders/N   any signed-in user reads any order
  /go         redirects to whatever address `next` names
  every page  loads /static/jquery-1.8.3.min.js, a stub whose banner names an old jQuery (no library code)
  /static/config.js   (linked from the home page) holds a made-up cloud key pair, built below from pieces
Not a weakness: /sandbox/notes, a small in-memory notes store that the engagement manifest approves for proof
markers. It touches no other data of the shop.
"""
import html
import json
import os
import secrets
import sqlite3
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

SEED = json.loads(Path(os.environ.get("LAB_SEED", "/srv/seed.json")).read_text(encoding="utf-8"))["users"]
LOCK = threading.Lock()
SESSIONS: dict[str, str] = {}
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products (id INTEGER PRIMARY KEY, category TEXT, name TEXT, price TEXT);
INSERT INTO products VALUES (1, 'tea', 'Assam, 250 g', '6.40'), (2, 'tea', 'Sencha, 100 g', '8.90'),
                            (3, 'coffee', 'House blend, 500 g', '11.50'), (4, 'coffee', 'Decaf, 250 g', '7.20');
CREATE TABLE orders (id INTEGER PRIMARY KEY, owner TEXT, item TEXT, address TEXT);
INSERT INTO orders VALUES (1001, 'user-a', 'Assam, 250 g', '1 Example Road, Testville'),
                          (2002, 'user-b', 'House blend, 500 g', '2 Sample Street, Mockton');
CREATE TABLE staff_notes (id INTEGER PRIMARY KEY, note TEXT);
INSERT INTO staff_notes VALUES (1, 'synthetic internal note: supplier margin table lives in the back office');
""")
# Made-up cloud key pair, joined at start-up so that no source file holds a whole key. Both are obviously fake.
FAKE_KEY_ID = "".join(["AKIA", "LABFAKEKEY", "000000"])
FAKE_SECRET = "".join(["FakeLabKeyFakeLabKey", "FakeLabKeyFakeLabKey"])
CONFIG_JS = ("// Lab shop client settings (synthetic).\n"
             "window.SHOP_CONFIG = {\n"
             '  apiBase: "/",\n'
             '  awsRegion: "eu-west-1",\n'
             '  awsAccessKeyId: "' + FAKE_KEY_ID + '",\n'
             '  awsSecretAccessKey: "' + FAKE_SECRET + '"\n'
             "};\n").encode("utf-8")
JQUERY_STUB = (b"/*! jQuery JavaScript Library v1.8.3 (lab stub, no library code) */\n"
               b"window.jQuery = window.$ = function () {};\n")
LIBRARY = "/static/jquery-1.8.3.min.js"
NOTES: dict[int, str] = {}          # the marker sandbox: id -> text, in memory only
NOTES_MAX, NOTE_CHARS = 50, 2000
NOTE_COUNTER = [0]
NAV = ('<p><a href="/">Home</a> | <a href="/products?category=tea">Tea</a> | <a href="/products?category=coffee">'
       'Coffee</a> | <a href="/orders">My orders</a> | <a href="/login">Sign in</a> | '
       '<a href="/go?next=/products%3Fcategory%3Dtea">Offer of the week</a></p>'
       '<form action="/search"><input name="q" placeholder="Search"><button>Search</button></form>')


def page(title: str, body: str) -> bytes:
    return (f"<!doctype html><html><head><title>{html.escape(title)} - Lab shop</title>"
            f'<script src="{LIBRARY}"></script></head><body>'
            f"<h1>{html.escape(title)}</h1>{NAV}{body}</body></html>").encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "LabShop/1.0"

    def log_message(self, *args):
        pass

    def user(self) -> str | None:
        jar = SimpleCookie(self.headers.get("Cookie") or "")
        return SESSIONS.get(jar["shop_sid"].value) if "shop_sid" in jar else None

    def send(self, status: int, body: bytes, headers: dict | None = None,
             ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, data: dict) -> None:
        self.send(status, json.dumps(data).encode("utf-8"), ctype="application/json")

    @staticmethod
    def note_id(path: str) -> int:
        tail = path.rsplit("/", 1)[1]
        return int(tail) if tail.isdigit() and len(tail) < 9 else -1

    def do_DELETE(self):
        path = urlsplit(self.path).path
        if not path.startswith("/sandbox/notes/"):
            return self.send(404, page("Not found", ""))
        with LOCK:
            gone = NOTES.pop(self.note_id(path), None)
        if gone is None:
            return self.send_json(404, {"error": "not found"})
        return self.send_json(200, {"deleted": self.note_id(path)})

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = url.path
        if path == "/":
            return self.send(200, page("Welcome", "<p>Tea and coffee, synthetic prices.</p>"
                                                  '<script src="/static/config.js"></script>'))
        if path == LIBRARY:
            return self.send(200, JQUERY_STUB, ctype="application/javascript")
        if path == "/static/config.js":
            return self.send(200, CONFIG_JS, ctype="application/javascript")
        if path.startswith("/sandbox/notes/"):
            with LOCK:
                text = NOTES.get(self.note_id(path))
            if text is None:
                return self.send_json(404, {"error": "not found"})
            return self.send_json(200, {"id": self.note_id(path), "text": text})
        if path == "/products":
            category = q.get("category", "tea")
            try:
                with LOCK:
                    rows = DB.execute("SELECT name, price FROM products WHERE category = '" + category + "'").fetchall()
            except sqlite3.Error as e:
                return self.send(500, page("Database error", f"<pre>{html.escape(str(e))}</pre>"))
            items = "".join(f"<li>{html.escape(str(n))}: {html.escape(str(p))}</li>" for n, p in rows)
            return self.send(200, page("Products", f"<ul>{items}</ul>"))
        if path == "/search":
            term = q.get("q", "")
            with LOCK:
                rows = DB.execute("SELECT name FROM products WHERE name LIKE ?", (f"%{term}%",)).fetchall()
            items = "".join(f"<li>{html.escape(n)}</li>" for (n,) in rows)
            return self.send(200, page("Search", f"<p>Results for {term}</p><ul>{items}</ul>"))
        if path == "/login":
            return self.send(200, page("Sign in", '<form method="post" action="/login"><input name="username">'
                                                  '<input name="password" type="password"><button>Sign in</button></form>'))
        if path == "/logout":
            jar = SimpleCookie(self.headers.get("Cookie") or "")
            if "shop_sid" in jar:
                SESSIONS.pop(jar["shop_sid"].value, None)
            return self.send(302, b"", {"Location": "/", "Set-Cookie": "shop_sid=; Max-Age=0; Path=/"})
        if path == "/orders" or path.startswith("/orders/"):
            who = self.user()
            if not who:
                return self.send(302, b"", {"Location": "/login"})
            if path == "/orders":
                with LOCK:
                    rows = DB.execute("SELECT id, item FROM orders WHERE owner = ?", (who,)).fetchall()
                items = "".join(f'<li><a href="/orders/{i}">Order {i}</a>: {html.escape(item)}</li>' for i, item in rows)
                return self.send(200, page("My orders", f"<p>Signed in as {html.escape(who)}.</p><ul>{items}</ul>"))
            try:
                number = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self.send(404, page("Not found", ""))
            with LOCK:
                row = DB.execute("SELECT id, owner, item, address FROM orders WHERE id = ?", (number,)).fetchone()
            if not row:
                return self.send(404, page("Not found", ""))
            return self.send(200, page(f"Order {row[0]}", f"<p>Customer: {html.escape(row[1])}</p><p>Item: "
                                       f"{html.escape(row[2])}</p><p>Ship to: {html.escape(row[3])}</p>"))
        if path == "/go":
            return self.send(302, b"", {"Location": q.get("next", "/")})
        return self.send(404, page("Not found", ""))

    def add_note(self):
        length = min(int(self.headers.get("Content-Length") or 0), 8192)
        try:
            text = json.loads(self.rfile.read(length).decode("utf-8", "replace"))["text"]
        except (ValueError, KeyError, TypeError):
            return self.send_json(400, {"error": 'send {"text": "..."}'})
        if not isinstance(text, str) or len(text) > NOTE_CHARS:
            return self.send_json(413, {"error": f"text must be a string of at most {NOTE_CHARS} characters"})
        with LOCK:
            if len(NOTES) >= NOTES_MAX:
                return self.send_json(409, {"error": f"the sandbox holds at most {NOTES_MAX} notes"})
            NOTE_COUNTER[0] += 1
            NOTES[NOTE_COUNTER[0]] = text
            return self.send_json(200, {"id": NOTE_COUNTER[0]})

    def do_POST(self):
        if urlsplit(self.path).path == "/sandbox/notes":
            return self.add_note()
        if urlsplit(self.path).path != "/login":
            return self.send(404, page("Not found", ""))
        length = min(int(self.headers.get("Content-Length") or 0), 4096)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        known = SEED.get(form.get("username", ""))
        if not known or not secrets.compare_digest(known["password"], form.get("password", "")):
            return self.send(401, page("Sign in", "<p>Wrong user name or password.</p>"))
        sid = secrets.token_urlsafe(24)
        SESSIONS[sid] = known["username"]
        self.send(302, b"", {"Location": "/orders", "Set-Cookie": f"shop_sid={sid}; Path=/"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()
