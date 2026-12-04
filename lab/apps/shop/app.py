"""Lab target `shop` (Python standard library, SQLite). Synthetic data, vulnerable on purpose.

Planted, one per route (lab/ground-truth.yaml is the list the benchmark scores against):
  /products   the category filter is put into the SQL text as it is
  /search     the search term is written into the page as it is
  /orders/N   any signed-in user reads any order
  /go         redirects to whatever address `next` names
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
NAV = ('<p><a href="/">Home</a> | <a href="/products?category=tea">Tea</a> | <a href="/products?category=coffee">'
       'Coffee</a> | <a href="/orders">My orders</a> | <a href="/login">Sign in</a> | '
       '<a href="/go?next=/products%3Fcategory%3Dtea">Offer of the week</a></p>'
       '<form action="/search"><input name="q" placeholder="Search"><button>Search</button></form>')


def page(title: str, body: str) -> bytes:
    return (f"<!doctype html><html><head><title>{html.escape(title)} - Lab shop</title></head><body>"
            f"<h1>{html.escape(title)}</h1>{NAV}{body}</body></html>").encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "LabShop/1.0"

    def log_message(self, *args):
        pass

    def user(self) -> str | None:
        jar = SimpleCookie(self.headers.get("Cookie") or "")
        return SESSIONS.get(jar["shop_sid"].value) if "shop_sid" in jar else None

    def send(self, status: int, body: bytes, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = url.path
        if path == "/":
            return self.send(200, page("Welcome", "<p>Tea and coffee, synthetic prices.</p>"))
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

    def do_POST(self):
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
