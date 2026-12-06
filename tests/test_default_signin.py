"""check_default_sign_ins (airt/default_signin.py): AIRT tries a short fixed catalog of vendor default sign-ins on
sign-in FORMS, capped, lockout-aware, every hit proved with a control, the accepted password masked everywhere.

Offline: a small fake application with made-up paths and field names, served on localhost. No real application names.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl

import pytest

from airt import default_signin, ops, redact
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit

LOG: list = []
STATE: dict = {}


def _cookie(cookie: str, name: str) -> str:
    m = re.search(rf"\b{name}=([^;]+)", cookie or "")
    return m.group(1) if m else ""


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        cookie = self.headers.get("Cookie", "")
        LOG.append({"method": "GET", "path": path, "user": "", "body": "", "cookie": cookie})
        if path == "/login":
            tok = "tok" + str(STATE.setdefault("csrf", 0) + 1)
            STATE["csrf"] = STATE["csrf"] + 1
            body = (f"<html><form method=post action=/login>"
                    f"<input name=username><input type=password name=password>"
                    f"<input type=hidden name=csrf value={tok}></form></html>").encode()
            self._send(200, body, [("Set-Cookie", f"csrf={tok}; Path=/")])
        elif path == "/dashboard":
            if "sid=" in cookie:
                self._send(200, b"welcome to your dashboard")
            else:
                self._send(401, b"sign in first")
        else:
            self._send(200, b"<html>a page</html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        path = self.path.split("?")[0]
        cookie = self.headers.get("Cookie", "")
        form = dict(parse_qsl(raw, keep_blank_values=True))
        user, pw, csrf = form.get("username", ""), form.get("password", ""), form.get("csrf", "")
        LOG.append({"method": "POST", "path": path, "user": user, "body": raw, "cookie": cookie})
        sid = [("Set-Cookie", "sid=SIDVALUE123; Path=/"), ("Location", "/dashboard")]
        if path == "/login":
            if user == "admin" and pw == "password" and csrf and csrf == _cookie(cookie, "csrf"):
                self._send(302, b"", sid)
            else:
                self._send(200, b"login failed, try again")
        elif path == "/open":
            self._send(302, b"", sid) if user == "admin" else self._send(200, b"login failed")
        elif path == "/lock":
            if user.startswith("airt-"):
                self._send(200, b"login failed")             # baselines pass, a real pair trips the lock
            else:
                self._send(429, b"too many attempts, try later")
        elif path == "/lenonly":
            if user == "admin" and pw == "admin":
                self._send(200, b"login failed, try again" + b"x" * 400)   # same shape, only longer
            else:
                self._send(200, b"login failed, try again")
        elif path == "/unstable":
            n = STATE.get("unstable", 0) + 1
            STATE["unstable"] = n
            self._send(200, b"a") if n == 1 else self._send(500, b"server error")
        else:                                                # /caps and its siblings: never succeed
            self._send(200, b"login failed")


@pytest.fixture
def site():
    LOG.clear()
    STATE.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _no_pause_and_clean(monkeypatch):
    monkeypatch.setattr(default_signin, "_sleep", lambda s: None)
    yield
    redact.clear()


def start(workspace, site, autonomy="autonomy: {mode: full}\n"):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]',
                  ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 400}\n" + autonomy,
                           encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def add_form(ws, run_id, method, path, params, page_url=None):
    sid = ops.call("add_surface", {"run_id": run_id, "method": method, "path": path, "params": params})["surface_id"]
    if page_url is not None:
        ev = ops.call("send_request", {"run_id": run_id, "method": "GET", "url": page_url})["evidence_id"]
        store = Store(ws.data)
        try:
            with store.tx():
                store.conn.execute("UPDATE surface SET page_evidence_id=? WHERE run_id=? AND id=?",
                                   (ev, run_id, sid))
        finally:
            store.close()
    return sid


LOGIN_PARAMS = [{"name": "username", "location": "body", "type_hint": "text"},
                {"name": "password", "location": "body", "type_hint": "password"}]


def run(run_id, **kw):
    return ops.call("check_default_sign_ins", {"run_id": run_id, **kw})


def posts(path):
    return [e for e in LOG if e["method"] == "POST" and e["path"] == path]


# --------------------------------------------------------------------------- power
def test_refused_without_the_power(workspace, site):
    ws, run_id = start(workspace, site, autonomy="autonomy: {mode: full, default_sign_ins: false}\n")
    add_form(ws, run_id, "POST", "/login", LOGIN_PARAMS)
    with pytest.raises(OpError) as e:
        run(run_id)
    assert e.value.code == "power_not_granted"
    assert posts("/login") == []


# --------------------------------------------------------------------------- what is a sign-in form
def test_a_search_form_and_a_password_change_form_are_not_sign_ins(workspace, site):
    ws, run_id = start(workspace, site)
    search = add_form(ws, run_id, "GET", "/search", [{"name": "q", "location": "query", "type_hint": "text"}])
    change = add_form(ws, run_id, "POST", "/passwd",
                      [{"name": "new_password", "location": "body", "type_hint": "password"},
                       {"name": "confirm_password", "location": "body", "type_hint": "password"}])
    for sid in (search, change):
        out = run(run_id, surface_id=sid)
        assert out["forms"][0]["verdict"] == "not_a_sign_in" and out["sent"] == 0
    assert LOG == []                                             # nothing was sent to either


# --------------------------------------------------------------------------- confirmed, and the password is masked
def test_a_working_pair_with_a_refusing_control_and_a_protected_page_is_confirmed(workspace, site):
    ws, run_id = start(workspace, site)
    sid = add_form(ws, run_id, "POST", "/login", LOGIN_PARAMS, page_url=site + "/login")
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/dashboard"})   # anonymous: 401 seen
    out = run(run_id, surface_id=sid)
    form = out["forms"][0]
    assert form["verdict"] == "confirmed", form
    acc = form["accepted"]
    assert acc["user"] == "admin" and acc["pair_index"] == 1               # admin/password is pair index 1
    assert acc["password_masked"] == redact.REDACTED
    assert str(acc["session"]).startswith("gained:")                       # kept, autonomy full
    assert out["next"].startswith("a confirmed")
    # the accepted password is masked in the result, the events and every stored evidence file
    store = Store(ws.data)
    try:
        events = "".join(r[0] or "" for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=?",
                                                                (run_id,)))
    finally:
        store.close()
    assert "password=password" not in json.dumps(out)
    assert "password=password" not in events
    leaked = [p for p in ws.data.rglob("*.json") if b"password=password" in p.read_bytes()]
    assert leaked == []
    winner = [p for p in ws.data.rglob("*.json") if b"password=[REDACTED]" in p.read_bytes()]
    assert winner, "the winning request body should be stored with the password masked"
    assert "password" in redact.registered(["password"])                   # registered so later output masks it too


# --------------------------------------------------------------------------- a form that takes any password
def test_a_form_that_accepts_any_password_is_open_access(workspace, site):
    ws, run_id = start(workspace, site)
    sid = add_form(ws, run_id, "POST", "/open", LOGIN_PARAMS)
    out = run(run_id, surface_id=sid)
    form = out["forms"][0]
    assert form["verdict"] == "accepts_any_password" and form["accepted"] is None


# --------------------------------------------------------------------------- a body-length difference alone
def test_a_body_length_difference_alone_is_a_lead_not_a_finding(workspace, site):
    ws, run_id = start(workspace, site)
    sid = add_form(ws, run_id, "POST", "/lenonly", LOGIN_PARAMS)
    out = run(run_id, surface_id=sid)
    form = out["forms"][0]
    assert form["verdict"] == "none" and form["accepted"] is None
    assert all(a["signal"] is False for a in form["attempts"])             # longer body is not a signal


# --------------------------------------------------------------------------- unstable baseline
def test_an_unstable_baseline_sends_nothing_more(workspace, site):
    ws, run_id = start(workspace, site)
    sid = add_form(ws, run_id, "POST", "/unstable", LOGIN_PARAMS)
    out = run(run_id, surface_id=sid)
    assert out["forms"][0]["verdict"] == "unstable_baseline"
    assert len(posts("/unstable")) == 2                                    # the two baselines, then it stops
    assert out["forms"][0]["attempts"] == []


# --------------------------------------------------------------------------- a lockout stops the whole call
def test_a_lockout_sign_stops_the_call_and_later_forms_are_untouched(workspace, site):
    ws, run_id = start(workspace, site)
    add_form(ws, run_id, "POST", "/lock", LOGIN_PARAMS)
    add_form(ws, run_id, "POST", "/caps", LOGIN_PARAMS)
    out = run(run_id)
    assert [f["verdict"] for f in out["forms"]] == ["stopped"]             # only the lock form; the call ended
    assert "lockout" in out["forms"][0]["stopped"]
    assert posts("/caps") == []                                            # the later form was never touched


# --------------------------------------------------------------------------- the caps hold
def test_the_caps_hold_per_form_per_user_and_forms_per_call(workspace, site):
    ws, run_id = start(workspace, site)
    for p in ("/caps", "/capsb", "/capsc", "/capsd"):                      # four sign-in forms
        add_form(ws, run_id, "POST", p, LOGIN_PARAMS)
    out = run(run_id)
    assert len(out["forms"]) == 3                                          # max_forms per call
    tries = [t for t in posts("/caps") if not t["user"].startswith("airt-")]  # catalog pairs, not the baselines
    assert len(tries) <= 5                                                 # form_max_attempts
    assert len([t for t in tries if t["user"] == "admin"]) <= 2            # per_user_max


# --------------------------------------------------------------------------- a real test account is never tried
def test_a_profile_account_user_name_is_skipped(workspace, site, monkeypatch):
    ws, run_id = start(workspace, site)
    monkeypatch.setattr(default_signin, "_account_users", lambda store, run, scope: {"root"})
    sid = add_form(ws, run_id, "POST", "/caps", LOGIN_PARAMS)
    run(run_id, surface_id=sid)
    assert [t["user"] for t in posts("/caps") if t["user"] == "root"] == []   # root/root never sent


# --------------------------------------------------------------------------- the anti-forgery hidden field is carried
def test_the_anti_forgery_hidden_field_is_carried_into_the_tries(workspace, site):
    ws, run_id = start(workspace, site)
    sid = add_form(ws, run_id, "POST", "/login", LOGIN_PARAMS, page_url=site + "/login")
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/dashboard"})
    out = run(run_id, surface_id=sid)
    assert out["forms"][0]["verdict"] == "confirmed"                       # only possible if csrf was carried
    winning = next(t for t in posts("/login") if t["user"] == "admin" and "password=password" in t["body"])
    assert "csrf=tok" in winning["body"] and "csrf=" in winning["cookie"]  # the hidden field and its cookie matched


# --------------------------------------------------------------------------- validate_finding re-runs the check
def test_validate_finding_reruns_the_check(workspace, site):
    ws, run_id = start(workspace, site)
    sid = add_form(ws, run_id, "POST", "/login", LOGIN_PARAMS, page_url=site + "/login")
    ops.call("send_request", {"run_id": run_id, "method": "GET", "url": site + "/dashboard"})
    out = run(run_id, surface_id=sid)
    acc = out["forms"][0]["accepted"]
    summary = acc["evidence_ids"][0]
    prop = ops.call("propose_finding", {"run_id": run_id, "cwe": 798, "severity": "high",
                                        "title": "Default sign-in on a form",
                                        "url": out["forms"][0]["url"], "evidence_ids": acc["evidence_ids"]})
    fid = prop["finding_id"]
    res = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": summary})
    assert res["passed"] is True and res["checks"]["default_sign_in"]["verdict"] in ("confirmed", "candidate")
    assert res["review_status"] == "validated"
    assert len(posts("/login")) > 2                                        # the check ran again (fresh requests)
