"""Analyst browser sign-in into a named session jar (SSO, MFA, CAPTCHA the analyst solves themselves).

`browser_login` is human-only: the analyst runs it in their own terminal. It opens a visible Chromium
window on an in-scope URL. Every navigation and subresource request goes through the scope check; a
request to an out-of-scope origin is aborted, except origins the manifest lists under `login_hosts`
(identity providers the analyst authorized; used for this window only, never for testing traffic).
When the analyst closes the window or presses Enter, the in-scope cookies are saved into the session jar
`manual:<name>`. Cookie values are never printed, logged or stored as evidence: the op returns cookie
names, domains, flags and expiry only. `request_browser_login` is the model's side: it records a waiting
item and returns the exact command; it opens nothing.
"""
from __future__ import annotations

import re
import shutil
import sys
import threading
import time
from urllib.parse import urlsplit

from . import redact, sessions
from .common import OpError, data_root, now_iso
from .ops import op
from .scope import load_manifest, origin_of
from .store import Store

NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,33}")
LOGIN_TIMEOUT_S = 900
POLL_MS = 400
SNAPSHOT_EVERY_S = 2.0


def _name(name) -> str:
    name = str(name or "").strip()
    if not NAME_RE.fullmatch(name) or set(name) <= {"."}:
        raise OpError("name must be 1 to 33 characters from A-Z a-z 0-9 _ . - (the jar is saved as manual:<name>)",
                      "bad_input")
    return name


def _start_url(scope, url) -> str:
    url = str(url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        raise OpError("url must be one in-scope http(s) URL", "bad_input")
    ok, why = scope.check_url(url)
    if not ok or not scope.has_origin(url):
        raise OpError(f"url is not in scope: {why if not ok else 'its origin is not one of the manifest origins'}",
                      "out_of_scope")
    if redact.contains(url):
        raise OpError("url contains a registered secret; AIRT will not use it", "secret_in_request")
    return url


class LoginScope:
    """The scope for the login window: the manifest's own gate, plus the manifest's `login_hosts` origins."""

    def __init__(self, scope):
        self._scope = scope

    def __getattr__(self, name):
        return getattr(self._scope, name)

    def gate(self, url: str):
        ok, reason = self._scope.gate(url)
        if ok or self._scope.has_origin(url):
            return ok, reason
        try:
            if urlsplit(url).username or urlsplit(url).password:
                return ok, reason
        except ValueError:
            return ok, reason
        if origin_of(url) in self._scope.login_hosts:
            allowed, why = self._scope._charge_request()
            return (True, "login host") if allowed else (False, why)
        return ok, reason


def _command(run_id: str, name: str, url: str) -> str:
    quoted = "'" + url.replace("'", "''") + "'"
    from .common import analyst_op
    return ".\\airt.ps1 " + analyst_op(f"browser_login --run-id {run_id} --name {name} --url {quoted}")


def _wait_for_human(page, ctx, snapshot, timeout_s):
    """Block until the analyst closes the window, presses Enter in the terminal, or the time is up.
    Playwright only serves the scope router while we call into it, so we wait with page.wait_for_timeout."""
    pressed = threading.Event()
    if sys.stdin is not None and sys.stdin.isatty():
        def listen():
            try:
                input()
            except (EOFError, OSError):
                return
            pressed.set()
        threading.Thread(target=listen, daemon=True).start()
    print("Sign in in the browser window. Close the window or press Enter here when you are done.",
          file=sys.stderr, flush=True)
    deadline, last = time.monotonic() + timeout_s, 0.0
    while time.monotonic() < deadline:
        if pressed.is_set():
            return False
        try:
            if not ctx.pages:
                return False
            if time.monotonic() - last >= SNAPSHOT_EVERY_S:
                snapshot()
                last = time.monotonic()
            ctx.pages[0].wait_for_timeout(POLL_MS)
        except Exception:
            return False
    return True


def login_session(run_id, name, url, *, headless=False, wait=None, timeout_s=LOGIN_TIMEOUT_S) -> dict:
    """Core of `browser_login`. `wait(page, ctx)` replaces the human step (tests fill the form with
    Playwright); the registered op never passes one."""
    from .browser.adapter import BrowserSession
    name = _name(name)
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        eng = store.get_engagement(run["engagement_id"])
        scope = load_manifest(eng["manifest_path"])
        url = _start_url(scope, url)
        if run["status"] in ("paused", "stopping", "stopped"):
            raise OpError(f"run {run_id} is {run['status']}; nothing is sent until it is resumed", "run_not_active")
        ok, why = scope.check_window()
        if not ok:
            raise OpError(why, "out_of_window")
        scope.requests_used = run["requests_used"]
        gated = LoginScope(scope)
        purpose = f"login_{name}"
        cookies, timed_out = [], False

        def snapshot():
            nonlocal cookies
            cookies = [c for c in mc.cookies() if sessions._in_scope_host(scope, str(c.get("domain", "")))]

        bs = BrowserSession(store, gated, run_id, eng["id"], headless=headless, anonymous=True)
        shutil.rmtree(bs.profile_dir(purpose), ignore_errors=True)
        try:
            try:
                bs.start()
            except ImportError:
                raise OpError("Playwright is not installed; run setup to install the browser", "tool_unavailable")
            mc = bs.context(purpose)
            page = mc.new_page()
            try:
                page.goto(url)
            except Exception:
                pass                                    # a blocked or failing first load still leaves the window open
            if wait is not None:
                wait(page, mc.ctx)
            else:
                timed_out = _wait_for_human(page, mc.ctx, snapshot, timeout_s)
            try:
                snapshot()                              # the window may already be gone: keep the last snapshot
            except Exception:
                pass
        finally:
            bs.close()
            shutil.rmtree(bs.profile_dir(purpose), ignore_errors=True)    # no cookies left in the data folder
            used = scope.requests_used - run["requests_used"]
            if used:
                store.conn.execute("UPDATE runs SET requests_used=requests_used+? WHERE run_id=?", (used, run_id))
        if not cookies:
            raise OpError("the window ended without any in-scope cookie; no session was saved", "login_failed")
        jar_name = f"manual:{name}"
        jar = sessions.open_jar(store, run_id, jar_name)
        for c in list(jar.jar):
            jar.jar.clear(c.domain, c.path, c.name)
        for c in cookies:
            jar.jar.set_cookie(sessions._make_cookie(c))
        jar.save()
        desc = jar.describe()
        store.emit(run_id, "session.created", {"session": jar_name, "via": "browser_login",
                                               "cookies": [c["name"] for c in desc["cookies"]]})
        return {"run_id": run_id, **desc, "timed_out": timed_out,
                "note": f"use session={jar_name} with send_request and browser_screenshot; "
                        "cookie values stay inside AIRT"}
    finally:
        store.close()


@op(("run_id", "name", "url"), (),
    "HUMAN ONLY. Sign in yourself (SSO, MFA, CAPTCHA) in a visible browser window on an in-scope URL. Requests "
    "outside the manifest scope are blocked, except manifest `login_hosts`. Close the window or press Enter when "
    "done: in-scope cookies are saved as session `manual:<name>` (names, flags and expiry are shown, never values).",
    human_only=True)
def browser_login(run_id, name, url):
    return login_session(run_id, name, url)


@op(("run_id", "name", "url", "reason"), (),
    "Ask the analyst to sign in themselves (SSO, MFA, CAPTCHA) so you can test as that user. This only records a "
    "waiting item (see `waiting`, `login_requests`) and returns the exact command for the analyst to run; it opens "
    "nothing. After the analyst has run it, use session=manual:<name> with send_request.")
def request_browser_login(run_id, name, url, reason):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        name, url = _name(name), _start_url(scope, url)
        reason = str(reason or "").strip()
        if not reason or len(reason) > 300:
            raise OpError("reason must be 1 to 300 characters", "bad_input")
        if redact.contains(reason):
            raise OpError("reason contains a registered secret", "secret_in_request")
        command = _command(run_id, name, url)
        p = urlsplit(url)
        store.emit(run_id, "login.requested", {"session": f"manual:{name}", "name": name,
                                               "url": f"{p.scheme}://{p.netloc}{p.path}", "reason": reason,
                                               "command": command, "requested_at": now_iso()})
        return {"run_id": run_id, "session": f"manual:{name}", "waiting_for": "the analyst",
                "command": command,
                "note": "Ask the analyst to run this command in their own terminal and sign in. It opens a window "
                        "on their desktop; you cannot run it. Use session_list to see when manual:<name> exists."}
    finally:
        store.close()


def open_login_requests(store: Store, run_id: str) -> list[dict]:
    """Requested sign-ins with no later `session.created` for the same jar."""
    import json
    pending: dict[str, dict] = {}
    for r in store.conn.execute("SELECT type, payload_json FROM events WHERE run_id=? AND type IN "
                                "('login.requested','session.created') ORDER BY id", (run_id,)):
        data = json.loads(r["payload_json"])
        if r["type"] == "login.requested":
            pending[data["session"]] = {k: data.get(k) for k in ("session", "url", "reason", "command", "requested_at")}
        else:
            pending.pop(data.get("session"), None)
    return list(pending.values())
