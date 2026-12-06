"""access_replay (airt/access_replay.py): AIRT replays one signed-in request of every surface under each other session
and anonymous. Offline: a small local site that tells users apart by the sid cookie. No application names."""
import http.cookiejar
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import coverage, ops, redact, sessions
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit

LOG: list = []
ALICE, BOB = "alice-cookie-value-1", "bob-cookie-value-22"
TOK_A, TOK_B = "tokenvalue-aaaa-1111", "tokenvalue-bbbb-2222"      # bearer tokens of the same two users
AUTH: list = []                                                       # (path, Authorization header) seen
OWNER_ONLY = ("/vault",)                                  # answers only the sid of the first user
SIGNED_IN = ("/area", "/note")                            # answers any signed-in user


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, method):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path, cookie, auth = self.path.split("?")[0], self.headers.get("Cookie", ""), self.headers.get("Authorization", "")
        LOG.append((method, path, cookie))
        AUTH.append((path, auth))
        if method == "OPTIONS":
            self.send_response(204)
            if path == "/vault":
                self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        ok = {"/vault": f"sid={ALICE}" in cookie or auth == f"Bearer {TOK_A}",
              "/area": "sid=" in cookie or auth.startswith("Bearer "),
              "/note": "sid=" in cookie or auth.startswith("Bearer ")}.get(path, True)
        body = (f"page {path} " * 30 if method == "GET" else f"saved {path}").encode() if ok else b"denied"
        self.send_response(200 if ok else 403)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer("GET")

    def do_POST(self):
        self.answer("POST")

    def do_OPTIONS(self):
        self.answer("OPTIONS")


@pytest.fixture
def site():
    LOG.clear()
    AUTH.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


def make_jar(ws, run_id, name, value):
    store = Store(ws.data)
    try:
        jar = sessions.open_jar(store, run_id, name)
        jar.jar.set_cookie(http.cookiejar.Cookie(0, "sid", value, None, False, "127.0.0.1", True, False, "/", True,
                                                 False, None, True, None, None, {}))
        jar.save()
    finally:
        store.close()


def start(workspace, site, second=True):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 300}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    make_jar(ws, run_id, "account:alice", ALICE)
    if second:
        make_jar(ws, run_id, "account:bob", BOB)
    return ws, run_id


def send(run_id, url, method="GET", **kw):
    return ops.call("send_request", {"run_id": run_id, "method": method, "url": url, **kw})


def replay(run_id, **kw):
    return ops.call("access_replay", {"run_id": run_id, **kw})


def row(grid, path):
    return next(g for g in grid if g["path_template"] == path)


def by_session(grid_row):
    return {p["session"]: p for p in grid_row["pairs"] if not p.get("method_variant")}


def test_a_page_another_user_can_read_is_a_lead_and_a_protected_one_is_denied(workspace, site):
    ws, run_id = start(workspace, site)
    for path in ("/vault", "/area", "/feed"):
        send(run_id, site + path, session="account:alice")
    out = replay(run_id)
    assert out["applicable"] and out["surfaces"] == 3 and out["skipped"] == [] and out["pairs_left"] == 0
    vault, area, feed = (by_session(row(out["grid"], p)) for p in ("/vault", "/area", "/feed"))
    assert vault["anonymous"]["denied"] and vault["account:bob"]["denied"] and vault["account:bob"]["status"] == 403
    assert not vault["account:bob"]["same_as_owner"] and vault["account:bob"]["observed"] == "denied"
    assert area["account:bob"]["same_as_owner"] and area["anonymous"]["denied"]
    assert feed["anonymous"]["same_as_owner"] and feed["account:bob"]["same_as_owner"]
    assert all(set(p) >= {"status", "length", "same_as_owner", "denied", "evidence_id"} for p in area.values())
    seen = {(lead["path_template"], lead["session"]) for lead in out["leads"]}
    assert seen == {("/area", "account:bob"), ("/feed", "anonymous"), ("/feed", "account:bob")}
    assert "question" in out["leads"][0] and "next" in out and "record_coverage" in out["next"]
    strength = {(lead["path_template"], lead["session"]): lead["strength"] for lead in out["leads"]}
    assert strength[("/area", "account:bob")] == "strong" and out["leads"][0]["path_template"] == "/area"
    assert strength[("/feed", "account:bob")] == strength[("/feed", "anonymous")] == "check"   # a public page
    assert row(out["grid"], "/vault")["options"]["allow"] == ["GET", "HEAD", "OPTIONS"]     # OPTIONS as the owner
    assert row(out["grid"], "/area")["options"]["allow"] is None
    # the cell holds the pairs: evidence ids and the observed outcome per session, expected left to the model
    store = Store(ws.data)
    try:
        cell = store.conn.execute("SELECT evidence_ids, matrix_json FROM coverage WHERE run_id=? AND vuln_class="
                                  "'access_control_matrix' AND surface_id=?", (run_id, row(out["grid"], "/area")["surface_id"])
                                  ).fetchone()
    finally:
        store.close()
    matrix = {m["session"]: m for m in json.loads(cell["matrix_json"])}
    assert matrix["anonymous"]["observed"] == "denied" and matrix["account:bob"]["observed"] == "same_as_owner"
    assert matrix["account:alice"]["evidence_id"] == row(out["grid"], "/area")["owner_evidence_id"]
    assert all(m["expected"] is None for m in matrix.values())
    assert area["account:bob"]["evidence_id"] in json.loads(cell["evidence_ids"])
    # the sessions were applied by AIRT: the server saw each user's cookie, and none for anonymous
    replayed = [c for m, p, c in LOG if p == "/area" and m == "GET"]
    assert any(BOB in c for c in replayed) and any(c == "" for c in replayed)
    matrix_view = ops.call("access_matrix", {"run_id": run_id})
    assert matrix_view["pairs_without_request"] == 0 and "access_replay" in matrix_view["note"]


def test_a_state_changing_or_failed_owner_request_is_skipped_and_no_state_changing_variant_is_sent(workspace, site):
    ws, run_id = start(workspace, site)
    posted = send(run_id, site + "/note", "POST", body="a=1", session="account:alice")
    dead = send(run_id, site + "/vault", session="account:bob")              # answered 403: not an owner request
    nosession = send(run_id, site + "/feed")                                # no session at all
    assert posted["status"] == 200 and dead["status"] == 403 and nosession["status"] == 200
    store = Store(ws.data)
    try:
        store.emit(run_id, "state_change.sent", {"evidence_id": posted["evidence_id"], "status": 200})
    finally:
        store.close()
    send(run_id, site + "/area", session="account:alice")
    out = replay(run_id)
    reasons = {s["path_template"]: s["reason"] for s in out["skipped"]}
    assert set(reasons) == {"/note", "/vault"} and "state-changing" in reasons["/note"]
    assert [g["path_template"] for g in out["grid"]] == ["/area"]
    assert not any(m in ("PUT", "PATCH", "DELETE") for m, _, _ in LOG)
    assert [m for m, _, _ in LOG].count("POST") == 1                       # the owner's own, nothing replayed


def test_a_plain_post_is_replayed_and_a_get_variant_is_tried_but_no_other_verb(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/note", "POST", body="a=1", session="account:alice")
    LOG.clear()
    out = replay(run_id)
    g = row(out["grid"], "/note")
    main = by_session(g)
    assert main["anonymous"]["denied"] and main["account:bob"]["same_as_owner"]
    variants = [p for p in g["pairs"] if p.get("method_variant") == "GET"]
    assert {p["session"] for p in variants} == {"anonymous", "account:bob"}
    assert all(p["method"] == "GET" for p in variants)
    assert g["methods_not_tried"] == ["PUT", "PATCH", "DELETE"] and "request_state_change" in out["methods_note"]
    sent = {m for m, _, _ in LOG}
    assert sent == {"POST", "GET", "OPTIONS"} and len(LOG) == out["sent"] == 5
    assert {p["session"]: p["observed"] for p in variants}["account:bob"] == "different"


def test_a_second_call_sends_nothing_new_and_a_cap_leaves_the_rest(workspace, site):
    ws, run_id = start(workspace, site)
    for path in ("/vault", "/area"):
        send(run_id, site + path, session="account:alice")
    LOG.clear()
    first = replay(run_id, max_requests=2)
    assert first["sent"] == 2 and first["pairs_left"] > 0 and "access_replay again" in first["next"]
    done = replay(run_id)
    assert done["pairs_left"] == 0 and first["sent"] + done["sent"] == len(LOG) == 6
    before = len(LOG)
    again = replay(run_id)
    assert again["sent"] == 0 and again["pairs_left"] == 0 and len(LOG) == before
    assert again["grid"] == [] and again["leads"] == [] and again["surfaces_done_before"] == 2   # said once, not again
    vault = row(first["grid"] + done["grid"], "/vault")["surface_id"]
    only = replay(run_id, surface_ids=[vault, "S-nope"])
    assert [g["path_template"] for g in only["grid"]] == ["/vault"] and only["skipped"][0]["surface_id"] == "S-nope"
    assert set(by_session(only["grid"][0])) == {"anonymous", "account:bob"}                     # asked for: the whole row


def test_one_session_is_tested_against_anonymous(workspace, site):
    ws, run_id = start(workspace, site, second=False)
    send(run_id, site + "/area", session="account:alice")
    out = replay(run_id)
    assert set(by_session(row(out["grid"], "/area"))) == {"anonymous"} and out["sessions"] == ["account:alice"]
    assert by_session(row(out["grid"], "/area"))["anonymous"]["denied"]


def test_no_cookie_value_or_body_text_reaches_the_result_the_events_or_the_cell(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/area", session="account:alice")
    out = replay(run_id)
    store = Store(ws.data)
    try:
        stored = [r[0] for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=?", (run_id,))]
        stored += [r[0] or "" for r in store.conn.execute("SELECT matrix_json FROM coverage WHERE run_id=?", (run_id,))]
    finally:
        store.close()
    everything = json.dumps(out) + "".join(stored)
    assert ALICE not in everything and BOB not in everything and "page /area" not in json.dumps(out)
    summary = [json.loads(s) for s in stored if '"pairs_left"' in s]
    assert summary and summary[0]["sent"] == out["sent"]                         # the summary event is on record
    files = [p for p in ws.data.rglob("*") if p.is_file() and "sessions" not in p.parts]
    assert not [p for p in files if p.suffix == ".json" and BOB.encode() in p.read_bytes()]


def test_a_run_without_a_session_has_nothing_to_replay(workspace, site):
    ws, run_id = start(workspace, site)
    store = Store(ws.data)
    try:
        for n in sessions.names(store, run_id):
            sessions._file(store, run_id, n).unlink()
    finally:
        store.close()
    out = replay(run_id)
    assert out["applicable"] is False and out["sent"] == 0


def make_token(ws, run_id, name, value, origin):
    store = Store(ws.data)
    try:
        sessions.open_token(store, run_id, name).store_value(value, "Authorization", "Bearer", origin)
    finally:
        store.close()


def start_tokens(workspace, site):
    ws, run_id = start(workspace, site, second=False)
    store = Store(ws.data)
    try:
        sessions._file(store, run_id, "account:alice").unlink()              # the run holds only the two token sessions
    finally:
        store.close()
    make_token(ws, run_id, "token:a", TOK_A, site)
    make_token(ws, run_id, "token:b", TOK_B, site)
    return ws, run_id


def test_token_sessions_count_as_sessions_in_the_matrix_the_replay_and_record_coverage(workspace, site, monkeypatch):
    monkeypatch.setattr(coverage, "min_families", lambda vuln_class: 1)             # the depth floor is not this test's
    ws, run_id = start_tokens(workspace, site)
    listed = {s["session"] for s in ops.call("session_list", {"run_id": run_id})["sessions"]}
    assert listed == {"token:a", "token:b"}
    first = send(run_id, site + "/vault", session="token:a")
    assert first["status"] == 200 and ops.call("access_matrix", {"run_id": run_id})["applicable"] is True
    out = replay(run_id)
    assert out["applicable"] and out["sessions"] == ["token:a", "token:b"] and out["surfaces"] == 1
    pairs = by_session(row(out["grid"], "/vault"))
    assert set(pairs) == {"anonymous", "token:b"} and pairs["token:b"]["status"] == 403 and pairs["anonymous"]["denied"]
    assert any(a == f"Bearer {TOK_B}" for p, a in AUTH if p == "/vault")        # perform injected the other token
    assert TOK_A not in json.dumps(out) + json.dumps(first) and TOK_B not in json.dumps(out)
    sid = row(out["grid"], "/vault")["surface_id"]
    ev = {who: send(run_id, site + "/vault", session=who, test_class="access_control_matrix", test_param="*",
                    test_family="per_session_replay")["evidence_id"] for who in ("token:a", "token:b")}
    ev["anonymous"] = send(run_id, site + "/vault", test_class="access_control_matrix", test_param="*",
                           test_family="per_session_replay")["evidence_id"]
    matrix = [{"session": who, "expected": exp, "observed": exp, "evidence_id": ev[who]}
              for who, exp in (("anonymous", "deny"), ("token:a", "allow"), ("token:b", "deny"))]
    done = ops.call("record_coverage", {"run_id": run_id, "cells": [
        {"surface_id": sid, "param": "*", "vuln_class": "access_control_matrix", "status": "tested_clean",
         "evidence_ids": [], "matrix": matrix, "note": "vault page"}]})
    assert done["recorded"] == 1


def test_a_token_session_is_never_replayed_to_another_origin(workspace, site):
    ws, run_id = start_tokens(workspace, site)
    make_token(ws, run_id, "token:c", "tokenvalue-cccc-3333", "http://127.0.0.1:1")      # issued by some other origin
    send(run_id, site + "/area", session="token:a")
    out = replay(run_id)
    assert out["applicable"]
    refused = [p for p in row(out["grid"], "/area")["pairs"] if p["session"] == "token:c"]
    assert refused and refused[0]["refused"] == "token_origin_mismatch"
    assert not any(a.endswith("cccc-3333") for _, a in AUTH)
