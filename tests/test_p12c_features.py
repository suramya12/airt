"""P12c: F7 validate_finding control_session, F9 send_request save_body, F12 create_manifest budget presets.
Offline: a local HTTP site, no demo app and no browser."""
import hashlib
import http.cookiejar
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, sessions
from airt.cli import _parse_op_args
from airt.common import OpError
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

BIG = "a" * 6000 + "END-OF-BODY"


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path, cookie = self.path.split("?")[0], self.headers.get("Cookie", "")
        if path == "/vault":
            ok = "sid=alice" in cookie
            body, code = (b"vault open" if ok else b"vault closed"), (200 if ok else 403)
        elif path == "/big":
            body, code = BIG.encode(), 200
        else:
            body, code = b"page", 200
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def start(workspace, site):
    ws = workspace()
    text = ws.manifest.read_text(encoding="utf-8")
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', text)
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 100}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


def sql(ws, query, *args):
    store = Store(ws.data)
    try:
        return store.conn.execute(query, args).fetchall()
    finally:
        store.close()


def make_jar(ws, run_id, name, value):
    store = Store(ws.data)
    try:
        jar = sessions.open_jar(store, run_id, name)
        jar.jar.set_cookie(http.cookiejar.Cookie(0, "sid", value, None, False, "127.0.0.1", True, False, "/", True,
                                                 False, None, True, None, None, {}))
        jar.save()
    finally:
        store.close()


# --------------------------------------------------------------------------- F7
def test_validate_finding_control_session(workspace, site):
    ws, run_id = start(workspace, site)
    make_jar(ws, run_id, "acct1", "alice")
    proof = send(run_id, site + "/vault", session="acct1")["evidence_id"]
    control = send(run_id, site + "/vault", session="acct1")["evidence_id"]      # captured signed in too
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "Vault readable", "severity": "low",
                                       "evidence_ids": [proof], "cwe": "CWE-639",
                                       "url": site + "/vault"})["finding_id"]
    base = {"run_id": run_id, "finding_id": fid, "evidence_id": proof, "expect_status": 200,
            "control_evidence_id": control}
    # default: the control replays in the session its own request used, so it matches and proves nothing
    out = ops.call("validate_finding", base)
    assert out["passed"] is False and "control" in out["note"]
    # control_session=acct1 is the same as the default
    assert ops.call("validate_finding", {**base, "control_session": "acct1"})["passed"] is False
    # control_session=anonymous replays only the control without a session: it is refused (403), the proof passes
    out = ops.call("validate_finding", {**base, "control_session": "anonymous"})
    assert out["passed"] is True and out["review_status"] == "validated"
    assert out["checks"]["control"]["all"] is False
    sent = [json.loads(r[0]) for r in sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type='probe.sent' "
                                              "ORDER BY id DESC LIMIT 2", run_id)]
    assert sent[0]["evidence"] == out["replay_evidence_ids"][1] and "session" not in sent[0]    # the control: anonymous
    assert sent[1]["session"] == "acct1"                                                         # the proof: signed in


def test_control_session_is_validated_and_default_is_unchanged(workspace, site):
    ws, run_id = start(workspace, site)
    make_jar(ws, run_id, "acct1", "alice")
    proof = send(run_id, site + "/vault", session="acct1")["evidence_id"]
    control = send(run_id, site + "/vault")["evidence_id"]                       # captured anonymous: 403
    fid = ops.call("propose_finding", {"run_id": run_id, "title": "Vault readable", "severity": "low",
                                       "evidence_ids": [proof], "cwe": "CWE-639", "url": site + "/vault"})["finding_id"]
    base = {"run_id": run_id, "finding_id": fid, "evidence_id": proof, "expect_status": 200,
            "control_evidence_id": control}
    assert ops.call("validate_finding", base)["passed"] is True                  # as before this change
    with pytest.raises(OpError) as e:                                            # a jar name must be valid
        ops.call("validate_finding", {**base, "control_session": "bad name!"})
    assert e.value.code == "bad_input"
    assert "control_session" in ops.OPS["validate_finding"].optional
    assert "control_session" in ops.OPS["validate_finding"].doc


# --------------------------------------------------------------------------- F9
def test_save_body_writes_full_body_and_returns_path_and_sha(workspace, site):
    ws, run_id = start(workspace, site)
    out = send(run_id, site + "/big", save_body=True)
    saved = out["saved_body"]
    assert out["body_truncated"] is True and out["excerpt_chars"] < len(BIG)       # the excerpt is shorter ...
    path = ws.data / "workspace" / run_id / saved["path"]                           # ... the saved file is whole
    assert path.is_file() and not saved["path"].startswith(("/", "\\")) and ".." not in saved["path"]
    data = path.read_bytes()
    assert data.decode() == BIG and saved["bytes"] == len(data)
    assert saved["sha256"] == hashlib.sha256(data).hexdigest()
    assert saved["relative_to"] == f"workspace/{run_id}"


def test_save_body_is_off_by_default_and_never_for_refused_requests(workspace, site):
    ws, run_id = start(workspace, site)
    assert "saved_body" not in send(run_id, site + "/big")
    assert send(run_id, site + "/big", save_body="false").get("saved_body") is None
    assert send(run_id, site + "/big", save_body="true")["saved_body"]["bytes"] == len(BIG)
    folder = ws.data / "workspace" / run_id / "bodies"
    before = sorted(p.name for p in folder.iterdir())
    with pytest.raises(OpError) as e:
        send(run_id, "https://elsewhere.example/big", save_body=True)
    assert e.value.code == "out_of_scope"
    assert sorted(p.name for p in folder.iterdir()) == before


# --------------------------------------------------------------------------- F12
def manifest(ws, scope_id):
    return load_manifest(ws.projects / "demo" / "engagements" / f"{scope_id}.yaml")


def create(ws, scope_id, **extra):
    return ops.call("create_manifest", {"project": "demo", "scope_id": scope_id, "origins": ["https://app.example"],
                                        "authorization_ref": "Case 12", "environment": "test", **extra})


@pytest.mark.parametrize("preset,requests,minutes,concurrency", [("light", 500, 30, 1), ("standard", 3000, 240, 2),
                                                                  ("deep", 20000, 720, 4)])
def test_budget_presets(workspace, preset, requests, minutes, concurrency):
    ws = workspace()
    out = create(ws, "p12c-" + preset, budget_preset=preset)
    assert out["budget_preset"] == preset
    scope = manifest(ws, "p12c-" + preset)
    assert scope.budgets == {"max_requests": requests, "max_minutes": minutes, "max_concurrency": concurrency}


def test_deep_preset_sets_shell_and_model_request_limits(workspace):
    ws = workspace()
    create(ws, "p12c-deep-auto", budget_preset="deep", autonomy="full")
    scope = manifest(ws, "p12c-deep-auto")
    assert scope.autonomy["max_shell_commands"] == 2000 and scope.model_requests["max_requests"] == 15000
    create(ws, "p12c-light-auto", budget_preset="light", autonomy="full")
    light = manifest(ws, "p12c-light-auto")
    assert light.autonomy["max_shell_commands"] == 300 and light.model_requests["max_requests"] == 3000


def test_explicit_budgets_win_over_the_preset_and_default_is_unchanged(workspace):
    ws = workspace()
    create(ws, "p12c-mix", budget_preset="light", budgets={"max_requests": 77})
    assert manifest(ws, "p12c-mix").budgets == {"max_requests": 77, "max_minutes": 30, "max_concurrency": 1}
    create(ws, "p12c-plain")
    assert manifest(ws, "p12c-plain").budgets == {"max_requests": 2000, "max_concurrency": 2, "max_minutes": 480}
    create(ws, "p12c-explicit", budgets={"max_requests": 9})
    assert manifest(ws, "p12c-explicit").budgets == {"max_requests": 9}
    with pytest.raises(OpError) as e:
        create(ws, "p12c-bad", budget_preset="enormous")
    assert e.value.code == "bad_input"


def test_budget_preset_cli_flag_reaches_the_op():
    args = _parse_op_args(["--budget-preset", "deep", "--project", "demo"], "create_manifest")
    assert args["budget_preset"] == "deep"
    assert "budget_preset" in ops.OPS["create_manifest"].optional
