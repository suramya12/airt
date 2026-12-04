"""Regression tests for review findings: the run's request counter under parallel use, a host name that resolves to
an address the manifest excludes, and newman behind the scope proxy."""
import json
import subprocess
import threading
import urllib.error
import urllib.request
from contextlib import closing
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from airt import ops, probe
from airt import scope as scope_mod
from airt.common import OpError
from airt.netscope import NetScope
from airt.proxy import ScopeProxy
from airt.store import Store
from airt.worker import Worker

from .test_hardening import entry, newman_setup, start
from .test_scope import scope as demo_scope

EXCLUDED = "203.0.113.5"


def used(ws, run_id):
    with closing(Store(ws.data)) as store:
        return store.get_run(run_id)["requests_used"]


# ---- the request counter
def test_the_last_request_cannot_be_taken_twice(workspace):
    ws = workspace()
    run_id = start(ws)
    cap = used(ws, run_id) + 3
    taken = []

    def take():
        with closing(Store(ws.data)) as store:
            taken.append(store.charge_requests(run_id, 1, cap))

    threads = [threading.Thread(target=take) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(taken) == [False] * 5 + [True] * 3 and used(ws, run_id) == cap
    with closing(Store(ws.data)) as store:
        assert not store.charge_requests(run_id, 2, cap + 1)          # a batch that does not fit adds nothing
        assert store.get_run(run_id)["requests_used"] == cap


def test_a_send_that_fails_is_charged(workspace, monkeypatch):
    ws = workspace()
    run_id = start(ws)
    before = used(ws, run_id)

    def fetch(*_a):
        raise OSError("connection reset")

    monkeypatch.setattr(probe, "_fetch", fetch)
    with pytest.raises(OpError) as exc:
        ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/"})
    assert exc.value.code == "network_error" and used(ws, run_id) == before + 1


def test_a_send_is_refused_when_another_operation_took_the_last_request(workspace, monkeypatch):
    ws = workspace()
    run_id = start(ws, budgets={"max_requests": 5, "max_concurrency": 1, "max_minutes": 60})
    sent = []
    monkeypatch.setattr(probe, "_fetch", lambda *a: sent.append(a))
    real = Store.get_run

    def stale(self, rid):                    # the run row as it was read before another operation spent the budget
        row = dict(real(self, rid))
        self.conn.execute("UPDATE runs SET requests_used=5 WHERE run_id=?", (rid,))
        return row

    monkeypatch.setattr(Store, "get_run", stale)
    with pytest.raises(OpError) as exc:
        ops.call("send_request", {"run_id": run_id, "method": "GET", "url": ws.target + "/"})
    assert exc.value.code == "budget_exhausted" and sent == []


def test_a_worker_adds_what_it_sent_and_keeps_what_others_added(workspace):
    ws = workspace()
    run_id = start(ws)
    worker = Worker(run_id)
    try:
        worker._budget_synced = before = used(ws, run_id)
        with closing(Store(ws.data)) as other:
            other.charge_requests(run_id, 4)                         # a send_request while the worker runs
        worker._sync_budget(SimpleNamespace(requests_used=before + 2))
        worker._sync_budget(SimpleNamespace(requests_used=before + 2))   # nothing new: nothing added
        assert used(ws, run_id) == before + 6
    finally:
        worker.store.close()


# ---- a name that resolves to an excluded address
def excluding(monkeypatch, answers):
    s = demo_scope()
    s.net = NetScope({"exclude": {"addresses": [EXCLUDED]}}, s.origins)
    asked = []
    monkeypatch.setattr(s, "host_addresses", lambda host: asked.append(host) or answers.pop(0))
    return s, asked


def test_gate_refuses_a_host_that_resolves_to_an_excluded_address(monkeypatch):
    s, asked = excluding(monkeypatch, [["198.51.100.7", EXCLUDED]])
    url = s.primary_origin + "/"
    ok, why = s.gate(url)
    assert not ok and EXCLUDED in why and "excludes" in why and s.requests_used == 0
    assert not s.gate(url)[0] and len(asked) == 1                    # the answer is kept for a while


def test_no_lookup_when_the_manifest_excludes_no_address(monkeypatch):
    s = demo_scope()
    monkeypatch.setattr(s, "host_addresses", lambda host: pytest.fail("looked up"))
    assert s.excluded_address(s.primary_origin + "/") is None and s.gate(s.primary_origin + "/")[0]


def test_the_connection_goes_only_to_an_address_that_was_checked(monkeypatch):
    s, _ = excluding(monkeypatch, [["198.51.100.7"], [EXCLUDED]])
    dialled = []
    monkeypatch.setattr(scope_mod.socket, "create_connection", lambda addr, *a: dialled.append(addr) or "socket")
    connect = scope_mod.checked_connect(s)
    assert connect(("app.example.test", 8080)) == "socket" and dialled == [("198.51.100.7", 8080)]
    with pytest.raises(scope_mod.ExcludedAddress):                             # the name now answers with the excluded address
        connect(("app.example.test", 8080))
    assert len(dialled) == 1


def test_send_request_refuses_an_excluded_address_before_and_at_the_connection(workspace, monkeypatch):
    ws = workspace()
    run_id = start(ws, network={"exclude": {"addresses": [EXCLUDED]}})
    before = used(ws, run_id)
    answers = [[EXCLUDED]]
    monkeypatch.setattr(scope_mod.Scope, "host_addresses", lambda self, host: answers[0])
    dialled = []
    monkeypatch.setattr(scope_mod.socket, "create_connection", lambda *a, **k: dialled.append(a) or pytest.fail("sent"))
    args = {"run_id": run_id, "method": "GET", "url": ws.target + "/"}
    with pytest.raises(OpError) as exc:
        ops.call("send_request", args)
    assert exc.value.code == "out_of_scope" and EXCLUDED in str(exc.value) and used(ws, run_id) == before

    calls = []                                # the first answer passes the check; the answer at the connection does not

    def flip(self, host):
        calls.append(host)
        return ["198.51.100.7"] if len(calls) == 1 else [EXCLUDED]

    monkeypatch.setattr(scope_mod.Scope, "host_addresses", flip)
    with pytest.raises(OpError) as exc:
        ops.call("send_request", args)
    assert exc.value.code == "out_of_scope" and dialled == [] and len(calls) == 2
    with closing(Store(ws.data)) as store:
        blocked = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.blocked'",
                                     (run_id,)).fetchone()[0]
    assert blocked == 2


# ---- the shell proxy applies the same two checks
def test_the_shell_proxy_refuses_a_host_that_resolves_to_an_excluded_address(monkeypatch):
    s, _ = excluding(monkeypatch, [[EXCLUDED]])
    px = ScopeProxy(s)
    try:
        for url, connect in ((s.primary_origin + "/", False), (s.primary_origin, True)):
            ok, why = px.check(url, connect=connect)
            assert not ok and EXCLUDED in why and "excludes" in why
        assert px.count == 0
    finally:
        px._srv.server_close()


def test_the_shell_proxy_connects_only_to_an_address_that_was_checked(monkeypatch):
    s, _ = excluding(monkeypatch, [["198.51.100.7"], [EXCLUDED]])
    monkeypatch.setattr(scope_mod.socket, "create_connection", lambda *a, **k: pytest.fail("connected"))
    px = ScopeProxy(s)
    try:
        assert px.check(s.primary_origin + "/")[0]                   # the first answer passes the check
        with pytest.raises(scope_mod.ExcludedAddress):               # the name now answers with the excluded address
            px._dial(urlsplit(s.primary_origin).hostname, 443)
    finally:
        px._srv.server_close()


# ---- newman runs behind the scope proxy
def test_newman_requests_meet_the_scope_proxy_and_are_charged(workspace, tmp_path, monkeypatch):
    ws = workspace()                                                 # no demo app: nothing listens on the target port
    args, calls = newman_setup(tmp_path, monkeypatch, ws, {"item": [entry("one", ws.target + "/")]})
    before = used(ws, args["run_id"])
    report_only = subprocess.run                                     # the stand-in that writes an empty report
    answers = []

    def newman(argv, env=None, **kw):                                # what a collection script could send at run time
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": env["HTTP_PROXY"], "https": env["HTTPS_PROXY"]}))
        for url in (ws.target + "/", "http://outside.example/x"):
            try:
                opener.open(url, timeout=20)
            except urllib.error.HTTPError as e:
                answers.append(e.headers.get("X-AIRT-Blocked"))
            except urllib.error.URLError as e:
                answers.append(str(e.reason))
        return report_only(argv, env=env, **kw)

    monkeypatch.setattr(subprocess, "run", newman)
    assert ops.call("newman_run", args)["mode"] == "live" and len(calls) == 1
    assert "Tunnel connection failed" in answers[0] and "not in approved scope" in answers[1]
    assert used(ws, args["run_id"]) == before + 1                    # the in-scope request passed the check: charged
    with closing(Store(ws.data)) as store:
        blocked = [json.loads(r[0]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type='scope.blocked'", (args["run_id"],))]
    assert all(b["via"] == "newman_proxy" for b in blocked)
    assert [b["target"] for b in blocked if "approved scope" in b["reason"]] == ["http://outside.example/x"]
