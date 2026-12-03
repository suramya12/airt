"""P12d G3 scope amendment: the model asks, only the analyst's popup approval changes the scope. Offline."""
from pathlib import Path

import pytest

from airt import authz, bridge, ops, scope_amend
from airt.common import OpError, sha256_bytes
from airt.scope import load_manifest
from airt.store import Store
from airt.trust.provider import TrustProvider

from .conftest import start_args
from .test_authz import authorize
from .test_decisions import FakeProvider

NEW_ORIGIN = "http://127.0.0.1:59871"


class Capture(TrustProvider):
    name = "capture"

    def __init__(self, answer="approved"):
        self.answer, self.seen = answer, []

    def available(self):
        return True

    def confirm(self, proposal):
        self.seen.append(proposal)
        return self.answer


def start(workspace):
    ws = workspace()
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nmodel_requests: {enabled: true, max_requests: 50}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    return ws, run_id


def events(run_id, kind):
    import json
    store = Store()
    try:
        return [json.loads(r["payload_json"]) for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, kind))]
    finally:
        store.close()


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_request_records_a_waiting_item_and_changes_nothing(workspace):
    ws, run_id = start(workspace)
    before = sha256_bytes(Path(ws.manifest).read_bytes())
    out = ops.call("request_scope_amendment", {"run_id": run_id, "origins": [NEW_ORIGIN], "paths": "/portal/",
                                               "reason": "the API lives on another port",
                                               "authorization_ref": "TICKET-77"})
    assert out["amendment_id"].startswith("AM-") and "amend_scope" in out["command"] and out["waiting_for"] == "the analyst"
    assert sha256_bytes(Path(ws.manifest).read_bytes()) == before                    # nothing changed
    waiting = ops.call("waiting", {"run_id": run_id})["scope_amendments"]
    assert [w["id"] for w in waiting] == [out["amendment_id"]] and waiting[0]["origins"] == [NEW_ORIGIN]
    ok, payload = bridge.invoke("amend_scope", {"run_id": run_id, "amendment_id": out["amendment_id"]})
    assert not ok and payload["code"] == "not_model_callable"                        # the model cannot approve
    assert "request_scope_amendment" in ops.model_callable_ops() and "amend_scope" not in ops.model_callable_ops()
    assert code(lambda: ops.call("send_request", {"run_id": run_id, "method": "GET", "url": NEW_ORIGIN + "/api/x"})) \
        == "out_of_scope"


def test_request_input_checks(workspace):
    ws, run_id = start(workspace)
    base = {"run_id": run_id, "reason": "needed"}
    assert code(lambda: ops.call("request_scope_amendment", base)) == "bad_input"
    assert code(lambda: ops.call("request_scope_amendment", {**base, "origins": ["http://x.example/deep/path"]})) == "bad_input"
    assert code(lambda: ops.call("request_scope_amendment", {**base, "origins": ["ftp://x.example"]})) == "bad_input"
    assert code(lambda: ops.call("request_scope_amendment", {**base, "paths": ["/../etc"]})) == "bad_input"
    assert code(lambda: ops.call("request_scope_amendment", {**base, "paths": ["admin"]})) == "bad_input"
    scope = load_manifest(ws.manifest)
    assert code(lambda: ops.call("request_scope_amendment", {**base, "origins": [scope.origins[0]]})) == "bad_input"


def test_decline_leaves_scope_and_closes_the_waiting_item(workspace):
    ws, run_id = start(workspace)
    am = ops.call("request_scope_amendment", {"run_id": run_id, "origins": NEW_ORIGIN, "reason": "more"})["amendment_id"]
    out = scope_amend.amend_scope_with_provider(FakeProvider("declined"), run_id, am)
    assert out["status"] == "declined"
    assert ops.call("waiting", {"run_id": run_id})["scope_amendments"] == []
    assert NEW_ORIGIN not in load_manifest(ws.manifest).origins
    assert code(lambda: scope_amend.amend_scope_with_provider(FakeProvider("approved"), run_id, am)) == "not_found"
    silent = ops.call("request_scope_amendment", {"run_id": run_id, "origins": NEW_ORIGIN, "reason": "again"})
    assert scope_amend.amend_scope_with_provider(FakeProvider("no_answer"), run_id,
                                                 silent["amendment_id"])["status"] == "pending"


def test_approval_writes_a_new_manifest_version_and_rebinds_the_run_approval(workspace):
    ws, run_id = start(workspace)
    old_bytes = Path(ws.manifest).read_bytes()
    old_digest = sha256_bytes(old_bytes)
    store = Store()
    old_auth = authz.latest_for_class(store, run_id, "active")["id"]
    store.close()
    am = ops.call("request_scope_amendment", {"run_id": run_id, "origins": [NEW_ORIGIN], "paths": ["/portal/"],
                                              "reason": "the API lives on another port"})["amendment_id"]
    provider = Capture("approved")
    out = scope_amend.amend_scope_with_provider(provider, run_id, am, authorization_ref="TICKET-99")
    assert out["status"] == "approved" and out["old_digest"] == old_digest and out["new_digest"] != old_digest
    text = provider.seen[0]["action"]
    assert NEW_ORIGIN in text and "/portal/" in text and "TICKET-99" in text          # the popup names all three
    assert Path(ws.manifest).read_bytes() == old_bytes                                # the old version stays on disk
    new_path = Path(out["manifest"])
    assert new_path.is_file() and sha256_bytes(new_path.read_bytes()) == out["new_digest"]
    new_scope = load_manifest(new_path)
    assert NEW_ORIGIN in new_scope.origins and "/portal/" in new_scope.path_allow and new_scope.model_requests["enabled"]
    assert new_scope.data["scope_amendments"][0]["authorization_ref"] == "TICKET-99"
    store = Store()
    try:
        run = store.get_run(run_id)
        assert run["manifest_digest"] == out["new_digest"]
        ok, reason, cur = authz.is_authorized(store, run, "active")
        assert ok and cur["id"] == out["rebound_authorization"] != old_auth and cur["scope_digest"] == out["new_digest"]
        assert store.conn.execute("SELECT status FROM authorizations WHERE id=?", (old_auth,)).fetchone()[0] == "revoked"
    finally:
        store.close()
    ev = events(run_id, "scope.amended")[0]
    assert ev["old_digest"] == old_digest and ev["new_digest"] == out["new_digest"] and ev["id"] == am
    assert ops.call("authz_status", {"run_id": run_id})["authorized"] is True
    assert ops.call("waiting", {"run_id": run_id})["scope_amendments"] == []
    # the new origin is no longer refused for scope (nothing listens there, so the failure is a network error)
    assert code(lambda: ops.call("send_request", {"run_id": run_id, "method": "GET", "url": NEW_ORIGIN + "/api/x"})) \
        == "network_error"
    assert ops.call("verify_log", {})["ok"]
