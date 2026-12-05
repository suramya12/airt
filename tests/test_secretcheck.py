"""Identity-only checks of leaked credentials: off by default, one approval per credential, one request to the
provider, the value never stored or returned. No test here reaches a provider: the transport is replaced. No file
holds a complete sample credential: every value is joined from pieces or from the catalog's sample_parts."""
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from airt import leaks, ops, redact, secretcheck
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize
from .test_decisions import FakeProvider

KEY_ID = "".join(["AKIA", "QWERTYUIOP", "ASDFGH"])
ON = '\nsecret_checks: {enabled: true, providers: [aws, github, slack], approved_by: "client security lead"}\n'
PAGES: dict = {}
CALLS: list = []
STS_OK = ("<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/build</Arn>"
          "<UserId>AIDAEXAMPLEUSERID</UserId><Account>123456789012</Account></GetCallerIdentityResult>"
          "</GetCallerIdentityResponse>")


def row(rule):
    return next(r for r in leaks.catalog() if r["id"] == rule)


def sample(rule):
    return "".join(row(rule)["sample_parts"])


def value_in(rule, text):
    return secretcheck._values(text, rule)[0]


SECOND = value_in("aws-secret-access-key", sample("aws-secret-access-key"))


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _answer(self):
        data = PAGES.get(urlsplit(self.path).path, "nothing here").encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer


@pytest.fixture
def site():
    PAGES.clear()
    CALLS.clear()
    PAGES.update({"/config": f"aws_access_key_id = {KEY_ID}\n{sample('aws-secret-access-key')}\n",
                  "/two": f"aws_access_key_id = {KEY_ID}\n{sample('aws-secret-access-key')}\n"
                          + sample("aws-secret-access-key").replace(SECOND, SECOND[::-1]) + "\n",
                  "/alone": f"key {KEY_ID} and nothing else\n",
                  "/gh": f"token: {sample('github-token')}\n",
                  "/slack": sample("slack-token") + "\n",
                  "/stripe": sample("stripe-live-secret-key") + "\n"})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


@pytest.fixture
def provider(monkeypatch):
    """Replace the transport: record each call and answer from `provider.answer`."""
    box = type("Box", (), {"answer": (200, {}, STS_OK)})()

    def fake(method, url, headers, body):
        CALLS.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        if isinstance(box.answer, Exception):
            raise box.answer
        return box.answer
    monkeypatch.setattr(secretcheck, "_transport", fake)
    return box


def start(workspace, site, extra=ON):
    import re
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 100}\n" + extra, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    return ws, run_id


def seen(run_id, url, rule, method="GET"):
    ops.call("send_request", {"run_id": run_id, "method": method, "url": url})
    return next(x["fingerprint"] for x in ops.call("list_secrets", {"run_id": run_id})["leads"] if x["rule"] == rule)


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def ask(run_id, fp):
    return ops.call("request_secret_check", {"run_id": run_id, "fingerprint": fp})


def check(run_id, fp):
    return ops.call("check_secret", {"run_id": run_id, "fingerprint": fp})


def decide(decision_id, answer="approved"):
    return ops.decide_with_provider(FakeProvider(answer), decision_id)


def everything_recorded(ws, run_id):
    store = Store(ws.data)
    try:
        return " ".join(r["payload_json"] for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=?",
                                                                      (run_id,)))
    finally:
        store.close()


# ---------------------------------------------------------------- the signature and the catalog
def test_sigv4_matches_the_value_aws_publishes_for_its_get_vanilla_example():
    secret = "".join(["wJalrXUtnFEMI", "/K7MDENG", "+bPxRfiCY", "EXAMPLEKEY"])
    auth = secretcheck.sigv4("GET", "example.amazonaws.com", "/", {}, b"", "AKIDEXAMPLE", secret, "us-east-1", "service",
                             "20150830T123600Z")
    assert auth == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
                    "SignedHeaders=host;x-amz-date, "
                    "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")


def test_catalog_rows_name_known_rules_and_the_endpoint_the_code_calls():
    rules = {r["id"] for r in leaks.catalog()}
    assert secretcheck.provider_ids() == ["aws", "github", "slack"] == list(secretcheck.CALLS)
    now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    for r in secretcheck.catalog():
        assert set(r["rules"]) <= rules and (r.get("needs") is None or r["needs"] in rules), r["id"]
        assert r["endpoint"].startswith("https://") and r["proves"] and r["does_not_prove"] and r["call"], r["id"]
        spec = secretcheck.CALLS[r["id"]][0]("value", "second", now)
        assert spec["url"] == r["endpoint"] and spec["method"] in ("GET", "POST"), r["id"]
    assert secretcheck._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example/") is None


def test_answers_are_read_as_accepted_rejected_or_error():
    aws, gh, slack = (secretcheck.CALLS[k][1] for k in ("aws", "github", "slack"))
    assert aws(200, {}, STS_OK) == ("accepted", {"account": "123456789012", "arn": "arn:aws:iam::123456789012:user/build",
                                                 "user_id": "AIDAEXAMPLEUSERID"})
    assert aws(403, {}, "<Error><Code>InvalidClientTokenId</Code></Error>")[0] == "rejected"
    assert aws(403, {}, "<Error><Code>SignatureDoesNotMatch</Code></Error>")[0] == "rejected"
    assert aws(503, {}, "<Error><Code>ServiceUnavailable</Code></Error>") == ("error", {"provider_code": "ServiceUnavailable"})
    assert gh(200, {"x-oauth-scopes": "repo, read:org"}, '{"login": "octo", "type": "User"}') == \
        ("accepted", {"login": "octo", "account_type": "User", "scopes": "repo, read:org"})
    assert gh(401, {}, "{}")[0] == "rejected" and gh(403, {}, "{}")[0] == "error" and gh(200, {}, "<html>")[0] == "error"
    assert slack(200, {}, '{"ok": true, "team": "Acme", "user": "bot", "team_id": "T1"}') == \
        ("accepted", {"workspace": "Acme", "user": "bot", "workspace_id": "T1"})
    assert slack(200, {}, '{"ok": false, "error": "invalid_auth"}')[0] == "rejected"
    assert slack(200, {}, '{"ok": false, "error": "ratelimited"}')[0] == "error" and slack(500, {}, "oops")[0] == "error"
    for odd in ("[]", '"text"', "7", "null"):                    # valid JSON that is no object: an error, never a crash
        assert gh(200, {}, odd) == ("error", {}) and slack(200, {}, odd) == ("error", {})


# ---------------------------------------------------------------- off by default, and every refusal before a request
def test_checks_are_off_unless_the_manifest_turns_them_on(workspace, site, provider):
    ws, run_id = start(workspace, site, extra="")
    fp = seen(run_id, site + "/config", "aws-access-key-id")
    assert code(lambda: ask(run_id, fp)) == "secret_checks_disabled"
    assert code(lambda: check(run_id, fp)) == "secret_checks_disabled" and CALLS == []


def test_refusals_name_the_reason_and_send_nothing(workspace, site, provider):
    ws, run_id = start(workspace, site, extra='\nsecret_checks: {enabled: true, providers: [github], approved_by: "ciso"}\n')
    aws = seen(run_id, site + "/config", "aws-access-key-id")
    stripe = seen(run_id, site + "/stripe", "stripe-live-secret-key")
    posted = seen(run_id, site + "/gh", "github-token", method="POST")
    assert code(lambda: ask(run_id, "000000000000")) == "secret_not_found"
    assert code(lambda: ask(run_id, aws)) == "secret_check_provider_not_allowed"
    assert code(lambda: ask(run_id, stripe)) == "secret_check_unsupported"
    assert code(lambda: ask(run_id, posted)) == "secret_not_reproducible"            # seen only in the answer to a POST
    assert code(lambda: check(run_id, posted)) == "secret_check_not_approved"
    assert CALLS == [] and "secret.check" not in everything_recorded(ws, run_id)


def test_a_temporary_aws_key_is_not_checked(workspace, site, provider):
    PAGES["/temp"] = "key " + "".join(["ASIA", "QWERTYUIOP", "ASDFGH"]) + "\n"
    ws, run_id = start(workspace, site)
    fp = seen(run_id, site + "/temp", "aws-access-key-id")
    assert code(lambda: ask(run_id, fp)) == "secret_check_unsupported" and CALLS == []


# ---------------------------------------------------------------- one approval, one request
def test_an_approved_check_sends_one_signed_request_and_keeps_no_value(workspace, site, provider):
    ws, run_id = start(workspace, site)
    fp = seen(run_id, site + "/config", "aws-access-key-id")
    secret = value_in("aws-secret-access-key", PAGES["/config"])
    out = ask(run_id, fp)
    assert out["status"] == "pending" and out["host"] == "sts.amazonaws.com" and out["provider"] == "aws"
    assert "decide --decision-id " + out["decision_id"] in out["command"]
    waiting = ops.call("waiting", {"run_id": run_id})["pending_decisions"]
    assert [d["decision_id"] for d in waiting] == [out["decision_id"]]
    assert code(lambda: check(run_id, fp)) == "secret_check_not_approved" and CALLS == []     # pending is not enough
    assert decide(out["decision_id"])["status"] == "approved"
    got = check(run_id, fp)
    assert got["outcome"] == "accepted" and got["http_status"] == 200 and got["provider"] == "aws"
    assert got["identity"] == {"account": "123456789012", "arn": "arn:aws:iam::123456789012:user/build",
                               "user_id": "AIDAEXAMPLEUSERID"}
    assert got["masked"].startswith("AKIA") and "not permission" in got["note"] and got["reread_evidence_id"].startswith("EV-")
    (call,) = CALLS                                                                    # exactly one request left AIRT
    assert call["method"] == "POST" and call["url"] == "https://sts.amazonaws.com/"
    assert call["body"] == b"Action=GetCallerIdentity&Version=2011-06-15"
    assert call["headers"]["Authorization"].startswith(f"AWS4-HMAC-SHA256 Credential={KEY_ID}/")
    assert secret not in json.dumps(call["headers"])                                   # signed with it, never sent
    text = json.dumps(got) + everything_recorded(ws, run_id)
    assert KEY_ID not in text and secret not in text                                   # the value is nowhere AIRT writes
    assert code(lambda: check(run_id, fp)) == "secret_already_checked"                 # one check per credential
    assert code(lambda: ask(run_id, fp)) == "secret_already_checked" and len(CALLS) == 1
    store = Store(ws.data)
    try:
        done = secretcheck.checks(store, run_id)[fp]
    finally:
        store.close()
    assert done["outcome"] == "accepted" and done["identity"]["account"] == "123456789012" and done["does_not_prove"]


def test_a_declined_check_sends_nothing(workspace, site, provider):
    ws, run_id = start(workspace, site)
    fp = seen(run_id, site + "/gh", "github-token")
    out = ask(run_id, fp)
    assert decide(out["decision_id"], "declined")["status"] == "declined"
    assert code(lambda: check(run_id, fp)) == "secret_check_not_approved" and CALLS == []


def test_a_rejected_token_and_a_network_failure_both_use_the_approval_up(workspace, site, provider):
    ws, run_id = start(workspace, site)
    gh, slack = seen(run_id, site + "/gh", "github-token"), seen(run_id, site + "/slack", "slack-token")
    provider.answer = (401, {}, '{"message": "Bad credentials"}')
    decide(ask(run_id, gh)["decision_id"])
    got = check(run_id, gh)
    assert got["outcome"] == "rejected" and got["identity"] == {} and CALLS[0]["url"] == "https://api.github.com/user"
    assert CALLS[0]["headers"]["Authorization"] == "Bearer " + value_in("github-token", PAGES["/gh"])
    provider.answer = TimeoutError("timed out")
    decide(ask(run_id, slack)["decision_id"])
    got = check(run_id, slack)
    assert got["outcome"] == "error" and got["http_status"] is None and got["identity"] == {"error": "TimeoutError"}
    assert code(lambda: check(run_id, slack)) == "secret_already_checked" and len(CALLS) == 2


def test_no_request_and_no_used_approval_when_the_value_cannot_be_read_cleanly(workspace, site, provider):
    ws, run_id = start(workspace, site)
    two = seen(run_id, site + "/two", "aws-access-key-id")
    decide(ask(run_id, two)["decision_id"])
    assert code(lambda: check(run_id, two)) == "secret_pair_ambiguous"                 # AIRT does not try combinations
    PAGES["/two"] = PAGES["/alone"]
    assert code(lambda: check(run_id, two)) == "secret_pair_missing"
    PAGES["/two"] = "rotated\n"
    assert code(lambda: check(run_id, two)) == "secret_not_reproduced" and CALLS == []
    PAGES["/two"] = PAGES["/config"]                                                   # the approval is still good
    assert check(run_id, two)["outcome"] == "accepted" and len(CALLS) == 1


def test_an_identity_that_echoes_the_value_is_withheld(provider):
    prov = next(r for r in secretcheck.catalog() if r["id"] == "github")
    token = value_in("github-token", sample("github-token"))
    provider.answer = (200, {}, json.dumps({"login": token, "type": "User"}))
    outcome, status, identity = secretcheck._call(prov, token, None, datetime.now(timezone.utc))
    assert outcome == "accepted" and identity["login"] == "[withheld]"
