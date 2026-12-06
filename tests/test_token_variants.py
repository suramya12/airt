"""Token variants (airt/token_variants.py), send_request token_variant and token_facts. Offline: a local HTTP site.
The token is built here from made-up parts; no complete sample credential is stored in this file."""
import base64
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, redact, sessions, token_variants
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def parts_of(token: str) -> tuple[dict, dict, bytes]:
    h, p, s = token.split(".")
    return json.loads(unb64(h)), json.loads(unb64(p)), unb64(s)


def build(header: dict, claims: dict, signature: bytes) -> str:
    def seg(obj):
        return b64(json.dumps(obj, separators=(",", ":")).encode())
    return ".".join([seg(header), seg(claims), b64(signature)])


NOW = int(time.time())
HEADER = {"alg": "HS256", "typ": "JWT", "kid": "k1"}
CLAIMS = {"sub": "user-1", "role": "viewer", "admin": False, "level": 3, "scopes": ["read", "write"],
          "meta": {"team": "blue"}, "note": None, "iat": NOW - 60, "nbf": NOW - 60, "exp": NOW + 3600}
SIGNATURE = bytes(range(7, 39))                       # 32 made-up bytes: 43 base64url characters
TOKEN = build(HEADER, CLAIMS, SIGNATURE)
PLAIN = "plainkey-" + "Z" * 12
SECTION_VALUES = ("user-1", "viewer", "blue")
LOG: list = []


def spec(variant, **kw):
    return {"variant": variant, **kw}


# --------------------------------------------------------------------------- facts
def test_facts_name_claims_and_times_but_never_a_value_or_the_signature():
    got = token_variants.facts(TOKEN)
    assert got["jwt"] is True and got["alg"] == "HS256" and got["header_members"] == ["alg", "kid", "typ"]
    assert got["claims"] == [{"name": n, "type": t} for n, t in sorted(
        {"sub": "string", "role": "string", "admin": "boolean", "level": "number", "scopes": "array",
         "meta": "object", "note": "null", "iat": "number", "nbf": "number", "exp": "number"}.items())]
    assert set(got["times"]) == {"exp", "nbf", "iat"} and all(
        re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", v) for v in got["times"].values())
    assert got["expired"] is False and got["signature_bytes"] == 32
    text = json.dumps(got)
    assert not any(v in text for v in SECTION_VALUES) and b64(SIGNATURE) not in text and TOKEN not in text


def test_facts_of_an_expired_unsigned_token_and_of_things_that_are_not_tokens():
    old = build({"alg": "none"}, {"exp": 1000, "sub": "x"}, b"")
    got = token_variants.facts(old)
    assert got["expired"] is True and got["signature_bytes"] == 0 and got["times"] == {"exp": "1970-01-01T00:16:40Z"}
    assert token_variants.facts(build({"alg": "HS256"}, {"sub": "x"}, b"abc"))["expired"] is None
    assert token_variants.facts(PLAIN) == {"jwt": False, "length": len(PLAIN)}
    assert token_variants.facts("a.b.c") == {"jwt": False, "length": 5}
    notobj = ".".join([b64(b"[1]"), b64(b"{}"), "x"])
    assert token_variants.facts(notobj)["jwt"] is False


# --------------------------------------------------------------------------- variants
def test_signature_changed_changes_the_signature_bytes_for_every_last_character():
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    h, p, _ = TOKEN.split(".")
    for length in (32, 33, 34):                      # all three padding shapes
        sig = bytes(range(length))
        for last in alphabet:
            token = f"{h}.{p}.{b64(sig)[:-1]}{last}"
            out = token_variants.apply(token, spec("signature_changed"))
            assert out.split(".")[:2] == [h, p] and out != token
            assert unb64(out.split(".")[2]) != unb64(token.split(".")[2])
            assert len(out) == len(token)
    out = token_variants.apply(TOKEN, spec("signature_changed"))
    assert parts_of(out)[:2] == (HEADER, CLAIMS) and parts_of(out)[2] != SIGNATURE


def test_signature_removed_keeps_header_and_payload_and_drops_the_third_segment():
    out = token_variants.apply(TOKEN, spec("signature_removed"))
    assert out == TOKEN.rsplit(".", 1)[0] + "." and parts_of(out) == (HEADER, CLAIMS, b"")


@pytest.mark.parametrize("case, text", [(None, "none"), ("lower", "none"), ("capital", "None"), ("upper", "NONE")])
def test_alg_none_in_each_casing_keeps_the_other_header_members(case, text):
    out = token_variants.apply(TOKEN, spec("alg_none", **({"case": case} if case else {})))
    header, claims, sig = parts_of(out)
    assert header == {**HEADER, "alg": text} and claims == CLAIMS and sig == b"" and out.endswith(".")
    assert "=" not in out and " " not in unb64(out.split(".")[0]).decode()          # unpadded, compact JSON


def test_expiry_variants_change_only_the_payload_and_keep_the_signature():
    removed = token_variants.apply(TOKEN, spec("expiry_removed"))
    header, claims, sig = parts_of(removed)
    assert header == HEADER and claims == {k: v for k, v in CLAIMS.items() if k != "exp"} and sig == SIGNATURE
    extended = token_variants.apply(TOKEN, spec("expiry_extended"))
    header, claims, sig = parts_of(extended)
    assert sig == SIGNATURE and {k: v for k, v in claims.items() if k != "exp"} == {
        k: v for k, v in CLAIMS.items() if k != "exp"}
    assert abs(claims["exp"] - (int(time.time()) + 10 * 365 * 86400)) < 10


def test_claim_set_changes_one_claim_and_claim_set_unsigned_also_drops_the_signature():
    out = token_variants.apply(TOKEN, spec("claim_set", claim="role", value="admin"))
    assert parts_of(out) == (HEADER, {**CLAIMS, "role": "admin"}, SIGNATURE)
    for value in (7, 1.5, True, None, ["a", 2], "x" * 100):
        got = parts_of(token_variants.apply(TOKEN, spec("claim_set", claim="new:claim.1", value=value)))[1]
        assert got["new:claim.1"] == value
    out = token_variants.apply(TOKEN, spec("claim_set_unsigned", claim="role", value="admin", case="upper"))
    assert parts_of(out) == ({**HEADER, "alg": "NONE"}, {**CLAIMS, "role": "admin"}, b"")
    assert parts_of(token_variants.apply(TOKEN, spec("claim_set_unsigned", claim="r", value=1)))[0]["alg"] == "none"


def test_every_variant_names_a_family_of_the_jwt_playbook():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / ".agents/skills/airt-pb-jwt/SKILL.md").read_text("utf-8")
    for variant, (family, doc) in token_variants.VARIANTS.items():
        assert f"`{family}` (" in text and f"`{variant}`" in text and doc.endswith(".")


@pytest.mark.parametrize("bad", [
    {}, {"variant": "nope"}, {"variant": 5}, {"variant": "alg_none", "extra": 1},
    {"variant": "alg_none", "case": "mixed"}, {"variant": "expiry_removed", "case": "lower"},
    {"variant": "expiry_removed", "claim": "a", "value": 1}, {"variant": "claim_set", "value": 1},
    {"variant": "claim_set", "claim": "a"}, {"variant": "claim_set", "claim": "bad name", "value": 1},
    {"variant": "claim_set", "claim": "", "value": 1}, {"variant": "claim_set", "claim": "a" * 61, "value": 1},
    {"variant": "claim_set", "claim": "a", "value": {"x": 1}}, {"variant": "claim_set", "claim": "a", "value": [[1]]},
    {"variant": "claim_set", "claim": "a", "value": "y" * 200}, {"variant": "claim_set", "claim": "a", "value": float("nan")},
])
def test_bad_variant_specs_are_bad_input(bad):
    with pytest.raises(OpError) as e:
        token_variants.apply(TOKEN, bad)
    assert e.value.code == "bad_input"


@pytest.mark.parametrize("token", [PLAIN, "a.b.c", "", "x.y", TOKEN + ".extra", ".".join([b64(b"{}"), b64(b"[]"), "s"])],
                         ids=["plain", "three_letters", "empty", "two_parts", "extra_part", "list_payload"])
def test_a_token_that_is_not_a_jwt_is_refused_for_every_variant(token):
    with pytest.raises(OpError) as e:
        token_variants.apply(token, spec("signature_removed"))
    assert e.value.code == "not_a_jwt"
    with pytest.raises(OpError) as e:
        token_variants.apply(TOKEN.rsplit(".", 1)[0] + ".", spec("signature_changed"))
    assert e.value.code == "bad_input"                 # a token with no signature has nothing to change


# --------------------------------------------------------------------------- send_request, token_facts, sweeps
class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, auth = self.path.split("?")[0], self.headers.get("Authorization")
        LOG.append((path, auth))
        if path == "/me":                                   # accepts only the original token
            ok = auth == f"Bearer {TOKEN}"
            return self.reply(200 if ok else 401, b"me ok" if ok else b"no")
        if path == "/lax":                                  # a server that checks nothing: any token is welcome
            return self.reply(200, f"welcome {auth}".encode())
        if path == "/search":
            return self.reply(200, b"results")
        self.reply(404, b"nope")

    def do_POST(self):
        path = self.path.split("?")[0]
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path == "/login":
            return self.reply(200, json.dumps({"jwt": TOKEN}).encode())
        if path == "/login2":
            return self.reply(200, json.dumps({"key": PLAIN}).encode())
        self.reply(404, b"nope")


@pytest.fixture
def site():
    LOG.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _clear_redact():
    yield
    redact.clear()


def start(workspace, site):
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 200}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    authorize(run_id)
    capture = {"session": "api", "from": "json:jwt", "scheme": "Bearer"}
    got = ops.call("send_request", {"run_id": run_id, "method": "POST", "url": site + "/login", "body": "u=a",
                                    "capture_token": capture})
    assert got["token_capture"]["captured"] is True
    return ws, run_id


def send(run_id, url, method="GET", **kw):
    return ops.call("send_request", {"run_id": run_id, "method": method, "url": url, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def holders(ws, needle: str) -> list[str]:
    return sorted(p.name for p in ws.data.rglob("*") if p.is_file() and needle.encode() in p.read_bytes())


def test_the_variant_reaches_the_server_and_never_appears_in_any_output_or_evidence(workspace, site):
    ws, run_id = start(workspace, site)
    for variant in (spec("alg_none", case="capital"), spec("signature_changed"),
                    spec("claim_set", claim="role", value="superadmin")):
        LOG.clear()
        expected = token_variants.apply(TOKEN, variant)
        out = send(run_id, site + "/lax", session="token:api", token_variant=variant)
        assert LOG == [("/lax", f"Bearer {expected}")]                       # (a) the variant header reached the server
        shown = {"variant": variant["variant"], **({"claim": "role"} if "claim" in variant else {})}
        assert out["status"] == 200 and out["session"] == "token:api" and out["token_variant"] == shown
        text = json.dumps(out)
        assert TOKEN not in text and expected not in text and "superadmin" not in text   # (b) the result
        assert holders(ws, expected) == []                                              # (b) every stored file
    assert holders(ws, TOKEN) == ["t_api.json"]                                           # (d) only the jar holds it
    found = [json.loads(p.read_text("utf-8")) for p in ws.data.rglob("*.json") if "token_variant" in p.read_text("utf-8")]
    stored = [s["observation"] for s in found if "observation" in s]
    assert len(stored) == 3 and all(s["request"]["session"] == "token:api" for s in stored)
    assert {s["request"]["token_variant"]["variant"] for s in stored} == {"alg_none", "signature_changed", "claim_set"}
    kept = {s["request"]["token_variant"]["variant"]: s["request"]["token_variant"] for s in stored}
    assert kept["claim_set"] == spec("claim_set", claim="role", value="superadmin")      # the whole spec, for a replay
    assert kept["alg_none"] == spec("alg_none", case="capital")
    again = send(run_id, site + "/me", session="token:api")                    # (d) the jar still holds the original
    assert again["status"] == 200
    store = Store(ws.data)
    try:
        assert sessions.open_token(store, run_id, "token:api").data["value"] == TOKEN
    finally:
        store.close()
    varied = send(run_id, site + "/me", session="token:api", token_variant=json.dumps(spec("signature_changed")))
    assert varied["status"] == 401 and varied["token_variant"] == {"variant": "signature_changed"}


def test_a_variant_without_a_token_jar_or_for_a_token_that_is_not_a_jwt_sends_nothing(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/login2", "POST", capture_token={"session": "plain", "from": "json:key"})
    LOG.clear()
    variant = spec("signature_removed")
    assert code(lambda: send(run_id, site + "/lax", token_variant=variant)) == "bad_input"          # (c)
    assert code(lambda: send(run_id, site + "/lax", session="sess1", token_variant=variant)) == "bad_input"
    assert code(lambda: send(run_id, site + "/lax", session="token:api", token_variant={"variant": "x"})) == "bad_input"
    assert code(lambda: send(run_id, site + "/lax", session="token:api", token_variant="{not json")) == "bad_input"
    assert code(lambda: send(run_id, site + "/lax", session="token:plain", token_variant=variant)) == "not_a_jwt"
    assert code(lambda: send(run_id, site + "/lax", headers={"Authorization": "Bearer x"},
                             session="token:api", token_variant=variant)) == "header_blocked"
    assert LOG == []


def test_token_facts_shows_the_token_without_its_value(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/login2", "POST", capture_token={"session": "plain", "from": "json:key"})
    got = ops.call("token_facts", {"run_id": run_id, "session": "token:api"})
    assert got["session"] == "token:api" and got["origin"] == site and got["jwt"] is True and got["alg"] == "HS256"
    assert {"name": "role", "type": "string"} in got["claims"] and got["expired"] is False
    assert TOKEN not in json.dumps(got) and not any(v in json.dumps(got) for v in SECTION_VALUES)
    assert ops.call("token_facts", {"run_id": run_id, "session": "token:plain"})["jwt"] is False
    assert PLAIN not in json.dumps(ops.call("token_facts", {"run_id": run_id, "session": "token:plain"}))
    assert code(lambda: ops.call("token_facts", {"run_id": run_id, "session": "token:missing"})) == "not_found"
    assert code(lambda: ops.call("token_facts", {"run_id": run_id, "session": "sess1"})) == "bad_input"


def test_a_sweep_with_a_token_session_sends_the_jars_token(workspace, site):
    ws, run_id = start(workspace, site)
    ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/search", "params": ["q"]})
    store = Store(ws.data)
    try:
        sid = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND path_template=?",
                                 (run_id, "/search")).fetchone()["id"]
    finally:
        store.close()
    LOG.clear()
    out = ops.call("sweep_param", {"run_id": run_id, "surface_id": sid, "param": "q", "test_class": "sqli",
                                   "families": ["error_based"], "per_family": 1, "session": "token:api"})
    assert out["requests_sent"] >= 2 and out["session"] == "token:api"
    assert LOG and all(auth == f"Bearer {TOKEN}" for _, auth in LOG)
    assert TOKEN not in json.dumps(out)


def test_a_replay_builds_the_same_variant(workspace, site):
    """validate_finding replays the stored request. A token finding is proved only if the replay sends the changed
    token again: the jar's own token would be accepted anywhere and prove nothing."""
    ws, run_id = start(workspace, site)
    variant = spec("alg_none", case="upper")
    expected = token_variants.apply(TOKEN, variant)
    ev = send(run_id, site + "/lax", session="token:api", token_variant=variant, test_class="jwt")["evidence_id"]
    f = ops.call("propose_finding", {"run_id": run_id, "title": "Unsigned token accepted", "severity": "high",
                                     "evidence_ids": [ev], "cwe": "CWE-347", "url": site + "/lax"})
    LOG.clear()
    ops.call("validate_finding", {"run_id": run_id, "finding_id": f["finding_id"], "evidence_id": ev,
                                  "expect_status": 200})
    sent = [auth for path, auth in LOG if path == "/lax"]
    assert f"Bearer {expected}" in sent and f"Bearer {TOKEN}" not in sent        # the variant, never the jar's token
    assert holders(ws, expected) == []


def test_a_state_changing_send_takes_no_token_variant(workspace, site):
    ws, run_id = start(workspace, site)
    LOG.clear()
    assert code(lambda: send(run_id, site + "/lax", session="token:api", token_variant=spec("alg_none"),
                             state_changing=True, finding_id="F-1")) == "bad_input"
    assert LOG == []
