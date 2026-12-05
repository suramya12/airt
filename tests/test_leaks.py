"""Secrets in responses are noticed, masked and never kept: the pattern catalog, the scan, the secret.seen event,
the `secrets_seen` key of a send_request result and the list_secrets operation. A local HTTP site; no network.
No file holds a complete sample: every value here is joined from the catalog's sample_parts or built from pieces."""
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from airt import leaks, ops

from .test_depth_floors_and_critique import send, sql, start

ROWS = yaml.safe_load(leaks.CATALOG.read_text(encoding="utf-8"))["rows"]
EVENT_KEYS = {"url", "kind", "rule", "masked", "fingerprint", "opens", "evidence_id"}


def joined(row_id):
    (row,) = [r for r in ROWS if r["id"] == row_id]
    return "".join(row["sample_parts"])


def value_of(row):
    return re.search(row["pattern"], "".join(row["sample_parts"])).group("value")


GITHUB = joined("github-token")                      # a made-up token, built here from the catalog's parts
OTHER = "gh" + "s_" + "Z" * 36                       # a second, different one
MANY = ["gh" + "p_" + f"{i:036d}" for i in range(205)]


class Leaky(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        ctype, body = "text/javascript", f"var cfg = {{key: '{GITHUB}'}};"
        if path == "/again":
            body = f"/* the same value elsewhere */ var k = '{GITHUB}';"
        elif path == "/two":
            body = f"var a = '{GITHUB}'; var b = '{OTHER}';"
        elif path == "/deep":                            # past the 4000-character excerpt a result carries
            body = "/*" + "." * 4500 + f"*/ var k = '{GITHUB}';"
        elif path == "/many":
            body = " ".join(MANY)
        elif path == "/clean":
            ctype, body = "text/html", "<html><body><h1>Hello</h1><p>Nothing to see.</p></body></html>"
        elif path == "/image":
            ctype = "image/png"
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Leaky)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def events(ws, run_id):
    return [json.loads(r["payload_json"]) for r in
            sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type='secret.seen' ORDER BY id", run_id)]


# ----------------------------------------------------------------------------- the catalog and the scan
def test_the_catalog_has_enough_rows_and_no_complete_sample_in_the_repository():
    ids = [r["id"] for r in ROWS]
    assert len(ids) >= 20 and len(ids) == len(set(ids))
    for r in ROWS:
        assert len(r["sample_parts"]) >= 2 and r["opens"] and r["kind"], r["id"]
        assert "(?P<value>" in r["pattern"], r["id"]
        re.compile(r["pattern"])
    here = (leaks.CATALOG.parent.parent.parent / "tests" / "test_leaks.py").read_text(encoding="utf-8")
    catalog = leaks.CATALOG.read_text(encoding="utf-8")
    for r in ROWS:
        whole = "".join(r["sample_parts"])
        assert whole not in catalog and whole not in here, r["id"]
    assert {r["id"] for r in ROWS if r.get("min_entropy")} == {"generic-secret-assignment", "generic-bearer-configuration"}


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_every_sample_is_found_as_its_own_row_and_masked(row):
    sample, value = "".join(row["sample_parts"]), value_of(row)
    hits = [h for h in leaks.scan(f"before {sample} after", keep_placeholders=True) if h["rule"] == row["id"]]
    assert len(hits) == 1, row["id"]
    hit = hits[0]
    assert set(hit) == {"kind", "rule", "masked", "fingerprint", "opens"} and hit["kind"] == row["kind"]
    assert re.fullmatch(r"[0-9a-f]{12}", hit["fingerprint"]) and value not in json.dumps(hit)
    if value.startswith("-----BEGIN"):
        assert hit["masked"] == value.splitlines()[0].strip() and value.splitlines()[-1] not in hit["masked"]
    else:
        assert hit["masked"] == f"{value[:4]}…[{len(value)}]" and value[:5] not in hit["masked"]
    if row["id"] != "aws-access-key-id":               # AWS's documented example key is a placeholder by default
        assert row["id"] in {h["rule"] for h in leaks.scan(sample)}
    else:
        assert leaks.scan(sample) == []


def test_the_mask_and_fingerprint_follow_the_stated_form():
    import hashlib
    hit = leaks.scan(f"k={GITHUB}")[0]
    assert hit["masked"] == "ghp_…[40]" and hit["fingerprint"] == hashlib.sha256(GITHUB.encode()).hexdigest()[:12]


def test_placeholders_and_low_entropy_values_are_skipped():
    for value in ("a" * 30, "ghp_" + "changeme" * 5, "gh" + "p_" + ("Z" * 10) + "EXAMPLE" + "Z" * 19,
                  "<" + "paste-your-token-here" + ">", "${" + "DB_SECRET_VALUE" + "}", "your_" + "password_goes_here1"):
        assert leaks._placeholder(value), value
    assert leaks.scan("tok = '" + "gh" + "p_" + "changeme" * 5 + "'") == []
    for text in ('db_password = "<paste-your-password-here>"', 'api_key = "${API_KEY_FROM_ENVIRONMENT}"',
                 'secret = "your_secret_goes_in_here"', 'password = "aaaaaaaabbbbbbbb"', 'token = "abababababababab"'):
        assert leaks.scan(text) == [], text
    assert [h["rule"] for h in leaks.scan('db_password = "' + "Hk7pQ2vLm9" + 'TzXr4wBn"')] == ["generic-secret-assignment"]
    assert leaks._entropy("aaaa") == 0 and leaks._entropy("abcd") == 2.0


def test_ordinary_pages_scripts_and_identifiers_give_no_hit():
    html = "<html><head><title>Shop</title></head><body><a href='/login'>Sign in</a><p>Reset your password today.</p></body></html>"
    js = ('!function(e,t){"use strict";var n=e.document,r=t.tokenize;function a(e){return"https://cdn.test/lib/v1/app.min.js?v=20240101"}'
          'e.apiKeyLabel="API key";t.passwordHint="Choose a long password";var o={secretary:1,tokens:[1,2,3]}}(window,{});')
    ids = ["3f2b8c1e-5d4a-4e7b-9c6d-1a2b3c4d5e6f", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "1.2.3-beta.4+build.5",
           "https://example.test/path?token=short", "https://user@host.test/x"]
    for text in [html, js, *ids]:
        assert leaks.scan(text) == [], text[:40]


def test_the_scan_is_bounded_and_fast():
    filler = "var a=function(b){return b.password?b.token:null};" * 12000
    t0 = time.time()
    assert leaks.scan(filler[:500_000]) == []
    assert time.time() - t0 < 10
    assert leaks.scan("x" * 600_000 + " " + GITHUB) == []                           # past the 512000-character limit
    assert len(leaks.scan("x" * 100_000 + " " + GITHUB)) == 1
    assert leaks.scan("x" * 100 + " " + GITHUB, limit=50) == []


def test_a_broken_row_is_skipped_and_the_good_rows_still_match(monkeypatch):
    good = {"id": "ok", "kind": "test", "pattern": "(?P<value>zz[a-z]{10})", "opens": "nothing"}
    broken = [None, "text", {"id": "a"}, {"id": "b", "kind": "k", "pattern": "[unclosed", "opens": "x"},
              {"id": "c", "kind": "k", "pattern": "nogroup", "opens": "x"},
              {"id": "d", "kind": "k", "pattern": "(?P<value>q+)", "opens": "x", "min_entropy": "high"}]
    monkeypatch.setattr(leaks, "catalog", lambda: broken + [good])
    assert [h["rule"] for h in leaks.scan("qqqqqqqq zzabcdefghij")] == ["ok"]


# ----------------------------------------------------------------------------- send_request, the event, list_secrets
def test_a_secret_in_a_response_is_one_masked_event_and_a_second_response_adds_none(workspace, site):
    ws, run_id = start(workspace, site)
    first = send(run_id, site + "/leak?x=1")
    assert first["secrets_seen"] == [{"kind": "GitHub token", "masked": "ghp_…[40]"}]
    (ev,) = events(ws, run_id)
    assert set(ev) == EVENT_KEYS and ev["rule"] == "github-token" and ev["masked"] == "ghp_…[40]"
    assert ev["url"] == site + "/leak?x=" and ev["evidence_id"] == first["evidence_id"] and ev["kind"] == "GitHub token"
    assert re.fullmatch(r"[0-9a-f]{12}", ev["fingerprint"]) and ev["opens"]
    second = send(run_id, site + "/leak?x=2")           # the same value at the same address
    assert "secrets_seen" not in second and len(events(ws, run_id)) == 1
    third = send(run_id, site + "/again")               # the same value at another address: one more event
    assert third["secrets_seen"][0]["masked"] == "ghp_…[40]" and len(events(ws, run_id)) == 2
    assert "secrets_seen" not in send(run_id, site + "/clean") and "secrets_seen" not in send(run_id, site + "/image")
    assert len(events(ws, run_id)) == 2


def test_nothing_the_run_writes_or_returns_holds_the_full_value(workspace, site):
    """The result's own body excerpt is the response itself, so the value is placed past it (/deep): everything
    AIRT adds, and everything it stores in events, is checked as well."""
    ws, run_id = start(workspace, site)
    results = [send(run_id, site + "/deep"), send(run_id, site + "/leak"), send(run_id, site + "/two")]
    assert results[0]["secrets_seen"] and GITHUB not in json.dumps(results[0])
    added = [r["secrets_seen"] for r in results]
    listed = ops.call("list_secrets", {"run_id": run_id})
    everything = json.dumps([results[0], added, listed, events(ws, run_id)])
    all_events = json.dumps(sql(ws, "SELECT payload_json FROM events WHERE run_id=?", run_id))
    for value in (GITHUB, OTHER):
        for text in (everything, all_events):
            assert value not in text and value[5:] not in text
    assert listed["count"] == 2 and listed["note"].startswith("These are leads") and "never use the value" in listed["note"]
    lead = [x for x in listed["leads"] if x["masked"] == "ghp_…[40]"][0]
    assert set(lead) == {"kind", "rule", "masked", "fingerprint", "opens", "seen", "evidence_ids"}
    assert lead["seen"] == [site + "/deep", site + "/leak", site + "/two"] and len(lead["evidence_ids"]) == 3


def test_a_run_keeps_at_most_200_secret_events(workspace, site):
    ws, run_id = start(workspace, site)
    result = send(run_id, site + "/many")
    assert len(result["secrets_seen"]) == 200 and len(events(ws, run_id)) == 200
    send(run_id, site + "/leak")
    assert len(events(ws, run_id)) == 200
    assert ops.call("list_secrets", {"run_id": run_id})["count"] == 200


def test_a_broken_catalog_never_fails_a_request(workspace, site, monkeypatch):
    ws, run_id = start(workspace, site)
    monkeypatch.setattr(leaks, "catalog", lambda: [None, {"id": "x", "kind": "k", "pattern": "[", "opens": "o"}])
    r = send(run_id, site + "/leak")
    assert r["status"] == 200 and "secrets_seen" not in r and events(ws, run_id) == []
    monkeypatch.setattr(leaks, "catalog", lambda: 1 / 0)
    assert send(run_id, site + "/leak")["status"] == 200


def test_list_secrets_is_a_registered_read_only_operation(workspace, site):
    op = ops.OPS["list_secrets"]
    assert op.required == ("run_id",) and op.exposure == "passive" and not op.human_only
    ws, run_id = start(workspace, site)
    assert ops.call("list_secrets", {"run_id": run_id})["count"] == 0
    assert ops.call("list_secrets", {"run_id": run_id})["leads"] == []


def test_withhold_masks_every_value_and_leaves_other_text_alone():
    key = "".join(["AKIA", "QWERTYUIOPASDFGH"])
    token = "".join(["glpat-", "aB3dE5gH7jK9mN1pQ3sT"])
    text = f"var cfg = {{region: 'eu-west-1', id: '{key}', t: '{token}'}}; // build 42"
    out, n = leaks.withhold(text)
    assert n == 2 and key not in out and token not in out
    assert "region: 'eu-west-1'" in out and "// build 42" in out and "AKIA…[20]" in out
    assert leaks.withhold("plain page, nothing here") == ("plain page, nothing here", 0)


def test_each_leaked_secret_raises_one_hint_that_never_holds_the_value(workspace, site):
    from airt import hints
    from airt.common import data_root
    from airt.store import Store
    ws, run_id = start(workspace, site)
    send(run_id, site + "/leak")
    send(run_id, site + "/leak")
    store = Store(data_root())
    try:
        mine = [h for h in hints.open_hints(store, run_id, limit=50)["hints"] if h["id"] == "H-secret-lead"]
    finally:
        store.close()
    assert len(mine) == len(ops.call("list_secrets", {"run_id": run_id})["leads"]) >= 1
    for h in mine:
        assert "Never use the value" in h["say"] and "…[" in h["say"] and h["target"].startswith("secret ")
