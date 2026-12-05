"""Secrets in responses are noticed, masked and never kept: the pattern catalog, the scan, the secret.seen event,
the `secrets_seen` key of a send_request result and the list_secrets operation. A local HTTP site; no network.
No file holds a complete sample: every value here is joined from the catalog's sample_parts or built from pieces."""
import io
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from airt import leaks, ops

from .conftest import start_args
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
FORM = "Hk7pQ2vLm9" + "TzXr4wBn"                      # what an application hands its own users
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
        elif path == "/mixed":                           # a leaked token beside a value the form needs
            body = f"var k = '{GITHUB}'; var csrf_token = \"{FORM}\";"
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
    assert set(lead) == {"kind", "rule", "masked", "fingerprint", "opens", "seen", "evidence_ids", "validation",
                         "validation_by", "validation_at", "identity_check"}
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


def test_the_stored_body_holds_the_masked_form_and_the_tester_still_reads_form_values(workspace, site):
    """A provider-format value is masked before the body is stored, so no file in the data folder holds it. A row
    marked `in_evidence: kept` stays readable in the stored body (the tester needs form tokens) and is masked only
    in the excerpt."""
    ws, run_id = start(workspace, site)
    got = send(run_id, site + "/mixed", match="ghp_[A-Za-z0-9]{36}", body_offset=0, body_length=400, save_body=True)
    assert got["matches"] == [] and "withheld" in got["match_note"] and got["secrets_masked"] == 2
    assert FORM in got["body_slice"] and FORM not in got["body_excerpt"] and "ghp_…[40]" in got["body_slice"]
    stored = json.dumps(ops.call("get_evidence", {"evidence_id": got["evidence_id"]}), ensure_ascii=False)
    assert "ghp_…[40]" in stored and FORM in stored
    for text in (json.dumps(got), stored):
        assert GITHUB not in text and GITHUB[5:] not in text
    held = [str(f) for f in Path(ws.data).rglob("*") if f.is_file() and GITHUB.encode() in f.read_bytes()]
    assert held == []
    wrong = send(run_id, site + "/mixed", match="ghp_ZZZZ[0-9]{36}")       # matches nothing, raw or stored
    assert wrong["matches"] == [] and wrong["match_note"] == got["match_note"]    # the note tells nothing of the value
    again = send(run_id, site + "/mixed", match=r"ghp_…\[40\]")
    assert len(again["matches"]) == 1 and "match_note" not in again
    plain = send(run_id, site + "/clean", match="Hello")
    assert "secrets_masked" not in plain and "match_note" not in plain and len(plain["matches"]) == 1


def test_stored_masking_skips_only_the_rows_marked_kept():
    kept = {r["id"] for r in leaks.catalog() if r.get("in_evidence") == "kept"}
    assert kept == {"json-web-token", "generic-secret-assignment", "generic-bearer-configuration"}
    text = f"var k = '{GITHUB}'; db_password = \"{FORM}\";"
    stored, n = leaks.withhold(text, stored=True)
    assert n == 1 and GITHUB not in stored and FORM in stored
    shown, m = leaks.withhold(text)
    assert m == 2 and GITHUB not in shown and FORM not in shown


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


# ----------------------------------------------------------------------------- the validation queue
def status_events(ws, run_id):
    return [json.loads(r["payload_json"]) for r in
            sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type='secret.status' ORDER BY id", run_id)]


def record(run_id, fp, status, **kw):
    """The model's operation for its own reading, the analyst's for what the client said."""
    name = "confirm_secret_status" if status in leaks.CLIENT_STATES else "record_secret_status"
    return ops.call(name, {"run_id": run_id, "fingerprint": fp, "status": status, **kw})


def lead_by_mask(run_id, masked="ghp_…[40]"):
    return [x for x in ops.call("list_secrets", {"run_id": run_id})["leads"] if x["masked"] == masked][0]


@pytest.fixture
def two(workspace, site):
    ws, run_id = start(workspace, site)
    send(run_id, site + "/two?x=1")
    leads = ops.call("list_secrets", {"run_id": run_id})["leads"]
    assert len(leads) == 2
    return ws, run_id, [x["fingerprint"] for x in leads], site


def code_of(fn):
    from airt.common import OpError
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def test_every_secret_is_untested_until_a_person_says_otherwise(two):
    ws, run_id, fps, site = two
    listed = ops.call("list_secrets", {"run_id": run_id})
    assert listed["by_validation"] == {"untested": 2, "suspected": 0, "client_confirmed": 0, "invalid": 0}
    for lead in listed["leads"]:
        assert lead["validation"] == "untested" and lead["validation_by"] is None and lead["validation_at"] is None
    assert status_events(ws, run_id) == []                      # the default is never recorded


def test_a_status_is_recorded_listed_and_counted(two):
    ws, run_id, fps, site = two
    out = record(run_id, fps[0], "client_confirmed", by="Dana Reyes, security office", note="Rotated on Friday.")
    assert out["status"] == "client_confirmed" and out["by"] == "Dana Reyes, security office"
    (ev,) = status_events(ws, run_id)
    assert ev == {"fingerprint": fps[0], "status": "client_confirmed", "by": "Dana Reyes, security office",
                  "note": "Rotated on Friday."}
    listed = ops.call("list_secrets", {"run_id": run_id})
    mine = [x for x in listed["leads"] if x["fingerprint"] == fps[0]][0]
    assert mine["validation"] == "client_confirmed" and mine["validation_by"] == "Dana Reyes, security office"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT.*", mine["validation_at"])
    assert listed["by_validation"] == {"untested": 1, "suspected": 0, "client_confirmed": 1, "invalid": 0}


def test_the_latest_record_wins(two):
    ws, run_id, fps, site = two
    record(run_id, fps[0], "suspected", note="the key sits in a config block named production")
    record(run_id, fps[0], "invalid", by="Dana Reyes")
    assert ops.call("list_secrets", {"run_id": run_id})["by_validation"]["invalid"] == 1
    record(run_id, fps[0], "untested")
    listed = ops.call("list_secrets", {"run_id": run_id})
    assert listed["by_validation"] == {"untested": 2, "suspected": 0, "client_confirmed": 0, "invalid": 0}
    assert len(status_events(ws, run_id)) == 3


def test_every_refusal_of_record_secret_status(two):
    ws, run_id, fps, site = two
    assert code_of(lambda: record(run_id, "0" * 12, "invalid", by="Dana Reyes")) == "secret_not_found"
    assert code_of(lambda: record(run_id, fps[0], "real", by="Dana Reyes")) == "bad_input"
    assert code_of(lambda: record(run_id, fps[0], "client_confirmed")) == "bad_input"          # no by
    assert code_of(lambda: record(run_id, fps[0], "invalid", by="D")) == "bad_input"           # by too short
    assert code_of(lambda: record(run_id, fps[0], "invalid", by="D" * 101)) == "bad_input"      # by too long
    assert code_of(lambda: record(run_id, fps[0], "suspected")) == "bad_input"                  # no note
    assert code_of(lambda: record(run_id, fps[0], "suspected", note="too short")) == "bad_input"
    assert code_of(lambda: record(run_id, fps[0], "invalid", by="Dana Reyes", note="n" * 501)) == "bad_input"
    assert status_events(ws, run_id) == []
    other = ops.call("start_engagement", dict(start_args(ws), target_url=site))
    assert code_of(lambda: record(other["run_id"], fps[0], "invalid", by="Dana Reyes")) == "secret_not_found"


def test_the_text_of_a_status_is_scrubbed_and_holds_no_secret(two):
    from airt import redact
    ws, run_id, fps, site = two
    redact.register("hunter2-registered-secret")
    try:
        out = record(run_id, fps[0], "client_confirmed", by="Dana hunter2-registered-secret",
                     note=f"pasted by mistake: {GITHUB} and hunter2-registered-secret in the context")
    finally:
        redact.clear()
    stored = json.dumps(status_events(ws, run_id))
    assert "hunter2-registered-secret" not in stored and GITHUB not in stored and GITHUB[5:] not in stored
    assert "ghp_…[40]" in out["note"]


def test_the_status_operations_are_passive_and_say_that_nothing_is_tried():
    for name, analyst in (("record_secret_status", False), ("export_secret_queue", False),
                          ("confirm_secret_status", True), ("import_secret_queue", True)):
        o = ops.OPS[name]
        assert o.exposure == "passive" and o.human_only is analyst, name
        assert (name in ops.model_callable_ops()) is not analyst
    assert "AIRT never tries the value" in ops.OPS["record_secret_status"].doc
    assert ops.OPS["record_secret_status"].required == ("run_id", "fingerprint", "status")
    assert ops.OPS["record_secret_status"].optional == ("note",)
    assert ops.OPS["confirm_secret_status"].optional == ("by", "note")


def test_what_the_client_said_is_the_analysts_to_record(two):
    """The model records its own reading. A client's confirmation is a person's statement, so the model's operation
    refuses it and takes no `by`."""
    ws, run_id, fps, site = two
    for status in leaks.CLIENT_STATES:
        assert code_of(lambda s=status: ops.call("record_secret_status", {
            "run_id": run_id, "fingerprint": fps[0], "status": s})) == "analyst_only"
    assert code_of(lambda: ops.call("record_secret_status", {
        "run_id": run_id, "fingerprint": fps[0], "status": "suspected", "by": "the client",
        "note": "the page is a production configuration"})) == "bad_input"
    assert code_of(lambda: ops.call("confirm_secret_status", {
        "run_id": run_id, "fingerprint": fps[0], "status": "suspected", "by": "Dana Reyes",
        "note": "the page is a production configuration"})) == "bad_input"
    assert status_events(ws, run_id) == []


def test_the_queue_is_exported_as_csv_without_a_value(two):
    import csv
    import hashlib
    ws, run_id, fps, site = two
    record(run_id, fps[0], "suspected", note="=the context says production, not a sample")
    out = ops.call("export_secret_queue", {"run_id": run_id})
    assert set(out) == {"run_id", "path", "format", "rows", "sha256"} and out["format"] == "csv" and out["rows"] == 2
    path = Path(out["path"])
    assert path.parent == ws.data / "exports" / run_id
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == out["sha256"]
    text = raw.decode("utf-8-sig")
    for value in (GITHUB, OTHER):
        assert value not in text and value[5:] not in text
    rows = list(csv.DictReader(io.StringIO(text, newline="")))
    assert list(rows[0]) == ["fingerprint", "kind", "rule", "masked", "where", "first_seen", "validation", "by", "note"]
    first = [r for r in rows if r["fingerprint"] == fps[0]][0]
    assert first["where"] == site + "/two" and "?" not in first["where"] and first["validation"] == "suspected"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT.*", first["first_seen"]) and first["rule"]
    assert first["note"].startswith("'=")                         # a formula is shown as text in a spreadsheet
    assert [r for r in rows if r["fingerprint"] == fps[1]][0]["validation"] == "untested"
    assert sql(ws, "SELECT 1 FROM events WHERE run_id=? AND type='export.secret_queue'", run_id)


def test_the_queue_is_exported_as_json_and_the_format_is_checked(two):
    ws, run_id, fps, site = two
    out = ops.call("export_secret_queue", {"run_id": run_id, "format": "json"})
    data = json.loads(Path(out["path"]).read_text(encoding="utf-8"))
    assert out["format"] == "json" and out["path"].endswith("secret-queue.json") and len(data["rows"]) == 2
    assert {r["fingerprint"] for r in data["rows"]} == set(fps) and GITHUB not in json.dumps(data)
    assert code_of(lambda: ops.call("export_secret_queue", {"run_id": run_id, "format": "xml"})) == "bad_input"
    assert ops.call("export_secret_queue", {"run_id": run_id})["path"].endswith("secret-queue.csv")


def write_queue(path, rows):
    import csv
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["fingerprint", "kind", "validation", "by", "note"])
        w.writerows(rows)
    return path


def test_a_filled_queue_is_read_back_row_by_row(two, tmp_path):
    ws, run_id, fps, site = two
    (tmp_path / "client").mkdir()
    path = write_queue(tmp_path / "client" / "queue.csv",
                       [[fps[0], "x", "client_confirmed", "Dana Reyes, security office", "rotated"],
                        [fps[1], "x", "invalid", "", ""],                                    # no by
                        ["0" * 12, "x", "suspected", "", "the context says production, not a sample"],   # unknown
                        [fps[1], "x", "maybe", "Dana Reyes", ""],                          # bad status
                        [fps[1], "x", "", "", ""]])                                         # nothing said: skipped
    out = ops.call("import_secret_queue", {"run_id": run_id, "path": str(path)})
    assert (out["rows"], out["recorded"], out["skipped"], out["rejected"]) == (5, 1, 1, 3)
    assert [(e["row"], e["code"]) for e in out["errors"]] == [(2, "bad_input"), (3, "secret_not_found"), (4, "bad_input")]
    assert out["by_validation"]["client_confirmed"] == 1 and out["by_validation"]["untested"] == 1
    (ev,) = status_events(ws, run_id)
    assert ev["fingerprint"] == fps[0] and ev["by"] == "Dana Reyes, security office"


def test_the_import_shows_only_the_first_20_errors(two, tmp_path):
    ws, run_id, fps, site = two
    (tmp_path / "client").mkdir()
    path = write_queue(tmp_path / "client" / "q.csv", [[f"{i:012x}", "x", "invalid", "Dana Reyes", ""] for i in range(25)])
    out = ops.call("import_secret_queue", {"run_id": run_id, "path": str(path)})
    assert out["rejected"] == 25 and len(out["errors"]) == 20 and out["recorded"] == 0 and out["errors"][-1]["row"] == 20


def test_a_filled_json_queue_is_read_too_and_the_path_rules_hold(two, tmp_path):
    ws, run_id, fps, site = two
    (tmp_path / "client").mkdir()
    ok = tmp_path / "client" / "q.json"
    ok.write_text(json.dumps({"rows": [{"fingerprint": fps[1].upper(), "validation": "Invalid", "by": "Dana Reyes"}]}),
                  encoding="utf-8")
    assert ops.call("import_secret_queue", {"run_id": run_id, "path": str(ok)})["recorded"] == 1
    assert code_of(lambda: ops.call("import_secret_queue", {"run_id": run_id, "path": str(tmp_path / "nope.csv")})) == "bad_input"
    inside = Path(ops.call("export_secret_queue", {"run_id": run_id})["path"])          # the data directory is closed
    assert code_of(lambda: ops.call("import_secret_queue", {"run_id": run_id, "path": str(inside)})) == "bad_input"
    bad = tmp_path / "client" / "bad.csv"
    bad.write_text("name,age\nx,1\n", encoding="utf-8")                                   # no fingerprint column
    assert ops.call("import_secret_queue", {"run_id": run_id, "path": str(bad)})["recorded"] == 0
    broken = tmp_path / "client" / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert code_of(lambda: ops.call("import_secret_queue", {"run_id": run_id, "path": str(broken)})) == "bad_input"
    assert len(status_events(ws, run_id)) == 1


def test_an_exported_queue_filled_in_and_imported_comes_back_as_the_lead_state(two, tmp_path):
    import csv
    ws, run_id, fps, site = two
    exported = Path(ops.call("export_secret_queue", {"run_id": run_id})["path"])
    rows = list(csv.DictReader(io.StringIO(exported.read_text(encoding="utf-8-sig"), newline="")))
    (tmp_path / "client").mkdir()
    filled = tmp_path / "client" / "filled.csv"
    with open(filled, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow(dict(r, validation="client_confirmed", by="Dana Reyes", note="live key"))
    out = ops.call("import_secret_queue", {"run_id": run_id, "path": str(filled)})
    assert out["recorded"] == 2 and out["rejected"] == 0
    assert ops.call("list_secrets", {"run_id": run_id})["by_validation"]["client_confirmed"] == 2
