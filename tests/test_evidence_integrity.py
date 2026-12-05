"""P6 (0.8.0): evidence integrity, HAR intake, offline reference lookup, route provenance, retestability."""
import json
import re
import struct
import zipfile
import zlib
from pathlib import Path

import pytest
import yaml

from airt import coverage, evidence, ops, reference
from airt.adapters import har
from airt.common import OpError
from airt.scope import load_manifest
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.live
REF = Path(reference.__file__).resolve().parent / "catalog" / "reference"
SECRETS = ("SECRETCOOKIEVALUE", "SECRETBEARERTOKEN", "SECRETSETCOOKIE", "SECRETQUERYTOKEN", "SECRETFORMPASS",
           "SECRETBODYTOKEN", "SECRETARRAYCOOKIE", "SECRETAPIKEYVALUE", "SECRETRESPCOOKIE")


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def new_run(ws, authorized=False):
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                           + "\nmodel_requests: {enabled: true, max_requests: 40}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    if authorized:
        authorize(run_id)
    return run_id


def tiny_png(color=0) -> bytes:
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes([0, color, 0, 0]))) + chunk(b"IEND", b""))


def add_png(ws, run_id, color=0) -> str:
    rec = evidence.store_png(ws.data, tiny_png(color), adapter="test", run_id=run_id, row_id="")
    s = Store(ws.data)
    try:
        with s.tx():
            s.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                      "row_id", "ts_utc")}, replace=True)
    finally:
        s.close()
    return rec["id"]


def evidence_path(ws, ev) -> Path:
    s = Store(ws.data)
    try:
        return ws.data / s.conn.execute("SELECT path FROM evidence WHERE id=?", (ev,)).fetchone()["path"]
    finally:
        s.close()


def make_finding(ws, run_id, ev, title="SQL error echoed", **extra):
    f = ops.call("propose_finding", {"run_id": run_id, "title": title, "severity": "high", "evidence_ids": [ev],
                                     "cwe": "CWE-89", "url": ws.target + "/search?q=%27", "param": "q", **extra})
    ok = ops.call("validate_finding", {"run_id": run_id, "finding_id": f["finding_id"], "evidence_id": ev,
                                       "expect_regex": "SQL syntax"})
    assert ok["passed"] is True
    return f["finding_id"]


def send(run_id, url, **kw):
    return ops.call("send_request", {"run_id": run_id, "method": "GET", "url": url, **kw})


@pytest.fixture
def demo(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = new_run(ws, authorized=True)
    return ws, run_id, send(run_id, ws.target + "/search?q=%27")["evidence_id"]


def report(run_id, formats="html,md,json,docx"):
    res = ops.call("build_report", {"run_id": run_id, "formats": formats})
    return res, {k: (open(v, encoding="utf-8").read() if k != "docx" else v) for k, v in res["files"].items()}


def docx_text(path) -> str:
    with zipfile.ZipFile(path) as z:
        return re.sub(r"<[^>]+>", "", z.read("word/document.xml").decode("utf-8"))


# ------------------------------------------------------------------ 1 integrity
def test_tampered_json_evidence_is_caught_everywhere(demo):
    ws, run_id, ev = demo
    fid = make_finding(ws, run_id, ev)
    assert ops.call("get_evidence", {"evidence_id": ev})["kind"] == "json"
    res, files = report(run_id)
    assert res["integrity_warnings"] == [] and "Integrity warning" not in files["html"]
    assert (ws.data / "exports" / run_id / "evidence" / f"{ev}.json").is_file()
    ok = ops.call("verify_evidence", {"run_id": run_id})
    assert ok["counts"]["mismatch"] == 0 and ok["counts"]["missing"] == 0 and ev in ok["ids"]["ok"]

    p = evidence_path(ws, ev)
    p.write_bytes(p.read_bytes() + b" ")
    with pytest.raises(OpError) as e:
        ops.call("get_evidence", {"evidence_id": ev})
    assert e.value.code == "evidence_tampered" and ev in str(e.value)
    bad = ops.call("verify_evidence", {"run_id": run_id})
    assert bad["ids"]["mismatch"] == [ev] and bad["counts"]["mismatch"] == 1
    assert ops.call("verify_evidence", {})["ids"]["mismatch"] == [ev]            # all runs
    p.unlink()
    assert ops.call("verify_evidence", {"run_id": run_id})["ids"]["missing"] == [ev]
    assert code(lambda: ops.call("get_evidence", {"evidence_id": ev})) == "evidence_not_found"
    p.write_bytes(b"{}")                                                         # present again, wrong bytes
    res, files = report(run_id)
    assert res["integrity_warnings"] == [ev]
    assert not (ws.data / "exports" / run_id / "evidence" / f"{ev}.json").exists()      # stale copy removed
    assert "Integrity warnings" in files["html"] and ev in files["html"]
    assert "SQL error echoed" in files["html"]                                   # still listed, but marked
    assert "## Integrity warnings" in files["md"] and ev in files["md"]
    doc = json.loads(files["json"])
    assert doc["integrity_warnings"] == [ev] and doc["findings"][0]["integrity_warnings"] == [ev]
    assert doc["findings"][0]["evidence"][0]["path"] is None and doc["findings"][0]["finding_id"] == fid
    text = docx_text(files["docx"])
    assert "Integrity warnings" in text and ev in text


def test_tampered_png_evidence_is_omitted_from_the_report(demo):
    ws, run_id, ev = demo
    shot = add_png(ws, run_id)
    fid = make_finding(ws, run_id, ev)
    ops.call("update_finding", {"finding_id": fid, "screenshots": [{"evidence_id": shot, "caption": "the page"}]})
    res, files = report(run_id, "html,md,json")
    assert res["integrity_warnings"] == [] and "data:image/png;base64" in files["html"] and res["figures"] == 1
    p = evidence_path(ws, shot)
    p.write_bytes(tiny_png(7))
    got = code(lambda: ops.call("get_evidence", {"evidence_id": shot}))
    assert got == "evidence_tampered"
    assert ops.call("verify_evidence", {"run_id": run_id})["ids"]["mismatch"] == [shot]
    res, files = report(run_id, "html,md,json")
    assert res["integrity_warnings"] == [shot] and res["figures"] == 0
    assert "data:image/png;base64" not in files["html"] and "Integrity warning" in files["html"]
    assert "Integrity warnings" in files["md"] and shot in files["md"]
    assert json.loads(files["json"])["integrity_warnings"] == [shot]


def test_stale_export_copy_is_rechecked(demo):
    ws, run_id, ev = demo
    make_finding(ws, run_id, ev)
    res, _ = report(run_id, "html,json")
    copy = ws.data / "exports" / run_id / "evidence" / f"{ev}.json"
    assert copy.is_file() and res["integrity_warnings"] == []
    copy.write_text("{\"edited\": true}", encoding="utf-8")                      # the original is untouched
    assert ops.call("verify_evidence", {"run_id": run_id})["counts"]["mismatch"] == 0
    res, files = report(run_id, "html,json")
    assert res["integrity_warnings"] == [ev] and "Integrity warnings" in files["html"]
    assert not copy.exists()
    res, _ = report(run_id, "html,json")                                         # the copy is rebuilt from the verified source
    assert res["integrity_warnings"] == [] and copy.is_file()
    assert "edited" not in copy.read_text(encoding="utf-8")


# ------------------------------------------------------------------ 2 HAR import
def entry(url, method="GET", status=200, req_headers=(), resp_headers=(), req_cookies=(), resp_cookies=(),
          post=None, body=None, mime="text/html"):
    e = {"request": {"method": method, "url": url, "headers": [{"name": k, "value": v} for k, v in req_headers],
                     "cookies": [{"name": k, "value": v} for k, v in req_cookies], "queryString": []},
         "response": {"status": status, "headers": [{"name": k, "value": v} for k, v in resp_headers],
                      "cookies": [{"name": k, "value": v} for k, v in resp_cookies],
                      "content": {"mimeType": mime, "text": body or ""}}}
    if post is not None:
        e["request"]["postData"] = {"mimeType": "application/x-www-form-urlencoded", "text": post}
    return e


def har_file(tmp_path, ws, entries, name="session.har"):
    p = tmp_path / "harfolder" / name
    p.parent.mkdir(exist_ok=True)
    p.write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "test"}, "entries": entries}}),
                 encoding="utf-8")
    return p


def sample_entries(ws):
    first = entry(ws.target + "/search?q=1&token=SECRETQUERYTOKEN",
                  req_headers=[("Cookie", "sid=SECRETCOOKIEVALUE"), ("Authorization", "Bearer SECRETBEARERTOKEN"),
                               ("X-Api-Key", "SECRETAPIKEYVALUE"), ("Accept", "text/html")],
                  resp_headers=[("Set-Cookie", "sid=SECRETSETCOOKIE; HttpOnly; Secure"), ("Content-Type", "text/html")],
                  req_cookies=[("sid", "SECRETARRAYCOOKIE")], resp_cookies=[("rsid", "SECRETRESPCOOKIE")],
                  body="<p>hello</p>")
    login = entry(ws.target + "/login", method="POST", post="username=bob&password=SECRETFORMPASS",
                  status=200, mime="application/json", body='{"access_token": "SECRETBODYTOKEN", "ok": true}')
    return [first, login, first,                                         # the third is a duplicate
            entry("https://evil.example/x"),                             # out of scope
            {"request": "nope"}, "garbage", {"request": {"url": ws.target + "/x"}, "response": {}},   # malformed
            entry(ws.target + "/item?id=4")]


def data_bytes(ws) -> bytes:
    return b"".join(p.read_bytes() for p in ws.data.rglob("*") if p.is_file())


def test_har_import_counts_scope_dedupe_and_no_secret_reaches_disk(workspace, tmp_path):
    ws = workspace(build="b1", demo_idle=300)
    run_id = new_run(ws)
    p = har_file(tmp_path, ws, sample_entries(ws))
    out = ops.call("import_har", {"run_id": run_id, "path": str(p)})
    assert (out["accepted"], out["out_of_scope"], out["duplicates"], out["malformed"]) == (3, 1, 1, 3)
    assert len(out["evidence_ids"]) == 3 and out["surfaces_added"] == 3 and out["adapter"] == "har"
    blob = data_bytes(ws)
    for secret in SECRETS:
        assert secret.encode() not in blob, secret
    doc = ops.call("get_evidence", {"evidence_id": out["evidence_ids"][0]})["evidence"]
    assert doc["adapter"] == "har" and doc["observation"]["source"] == "har"
    req = doc["observation"]["request"]
    assert dict(req["headers"])["Cookie"] == har.WITHHELD and dict(req["headers"])["Accept"] == "text/html"
    assert req["cookie_names"] == ["sid"] and doc["observation"]["response"]["cookie_names"] == ["rsid"]
    assert dict(doc["observation"]["response"]["headers"])["Set-Cookie"].startswith("sid=" + har.WITHHELD)
    # coverage: surfaces with traffic provenance and test cells
    cov = ops.call("coverage_status", {"run_id": run_id})
    assert cov["provenance_counts"]["traffic"] == 3 and cov["source_only"] == []
    assert cov["cells"]["total"] > 0
    # the same file again: everything accepted before is now a duplicate
    again = ops.call("import_har", {"run_id": run_id, "path": str(p)})
    assert again["accepted"] == 0 and again["duplicates"] == 3 + 1 and again["surfaces_added"] == 0
    s = Store(ws.data)
    try:
        assert any(r["type"] == "har.import" for r in s.conn.execute("SELECT type FROM events WHERE run_id=?", (run_id,)))
    finally:
        s.close()
    assert ops.call("verify_log", {})["ok"] is True


def test_har_import_refuses_bad_input(workspace, tmp_path, monkeypatch):
    ws = workspace(build="b1", demo_idle=300)
    run_id = new_run(ws)
    good = har_file(tmp_path, ws, [entry(ws.target + "/a")])

    def run(path, **kw):
        return ops.call("import_har", {"run_id": run_id, "path": str(path), **kw})
    assert code(lambda: run(tmp_path / "missing.har")) == "bad_input"
    assert code(lambda: run(tmp_path / "harfolder")) == "bad_input"                  # a directory
    inside = ws.data / "copy.har"
    inside.write_bytes(good.read_bytes())
    assert code(lambda: run(inside)) == "bad_input"                                  # inside the data directory
    bad = tmp_path / "bad.har"
    bad.write_text("not json", encoding="utf-8")
    assert code(lambda: run(bad)) == "bad_har"
    bad.write_text(json.dumps({"log": {"entries": "x"}}), encoding="utf-8")
    assert code(lambda: run(bad)) == "bad_har"
    assert code(lambda: run(good, row_id="R999")) == "row_not_found"
    monkeypatch.setattr(har, "MAX_HAR_BYTES", 10)
    assert code(lambda: run(good)) == "har_too_large"
    monkeypatch.setattr(har, "MAX_HAR_BYTES", 10 ** 6)
    monkeypatch.setattr(har, "MAX_HAR_ENTRIES", 0)
    assert code(lambda: run(good)) == "har_too_many_entries"
    monkeypatch.setattr(har, "MAX_HAR_ENTRIES", 10)
    assert run(good)["accepted"] == 1


def test_har_masking_rules():
    assert har.mask_url("https://u:pw@h.test:8443/p?token=abc&q=1#frag") == "https://h.test:8443/p?token=%5Bvalue+withheld%5D&q=1"
    assert har.mask_text('{"api_key": "abcdef", "name": "x"}') == '{"api_key": "[value withheld]", "name": "x"}'
    assert har.WITHHELD in har.mask_text("Bearer abcdefghijkl")
    assert dict(har.mask_headers([{"name": "X-Session-Id", "value": "abc"}]))["X-Session-Id"] == har.WITHHELD


# ------------------------------------------------------------------ 3 reference lookup
def test_lookup_reference_every_id_form_and_keyword():
    def ids(q):
        return [m["id"] for m in ops.call("lookup_reference", {"query": q})["matches"]]
    assert ids("CWE-89") == ["CWE-89"] and ids("89") == ["CWE-89"] and ids("cwe-89") == ["CWE-89"]
    m = ops.call("lookup_reference", {"query": "CWE-89"})["matches"][0]
    assert m["owasp"] == "A03:2021" and m["airt_class"] == "sqli" and m["summary"]
    w = ops.call("lookup_reference", {"query": "WSTG-INPV-05"})["matches"][0]
    assert w["type"] == "wstg" and w["airt_class"] == "sqli" and "CWE-89" in w["cwes"]
    assert ids("T1190") == ["T1190"] and ids("t1059.007") == ["T1059.007"]
    assert {"CWE-89", "WSTG-INPV-05"} <= set(ids("sql")) and "WSTG-INPV-05" in ids("sql injection")
    assert 0 < len(ids("injection")) <= 10 and ids("   ") == [] and ids("zzzz-no-such-thing") == []
    assert "lookup_reference" in ops.model_callable_ops()


def test_reference_data_size_and_wording():
    cwe = yaml.safe_load((REF / "cwe.yaml").read_text(encoding="utf-8"))
    attack = yaml.safe_load((REF / "attack.yaml").read_text(encoding="utf-8"))
    wstg = yaml.safe_load((REF / "wstg.yaml").read_text(encoding="utf-8"))
    assert 140 <= len(cwe) <= 200 and 30 <= len(attack) <= 60 and len(wstg) >= 80
    for e in cwe:
        assert re.fullmatch(r"CWE-\d+", e["id"]) and e["name"] and len(e["summary"]) > 20
        assert e["summary"] != e["name"] and not e["summary"].startswith("This weakness")
    assert len({e["id"] for e in cwe}) == len(cwe) and len({e["summary"] for e in cwe}) == len(cwe)
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", e["id"]) and e["summary"] for e in attack)
    notice = (REF / "NOTICE.md").read_text(encoding="utf-8")
    assert "MITRE" in notice and "ATT&CK" in notice and "CC BY-SA 4.0" in notice and "WSTG" in notice


def test_report_references_row_uses_the_cwe_name_when_empty(demo):
    ws, run_id, ev = demo
    make_finding(ws, run_id, ev)
    _, files = report(run_id, "html,md")
    assert "CWE-89: Improper Neutralization of Special Elements used in an SQL Command" in files["md"]
    assert "CWE-89: Improper Neutralization" in files["html"]


# ------------------------------------------------------------------ 4 provenance
def test_provenance_counts_source_only_and_report(demo):
    ws, run_id, ev = demo
    s = Store(ws.data)
    try:
        scope = load_manifest(ws.manifest)
        coverage.register_surface(s, scope, run_id, "GET", ws.target + "/found-in-js", (), "attack_surface",
                                  provenance="source")
        coverage.register_surface(s, scope, run_id, "GET", ws.target + "/both", (), "crawl", provenance="source")
        coverage.register_surface(s, scope, run_id, "GET", ws.target + "/both", (), "crawl", provenance="traffic")
        coverage.register_surface(s, scope, run_id, "GET", ws.target + "/typed", (), "manual")
    finally:
        s.close()
    cov = ops.call("coverage_status", {"run_id": run_id})
    c = cov["provenance_counts"]
    assert c["both"] == 1 and c["unknown"] == 1 and c["source"] == 2 and c["traffic"] >= 2   # /search from send_request
    assert cov["source_only"] == ["GET /found-in-js"]
    assert ops.call("add_surface", {"run_id": run_id, "method": "GET", "path": "/x"})["provenance"] == []
    send(run_id, ws.target + "/found-in-js")                                      # now observed
    assert ops.call("coverage_status", {"run_id": run_id})["source_only"] == []
    send(run_id, ws.target + "/also-found")
    make_finding(ws, run_id, ev)
    s = Store(ws.data)
    try:
        coverage.register_surface(s, load_manifest(ws.manifest), run_id, "GET", ws.target + "/only-in-source", (),
                                  "attack_surface", provenance="source")
    finally:
        s.close()
    _, files = report(run_id, "html,md,json,docx")
    assert "Seen in source, not yet observed: GET /only-in-source" in files["md"]
    assert "Seen in source, not yet observed: GET /only-in-source" in files["html"]
    assert "GET /only-in-source" in docx_text(files["docx"])
    assert json.loads(files["json"])["coverage_matrix"]["source_only"] == ["GET /only-in-source"]


def test_old_database_is_migrated(tmp_path):
    s = Store(tmp_path)
    try:
        s.conn.execute("INSERT INTO surface(run_id,id,method,path_template,source) VALUES ('R','S-1','GET','/a','send_request')")
        s.conn.execute("INSERT INTO surface(run_id,id,method,path_template,source) VALUES ('R','S-2','GET','/b','crawl')")
        s.conn.execute("ALTER TABLE surface DROP COLUMN provenance")
        s.conn.execute("ALTER TABLE findings DROP COLUMN retest")
        s.conn.execute("ALTER TABLE findings DROP COLUMN retest_note")
        s.conn.commit()
    finally:
        s.close()
    s = Store(tmp_path)                                   # opening migrates
    try:
        assert {"retest", "retest_note"} <= {r[1] for r in s.conn.execute("PRAGMA table_info(findings)")}
        rows = {r["id"]: json.loads(r["provenance"]) for r in s.conn.execute("SELECT * FROM surface")}
        assert rows == {"S-1": ["traffic"], "S-2": []}
        assert coverage.provenance_summary(s.conn, "R")["provenance_counts"] == {"source": 0, "traffic": 1, "both": 0,
                                                                                  "unknown": 1}
    finally:
        s.close()
    Store(tmp_path).close()                               # a second open changes nothing and does not fail


# ------------------------------------------------------------------ 5 retest
def test_retest_field_round_trip(demo):
    ws, run_id, ev = demo
    fid = make_finding(ws, run_id, ev)
    _, files = report(run_id, "html,md,json,docx")
    assert "<span class='lab'>Retest</span>" not in files["html"] and "Retest:" not in files["md"]
    assert json.loads(files["json"])["findings"][0]["retest"] is None
    assert code(lambda: ops.call("update_finding", {"finding_id": fid, "retest": "sometimes"})) == "bad_input"
    up = ops.call("update_finding", {"finding_id": fid, "retest": "needs_state",
                                     "retest_note": "needs a fresh password-reset token"})
    assert up["updated"] == ["retest", "retest_note"]
    _, files = report(run_id, "html,md,json,docx")
    assert "Retest</span>needs_state" in files["html"] and "fresh password-reset token" in files["html"]
    assert "Retest: needs_state" in files["md"] and "fresh password-reset token" in files["md"]
    assert json.loads(files["json"])["findings"][0]["retest"] == "needs_state"
    assert "needs_state" in docx_text(files["docx"])
    ops.call("update_finding", {"finding_id": fid, "retest": "repeatable"})
    _, files = report(run_id, "md")
    assert "Retest: repeatable — needs a fresh" in files["md"]
