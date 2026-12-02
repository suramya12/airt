"""P4d: readable evidence figures, severity from the CVSS band, OWASP from the CWE, affected URLs without query
values, and the title page height only in print."""
import re
import struct

import pytest

from airt import evidence_shot, findings, ops
from airt.store import Store

from .conftest import KIT
from .test_coverage_report import go, prove_sqli, read_report, report_run, send

pytestmark = pytest.mark.live

CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"          # 9.8
MED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"          # 4.3


def png_size(png: bytes) -> tuple[int, int]:
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", png[16:24])


# ---------------------------------------------------------------- 1 figures
DOC = {"adapter": "send_request", "observation": {
    "request": {"method": "POST", "url": "https://x.test/search?q=%27&page=2", "headers": {"X-Probe": "1"},
                "body": "name=value&token=" + "A" * 700},
    "response": {"status": 500, "headers": [["Content-Type", "text/html"]],
                 "body_full": "You have an error in your SQL syntax; " + "B" * 700}}}


def test_figure_page_is_narrow_large_text_and_shows_the_full_request():
    page = evidence_shot.build_page(DOC, re.compile("SQL syntax"))
    assert "width:880px" in page and "font:13px/1.5 Consolas" in page and "flex" not in page
    assert "overflow-wrap:anywhere" in page and "pre-wrap" in page
    # the request pane is the whole request: request line, Host, the headers sent, a blank line, the body
    assert "POST /search?q=%27&amp;page=2 HTTP/1.1" in page and ">Host</span>: x.test" in page
    assert ">X-Probe</span>: 1" in page and "name=value&amp;token=" in page
    assert page.index("HTTP/1.1") < page.index("X-Probe") < page.index("name=value") < page.index(">Response<")
    assert "<mark>SQL syntax</mark>" in page


def test_figure_png_is_sharp_and_long_lines_wrap_inside_the_canvas():
    page = evidence_shot.build_page(DOC, re.compile("SQL syntax"))
    png, attempts = evidence_shot.render_png(page)
    w, h = png_size(png)
    assert attempts == 0
    assert w == 2 * evidence_shot.CANVAS == 1760            # device scale factor 2; unbroken 700-char tokens did not widen it
    assert h > 2 * 120
    # 880 CSS px shown at the report's width (about 660 px) keeps 13 px text near 10 px
    assert evidence_shot.CANVAS <= 1000


# ---------------------------------------------------------------- 2 severity follows CVSS
def test_severity_is_the_cvss_band_and_the_note_says_so(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    ev = send(run_id, ws.target + "/search?q=%27", test_class="sqli", test_param="q")["evidence_id"]
    f = ops.call("propose_finding", {"run_id": run_id, "title": "SQL error", "severity": "high", "evidence_ids": [ev],
                                     "cwe": "CWE-89", "url": ws.target + "/search?q=%27", "param": "q",
                                     "cvss_vector": CRIT})
    assert f["severity"] == "critical" and f["cvss_score"] == 9.8
    assert "critical" in f["severity_note"] and "high" in f["severity_note"]
    fid = f["finding_id"]
    s = Store(ws.data)
    try:
        assert s.conn.execute("SELECT severity FROM findings WHERE id=?", (fid,)).fetchone()[0] == "critical"
    finally:
        s.close()
    # a severity that already matches the band carries no note
    ev2 = send(run_id, ws.target + "/page?content=a", test_class="xss_reflected", test_param="content")["evidence_id"]
    g = ops.call("propose_finding", {"run_id": run_id, "title": "Reflected content", "severity": "medium",
                                     "evidence_ids": [ev2], "cwe": "CWE-79", "url": ws.target + "/page?content=a",
                                     "param": "content", "cvss_vector": MED, "separate": True,
                                     "note": "different class"})
    assert g["severity"] == "medium" and "severity_note" not in g
    # update_finding moves the severity with the vector
    up = ops.call("update_finding", {"finding_id": fid, "cvss_vector": MED})
    assert up["severity"] == "medium" and "medium" in up["severity_note"]
    again = ops.call("update_finding", {"finding_id": fid, "cvss_vector": MED})
    assert "severity_note" not in again
    # no vector, no change
    h = ops.call("propose_finding", {"run_id": run_id, "title": "Plain", "severity": "low", "evidence_ids": [ev2],
                                     "cwe": "CWE-200", "url": ws.target + "/page?content=a", "separate": True,
                                     "note": "x"})
    assert h["severity"] == "low" and "severity_note" not in h


def test_bands_are_the_cvss_ranges():
    from airt.review import cvss_severity, severity_note
    assert [cvss_severity(x) for x in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)] == [
        "info", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]
    assert severity_note("High", 9.8)[0] == "critical" and severity_note("critical", 9.8)[1] == ""


# ---------------------------------------------------------------- 3 OWASP from the CWE
def test_owasp_category_comes_from_the_cwe_when_missing(workspace):
    for cwe, want in (("CWE-89", "A03:2021 - Injection"), ("79", "A03:2021 - Injection"),
                      ("CWE-200", "A01:2021 - Broken Access Control"), ("CWE-918", "A10:2021 - Server-Side Request "
                                                                                      "Forgery (SSRF)"),
                      ("CWE-693", ""), ("", "")):
        assert findings.owasp_for_cwe(cwe) == want, cwe
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    e1, _e2, f, _g = prove_sqli(ws, run_id)
    view = [x for x in ops.call("list_findings", {"run_id": run_id})["findings"] if x["finding_id"] == f["finding_id"]][0]
    assert view["owasp"] == "A03:2021 - Injection"
    ev = send(run_id, ws.target + "/page?content=a", test_class="xss_reflected", test_param="content")["evidence_id"]
    own = ops.call("propose_finding", {"run_id": run_id, "title": "Mine", "severity": "low", "evidence_ids": [ev],
                                       "cwe": "CWE-79", "owasp": "A05:2021", "url": ws.target + "/page?content=a",
                                       "separate": True, "note": "x"})
    view = [x for x in ops.call("list_findings", {"run_id": run_id})["findings"] if x["finding_id"] == own["finding_id"]][0]
    assert view["owasp"] == "A05:2021"                      # what the model wrote is kept


# ---------------------------------------------------------------- 4 affected URLs, 3 report, 5 title page
def test_report_shows_endpoints_not_payloads_and_owasp_and_severity(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id, fid, mid = report_run(ws)
    res = ops.call("build_report", {"run_id": run_id, "formats": "html,md,json"})
    html = read_report(res, "html")
    t = re.findall(r"<table class='finding'.*?</table>", html, re.S)[0]
    assert "OWASP Top 10: A03:2021 - Injection" in t and "OWASP Top 10: Not provided" not in html
    assert "Critical" in t and "9.8" in t                                   # the sample showed High with 9.8
    assert f"GET {ws.target}/search (parameter: q)" in t and f"GET {ws.target}/item (parameter: id)" in t
    assert "%27" not in re.search(r"Affected URLs.*?Remediation", t, re.S).group(0)
    md = read_report(res, "md")
    assert f"GET {ws.target}/search (parameter: q)" in md
    js = read_report(res, "json")
    assert "%27" in js and '"endpoint"' in js                              # the raw URL stays in the data
    # the title page is full height in print only
    assert "@media print{.title-page{min-height:230mm" in html
    assert not re.search(r"(?<!\{)\.title-page\{[^}]*min-height", html.replace("@media print{.title-page{", ""))


def test_endpoint_display_rules():
    d = findings.endpoint_display
    assert d("https://H.test/search?q=%27", "q") == "https://h.test/search"
    assert d("https://h.test/search?q=1&page=2", "q") == "https://h.test/search?page="       # other names stay, no values
    assert d("https://h.test/search?q=1", "") == "https://h.test/search?q="
    assert d("https://h.test/files/..%2f..%2fetc/passwd", "path") == "https://h.test/files/..%2f..%2fetc/passwd"
    assert d("https://h.test", "") == "https://h.test/"
    assert d("not a url", "q") == "not a url"


def test_skill_texts_mention_the_new_rules():
    sk = (KIT / ".agents" / "skills" / "airt-autonomous" / "SKILL.md").read_text(encoding="utf-8")
    assert "severity" in sk.lower() and "cvss" in sk.lower()
