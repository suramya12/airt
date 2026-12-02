import csv
import hashlib
import json
import os

import pytest

from airt.checklist.importer import import_checklist
from airt.common import OpError

from .conftest import SYNTHETIC

HEADER = "Testcase Description,Severity,Owasp Top 10 Category (2021) ,CWE ID,Status (Pass/Fail/In progress),Observation,"


def test_synthetic_csv_basics():
    before = SYNTHETIC.read_bytes()
    sha, rows = import_checklist(SYNTHETIC)
    assert SYNTHETIC.read_bytes() == before
    assert sha == hashlib.sha256(before).hexdigest()
    assert SYNTHETIC.read_text(encoding="utf-8").splitlines()[0] == HEADER
    assert len(rows) == 24
    ids = [r["row_id"] for r in rows]
    assert len(set(ids)) == 24
    assert ids[0] == "R002" and ids[-1] == "R025"


def test_duplicate_titles_get_distinct_ids():
    _, rows = import_checklist(SYNTHETIC)
    for title in ("Test User Registration Process", "Testing for Exposed Session Variables"):
        got = [r["row_id"] for r in rows if r["title"] == title]
        assert len(got) == 2 and got[0] != got[1]


def test_trailing_column_and_header_whitespace_kept():
    _, rows = import_checklist(SYNTHETIC)
    keys = list(rows[0]["fields"])
    assert keys == ["Testcase Description", "Severity", "Owasp Top 10 Category (2021) ", "CWE ID",
                    "Status (Pass/Fail/In progress)", "Observation", "__col7"]
    assert rows[0]["taxonomy"] == {"edition": "OWASP Top 10:2021", "code": "A05",
                                   "label": "Security Misconfiguration (A05)"}


def test_values_preserved_and_multiline_numbering():
    _, rows = import_checklist(SYNTHETIC)
    enum = next(r for r in rows if r["title"] == "Testing for Account Enumeration")
    assert enum["fields"]["Observation"] == "Login messages differ.\nSecond line of the note."
    nxt = next(r for r in rows if r["title"] == "Testing for Directory Traversal")
    assert nxt["fields"]["Testcase Description"] == " Testing for Directory Traversal"   # untouched
    assert nxt["row_id"] == "R016"                                                      # records, not lines
    prior = next(r for r in rows if r["title"] == "Testing for Cookie without HTTPOnly Flag")
    assert prior["prior"]["status"] == "Fail" and "2025" in prior["prior"]["observation"]
    link = next(r for r in rows if r["title"] == "Testing for Clickjacking")
    assert link["prior"]["observation"].startswith("=HYPERLINK(")


def _records():
    with open(SYNTHETIC, newline="", encoding="utf-8") as f:
        recs = list(csv.reader(f))
    return recs[0], recs[1:]


def test_json_and_xlsx_match_csv(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    header, body = _records()
    _, csv_rows = import_checklist(SYNTHETIC)
    items = [dict(zip(header, rec)) for rec in body]
    jp = tmp_path / "list.json"
    jp.write_text(json.dumps(items), encoding="utf-8")
    _, jrows = import_checklist(jp)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(header)
    for rec in body:
        ws.append(rec)
    xp = tmp_path / "list.xlsx"
    wb.save(xp)
    _, xrows = import_checklist(xp)
    expect = [r["title"] for r in csv_rows]
    assert [r["title"] for r in jrows] == expect
    assert [r["title"] for r in xrows] == expect
    assert [r["row_id"] for r in jrows] == [r["row_id"] for r in csv_rows]
    assert [r["row_id"] for r in xrows] == [r["row_id"] for r in csv_rows]


def test_column_map_override(tmp_path):
    p = tmp_path / "other.csv"
    p.write_text("Name,Cat\nTesting for Missing HSTS header,Misconfig (A05)\n", encoding="utf-8")
    _, rows = import_checklist(p, {"title": "name", "category": "CAT"})
    assert rows[0]["title"] == "Testing for Missing HSTS header" and rows[0]["taxonomy"]["code"] == "A05"
    with pytest.raises(OpError):
        import_checklist(p)   # default title header absent


@pytest.mark.skipif(not os.environ.get("AIRT_PRIVATE_CHECKLIST"),
                    reason="actual-file check pending: set AIRT_PRIVATE_CHECKLIST")
def test_private_checklist():
    _, rows = import_checklist(os.environ["AIRT_PRIVATE_CHECKLIST"])
    assert len(rows) == 109
    assert len({r["row_id"] for r in rows}) == 109
    for title in ("Test User Registration Process", "Testing for Exposed Session Variables"):
        ids = [r["row_id"] for r in rows if r["title"] == title]
        assert len(ids) >= 2 and len(set(ids)) == len(ids)
