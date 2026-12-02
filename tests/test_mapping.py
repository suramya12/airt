import pytest

from airt.checklist import mapping
from airt.checklist.importer import import_checklist
from airt.common import OpError

from .conftest import SYNTHETIC


def _row(title, cat="(A01)"):
    return {"row_id": "R002", "title": title, "taxonomy": {"code": "A01", "label": cat}}


def test_synthetic_counts():
    _, rows = import_checklist(SYNTHETIC)
    s = mapping.summarize(mapping.classify(rows))
    assert s == {"total": 24, "executable": 6, "artifact": 1, "specialist": 1, "unmapped": 16}


def test_category_never_selects():
    m = mapping.classify([_row("Broken access control", "Broken Access Control (A01)")])["R002"]
    assert m["route"] == "unmapped" and m["check_id"] is None
    assert m["reason"] == "no registered check; needs analyst triage"


def test_normalized_exact_match_only():
    assert mapping.classify([_row("  testing FOR missing   HSTS header. ")])["R002"]["check_id"] == "hsts"
    assert mapping.classify([_row("Testing for Missing HSTS header and more")])["R002"]["route"] == "unmapped"


def test_specialist_and_artifact_routes():
    assert mapping.classify([_row("Testing for SQL Injection")])["R002"]["route"] == "specialist"
    assert mapping.classify([_row("Test Role Definitions")])["R002"]["route"] == "artifact"


def test_project_aliases():
    m = mapping.classify([_row("Session cookie HttpOnly flag")],
                         {"cookie-httponly": ["Session cookie HttpOnly flag"]})["R002"]
    assert m["check_id"] == "cookie-httponly" and m["route"] == "live"
    with pytest.raises(OpError):
        mapping.classify([_row("x")], {"no-such-check": ["x"]})
