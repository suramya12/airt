import csv
import json

import pytest

from airt import ops
from airt.common import OpError
from airt.store import Store

from .conftest import SYNTHETIC, start_args

GUARD = ("=", "+", "-", "@", "\t", "\r")


def test_parse_row_forms():
    assert ops.parse_row("18") == ops.parse_row("R018") == ops.parse_row("row 18") == "R018"
    with pytest.raises(OpError):
        ops.parse_row("eighteen")


def test_out_of_scope_target_refused(workspace):
    ws = workspace()
    args = start_args(ws) | {"target_url": "https://evil.example/"}
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", args)
    assert str(e.value) == ("target not in approved scope demo-local; "
                            "scope expansion needs a new approved manifest")


def test_unknown_credential_alias_refused(workspace):
    ws = workspace()
    prof = ws.projects / "demo" / "credentials" / "other.yaml"
    prof.write_text("someone-else:\n  username_ref: env:X\n  password_ref: env:Y\n", encoding="utf-8")
    with pytest.raises(OpError) as e:
        ops.call("start_engagement", start_args(ws) | {"credential_profile": "other"})
    assert e.value.code == "credentials_missing_alias"


def test_start_summary_and_get_row(workspace):
    ws = workspace()
    out = ops.call("start_engagement", start_args(ws))
    assert out["rows"] == {"total": 24, "executable": 6, "artifact": 1, "specialist": 1, "unmapped": 16}
    assert out["account_alias"] == "user-a" and out["run_id"].startswith("RUN-")
    row = ops.call("get_row", {"run_id": out["run_id"], "row": "row 16"})
    assert row["title"] == "Testing for Directory Traversal" and row["mapping"]["route"] == "unmapped"
    assert row["reason"] == "no registered check; needs analyst triage" and row["verdict"] == "not_assessed"
    dry = ops.call("dry_run", start_args(ws))
    assert {c["check_id"] for c in dry["proposed_checks"]} == {
        "hsts", "cookie-secure", "cookie-httponly", "cache-control", "logout", "session-timeout"}
    assert ops.call("verify_log")["ok"]


def test_interrupted_attempt_recovery_and_resume(workspace):
    from airt.worker import Worker

    ws = workspace()
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    s = Store(ws.data)
    s.start_attempt(run, "R004")                       # a worker died mid-attempt
    Worker(run).recover()
    row = s.get_row(run, "R004")
    assert row["state"] == "interrupted" and row["verdict"] == "not_assessed"
    att = s.conn.execute("SELECT outcome FROM attempts WHERE run_id=? AND row_id='R004'", (run,)).fetchone()
    assert att["outcome"] == "interrupted"
    out = ops.call("resume", {"run_id": run})
    assert out["requeued"] == ["R004"] and s.get_row(run, "R004")["state"] == "queued"


def test_export_csv_guard_and_columns(workspace):
    ws = workspace()
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    path = ops.call("export_csv", {"run_id": run})["path"]
    with open(SYNTHETIC, newline="", encoding="utf-8") as f:
        src = list(csv.reader(f))
    with open(path, newline="", encoding="utf-8-sig") as f:
        out = list(csv.reader(f))
    assert len(out) == len(src)
    assert out[0][:7] == src[0]                         # incl. trailing-space header and empty header
    assert out[0][7:] == ["AIRT Row ID", "AIRT State", "AIRT Verdict", "AIRT Reason", "AIRT Evidence",
                          "AIRT Tool", "AIRT Timestamp (UTC)", "AIRT Reviewer", "AIRT Remediation Notes",
                           "AIRT Model Verdict", "AIRT Model Note", "AIRT Findings"]
    for s_row, o_row in zip(src[1:], out[1:]):
        for sc, oc in zip(s_row, o_row[:7]):
            assert oc == ("'" + sc if sc and sc[0] in GUARD else sc)
    link = next(r for r in out if r[0] == "Testing for Clickjacking")
    assert link[5].startswith("'=HYPERLINK(")
    assert out[1][7] == "R002" and out[1][8] == "queued"
    assert all(c[:1] not in GUARD for r in out for c in r)
    json.dumps(out)   # sanity: plain text
