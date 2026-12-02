import json
import subprocess
import time

import pytest

from airt import ops
from airt.store import Store

from .conftest import KIT, PY, start_args

pytestmark = pytest.mark.live

# build -> expected verdicts. The logout check ends the test account's sessions, so it is gated by an
# analyst decision: with no approval it stays waiting (not assessed) and everything else still runs.
EXPECTED = {
    "b1": {"cookie-httponly": "fail", "cookie-secure": "pass", "logout": "not_assessed", "hsts": "fail",
           "cache-control": "pass", "session-timeout": "pass"},
    "b2": {"cookie-httponly": "pass", "cookie-secure": "pass", "logout": "not_assessed", "hsts": "pass",
           "cache-control": "fail", "session-timeout": "pass"},
    "b3": {"cookie-httponly": "inconclusive", "cookie-secure": "inconclusive", "logout": "not_assessed",
           "hsts": "fail", "cache-control": "pass", "session-timeout": "pass"},
}


def scan_for_secrets(root, needles):
    """Return files under root containing any needle, and the count of unreadable files."""
    hits, unreadable = [], 0
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        try:
            data = p.read_bytes()
        except OSError:
            unreadable += 1
            continue
        if any(n in data for n in needles):
            hits.append(str(p))
    return hits, unreadable


def secret_needles(ws):
    seed = json.loads((KIT / "demo" / "seed.json").read_text(encoding="utf-8"))["users"]
    sids = [x.strip() for x in ws.issued.read_text().splitlines() if x.strip()]
    assert sids, "demo issued no session ids; the test would prove nothing"
    return [s.encode() for s in sids] + [u["password"].encode() for u in seed.values()]


@pytest.mark.parametrize("build", ["b1", "b2", "b3"])
def test_build_end_to_end(workspace, build):
    ws = workspace(build)
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    proc = subprocess.run([PY, "-m", "airt", "worker", "--run", run, "--foreground", "--until-idle"],
                          cwd=str(KIT), capture_output=True, text=True, timeout=240)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    store = Store(ws.data)
    got = {r["check_id"]: r["verdict"] for r in store.list_rows(run) if r["route"] == "live"}
    assert got == EXPECTED[build], proc.stdout
    st = ops.call("status", {"run_id": run})
    # the worker exits with the logout row waiting on the analyst; the run is not finished
    assert "idle_waiting_on_analyst" in proc.stdout
    assert st["run_status"] == "running" and st["rows_tested"] == 5 and st["rows_accounted"] == 23
    assert st["by_state"]["waiting"] == 1 and st["build"] == build
    logout = next(r for r in store.list_rows(run) if r["check_id"] == "logout")
    assert logout["state"] == "waiting" and logout["attempts_n"] == 0 and not logout["evidence_ids"]
    pend = ops.call("waiting", {"run_id": run})["pending_decisions"]
    assert [p["row_id"] for p in pend] == [logout["row_id"]] and logout["needs"] == f"decision {pend[0]['decision_id']}"
    assert ops.call("get_row", {"run_id": run, "row": logout["row_id"]})["decision"]["status"] == "pending"
    for r in store.list_rows(run):
        if r["route"] == "live" and r["check_id"] != "logout":
            assert r["state"] == "finished" and r["evidence_ids"]
            ev = ops.call("get_evidence", {"evidence_id": r["evidence_ids"][0]})
            assert ev["evidence"]["build"] == build and ev["evidence"]["account_alias"] == "user-a"
    row = next(r for r in store.list_rows(run) if r["check_id"] == "cookie-httponly")
    if build == "b3":
        assert "not observed" in row["reason"]
    else:
        # The Set-Cookie header of the sign-in response is recorded as metadata (no value).
        attrs = ops.call("get_evidence", {"evidence_id": row["evidence_ids"][0]})["evidence"]["observation"]["attributes"]
        assert attrs["set_cookie"]["name"] == "sid"
        assert attrs["set_cookie"]["httponly"] is (build == "b2") and attrs["set_cookie"]["secure"] is True
    assert ops.call("verify_log")["ok"]
    hits, unreadable = scan_for_secrets(ws.data, secret_needles(ws))
    assert hits == [] and unreadable == 0
    ops.call("export_csv", {"run_id": run})


def test_stop_cancels_waiting_row(workspace):
    ws = workspace("b1", demo_idle=3, policy_idle=60)
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    first = ops.call("run_worker", {"run_id": run})
    assert first["status"] == "started"
    store = Store(ws.data)
    end = time.time() + 90
    while time.time() < end:
        if store.get_row(run, "R007")["state"] == "waiting":
            break
        time.sleep(0.5)
    assert store.get_row(run, "R007")["state"] == "waiting"
    ops.call("stop", {"run_id": run})
    end = time.time() + 60
    while time.time() < end and ops.call("status", {"run_id": run})["run_status"] != "stopped":
        time.sleep(0.5)
    assert ops.call("status", {"run_id": run})["run_status"] == "stopped"
    assert store.get_row(run, "R007")["state"] == "interrupted"
    assert ops.call("verify_log")["ok"]
