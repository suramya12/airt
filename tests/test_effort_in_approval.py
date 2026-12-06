"""2.6.3: the approval text and authz_status say which effort level the run budgets are."""
import pytest
import yaml

from airt import authz, ops
from airt.intake import BUDGET_PRESETS, EFFORTS
from airt.scope import load_manifest
from airt.store import Store

from .test_sessions_burp_handoff import new_run

pytestmark = pytest.mark.unit


def with_budgets(ws, budgets):
    data = yaml.safe_load(ws.manifest.read_text(encoding="utf-8"))
    data["budgets"] = budgets
    ws.manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_manifest(ws.manifest)


@pytest.mark.parametrize("effort", sorted(EFFORTS))
def test_each_effort_level_is_named_from_its_budgets(workspace, effort):
    budgets = dict(BUDGET_PRESETS[EFFORTS[effort]]["budgets"])
    scope = with_budgets(workspace(), budgets)
    assert authz.effort_name(scope) == effort.capitalize()
    text = authz._budget_text(scope)
    assert text.startswith(f". Effort: {effort.capitalize()}. Run budgets: requests: {budgets['max_requests']}, ")


def test_budgets_that_match_no_level_are_custom(workspace):
    ws = workspace()
    budgets = dict(BUDGET_PRESETS["deep"]["budgets"], max_minutes=721)
    assert authz.effort_name(with_budgets(ws, budgets)) == "Custom"
    assert authz._budget_text(with_budgets(ws, budgets)).startswith(". Effort: Custom. Run budgets: ")


def test_the_approval_the_analyst_reads_and_authz_status_carry_the_level(workspace):
    ws = workspace()
    with_budgets(ws, dict(BUDGET_PRESETS["deep"]["budgets"]))
    run_id = new_run(ws)
    assert ops.call("authz_status", {"run_id": run_id})["effort"] == "Maximum"
    store = Store(ws.data)
    try:
        (text,) = store.conn.execute("SELECT action_text FROM authorizations WHERE run_id=?", (run_id,)).fetchone()
    finally:
        store.close()
    assert ". Effort: Maximum. Run budgets: requests: 20000, minutes: 720, concurrency: 4" in text
