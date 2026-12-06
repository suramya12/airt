"""Standing approvals: the manifest's `standing` section, the tick boxes in the authorization popup, a decision
approved under a ticked category until its number is used up, and the popup path for everything else."""
import re
from pathlib import Path

import pytest
import yaml

from datetime import datetime, timedelta, timezone

from airt import authz, decisions, ops, scope_amend, standing
from airt.common import OpError
from airt.scope import Scope, load_manifest
from airt.store import Store

from .conftest import KIT, start_args
from .test_decisions import FakeProvider, make_run, now
from .test_finding_grouping import saved_observation
from .test_markers import events, site  # noqa: F401  (site is a fixture)


class Unticking(FakeProvider):
    """Approves the popup and leaves the named tick boxes empty."""
    def __init__(self, *untick):
        super().__init__("approved")
        self.untick = set(untick)

    def confirm_options(self, proposal):
        return "approved", [o["id"] for o in proposal.get("options") or []
                            if o["id"] not in self.untick and o.get("default") is not False]


def scope_with(section, **more):
    data = yaml.safe_load((KIT / "projects" / "demo" / "engagements" / "demo-local.yaml").read_text(encoding="utf-8"))
    data.update({"standing": section, **more})
    return Scope(data, "digest", Path("demo-local.yaml"))


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def start(workspace, site, section, provider=None, approve=True):  # noqa: F811
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    text += ("\nmodel_requests: {enabled: true, max_requests: 100, methods: [GET, POST, PUT, PATCH, DELETE]}\n"
             'markers:\n  enabled: true\n  owner: "AIRT test team"\n  destinations:\n'
             f'    - {{name: inbox, url_prefix: "{site}/inbox/", approved_by: "Dana Reyes, client security"}}\n')
    if section is not None:
        text += f"standing: {section}\n"
    ws.manifest.write_text(text, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    out = ops.authorize_active_with_provider(provider or FakeProvider("approved"), run_id) if approve else None
    ev = saved_observation(ws, run_id, "/x")
    f = ops.call("propose_finding", {"run_id": run_id, "title": "Anyone can write to the inbox", "severity": "medium",
                                     "cwe": "284", "evidence_ids": [ev], "url": site + "/inbox/"})
    return ws, run_id, f["finding_id"], out


def plan(site, run_id, fid):  # noqa: F811
    return ops.call("plan_marker", {
        "run_id": run_id, "finding_id": fid, "destination": "inbox",
        "request": {"method": "POST", "url": site + "/inbox/new", "body": '{"text": "{{marker}}"}'},
        "undo": {"method": "DELETE", "url": site + "/inbox/last"}})


def change(site, run_id, fid, n):  # noqa: F811
    return ops.call("request_state_change", {
        "run_id": run_id, "finding_id": fid,
        "request": {"method": "POST", "url": f"{site}/inbox/item{n}", "body": "x"},
        "undo": {"method": "DELETE", "url": f"{site}/inbox/item{n}"}})


# ----------------------------------------------------------------------------- the manifest
def test_the_section_is_parsed_and_zero_means_ask_each_time():
    assert scope_with(None).standing == {} and scope_with({}).standing == {}
    s = scope_with({"consequential_actions": 3, "state_changes": 0},
                   model_requests={"enabled": True, "max_requests": 10})
    assert s.standing == {"consequential_actions": 3}
    assert authz.needs_popup(s) and "APPROVED UP FRONT" in standing.popup_text(s)
    assert standing.popup_text(scope_with(None)) == ""


@pytest.mark.parametrize("section", [
    ["proof_markers"], {"anything": 1}, {"consequential_actions": -1}, {"consequential_actions": 501},
    {"consequential_actions": True}, {"consequential_actions": "3"}, {"consequential_actions": 1.5},
    {"proof_markers": 1},                    # markers are not enabled in this manifest
    {"identity_checks": 1},                  # nor are identity checks
])
def test_a_bad_section_is_refused(section):
    assert code(lambda: scope_with(section)) == "bad_manifest"


def test_nothing_in_the_module_is_an_operation():
    assert not [name for name in ops.OPS if "standing" in name or name in ("cover", "record", "usage")]


# ----------------------------------------------------------------------------- the popup
def test_the_popup_lists_each_entry_with_its_number_and_its_own_tick_box(workspace, site):  # noqa: F811
    ws, run_id, fid, _ = start(workspace, site, "{proof_markers: 2, state_changes: 1}", approve=False)
    store = Store(ws.data)
    try:
        scope = load_manifest(ws.manifest)
        a = authz.ensure_proposal(store, store.get_run(run_id), scope, "active")
        p = authz.popup_proposal(a, scope)
    finally:
        store.close()
    assert p["options_title"] == "Recon powers and steps approved up front (untick any you do not grant)"
    labels = {o["id"]: o["label"] for o in p["options"]}
    assert {i for i in labels if i.startswith(("standing:", "approval:"))} == {
        "standing:proof_markers", "standing:state_changes", "approval:master"}
    assert labels["standing:proof_markers"].startswith("Up to 2 proof markers") and "without asking again" in labels["standing:proof_markers"]
    assert labels["standing:state_changes"].startswith("Up to 1 state-changing")
    assert "APPROVED UP FRONT" in p["action"] and "Past its number AIRT asks you again" in p["action"]


def test_without_an_approved_run_nothing_is_covered(workspace, site):  # noqa: F811
    ws, run_id, fid, _ = start(workspace, site, "{proof_markers: 2}", approve=False)
    out = plan(site, run_id, fid)
    assert out["status"] == "pending" and "decide --decision-id" in out["command"]
    assert events(ws, run_id, standing.EVENT_USED) == []


# ----------------------------------------------------------------------------- during the run
def test_a_marker_is_approved_under_the_tick_until_the_number_is_used_up(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, "{proof_markers: 2}")
    assert auth["standing"] == {"proof_markers": 2}
    first = plan(site, run_id, fid)
    assert first["status"] == "approved" and "command" not in first and "waiting_for" not in first
    assert first["standing"] == {"category": "proof_markers", "used": 1, "limit": 2} and "1 of 2 used" in first["note"]
    sent = ops.call("send_request", {"run_id": run_id, "state_changing": True, "finding_id": fid, **first["send_this"]})
    assert sent["status"] == 200                                              # the approval is real: the request goes out
    assert plan(site, run_id, fid)["standing"]["used"] == 2
    third = plan(site, run_id, fid)                                            # past the number: the analyst is asked
    assert third["status"] == "pending" and "decide --decision-id " + third["decision_id"] in third["command"]
    used = events(ws, run_id, standing.EVENT_USED)
    assert [(u["category"], u["used"], u["limit"]) for u in used] == [("proof_markers", 1, 2), ("proof_markers", 2, 2)]
    assert all(u["auth_id"] == auth["auth_id"] for u in used)
    approved = [e for e in events(ws, run_id, "decision.approved")]
    assert [e["approved_via"] for e in approved] == ["standing", "standing"]
    status = ops.call("authz_status", {"run_id": run_id})["standing"]
    assert status == {"proof_markers": {"asked": 2, "limit": 2, "used": 2}}
    waiting = ops.call("waiting", {"run_id": run_id})["pending_decisions"]
    assert [d["decision_id"] for d in waiting] == [third["decision_id"]]


def test_an_unticked_box_grants_nothing_and_the_other_still_works(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, "{proof_markers: 2, state_changes: 2}",
                                  provider=Unticking("standing:proof_markers"))
    assert auth["standing"] == {"state_changes": 2}
    granted = events(ws, run_id, standing.EVENT_GRANTED)[-1]
    assert granted["not_granted"] == ["proof_markers"] and granted["requested"] == {"proof_markers": 2, "state_changes": 2}
    assert plan(site, run_id, fid)["status"] == "pending"
    assert change(site, run_id, fid, 1)["status"] == "approved"
    status = ops.call("authz_status", {"run_id": run_id})["standing"]
    assert status["proof_markers"] == {"asked": 2, "limit": 0, "used": 0} and status["state_changes"]["used"] == 1


def test_each_category_counts_on_its_own(workspace, site):  # noqa: F811
    ws, run_id, fid, _ = start(workspace, site, "{proof_markers: 1, state_changes: 1}")
    assert plan(site, run_id, fid)["standing"]["category"] == "proof_markers"
    assert change(site, run_id, fid, 1)["standing"]["category"] == "state_changes"
    assert plan(site, run_id, fid)["status"] == "pending" and change(site, run_id, fid, 2)["status"] == "pending"


def test_without_the_section_every_step_asks_as_before(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, None)
    assert "standing" not in auth and "standing" not in ops.call("authz_status", {"run_id": run_id})
    assert plan(site, run_id, fid)["status"] == "pending" and change(site, run_id, fid, 1)["status"] == "pending"


def test_a_grant_never_exceeds_the_manifest_and_a_forged_record_is_capped(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, "{proof_markers: 1}")
    store = Store(ws.data)
    try:
        store.emit(run_id, standing.EVENT_GRANTED, {"auth_id": auth["auth_id"], "requested": {"proof_markers": 1},
                                                    "granted": {"proof_markers": 99, "state_changes": 99},
                                                    "not_granted": [], "via": "popup"})
    finally:
        store.close()
    assert plan(site, run_id, fid)["status"] == "approved"
    assert plan(site, run_id, fid)["status"] == "pending"                      # one, as the manifest says
    assert change(site, run_id, fid, 1)["status"] == "pending"                 # a category the manifest never asked for


def test_a_consequential_row_runs_under_the_tick_and_the_next_one_waits(workspace):
    ws = workspace()
    ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8") + "\nstanding: {consequential_actions: 1}\n",
                           encoding="utf-8")
    run_id, store, row, scope = make_run(ws)
    try:
        run = store.get_run(run_id)
        outcome, d, why = decisions.gate(store, run, row, scope, now())          # not authorized yet: it waits
        assert outcome == "waiting" and d["status"] == "pending"
        decisions.supersede(store, d["id"], "test")
        ops.authorize_active_with_provider(FakeProvider("approved"), run_id)
        outcome, d, why = decisions.gate(store, run, row, scope, now())
        assert outcome == "approved" and d["status"] == "used" and d["approved_via"] == "standing"
        other = next(r for r in store.list_rows(run_id) if r["check_id"] != "logout")
        store.conn.execute("UPDATE rows SET check_id='logout' WHERE run_id=? AND row_id=?", (run_id, other["row_id"]))
        second = next(r for r in store.list_rows(run_id) if r["row_id"] == other["row_id"])
        outcome, d2, why = decisions.gate(store, run, second, scope, now())
        assert outcome == "waiting" and d2["status"] == "pending"               # the number was one
    finally:
        store.close()


# ----------------------------------------------------------------------------- the number is for the run
def test_an_approval_that_ran_out_is_renewed_in_the_popup_and_the_count_goes_on(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, "{proof_markers: 2}")
    assert plan(site, run_id, fid)["standing"]["used"] == 1
    store = Store(ws.data)
    try:
        run, scope = store.get_run(run_id), load_manifest(ws.manifest)
        later = datetime.now(timezone.utc) + timedelta(hours=9)                 # past the 8 hours an approval lasts
        assert authz.is_authorized(store, run, "active", later)[1] == "expired"
        renewed = authz.ensure_proposal(store, run, scope, "active", now=later)
        assert renewed["id"] != auth["auth_id"] and renewed["status"] == "pending"
        assert authz.latest_for_class(store, run_id, "active")["id"] == renewed["id"]
        options = authz.popup_proposal(renewed, scope, standing.used_counts(store, run_id, scope))["options"]
        label = next(o["label"] for o in options if o["id"] == "standing:proof_markers")
        assert label.startswith("Up to 2 proof markers") and "(1 already used in this run)" in label
    finally:
        store.close()
    assert plan(site, run_id, fid)["status"] == "pending"                       # nothing is covered in between
    again = ops.authorize_active_with_provider(FakeProvider("approved"), run_id)
    assert again["status"] == "approved" and again["auth_id"] == renewed["id"] and again["standing"] == {"proof_markers": 2}
    second = plan(site, run_id, fid)
    assert second["status"] == "approved" and second["standing"] == {"category": "proof_markers", "used": 2, "limit": 2}
    assert plan(site, run_id, fid)["status"] == "pending"                       # two for the run, not two per approval


def test_a_scope_amendment_keeps_the_ticks_and_the_count(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, "{proof_markers: 2, state_changes: 2}",
                                  provider=Unticking("standing:state_changes"))
    assert plan(site, run_id, fid)["standing"]["used"] == 1

    class Capture(FakeProvider):
        def confirm(self, proposal):
            self.seen = proposal
            return super().confirm(proposal)

    am = ops.call("request_scope_amendment", {"run_id": run_id, "paths": ["/more/"], "reason": "another part of the site"})
    provider = Capture("approved")
    out = scope_amend.amend_scope_with_provider(provider, run_id, am["amendment_id"], authorization_ref="TICKET-7")
    assert out["status"] == "approved" and "keep their numbers" in provider.seen["action"]
    carried = events(ws, run_id, standing.EVENT_GRANTED)[-1]
    assert carried["via"] == "amend_scope" and carried["granted"] == {"proof_markers": 2} and carried["auth_id"] != auth["auth_id"]
    status = ops.call("authz_status", {"run_id": run_id})["standing"]
    assert status["proof_markers"] == {"asked": 2, "limit": 2, "used": 1}
    assert status["state_changes"]["limit"] == 0                                # the box left empty stays empty
    assert plan(site, run_id, fid)["standing"]["used"] == 2 and plan(site, run_id, fid)["status"] == "pending"
    assert change(site, run_id, fid, 1)["status"] == "pending"


def test_the_same_request_asked_twice_spends_one_unit(workspace, site):  # noqa: F811
    ws, run_id, fid, _ = start(workspace, site, "{state_changes: 3}")
    first = change(site, run_id, fid, 1)
    second = change(site, run_id, fid, 1)
    assert first["status"] == second["status"] == "approved" and second["decision_id"] == first["decision_id"]
    assert second["standing"] == {"category": "state_changes", "used": 1, "limit": 3, "reused": True}
    assert len(events(ws, run_id, standing.EVENT_USED)) == 1
    sent = ops.call("send_request", {"run_id": run_id, "state_changing": True, "finding_id": fid, "method": "POST",
                                     "url": f"{site}/inbox/item1", "body": "x"})
    assert sent["status"] == 200
    third = change(site, run_id, fid, 1)                                        # used: asking again is a new unit
    assert third["decision_id"] != first["decision_id"] and third["standing"]["used"] == 2
