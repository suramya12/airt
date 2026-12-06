"""Master approval: one switch in the authorization popup that approves, for the whole run, every step that would
otherwise ask the analyst. General approval (the switch off) behaves as before. Only the popup sets it."""
import re
from pathlib import Path

import pytest
import yaml

from airt import authz, decisions, ops, scope_amend, standing
from airt.common import OpError
from airt.scope import Scope, load_manifest
from airt.store import Store
from airt.trust.provider import confirm_with_options

from .conftest import KIT, start_args
from .test_decisions import FakeProvider, make_run, now
from .test_finding_grouping import saved_observation
from .test_markers import HITS, events, site  # noqa: F401  (site is a fixture)

METHODS_ALL = "[GET, POST, PUT, PATCH, DELETE]"
METHODS_NO_DELETE = "[GET, POST, PUT, PATCH]"


class Switch(FakeProvider):
    """The popup with its tick boxes and the approval switch. master=None leaves the switch where it starts."""
    def __init__(self, master=None, answer="approved"):
        super().__init__(answer)
        self.master, self.seen = master, None

    def confirm_options(self, proposal):
        self.seen = proposal
        ids = []
        for o in proposal.get("options") or []:
            on = o.get("default") is not False
            if o["id"] == standing.MASTER and self.master is not None:
                on = self.master
            if on:
                ids.append(o["id"])
        return self.answer, ids


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


def start(workspace, site, provider, extra="", methods=METHODS_ALL):  # noqa: F811
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site}"]', ws.manifest.read_text(encoding="utf-8"))
    text += (f"\nmodel_requests: {{enabled: true, max_requests: 100, methods: {methods}}}\n"
             'markers:\n  enabled: true\n  owner: "AIRT test team"\n  destinations:\n'
             f'    - {{name: inbox, url_prefix: "{site}/inbox/", approved_by: "Dana Reyes, client security"}}\n' + extra)
    ws.manifest.write_text(text, encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    out = ops.authorize_active_with_provider(provider, run_id) if provider else None
    ev = saved_observation(ws, run_id, "/x")
    f = ops.call("propose_finding", {"run_id": run_id, "title": "Anyone can write to the inbox", "severity": "medium",
                                     "cwe": "284", "evidence_ids": [ev], "url": site + "/inbox/"})
    return ws, run_id, f["finding_id"], out


def marker(site, run_id, fid):  # noqa: F811
    return ops.call("plan_marker", {
        "run_id": run_id, "finding_id": fid, "destination": "inbox",
        "request": {"method": "POST", "url": site + "/inbox/new", "body": '{"text": "{{marker}}"}'},
        "undo": {"method": "DELETE", "url": site + "/inbox/last"}})


def change(site, run_id, fid, n, undo=None):  # noqa: F811
    return ops.call("request_state_change", {
        "run_id": run_id, "finding_id": fid,
        "request": {"method": "POST", "url": f"{site}/inbox/item{n}", "body": "x"},
        "undo": undo or {"method": "DELETE", "url": f"{site}/inbox/item{n}"}})


def send(site, run_id, fid, n, **more):  # noqa: F811
    return ops.call("send_request", {"run_id": run_id, "method": "POST", "url": f"{site}/inbox/item{n}", "body": "x",
                                     "state_changing": True, "finding_id": fid, **more})


def demo_scope(**more):
    data = yaml.safe_load((KIT / "projects" / "demo" / "engagements" / "demo-local.yaml").read_text(encoding="utf-8"))
    data.update(more)
    return Scope(data, "digest", Path("demo-local.yaml"))


# ----------------------------------------------------------------------------- the manifest and the popup
def test_the_manifest_key_only_says_where_the_switch_starts():
    assert demo_scope().approval == "general" and demo_scope(approval="master").approval == "master"
    assert code(lambda: demo_scope(approval="always")) == "bad_manifest"
    assert standing.master_option(demo_scope())["default"] is False
    assert standing.master_option(demo_scope(approval="master"))["default"] is True
    assert authz.needs_popup(demo_scope(approval="master", active_testing="auto"))


def test_the_popup_names_the_switch_and_what_it_covers(workspace, site):  # noqa: F811
    provider = Switch()
    ws, run_id, fid, out = start(workspace, site, provider)
    switch = [o for o in provider.seen["options"] if o.get("kind") == "switch"]
    assert [o["id"] for o in switch] == [standing.MASTER] and switch[0]["default"] is False
    assert "APPROVAL SWITCH" in provider.seen["action"] and "does not widen the scope" in provider.seen["action"]
    assert "PRODUCTION" not in provider.seen["action"]
    assert out["approval"] == "general"


def test_a_production_manifest_says_so_in_the_popup():
    assert "THIS IS A PRODUCTION SYSTEM" in standing.master_text(demo_scope(environment="production"))
    assert "PRODUCTION" not in standing.master_text(demo_scope(environment="staging"))


def test_a_popup_that_cannot_show_the_switch_never_grants_it(workspace, site):  # noqa: F811
    proposal = {"options": [standing.master_option(demo_scope()), {"id": "power:x", "label": "x"}]}
    assert confirm_with_options(FakeProvider("approved"), proposal) == ("approved", ["power:x"])
    ws, run_id, fid, out = start(workspace, site, FakeProvider("approved"))     # only Approve / Decline
    assert out["approval"] == "general" and events(ws, run_id, standing.EVENT_MASTER)[-1]["granted"] is False
    assert change(site, run_id, fid, 1)["status"] == "pending"


def test_nothing_sets_the_switch_but_the_popup():
    assert not [name for name in ops.OPS if "master" in name]
    for name in ("authorize_active", "decide", "amend_scope"):
        assert ops.OPS[name].human_only


# ----------------------------------------------------------------------------- general approval is unchanged
def test_under_general_approval_every_step_asks_as_before(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=False))
    assert ops.call("authz_status", {"run_id": run_id})["approval"] == "general"
    assert marker(site, run_id, fid)["status"] == "pending" and change(site, run_id, fid, 1)["status"] == "pending"
    assert code(lambda: change(site, run_id, fid, 2, undo={"none": "an order cannot be taken back"})) == "undo_required"
    assert not events(ws, run_id, standing.EVENT_USED)


def test_without_an_approved_run_master_covers_nothing(workspace, site):  # noqa: F811
    ws, run_id, fid, _ = start(workspace, site, None, extra="approval: master\n")
    assert change(site, run_id, fid, 1)["status"] == "pending"
    assert ops.call("authz_status", {"run_id": run_id})["approval"] == "general"


# ----------------------------------------------------------------------------- master approval
def test_under_master_approval_state_changes_and_markers_are_approved_at_once(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=True))
    assert out["approval"] == "master"
    status = ops.call("authz_status", {"run_id": run_id})
    assert status["approval"] == "master" and "Never end a turn" in status["approval_note"]
    for n in range(1, 6):                                   # no number to run out of
        got = change(site, run_id, fid, n)
        assert got["status"] == "approved" and got["standing"]["mode"] == "master" and got["standing"]["limit"] is None
        assert "master approval" in got["note"]
    assert marker(site, run_id, fid)["status"] == "approved"
    used = events(ws, run_id, standing.EVENT_USED)
    assert len(used) == 6 and {e["mode"] for e in used} == {"master"} and {e["auth_id"] for e in used} == {out["auth_id"]}
    assert {e["approved_via"] for e in events(ws, run_id, "decision.approved")} == {"master"}
    assert not ops.call("waiting", {"run_id": run_id})["pending_decisions"]
    sent = send(site, run_id, fid, 1)
    assert sent["state_change"]["decision_id"] and ("POST", "/inbox/item1", b"x") in HITS


def test_the_manifest_can_start_the_switch_on(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(), extra="approval: master\n")
    assert out["approval"] == "master" and change(site, run_id, fid, 1)["status"] == "approved"


def test_the_analyst_can_turn_off_a_switch_the_manifest_started_on(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=False), extra="approval: master\n")
    assert out["approval"] == "general" and change(site, run_id, fid, 1)["status"] == "pending"


def test_master_approval_covers_a_category_only_where_the_manifest_switches_it_on():
    off = demo_scope()
    assert standing._switched_on(off, "consequential_actions")
    assert not standing._switched_on(off, "state_changes") and not standing._switched_on(off, "proof_markers")
    assert not standing._switched_on(off, "identity_checks")
    on = demo_scope(model_requests={"enabled": True, "max_requests": 10})
    assert standing._switched_on(on, "state_changes") and not standing._switched_on(on, "proof_markers")


def test_a_consequential_row_runs_under_master_approval_and_so_does_the_next(workspace):
    ws = workspace()
    run_id, store, row, scope = make_run(ws)
    try:
        run = store.get_run(run_id)
        ops.authorize_active_with_provider(Switch(master=True), run_id)
        outcome, d, why = decisions.gate(store, run, row, scope, now())
        assert outcome == "approved" and d["status"] == "used" and d["approved_via"] == "master"
        other = next(r for r in store.list_rows(run_id) if r["check_id"] != "logout")
        store.conn.execute("UPDATE rows SET check_id='logout' WHERE run_id=? AND row_id=?", (run_id, other["row_id"]))
        second = next(r for r in store.list_rows(run_id) if r["row_id"] == other["row_id"])
        outcome, d2, why = decisions.gate(store, run, second, scope, now())
        assert outcome == "approved" and d2["approved_via"] == "master"
    finally:
        store.close()


def test_a_revoked_or_forged_record_covers_nothing(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=True))
    store = Store(ws.data)
    try:
        run = store.get_run(run_id)
        assert standing.master(store, run) == out["auth_id"]
        store.emit(run_id, standing.EVENT_MASTER, {"auth_id": "AUTH-0000000000", "granted": True, "via": "popup"})
        assert standing.master(store, run) == out["auth_id"]                    # a record for another id changes nothing
        authz.revoke_active(store, run_id, "test")
        assert standing.master(store, run) is None
    finally:
        store.close()
    assert change(site, run_id, fid, 1)["status"] == "pending"
    assert not [e for e in events(ws, run_id, standing.EVENT_USED)]


def test_a_scope_amendment_keeps_the_switch_and_still_needs_its_own_popup(workspace, site):  # noqa: F811
    ws, run_id, fid, auth = start(workspace, site, Switch(master=True))
    am = ops.call("request_scope_amendment", {"run_id": run_id, "paths": ["/more/"], "reason": "another part of the site"})
    assert not events(ws, run_id, "scope.amended")                              # master approval does not widen the scope
    out = scope_amend.amend_scope_with_provider(FakeProvider("approved"), run_id, am["amendment_id"],
                                                authorization_ref="TICKET-7")
    assert out["status"] == "approved"
    carried = events(ws, run_id, standing.EVENT_MASTER)[-1]
    assert carried == {"auth_id": carried["auth_id"], "granted": True, "via": "amend_scope"}
    assert carried["auth_id"] != auth["auth_id"]
    assert change(site, run_id, fid, 1)["standing"]["mode"] == "master"


# ----------------------------------------------------------------------------- the undo
def test_the_recorded_undo_is_sent_once_with_undo_of_even_past_the_method_list(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=True), methods=METHODS_NO_DELETE)
    got = change(site, run_id, fid, 1)                      # DELETE is not in the manifest's list: master lets the undo be
    assert got["status"] == "approved"
    undo = {"run_id": run_id, "method": "DELETE", "url": f"{site}/inbox/item1"}
    assert code(lambda: ops.call("send_request", undo)) == "method_blocked"     # not as a plain request
    assert code(lambda: ops.call("send_request", {**undo, "undo_of": got["decision_id"]})) == "undo_not_recorded"
    send(site, run_id, fid, 1)
    assert code(lambda: ops.call("send_request", {**undo, "url": f"{site}/inbox/item2",
                                                  "undo_of": got["decision_id"]})) == "undo_mismatch"
    back = ops.call("send_request", {**undo, "undo_of": got["decision_id"]})
    assert back["undo_of"]["decision_id"] == got["decision_id"]
    assert [h[:2] for h in HITS if h[0] == "DELETE"] == [("DELETE", "/inbox/item1")]
    assert code(lambda: ops.call("send_request", {**undo, "undo_of": got["decision_id"]})) == "already_used"


def test_under_general_approval_the_undo_keeps_to_the_method_list(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=False), methods=METHODS_NO_DELETE)
    assert code(lambda: change(site, run_id, fid, 1)) == "method_blocked"


def test_a_step_with_no_undo_is_recorded_with_its_reason(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=True))
    assert code(lambda: change(site, run_id, fid, 1, undo={"none": "no"})) == "bad_input"
    got = change(site, run_id, fid, 1, undo={"none": "a placed order cannot be taken back by its buyer"})
    assert got["status"] == "approved"
    sent = send(site, run_id, fid, 1)
    assert sent["state_change"]["undo"] == {"none": "a placed order cannot be taken back by its buyer"}
    assert code(lambda: ops.call("send_request", {"run_id": run_id, "method": "DELETE", "url": f"{site}/inbox/item1",
                                                  "undo_of": got["decision_id"]})) == "undo_mismatch"


# ----------------------------------------------------------------------------- the report
def test_the_report_lists_every_step_approved_up_front(workspace, site):  # noqa: F811
    ws, run_id, fid, out = start(workspace, site, Switch(master=True))
    first = change(site, run_id, fid, 1)
    change(site, run_id, fid, 2, undo={"none": "a placed order cannot be taken back by its buyer"})
    send(site, run_id, fid, 1)
    ops.call("send_request", {"run_id": run_id, "method": "DELETE", "url": f"{site}/inbox/item1",
                              "undo_of": first["decision_id"]})
    store = Store(ws.data)
    try:
        rows = standing.report_data(store, run_id)
    finally:
        store.close()
    assert [r["mode"] for r in rows] == ["master", "master"] and {r["auth_id"] for r in rows} == {out["auth_id"]}
    assert rows[0]["undo"].startswith("sent (") and rows[1]["undo"].startswith("none: a placed order")
    from airt import report_approvals
    text = "\n".join(report_approvals.render_md(rows))
    assert "## Steps approved up front" in text and "master approval, " + out["auth_id"] in text
    assert "state-changing proof" in text and first["decision_id"] in text
    assert report_approvals.render_html(rows).count("<tr>") == 3
    assert not report_approvals.has_section([])
    scope = load_manifest(ws.manifest)
    assert scope.approval == "general"                      # the switch was set in the popup, not in the manifest
