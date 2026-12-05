"""The console against a run AIRT really made: requests to a local site, two proved findings, one of which stops
reproducing, and a proof marker approved under an up-front number. Nothing on the page comes from a test double, so a
mismatch between an operation's result and what the page reads shows up here. Set AIRT_SHOTS to a folder to keep
screenshots of the page."""
import os
import re
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from airt import common, ops, scorecard, ui
from airt.store import Store

from . import test_drift
from .conftest import start_args
from .test_builtin_chat import running
from .test_decisions import FakeProvider
from .test_drift import no_wait, prove, recheck, site  # noqa: F401  (no_wait and site are fixtures)


def shot(page, name: str) -> None:
    folder = os.environ.get("AIRT_SHOTS")
    if folder:
        page.screenshot(path=str(Path(folder) / name))


def test_the_page_shows_a_real_run_live_feed_drift_and_up_front_numbers(workspace, site, no_wait, monkeypatch):  # noqa: F811
    config = {"time": {"offset": "+05:30", "label": "IST"}}
    monkeypatch.setattr(ui, "load_config", lambda: config)
    monkeypatch.setattr(common, "load_config", lambda: config)
    ws = workspace()
    text = ws.manifest.read_text(encoding="utf-8").replace('origins: ["https://localhost:%d"]' % ws.port,
                                                           f'origins: ["{site}"]')
    ws.manifest.write_text(
        text + "\nmodel_requests: {enabled: true, max_requests: 400, methods: [GET, POST, DELETE]}\n"
        'markers:\n  enabled: true\n  owner: "AIRT test team"\n  destinations:\n'
        f'    - {{name: inbox, url_prefix: "{site}/inbox/", approved_by: "Dana Reyes, client security"}}\n'
        "standing: {proof_markers: 3, state_changes: 2}\nhop_limit: 3\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site))["run_id"]
    granted = ops.authorize_active_with_provider(FakeProvider("approved"), run_id)
    assert granted["standing"] == {"proof_markers": 3, "state_changes": 2}

    held, seen = prove(site, run_id, 0)
    gone, _ = prove(site, run_id, 1)
    planned = ops.call("plan_marker", {
        "run_id": run_id, "finding_id": held, "destination": "inbox",
        "request": {"method": "POST", "url": site + "/inbox/new", "body": '{"text": "{{marker}}"}'},
        "undo": {"method": "DELETE", "url": site + "/inbox/last"}})
    assert planned["status"] == "approved" and planned["standing"]["used"] == 1
    ops.call("record_reach", {"run_id": run_id, "asset": site, "establishes": "access", "account": "user-a",
                              "evidence_ids": [seen]})
    ops.call("record_stop_line", {
        "run_id": run_id, "finding_id": held, "tier": "inferred", "why_stopped": "scope",
        "next_step": "read the records service that the page links to", "asset": "records.other.test",
        "reasons": ["the page links to it"]})
    test_drift.STATE["mode"], test_drift.STATE["only"] = "gone", ["/p1"]          # the defenders fix one of the two
    swept = recheck(run_id)
    assert swept["changed"] == 1 and {c["outcome"] for c in swept["checked"]} == {"holds", "changed"}

    store = Store(ws.data)
    try:
        sent = len(scorecard.actions(store, run_id))
    finally:
        store.close()
    assert sent >= 6

    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.goto(f"http://{server.host}/#{server.token}")
            page.get_by_role("button", name="Close", exact=True).click()
            page.locator("#run").select_option(run_id)
            expect(page.locator("#commandTiles .tile").first).to_contain_text(f"{sent}Actions sent")
            expect(page.locator("#commandTiles .tile.warn")).to_have_text("1Stopped reproducing")
            expect(page.get_by_text("Live · IST")).to_be_visible()
            rows = page.locator("#liveFeed .live")
            expect(rows.first).to_be_visible()
            assert rows.count() >= sent
            feed = page.locator("#liveFeed").inner_text()
            assert re.search(r"\d\d:\d\d:\d\d", feed) and "A-0" in feed and "/p1" in feed
            expect(page.locator("#liveFeed .live.drift")).to_have_text(
                re.compile(re.escape(gone) + "Stopped reproducing" + re.escape(site) + "/p1changed$"))
            assert page.locator("#liveFeed .live.drift").count() == 1 and held not in feed
            side = page.locator("body").inner_text()
            assert "Proof markers: 1 of 3 used" in side and "State-changing proofs: 0 of 2 used" in side
            expect(page.locator("#statusLine")).not_to_contain_text("Waiting on your approval")
            expect(page.locator("#reachBox")).to_be_visible()                 # the map the real operation returns
            tiles = page.locator("#reachTiles .tile")
            expect(tiles.nth(0)).to_have_text("1Reached")
            expect(tiles.nth(1)).to_have_text("1Signed in")
            expect(tiles.nth(2)).to_have_text("0Operation allowed")
            expect(page.locator("#reachTable")).to_contain_text("user-a")
            expect(page.locator("#reachSteps")).to_have_text("1 step recorded and not taken (1 outside the approved scope)")
            shot(page, "tsuba-real-main.png")
            page.locator("#liveFeed").scroll_into_view_if_needed()
            page.mouse.wheel(0, 900)
            shot(page, "tsuba-real-lower.png")
            page.locator("#reachBox").scroll_into_view_if_needed()
            shot(page, "tsuba-real-reach.png")
        finally:
            browser.close()
