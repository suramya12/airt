"""Pacing before an outage (airt/pace.py, airt/batch.py): requests that carry a session go one at a time, a batch
starts at a low concurrency and halves it on the first unanswered request or on slowing answers, and
`target_health` says when the silence looks like a rate limit or a block. Offline: a small local site that counts
the requests it holds at once and drops the ones above its limit. Threads do not overlap on every machine, so the
site is also told how many at once the batch chose and drops one request of a batch above its limit: the outcome
does not hang on timing. No application names."""
import http.cookiejar
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import ops, pace, probe, sessions
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

pytestmark = pytest.mark.unit

USERS = ("account:u1", "account:u2", "account:u3", "account:u4")


class Counter:
    """What the site holds at once. `signed_limit` and `any_limit` are the most it answers at once; `down` drops all."""

    def __init__(self):
        self.lock = threading.Lock()
        self.live = self.live_signed = self.max_live = self.max_signed = self.dropped = 0
        self.signed_limit = self.any_limit = 99
        self.down = self.over = False                   # over: the next request belongs to a batch above any_limit


class Site(BaseHTTPRequestHandler):
    state: Counter

    def log_message(self, *a):
        pass

    def do_GET(self):
        s, signed = self.state, "sid=" in self.headers.get("Cookie", "")
        with s.lock:
            s.live += 1
            s.live_signed += signed
            s.max_live, s.max_signed = max(s.max_live, s.live), max(s.max_signed, s.live_signed)
            drop = s.down or s.over or s.live > s.any_limit or (signed and s.live_signed > s.signed_limit)
            s.over = False
            s.dropped += drop
        try:
            time.sleep(0.03)
            if drop:                                    # no answer: the connection just ends
                self.close_connection = True
                self.connection.close()
                return
            body = b"page " * 20
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally:
            with s.lock:
                s.live -= 1
                s.live_signed -= signed


@pytest.fixture
def site():
    state = Counter()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Site,), {"state": state}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state.url = f"http://127.0.0.1:{srv.server_address[1]}"
    yield state
    srv.shutdown()
    srv.server_close()


def start(workspace, site, concurrency, monkeypatch=None):
    if monkeypatch:                                       # the site learns how many at once each batch chose
        real = pace.current

        def chosen(store, run_id, cap):
            state = real(store, run_id, cap)
            site.over = state["limit"] > site.any_limit
            return state
        monkeypatch.setattr(pace, "current", chosen)
        monkeypatch.setattr(pace, "GROW_AFTER", 8)
    ws = workspace()
    text = re.sub(r'origins: \["https://localhost:\d+"\]', f'origins: ["{site.url}"]',
                  ws.manifest.read_text(encoding="utf-8")).replace("max_concurrency: 1",
                                                                   f"max_concurrency: {concurrency}")
    ws.manifest.write_text(text + "\nmodel_requests: {enabled: true, max_requests: 900}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", dict(start_args(ws), target_url=site.url))["run_id"]
    authorize(run_id)
    store = Store(ws.data)
    try:
        for n, name in enumerate(USERS):
            jar = sessions.open_jar(store, run_id, name)
            jar.jar.set_cookie(http.cookiejar.Cookie(0, "sid", f"cookie-value-{n}-xxxxxxxx", None, False, "127.0.0.1",
                                                     True, False, "/", True, False, None, True, None, None, {}))
            jar.save()
    finally:
        store.close()
    return run_id


def batch(run_id, site, items):
    return ops.call("send_requests", {"run_id": run_id, "items": json.dumps(
        [{"method": "GET", **i, "url": site.url + i["url"]} for i in items])})


def health(run_id):
    return ops.call("target_health", {"run_id": run_id})


def test_requests_that_carry_a_session_go_one_at_a_time(workspace, site):
    site.signed_limit = 2                                 # the acceptance target: drops signed-in requests above 2
    run_id = start(workspace, site, 8)
    for round_no in range(2):
        items = [{"url": f"/r{round_no}/own{n}", "session": USERS[n % 4]} for n in range(8)]
        items += [{"url": f"/r{round_no}/open{n}"} for n in range(4)]
        out = batch(run_id, site, items)
        assert out["refused"] == 0 and out["sent"] == 12
        assert out["concurrency"] == 2                    # the lane of signed-in requests beside one without a session
        assert health(run_id)["state"] != "target_unavailable"
    assert site.max_signed == 1 and site.dropped == 0     # whichever session: never two signed-in requests at once


def test_a_batch_starts_low_and_settles_under_what_the_target_drops(workspace, site, monkeypatch):
    site.any_limit = 2                                    # the target answers two at once and drops the rest
    run_id = start(workspace, site, 8, monkeypatch)       # a clean stretch is 8 answers here, 25 in a real run
    used, refused, changes = [], [], []
    for round_no in range(6):
        out = batch(run_id, site, [{"url": f"/r{round_no}/p{n}"} for n in range(8)])
        used.append(out["concurrency"])
        refused.append(out["refused"])
        changes.append(out.get("pace"))
        assert health(run_id)["state"] != "target_unavailable"    # never the back-off hold
    assert pace.START == 2                                # starts low, whatever the manifest allows (8 here)
    assert used == [2, 3, 1, 2, 2, 2]                     # one more after a clean stretch; dropped; halved; back to 2
    assert 1 <= site.dropped <= 3 and refused[-3:] == [0, 0, 0]   # settled at what the target answers
    told = [c for c in changes if c]
    assert any(c["concurrency"] < c["was"] and "no answer" in c["why"] for c in told)
    assert health(run_id)["consecutive_network_errors"] < probe.HEALTH_ERROR_THRESHOLD


def test_the_next_limit_is_a_plain_rule():
    fresh = {"limit": 2, "ceiling": None, "baseline_ms": None}
    fast, cap = [40] * 8, 8
    assert pace.decide(fresh, cap, 2, fast, 0, 8) == {"limit": 2, "ceiling": None, "baseline_ms": 40,
                                                      "reason": "baseline"}
    known = {"limit": 4, "ceiling": None, "baseline_ms": 40}
    assert pace.decide(known, cap, 4, fast, 0, 8) is None                      # nothing to change
    grown = pace.decide(known, cap, 4, fast, 0, pace.GROW_AFTER)
    assert grown["limit"] == 5 and grown["reason"] == "steady"                 # one more after a clean stretch
    assert pace.decide({**known, "limit": 8}, cap, 8, fast, 0, 999) is None    # never above the manifest's cap
    slow = pace.decide(known, cap, 4, [2000] * 8, 0, 8)
    assert slow["limit"] == 2 and slow["ceiling"] is None and slow["reason"] == "slow"   # slowing halves, no ceiling
    assert pace.decide(known, cap, 4, [200] * 8, 0, 8) is None                 # slower, but under the floor
    lost = pace.decide(known, cap, 4, fast, 1, 0)
    assert lost["limit"] == 2 and lost["ceiling"] == 3 and lost["reason"] == "no_answer"
    assert pace.decide({**known, "limit": 3, "ceiling": 3}, cap, 3, fast, 0, 999) is None   # the ceiling holds
    assert pace.decide({**known, "limit": 1}, cap, 1, fast, 1, 0) is None      # one at a time: nothing left to halve


def test_target_health_says_when_the_silence_looks_like_a_block(workspace, site):
    run_id = start(workspace, site, 8)
    out = batch(run_id, site, [{"url": f"/own{n}", "session": USERS[n % 4]} for n in range(10)]
                + [{"url": f"/open{n}"} for n in range(6)])
    assert out["refused"] == 0
    assert "possible_block" not in health(run_id)         # a target that answers: nothing to say
    site.down = True
    for n in range(probe.HEALTH_ERROR_THRESHOLD):
        with pytest.raises(OpError):
            ops.call("send_request", {"run_id": run_id, "method": "GET", "url": f"{site.url}/after{n}"})
    h = health(run_id)
    assert h["state"] == "target_unavailable"
    note = h["possible_block"]
    assert note.startswith("possible rate limit or block: the last 16 answered requests before the silence went out "
                           "within ") and "10 of them signed in" in note
