from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from airt.checks import session_timeout

from .test_more_cache import check_env as check_env


@pytest.fixture
def time_source(monkeypatch):
    clock = SimpleNamespace(t=50, monotonic=lambda: clock.t)
    monkeypatch.setattr(session_timeout, "time", clock)
    monkeypatch.setattr(session_timeout, "datetime", SimpleNamespace(now=lambda tz: datetime(2030, 1, 1, tzinfo=tz)))
    return clock


def test_session_timeout_requires_an_idle_interval(check_env):
    check_env.policies.pop("session_timeout_idle_s")

    out = session_timeout.start(check_env)

    assert out["verdict"] == "inconclusive"
    assert "session_timeout_idle_s" in out["reason"]
    assert check_env.session.opened == []


@pytest.mark.parametrize("landed", ["/login", "missing journey"])
def test_session_timeout_requires_a_signed_in_start_page(check_env, landed):
    origin = check_env.scope.primary_origin
    if landed == "/login":
        check_env.session.managed.page.pages[origin + "/begin"] = (200, origin + landed, {}, "Sign in")
    else:
        check_env.journeys.pop("sign_in")

    out = session_timeout.start(check_env)

    assert out["verdict"] == "inconclusive"
    assert "did not reach the own page" in out["reason"]
    assert check_env.session.closed == ["session-timeout"]


@pytest.mark.parametrize(("status", "path", "verdict"), [
    (200, "/login?key=fixture", "pass"), (401, "/account", "pass"), (200, "/account", "fail"),
    (None, "/maintenance", "inconclusive"), ("offline", "/account", "inconclusive"),
])
def test_session_timeout_evaluates_the_post_idle_response(check_env, time_source, status, path, verdict):
    check_env.policies["session_timeout_idle_s"] = 10
    origin = check_env.scope.primary_origin
    page = check_env.session.managed.page
    page.pages[origin + "/account"] = (status, origin + path, {}, "")

    waiting = session_timeout.start(check_env)

    assert waiting["waiting"] is True
    assert datetime.fromisoformat(waiting["resume_after"]) == datetime(2030, 1, 1, 0, 0, 10, tzinfo=timezone.utc)
    assert check_env.session.opened == ["session-timeout"] and check_env.session.closed == []
    assert page.visited == [origin + "/begin"]

    time_source.t += 12
    out = session_timeout.finish(check_env, waiting["state"])

    assert (out["verdict"], out["build"]) == (verdict, "unit-1")
    assert out["observation"]["idle_actual_s"] == 12
    if status == "offline":
        assert "OSError" in out["reason"]
    else:
        assert out["observation"]["final_url"] == origin + path.split("?")[0]
    assert check_env.session.closed == ["session-timeout"]
