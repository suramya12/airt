import json

import pytest

from airt import redact
from airt.checks import cookies

from .test_more_cache import check_env as check_env


@pytest.fixture(autouse=True)
def cookie_secrets(monkeypatch):
    monkeypatch.setattr(redact, "_secrets", set())


def test_cookie_check_requires_a_configured_session_cookie(check_env):
    check_env.policies.pop("session_cookie")

    out = cookies.run_secure(check_env)

    assert out["verdict"] == "inconclusive"
    assert "name the session cookie" in out["needs"]
    assert check_env.session.opened == []


@pytest.mark.parametrize("sign_in_fails", [False, True])
def test_cleared_and_unrelated_cookies_do_not_count_as_session_cookie(check_env, sign_in_fails):
    context = check_env.session.managed
    context.cookie_headers = ["sid=; Secure; HttpOnly", "theme=plain; Secure"]
    context.jar = [{"name": "theme"}, {"name": "language"}]
    if sign_in_fails:
        check_env.journeys.pop("sign_in")

    out = cookies.run_httponly(check_env)

    assert out["verdict"] == "inconclusive"
    assert out["observation"]["other_cookie_names"] == ["language", "theme"]
    assert out["observation"]["observed"] is False
    assert ("sign-in did not complete" in out["reason"]) is sign_in_fails


@pytest.mark.parametrize(("check", "header_flag", "jar_flag", "verdict"), [
    (cookies.run_secure, "Secure", True, "pass"),
    (cookies.run_secure, "HttpOnly", True, "fail"),
    (cookies.run_httponly, "HttpOnly", False, "fail"),
    (cookies.run_httponly, "HttpOnly", True, "pass"),
])
def test_cookie_flag_must_be_present_in_every_observation(check_env, check, header_flag, jar_flag, verdict):
    context = check_env.session.managed
    context.cookie_headers = [f"sid=header-fixture-value; {header_flag}; Path=/; SameSite=Lax"]
    context.jar = [{"name": "sid", "value": "jar-fixture-value", "path": "/", "domain": "localhost",
                    "secure": jar_flag, "httpOnly": jar_flag, "sameSite": "Lax"}]

    out = check(check_env)

    assert (out["verdict"], out["build"]) == (verdict, "unit-1")
    attrs = out["observation"]["attributes"]
    assert attrs["set_cookie"]["samesite"] == "Lax"
    assert attrs["context_cookie"]["session"] is True
    assert "fixture-value" not in json.dumps(out)
    assert context.resets == 2
