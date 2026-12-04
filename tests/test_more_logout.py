import pytest

from airt.checks import logout

from .test_more_cache import check_env as check_env


@pytest.mark.parametrize(("status", "path", "body", "verdict", "leak"), [
    (200, "/login?key=fixture", "Sign in", "pass", False),
    (403, "/account", "Denied", "pass", False),
    (200, "/account", "Empty dashboard", "fail", False),
    (200, "/login", "Sign in | Your account balance", "fail", True),
    (None, "/maintenance", "Maintenance", "inconclusive", False),
])
def test_logout_requires_own_page_to_be_unavailable(check_env, status, path, body, verdict, leak):
    origin = check_env.scope.primary_origin
    context = check_env.session.managed
    context.page.pages.update({
        origin + "/account": [(200, origin + "/account", {}, "Your account balance"),
                              (status, origin + path, {}, body)],
        origin + "/end": (200, origin + "/login", {}, "Sign in"),
    })

    out = logout.run(check_env)

    assert (out["verdict"], out["build"]) == (verdict, "unit-1")
    assert out["observation"]["sign_out"]["ok"] is True
    assert out["observation"]["own_data_present"] is leak
    assert out["observation"]["login_form_present"] is ("Sign in" in body)
    assert out["observation"]["final_url"] == origin + path.split("?")[0]
    assert context.resets == 2


def test_logout_does_not_sign_out_when_sign_in_fails(check_env):
    check_env.journeys.pop("sign_in")

    out = logout.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert "sign-in failed" in out["reason"]
    assert check_env.session.managed.page.visited == []
    assert check_env.session.managed.resets == 2


def test_logout_cannot_establish_a_baseline_from_a_denied_page(check_env):
    origin = check_env.scope.primary_origin
    context = check_env.session.managed
    context.page.pages[origin + "/account"] = (401, origin + "/login", {}, "Sign in")

    out = logout.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert "RuntimeError" in out["reason"]
    assert context.page.visited == [origin + "/begin", origin + "/account"]
    assert context.resets == 2


def test_logout_can_report_denial_when_the_final_dom_is_unreadable(check_env, monkeypatch):
    origin = check_env.scope.primary_origin
    page = check_env.session.managed.page
    page.pages.update({
        origin + "/account": [(200, origin + "/account", {}, "Your account"), (403, origin + "/account", {}, "")],
        origin + "/end": (200, origin + "/login", {}, "Sign in"),
    })

    def detached(selector):
        raise OSError("document unavailable")

    monkeypatch.setattr(page, "locator", detached)

    out = logout.run(check_env)

    assert out["verdict"] == "pass"
    assert out["observation"]["status"] == 403
    assert out["observation"]["login_form_present"] is False
