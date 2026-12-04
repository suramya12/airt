import pytest

from airt.checks import hsts
from airt.scope import Scope

from .test_more_cache import check_env as check_env


@pytest.mark.parametrize(("header", "verdict", "reason"), [
    ('MAX-AGE = "60"; IncludeSubDomains', "pass", "meets the minimum"),
    ("max-age=59; includeSubDomains", "fail", "below the policy minimum"),
    ("max-age=60", "fail", "absent"),
    ("max-age=invalid; includeSubDomains", "fail", "max-age 0"),
    (None, "fail", "header is absent"),
])
def test_hsts_enforces_the_configured_age_and_subdomain_policy(check_env, header, verdict, reason):
    check_env.policies["hsts"].update(route="/policy", min_max_age=60)
    url = check_env.scope.primary_origin + "/policy"
    headers = {"x-app-build": "tls-build"}
    if header:
        headers["strict-transport-security"] = header
    check_env.session.managed.page.pages[url] = (200, url, headers, "")

    out = hsts.run(check_env)

    assert (out["verdict"], out["route"], out["build"]) == (verdict, "/policy", "tls-build")
    assert reason in out["reason"]
    assert out["observation"]["strict_transport_security"] == header


@pytest.mark.parametrize("header", ["not-max-age=60; includeSubDomains", "max-age=60; not-includeSubDomains"])
def test_hsts_does_not_count_unknown_directives_as_required_directives(check_env, header):
    check_env.policies["hsts"]["min_max_age"] = 60
    url = check_env.scope.primary_origin + "/"
    check_env.session.managed.page.pages[url] = (200, url, {"strict-transport-security": header}, "")

    assert hsts.run(check_env)["verdict"] == "fail"


def test_hsts_does_not_navigate_to_an_http_origin(check_env):
    scope = check_env.scope
    check_env.scope = Scope({**scope.data, "origins": ["http://localhost"]}, scope.digest, scope.path)

    out = hsts.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert "not HTTPS" in out["reason"]
    assert check_env.session.managed.page.visited == []


@pytest.mark.parametrize(("status", "reason"), [(None, "no response"), ("offline", "OSError")])
def test_hsts_reports_an_unavailable_page_as_inconclusive(check_env, status, reason):
    url = check_env.scope.primary_origin + "/"
    check_env.session.managed.page.pages[url] = (status, url, {}, "")

    out = hsts.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert reason in out["reason"]
