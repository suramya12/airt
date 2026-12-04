from types import SimpleNamespace

import pytest

from airt.checks import env

from .test_more_cache import check_env as check_env


def test_sign_in_returns_the_project_journey_result(check_env):
    page = check_env.session.managed.page

    out = env.sign_in(check_env, page)

    assert out.ok and out.name == "sign_in"
    assert out.final_url == check_env.scope.primary_origin + "/account"
    assert out.last_response.status == 200


def test_build_header_uses_latest_observed_value_and_skips_unreadable_responses(check_env):
    responses = [SimpleNamespace(headers={"x-app-build": "first"}), None,
                 SimpleNamespace(headers={"x-app-build": "later"}), SimpleNamespace(headers={})]

    assert env.find_build(check_env, responses) == "later"
    check_env.policies.pop("build_header")
    assert env.find_build(check_env, responses) is None


@pytest.mark.parametrize(("raw", "clean", "path"), [
    (None, None, "/"), ("https://app.example.test?secret=fixture", "https://app.example.test", "/"),
    ("https://app.example.test/account?secret=fixture#private", "https://app.example.test/account", "/account"),
])
def test_check_urls_retain_route_but_drop_query_and_fragment(raw, clean, path):
    assert env.clean_url(raw) == clean
    assert env.path_of(raw) == path


def test_result_carries_account_context_and_snapshots_artifact_list(check_env):
    artifacts = [{"id": "EV-fixture"}]
    out = env.result(check_env, "inconclusive", "policy unresolved", {"status": 200}, "/account",
                     "unit-1", needs="review policy", artifacts=artifacts)
    artifacts.clear()

    assert (out["account_alias"], out["route"], out["build"]) == ("user-a", "/account", "unit-1")
    assert out["needs"] == "review policy"
    assert out["artifacts"] == [{"id": "EV-fixture"}]
