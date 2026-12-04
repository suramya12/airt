from types import SimpleNamespace

import pytest

from airt.browser.adapter import parse_set_cookie
from airt.checks import cache
from airt.checks.env import CheckEnv
from airt.scope import load_manifest


class MemoryPage:
    def __init__(self, url):
        self.url = url
        self.visited = []
        self.pages = {}
        self.context = None

    def goto(self, url, *, wait_until):
        self.visited.append(url)
        scripted = self.pages[url]
        status, self.url, headers, self.body = scripted.pop(0) if isinstance(scripted, list) else scripted
        if status == "offline":
            raise OSError("offline fixture")
        if status is None:
            return None
        response = SimpleNamespace(status=status, url=self.url, headers=headers)
        self.context.responses.append(response)
        return response

    def inner_text(self, selector):
        return self.body

    def locator(self, selector):
        return SimpleNamespace(count=lambda: int("Sign in" in self.body))

    def content(self):
        raise OSError("fixture has no screenshot")


class MemoryContext:
    def __init__(self, page):
        self.page = page
        page.context = self
        self.responses = []
        self.jar = []
        self.cookie_headers = []
        self.resets = 0

    def reset(self):
        self.resets += 1
        self.responses.clear()

    def new_page(self):
        return self.page

    def cookies(self):
        return self.jar

    def set_cookie_records(self):
        return [parse_set_cookie(line) for line in self.cookie_headers]


class MemorySession:
    def __init__(self, context):
        self.managed = context
        self.opened = []
        self.closed = []

    def context(self, purpose):
        self.opened.append(purpose)
        return self.managed

    def close_context(self, purpose):
        self.closed.append(purpose)


@pytest.fixture
def check_env(workspace):
    ws = workspace()
    scope = load_manifest(ws.manifest)
    page = MemoryPage(ws.target + "/login")
    page.pages[ws.target + "/begin"] = (200, ws.target + "/account", {"x-app-build": "unit-1"}, "Account")
    session = MemorySession(MemoryContext(page))
    return CheckEnv(scope, session, {}, "user-a", "RUN-unit", "R002", ws.data,
                    {"sign_in": [{"goto": "/begin"}], "sign_out": [{"goto": "/end"}]})


@pytest.mark.parametrize(("header", "verdict"), [("private, No-Store", "pass"), ("no-cache", "fail"), (None, "fail")])
def test_cache_requires_no_store_on_the_authenticated_page(check_env, header, verdict):
    origin = check_env.scope.primary_origin
    context = check_env.session.managed
    headers = {"pragma": "no-cache"}
    if header is not None:
        headers["cache-control"] = header
    context.page.pages[origin + "/account"] = (200, origin + "/account", headers, "Account")

    out = cache.run(check_env)

    assert (out["verdict"], out["route"], out["build"]) == (verdict, "/account", "unit-1")
    assert out["observation"]["cache_control"] == header
    assert out["observation"]["pragma"] == "no-cache"
    assert context.resets == 2


def test_cache_skips_navigation_when_policy_has_no_expectation(check_env):
    check_env.policies["cache"] = {"route": "/private", "expect_no_store": False}

    out = cache.run(check_env)

    assert (out["verdict"], out["route"]) == ("inconclusive", "/private")
    assert check_env.session.opened == []


def test_cache_cannot_assess_a_failed_sign_in(check_env):
    check_env.journeys.clear()

    out = cache.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert out["observation"]["sign_in"]["ok"] is False
    assert check_env.session.managed.page.visited == []


@pytest.mark.parametrize(("status", "path"), [(302, "/login?key=fixture"), (503, "/account"), (None, "/account")])
def test_cache_requires_the_designated_page_to_be_served(check_env, status, path):
    origin = check_env.scope.primary_origin
    check_env.session.managed.page.pages[origin + "/account"] = (status, origin + path, {}, "")

    out = cache.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert out["observation"]["status"] == status
    assert out["observation"]["final_url"] == (origin + path.split("?")[0] if status else None)


def test_cache_reports_fetch_error_and_resets_context(check_env):
    origin = check_env.scope.primary_origin
    context = check_env.session.managed
    context.page.pages[origin + "/account"] = ("offline", origin + "/account", {}, "")

    out = cache.run(check_env)

    assert out["verdict"] == "inconclusive"
    assert "OSError" in out["reason"]
    assert context.resets == 2
