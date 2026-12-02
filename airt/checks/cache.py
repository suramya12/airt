"""cache-control: Cache-Control of the designated authenticated page."""
from __future__ import annotations

from .env import CheckEnv, clean_url, find_build, path_of, result, sign_in


def run(env: CheckEnv) -> dict:
    pol = env.policies.get("cache") or {}
    route = pol.get("route", env.policies.get("own_page", "/account"))
    if not pol.get("expect_no_store", True):
        return result(env, "inconclusive", "policy defines no cache expectation", {}, route)
    mctx = env.session.context("main")
    mctx.reset()
    page = mctx.new_page()
    jr = sign_in(env, page)
    obs = {"route": route, "sign_in": jr.summary()}
    if not jr.ok:
        mctx.reset()
        return result(env, "inconclusive", f"sign-in failed: {jr.error}", obs, route)
    try:
        resp = page.goto(env.scope.primary_origin + route, wait_until="load")
    except Exception as e:
        mctx.reset()
        return result(env, "inconclusive", f"page could not be fetched ({type(e).__name__})", obs, route)
    build = find_build(env, mctx.responses)
    mctx.reset()
    if resp is None or resp.status != 200 or path_of(resp.url) != route:
        obs["final_url"] = clean_url(resp.url if resp else None)
        obs["status"] = resp.status if resp else None
        return result(env, "inconclusive", "authenticated page was not served at the designated route",
                      obs, route, build)
    h = resp.headers
    cc = h.get("cache-control")
    obs.update({"status": resp.status, "cache_control": cc, "pragma": h.get("pragma"), "expires": h.get("expires")})
    directives = {d.strip().lower().split("=")[0] for d in (cc or "").split(",")}
    if "no-store" in directives:
        return result(env, "pass", "Cache-Control includes no-store", obs, route, build)
    return result(env, "fail", f"Cache-Control is {cc!r}; no-store is required for the authenticated page",
                  obs, route, build)
