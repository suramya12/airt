"""logout: sign in, open own page, sign out, revisit own page."""
from __future__ import annotations

from ..browser.adapter import safe_screenshot
from ..browser.journeys import run_journey
from .env import CheckEnv, clean_url, find_build, path_of, result, sign_in


def run(env: CheckEnv) -> dict:
    own = env.policies.get("own_page", "/account")
    login = env.policies.get("login_page", "/login")
    mctx = env.session.context("main")
    mctx.reset()
    page = mctx.new_page()
    jr = sign_in(env, page)
    obs = {"own_page": own, "sign_in": jr.summary()}
    if not jr.ok:
        mctx.reset()
        return result(env, "inconclusive", f"sign-in failed: {jr.error}", obs, own)
    try:
        before = page.goto(env.scope.primary_origin + own, wait_until="load")
        if before is None or before.status != 200 or path_of(before.url) != own:
            raise RuntimeError("own page not reachable while signed in")
        own_text = page.inner_text("body")
        out = run_journey(page, env.scope, "sign_out", env.journeys, env.secrets, env.cancel_check)
        obs["sign_out"] = out.summary()
        after = page.goto(env.scope.primary_origin + own, wait_until="load")
    except Exception as e:
        mctx.reset()
        return result(env, "inconclusive", f"logout flow could not be completed ({type(e).__name__})", obs, own)
    build = find_build(env, mctx.responses)
    status = after.status if after else None
    final_path = path_of(page.url)
    try:
        login_form = page.locator("input[type=password]").count() > 0
        after_text = page.inner_text("body")
    except Exception:
        login_form, after_text = False, ""
    leak = bool(own_text.strip()) and own_text.strip() in after_text
    obs.update({"final_url": clean_url(page.url), "status": status, "login_form_present": login_form,
                "own_data_present": leak})
    rec, why = safe_screenshot(page, env.data_root, env.run_id, env.row_id)
    obs["screenshot"] = rec["id"] if rec else why
    mctx.reset()
    artifacts = [rec] if rec else []
    if leak or (final_path == own and status == 200):
        return result(env, "fail", "own page is still served after sign-out", obs, own, build, artifacts=artifacts)
    if final_path == login or status in (401, 403):
        return result(env, "pass", "revisiting the own page after sign-out lands on login/denied without own data",
                      obs, own, build, artifacts=artifacts)
    return result(env, "inconclusive", "post-logout outcome did not match a known pattern", obs, own, build,
                  artifacts=artifacts)
