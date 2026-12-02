"""session-timeout: isolated context signs in, idles, then revisits the own page.

start() signs in and returns a waiting marker; the worker keeps the context open in memory and calls
finish() after resume_after. No other check uses the 'session-timeout' context.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from ..browser.adapter import safe_screenshot
from .env import CheckEnv, clean_url, find_build, path_of, result, sign_in

PURPOSE = "session-timeout"


def start(env: CheckEnv) -> dict:
    own = env.policies.get("own_page", "/account")
    idle = env.policies.get("session_timeout_idle_s")
    if not idle:
        return result(env, "inconclusive", "manifest policies.session_timeout_idle_s is not set", {}, own)
    mctx = env.session.context(PURPOSE)
    mctx.reset()
    page = mctx.new_page()
    jr = sign_in(env, page)
    obs = {"own_page": own, "idle_s": idle, "sign_in": jr.summary()}
    if not jr.ok or path_of(page.url) != own:
        env.session.close_context(PURPOSE)
        return result(env, "inconclusive", f"sign-in did not reach the own page: {jr.error or page.url}", obs, own)
    build = find_build(env, mctx.responses)
    resume_after = (datetime.now(timezone.utc) + timedelta(seconds=float(idle))).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return {"waiting": True, "resume_after": resume_after,
            "state": {"page": page, "idle": float(idle), "t0": time.monotonic(), "obs": obs,
                      "build": build, "own": own}}


def finish(env: CheckEnv, st: dict) -> dict:
    page, own, obs = st["page"], st["own"], st["obs"]
    login = env.policies.get("login_page", "/login")
    idle_actual = round(time.monotonic() - st["t0"], 1)
    obs["idle_actual_s"] = idle_actual
    try:
        resp = page.goto(env.scope.primary_origin + own, wait_until="load")
    except Exception as e:
        env.session.close_context(PURPOSE)
        return result(env, "inconclusive", f"own page could not be fetched after idle ({type(e).__name__})",
                      obs, own, st["build"])
    status = resp.status if resp else None
    final_path = path_of(page.url)
    obs.update({"final_url": clean_url(page.url), "status": status})
    rec, why = safe_screenshot(page, env.data_root, env.run_id, env.row_id)
    obs["screenshot"] = rec["id"] if rec else why
    artifacts = [rec] if rec else []
    env.session.close_context(PURPOSE)
    if final_path == login or status in (401, 403):
        return result(env, "pass", f"session expired after {idle_actual}s idle (policy interval {st['idle']:g}s)",
                      obs, own, st["build"], artifacts=artifacts)
    if final_path == own and status == 200:
        return result(env, "fail", f"session still valid after {idle_actual}s idle (policy interval {st['idle']:g}s)",
                      obs, own, st["build"], artifacts=artifacts)
    return result(env, "inconclusive", "post-idle outcome did not match a known pattern", obs, own,
                  st["build"], artifacts=artifacts)
