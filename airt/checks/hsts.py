"""hsts: open the designated HTTPS route, read Strict-Transport-Security."""
from __future__ import annotations

import re

from .env import CheckEnv, find_build, result


def run(env: CheckEnv) -> dict:
    pol = env.policies.get("hsts") or {}
    route = pol.get("route", "/")
    min_age = int(pol.get("min_max_age", 15552000))
    need_sub = bool(pol.get("require_include_subdomains", False))
    mctx = env.session.context("main")
    mctx.reset()
    page = mctx.new_page()
    url = env.scope.primary_origin + route
    obs = {"route": route, "policy": {"min_max_age": min_age, "require_include_subdomains": need_sub}}
    if not url.startswith("https://"):
        return result(env, "inconclusive", "designated route is not HTTPS; HSTS is only meaningful over HTTPS",
                      obs, route)
    try:
        resp = page.goto(url, wait_until="load")
    except Exception as e:
        return result(env, "inconclusive", f"route could not be fetched ({type(e).__name__})", obs, route)
    if resp is None:
        return result(env, "inconclusive", "route returned no response", obs, route)
    headers = resp.headers
    build = find_build(env, [resp])
    hsts = headers.get("strict-transport-security")
    obs.update({"status": resp.status, "strict_transport_security": hsts})
    mctx.reset()
    if not hsts:
        return result(env, "fail", "Strict-Transport-Security header is absent", obs, route, build)
    parts = [d.strip() for d in hsts.split(";")]                # whole directives: "not-max-age=60" is not max-age
    m = next(filter(None, (re.fullmatch(r"max-age\s*=\s*\"?(\d+)\"?", d, re.I) for d in parts)), None)
    age = int(m.group(1)) if m else 0
    has_sub = any(d.lower() == "includesubdomains" for d in parts)
    obs.update({"max_age": age, "include_subdomains": has_sub})
    if age < min_age:
        return result(env, "fail", f"max-age {age} is below the policy minimum {min_age}", obs, route, build)
    if need_sub and not has_sub:
        return result(env, "fail", "includeSubDomains is required by policy but absent", obs, route, build)
    return result(env, "pass", f"max-age {age} meets the minimum {min_age}"
                  + (" with includeSubDomains" if need_sub else ""), obs, route, build)
