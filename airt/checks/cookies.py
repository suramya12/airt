"""cookie-secure / cookie-httponly: flags of the designated session cookie. Values are never stored."""
from __future__ import annotations

from .env import CheckEnv, find_build, result, sign_in


def _check(env: CheckEnv, attr: str) -> dict:
    name = env.policies.get("session_cookie")
    route = env.policies.get("login_page", "/login")
    if not name:
        return result(env, "inconclusive", "manifest policies.session_cookie is not set", {}, route,
                      needs="analyst must name the session cookie in the manifest")
    mctx = env.session.context("main")
    mctx.reset()
    page = mctx.new_page()
    jr = sign_in(env, page)
    cookies = mctx.cookies()
    records = mctx.set_cookie_records()
    build = find_build(env, mctx.responses)
    mctx.reset()

    ctx_hits = [c for c in cookies if c["name"] == name]
    hdr_hits = [r for r in records if r["name"] == name and not r["cleared"]]
    obs = {
        "cookie_name": name, "attribute": attr, "observed": bool(ctx_hits or hdr_hits),
        "other_cookie_names": sorted({c["name"] for c in cookies} - {name}),
        "sign_in": jr.summary(),
    }
    if not (ctx_hits or hdr_hits):
        why = "sign-in did not complete; " if not jr.ok else ""
        return result(env, "inconclusive", f"{why}designated cookie '{name}' was not observed", obs, route, build,
                      needs="confirm the session cookie name in the manifest or sign-in journey")
    flags, attrs = [], {}
    if hdr_hits:
        h = hdr_hits[-1]
        attrs["set_cookie"] = {k: h[k] for k in ("name", "secure", "httponly", "samesite", "path", "domain")}
        flags += [x[attr] for x in hdr_hits]
    if ctx_hits:
        c = ctx_hits[-1]
        attrs["context_cookie"] = {"name": c["name"], "domain": c["domain"], "path": c["path"],
                                   "secure": c["secure"], "httponly": c["httpOnly"],
                                   "samesite": c.get("sameSite"), "session": c.get("expires", -1) == -1}
        flags += [x["secure" if attr == "secure" else "httpOnly"] for x in ctx_hits]
    obs["attributes"] = attrs
    label = "Secure" if attr == "secure" else "HttpOnly"
    if all(flags):
        return result(env, "pass", f"cookie '{name}' has the {label} attribute", obs, route, build)
    return result(env, "fail", f"cookie '{name}' is missing the {label} attribute", obs, route, build)


def run_secure(env: CheckEnv) -> dict:
    return _check(env, "secure")


def run_httponly(env: CheckEnv) -> dict:
    return _check(env, "httponly")
