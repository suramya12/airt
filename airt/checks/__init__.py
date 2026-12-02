"""Live check registry: check_id -> {"run": fn} or {"start": fn, "finish": fn}."""
from . import cache, cookies, hsts, logout, session_timeout

REGISTRY = {
    "hsts": {"run": hsts.run},
    "cookie-secure": {"run": cookies.run_secure},
    "cookie-httponly": {"run": cookies.run_httponly},
    "cache-control": {"run": cache.run},
    "logout": {"run": logout.run},
    "session-timeout": {"start": session_timeout.start, "finish": session_timeout.finish},
}
