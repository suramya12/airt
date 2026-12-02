"""Opt-in capabilities of autonomous mode (manifest `autonomy: {import_sessions, share_traces}`).

Both are off by default. Each is named in the run approval popup, so switching one on changes the manifest digest
and the approval text and needs a fresh approval; until the run is approved they are inert."""
from __future__ import annotations

from . import authz

FLAGS = ("import_sessions", "share_traces")


def check(store, run, scope, flag: str) -> tuple[bool, str]:
    """(True, "ok") when the manifest enables the capability and a current run approval covers it."""
    if flag not in FLAGS:
        raise ValueError(flag)
    if not getattr(scope, "autonomous", False):
        return False, "the manifest does not set autonomy: full"
    if not scope.autonomy.get(flag):
        return False, f"the manifest does not set autonomy.{flag}: true"
    ok, why, _ = authz.is_authorized(store, run, "active")
    if not ok:
        return False, f"the run is not approved ({why}); the analyst approves it with authorize_active"
    return True, "ok"
