"""Shared types and helpers for live checks."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from ..browser.adapter import BrowserSession, safe_url
from ..browser.journeys import JourneyResult, run_journey
from ..scope import Scope


@dataclass
class CheckEnv:
    scope: Scope
    session: BrowserSession
    secrets: dict            # {"username":..., "password":...}; never logged
    account_alias: str
    run_id: str
    row_id: str
    data_root: object
    journeys: dict
    cancel_check: object = None

    @property
    def policies(self) -> dict:
        return self.scope.policies


def result(env: CheckEnv, verdict: str, reason: str, observation: dict, route: str | None,
           build: str | None = None, needs: str | None = None, artifacts=None) -> dict:
    return {"verdict": verdict, "reason": reason, "observation": observation, "route": route,
            "build": build, "account_alias": env.account_alias, "needs": needs,
            "artifacts": list(artifacts or [])}


def sign_in(env: CheckEnv, page) -> JourneyResult:
    return run_journey(page, env.scope, "sign_in", env.journeys, env.secrets, env.cancel_check)


def find_build(env: CheckEnv, responses) -> str | None:
    header = (env.policies.get("build_header") or "").lower()
    if not header:
        return None
    build = None
    for r in responses:
        try:
            v = r.headers.get(header)
        except Exception:
            continue
        if v:
            build = v
    return build


def path_of(url: str | None) -> str:
    return urlsplit(url or "").path or "/"


def clean_url(url: str | None) -> str | None:
    return safe_url(url) if url else None
