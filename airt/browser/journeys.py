"""Declarative journeys: goto(path), fill(selector, secret), click(selector), wait_url(pattern), expect_text(text)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .. import redact
from ..common import OpError
from ..scope import Scope

STEPS = {"goto", "fill", "click", "wait_url", "expect_text"}


class Cancelled(Exception):
    pass


@dataclass
class JourneyResult:
    name: str
    ok: bool = True
    steps: list = field(default_factory=list)
    error: str | None = None
    last_response: object = None
    final_url: str | None = None

    def summary(self) -> dict:
        return {"journey": self.name, "ok": self.ok, "steps": self.steps, "error": self.error,
                "final_url": self.final_url}


def load_journeys(project_dir: Path) -> dict:
    f = Path(project_dir) / "journeys.yaml"
    if not f.is_file():
        raise OpError(f"project has no journeys.yaml ({f})", "bad_project")
    d = (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("journeys") or {}
    for name, steps in d.items():
        for s in steps:
            if not isinstance(s, dict) or len(s) != 1 or next(iter(s)) not in STEPS:
                raise OpError(f"journey '{name}' has an invalid step {s!r}; allowed: {sorted(STEPS)}", "bad_project")
    return d


def run_journey(page, scope: Scope, name: str, journeys: dict, secrets: dict | None = None,
                cancel_check=None) -> JourneyResult:
    res = JourneyResult(name)
    if name not in scope.journeys_allowed:
        res.ok, res.error = False, f"journey '{name}' is not in the manifest journeys_allowed"
        return res
    if name not in journeys:
        res.ok, res.error = False, f"journey '{name}' is not defined by the project"
        return res
    for step in journeys[name]:
        if cancel_check and cancel_check():
            raise Cancelled()
        kind, arg = next(iter(step.items()))
        detail = arg if isinstance(arg, str) else (arg.get("selector") if isinstance(arg, dict) else str(arg))
        try:
            if kind == "goto":
                if not str(arg).startswith("/"):
                    raise ValueError("goto takes a path starting with /")
                res.last_response = page.goto(scope.primary_origin + arg, wait_until="load")
            elif kind == "fill":
                secret = arg.get("secret")
                if secret not in (secrets or {}):
                    raise ValueError(f"no credential value for '{secret}'")
                page.fill(arg["selector"], secrets[secret])
                detail = f"{arg['selector']} <- {secret}"
            elif kind == "click":
                page.click(arg)
            elif kind == "wait_url":
                page.wait_for_url(arg)
            elif kind == "expect_text":
                page.wait_for_function("t => document.body.innerText.includes(t)", arg=arg)
            res.steps.append({"step": kind, "detail": detail, "ok": True})
        except Cancelled:
            raise
        except Exception as e:
            msg = redact.scrub(f"{type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}")
            res.steps.append({"step": kind, "detail": detail, "ok": False})
            res.ok, res.error = False, f"step '{kind} {detail}' failed: {msg}"
            break
    try:
        res.final_url = page.url
    except Exception:
        pass
    return res
