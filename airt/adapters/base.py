"""Adapter base + fixture plumbing.

An adapter wraps one external tool behind typed methods. It never takes untyped input from the
model and never runs a shell command the model composed. Recorded responses require explicit
opt-in, either for the operation or through AIRT_ADAPTER_FIXTURES.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from ..common import OpError


def fixture_dir() -> Path | None:
    d = os.environ.get("AIRT_ADAPTER_FIXTURES")
    if d and d.lower() not in ("1", "true"):
        return Path(d)
    env = Path(__file__).resolve().parent.parent.parent / "examples" / "adapter-fixtures"
    return env if env.is_dir() else None


def load_fixture(adapter: str, name: str):
    d = fixture_dir()
    if not d:
        raise OpError(f"{adapter}: tool not available and no fixtures directory (set AIRT_ADAPTER_FIXTURES)",
                      "adapter_unavailable")
    p = d / adapter / name
    if not p.is_file():
        raise OpError(f"{adapter}: fixture '{name}' not found under {d / adapter}", "fixture_missing")
    text = p.read_text(encoding="utf-8")
    return json.loads(text) if p.suffix == ".json" else text


class Adapter:
    name = "base"
    version = "0"

    def available(self) -> tuple[bool, str]:
        """Probe only; never scans. (reachable_or_installed, human-readable detail)."""
        return False, "not implemented"

    def mode(self, allow_fixture=False) -> str:
        if os.environ.get("AIRT_ADAPTER_FIXTURES"):
            return "fixture"
        ok, detail = self.available()
        if ok:
            return "live"
        if allow_fixture is True or str(allow_fixture).lower() == "true":
            return "fixture"
        raise OpError(detail, "tool_unavailable")
