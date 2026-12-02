"""Adapter base + fixture plumbing.

An adapter wraps one external tool behind typed methods. It never takes untyped input from the
model and never runs a shell command the model composed. When the tool is absent or
AIRT_ADAPTER_FIXTURES points at a directory, the adapter reads a recorded response instead of
touching the network, so the base workflow and the whole test suite run with no tool installed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from ..common import OpError


def fixture_dir() -> Path | None:
    d = os.environ.get("AIRT_ADAPTER_FIXTURES")
    if d:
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

    def mode(self) -> str:
        ok, _ = self.available()
        return "live" if ok else "fixture"
