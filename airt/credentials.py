"""Credential profiles: alias -> refs (env:NAME or file:RELPATH#/json/pointer). Values never leave this module
except to the journey runner; resolution registers them with the redaction registry."""
from __future__ import annotations

import json
import os
from pathlib import Path

import yaml

from . import redact
from .common import OpError, data_root, kit_root


def profile_path(profile: str, project_dir: Path | None = None) -> Path:
    if not profile or any(c in profile for c in "/\\") or profile.startswith("."):
        raise OpError(f"invalid credential profile name '{profile}'", "bad_credentials")
    candidates = [data_root() / "credentials" / f"{profile}.yaml"]
    if project_dir:
        candidates.append(Path(project_dir) / "credentials" / f"{profile}.yaml")
    for c in candidates:
        if c.is_file():
            return c
    raise OpError(f"credential profile '{profile}' not found (looked in "
                  f"{', '.join(str(c.parent) for c in candidates)})", "credentials_not_found")


def load_profile(profile: str, project_dir: Path | None = None) -> dict:
    if str(profile).strip().lower() == "none":
        return {}
    d = yaml.safe_load(profile_path(profile, project_dir).read_text(encoding="utf-8")) or {}
    if isinstance(d.get("accounts"), dict):
        d = d["accounts"]
    for alias, refs in d.items():
        if not isinstance(refs, dict) or "username_ref" not in refs or "password_ref" not in refs:
            raise OpError(f"credential profile alias '{alias}' needs username_ref and password_ref", "bad_credentials")
    return d


def missing_aliases(profile_data: dict, aliases) -> list[str]:
    """Check aliases exist without resolving any value."""
    return [a for a in aliases if a not in profile_data]


def _pointer(doc, pointer: str):
    cur = doc
    for part in [p for p in pointer.split("/") if p != ""]:
        part = part.replace("~1", "/").replace("~0", "~")
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    return cur


def _resolve_ref(ref: str, *, text_file=False) -> str:
    if ref.startswith("env:"):
        name = ref[4:]
        val = os.environ.get(name)
        if val is None:
            raise OpError(f"credential env var {name} is not set", "credentials_unresolved")
        return val
    if ref.startswith("file:"):
        rel, _, pointer = ref[5:].partition("#")
        root = kit_root().resolve()
        path = (root / rel).resolve()
        if root != path and root not in path.parents:
            raise OpError("file: credential refs must stay inside the kit", "bad_credentials")
        try:
            content = path.read_text(encoding="utf-8-sig")
            if text_file and not pointer:
                return content.strip()
            val = _pointer(json.loads(content), pointer)
        except (OSError, ValueError, KeyError, IndexError):
            raise OpError(f"credential ref {ref} could not be resolved", "credentials_unresolved")
        return str(val)
    raise OpError("credential refs must start with env: or file:", "bad_credentials")


def scanner_key(value: str) -> str:
    key = _resolve_ref(value, text_file=True) if value.startswith(("env:", "file:")) else value
    redact.register(key)
    return key


def resolve(profile_data: dict, alias: str) -> dict:
    """Return {username, password, ...} for the alias; registers secret values for redaction."""
    refs = profile_data.get(alias)
    if refs is None:
        raise OpError(f"alias '{alias}' not in credential profile", "credentials_unresolved")
    out = {}
    for key, ref in refs.items():
        if not key.endswith("_ref"):
            continue
        name = key[:-4]
        out[name] = _resolve_ref(str(ref))
        if name != "username":
            redact.register(out[name])
    return out
