"""Shared helpers: paths, time, hashing, the operation error type."""
from __future__ import annotations

import hashlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


class OpError(Exception):
    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.code = code


def kit_root() -> Path:
    env = os.environ.get("AIRT_KIT_ROOT")
    if env:
        return Path(env).resolve()
    return Path(__file__).resolve().parent.parent


def default_data_root() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "AIRT"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "AIRT"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "airt"


def load_config() -> dict:
    """Optional per-workstation settings in <kit>/config.yaml (copy config.example.yaml).
    Precedence: environment variable > config.yaml > built-in default."""
    p = kit_root() / "config.yaml"
    if not p.is_file():
        return {}
    import yaml

    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def _setting(env_name: str, key: str) -> str | None:
    return os.environ.get(env_name) or (load_config().get(key) or None)


def tool_setting(tool: str, key: str, default="") -> str:
    env_name = f"AIRT_{tool}_{key}".upper()
    if env_name in os.environ:
        return os.environ[env_name]
    section = load_config().get(tool) or {}
    if not isinstance(section, dict) or not isinstance(section.get(key, default), str):
        raise OpError(f"invalid {tool}.{key} in config.yaml", "bad_config")
    return section.get(key, default)


def data_root() -> Path:
    val = _setting("AIRT_DATA_ROOT", "data_root")
    root = Path(os.path.expandvars(os.path.expanduser(val))) if val else default_data_root()
    root.mkdir(parents=True, exist_ok=True)
    return root


def projects_dir() -> Path:
    val = _setting("AIRT_PROJECTS_DIR", "projects_dir")
    return Path(os.path.expandvars(os.path.expanduser(val))) if val else kit_root() / "projects"


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def launcher() -> str:
    """The command the analyst types to run AIRT on this machine."""
    import os
    return "." + chr(92) + "airt.cmd" if os.name == "nt" else "./airt.sh"
