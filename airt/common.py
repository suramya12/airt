"""Shared helpers: paths, time, hashing, the operation error type."""
from __future__ import annotations

import hashlib
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


class OpError(Exception):
    def __init__(self, message: str, code: str = "error", next_step: str | None = None):
        super().__init__(message)
        self.code = code
        self.next_step = next_step                  # what to do instead; the bridge returns it as `next`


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


def time_display() -> tuple[int, str]:
    """(minutes east of UTC, label) for the times AIRT shows to people, from config.yaml
    `time: {offset: "+05:30", label: IST}`. Default (0, "UTC"). Stored times and hashes stay UTC."""
    import re
    try:
        section = load_config().get("time")
    except Exception:                                   # a broken config never breaks a timestamp
        section = None
    if not isinstance(section, dict):
        return 0, "UTC"
    m = re.fullmatch(r"([+-])(\d\d):(\d\d)", str(section.get("offset") or "").strip())
    if not m or int(m[2]) > 14 or int(m[3]) > 59:
        return 0, "UTC"
    minutes = (int(m[2]) * 60 + int(m[3])) * (1 if m[1] == "+" else -1)
    label = " ".join(str(section.get("label") or "").split())
    if not label or len(label) > 8 or not label.isprintable():
        label = f"UTC{m[1]}{m[2]}:{m[3]}"
    return minutes, label


def _local(ts) -> datetime | None:
    try:
        dt = ts if isinstance(ts, datetime) else datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    from datetime import timedelta
    return dt.astimezone(timezone(timedelta(minutes=time_display()[0])))


def local_stamp(ts, seconds: bool = False) -> str:
    """A stored UTC time as people read it: "2026-12-08 14:05 IST". An unreadable value comes back unchanged."""
    dt = _local(ts)
    if dt is None:
        return str(ts or "")
    return dt.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M") + " " + time_display()[1]


def local_iso(ts) -> str:
    """A stored UTC time in ISO 8601 with the configured offset: "2026-12-08T14:05:00+05:30"."""
    dt = _local(ts)
    return str(ts or "") if dt is None else dt.isoformat(timespec="seconds")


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
    return _unredirected(root)


def real_path(path) -> str:
    return os.path.realpath(str(path))


def _unredirected(root: Path) -> Path:
    """The folder a write to `root` really lands in. A client inside a packaged desktop app (MSIX) writes below
    the user's AppData into the package's own folder, while the analyst's terminal reads the plain path. Only a
    path below AppData is resolved; any other path is returned as it was spelled."""
    spelled = os.path.normcase(str(root))
    bases = [os.environ.get(k) for k in ("LOCALAPPDATA", "APPDATA")]
    if not any(b and spelled.startswith(os.path.normcase(b.rstrip("\\/")) + os.sep) for b in bases):
        return root
    try:
        real = real_path(root)
    except OSError:
        return root
    return Path(real) if os.path.normcase(real) != spelled else root


def data_root_flag() -> str:
    """` --data-root "<folder>"` when a plain terminal in this kit would not reach the folder this process uses
    (a redirected folder, or one set by an environment variable the terminal may not have); else ""."""
    here = data_root()
    try:
        val = load_config().get("data_root")
    except Exception:
        val = None
    plain = Path(os.path.expandvars(os.path.expanduser(str(val)))) if val else default_data_root()
    return "" if os.path.normcase(str(here)) == os.path.normcase(str(plain)) else f' --data-root "{here}"'


def analyst_op(text: str) -> str:
    """An operation the analyst runs in their own terminal, with the data folder it needs to reach this run."""
    return f"{text}{data_root_flag()}"


def not_found_hint() -> str:
    return (f" in the data folder {data_root()}. A run started from another client, or from the desktop app, "
            f"lives in that client's data folder: pass --data-root <folder> (start_engagement and authz_status "
            f"print the command with it)")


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


def approval_command(run_id: str) -> str:
    """The command the analyst runs in their own terminal to open the approval popup of a run."""
    return f"{launcher()} {analyst_op(f'authorize_active --run-id {run_id}')}"


def truthy(v) -> bool:
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes")
