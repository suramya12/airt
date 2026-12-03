"""`airt integrate`: wire this kit into chat clients. Run by setup; safe to re-run.

- Claude Code: writes `.mcp.json` (project MCP server, absolute paths for this machine) and mirrors
  `.agents/skills/*` into `.claude/skills/*` (Claude Code's skill folder).
- Codex CLI: prints the `codex mcp add ...` line. It is printed, not run, because it changes your
  user-level Codex config. Codex also reads AGENTS.md and .agents/skills directly.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from .common import OpError, kit_root


def sync_skills(kit) -> list[str]:
    src, dst = kit / ".agents" / "skills", kit / ".claude" / "skills"
    names = []
    for sk in sorted(src.glob("*/SKILL.md")):
        out = dst / sk.parent.name / "SKILL.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        if not out.exists() or out.read_bytes() != sk.read_bytes():
            shutil.copyfile(sk, out)
        names.append(sk.parent.name)
    return names


def server_spec(kit) -> dict:
    return {"type": "stdio", "command": sys.executable, "args": ["-m", "airt", "mcp"],
            "env": {"PYTHONPATH": str(kit), "AIRT_KIT_ROOT": str(kit), "PYTHONIOENCODING": "utf-8"}}


STOP_COMMAND_KIT = 'sh "$CLAUDE_PROJECT_DIR/airt.sh" hook-stop'


def stop_hook_entry(command: str) -> dict:
    return {"hooks": [{"type": "command", "command": command, "timeout": 60}]}


def _has_stop_hook(settings: dict) -> bool:
    for group in (settings.get("hooks") or {}).get("Stop") or []:
        for h in (group or {}).get("hooks") or []:
            if "hook-stop" in str((h or {}).get("command") or ""):
                return True
    return False


def _read_json_object(path: Path) -> dict | None:
    """The JSON object in a file, None when the file does not exist. OpError when it is not valid JSON."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    except (OSError, ValueError) as e:
        raise OpError(f"{path} is not valid JSON ({type(e).__name__}); fix or remove it, nothing was changed",
                      "bad_config")
    if not isinstance(data, dict):
        raise OpError(f"{path} is not a JSON object; nothing was changed", "bad_config")
    return data


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def merge_settings(settings: dict, command: str) -> list[str]:
    """Add the airt MCP server name and the Stop hook without removing anything. Returns what changed."""
    changed = []
    enabled = settings.setdefault("enabledMcpjsonServers", [])
    if not isinstance(enabled, list):
        raise OpError("enabledMcpjsonServers in settings.json is not a list; nothing was changed", "bad_config")
    if "airt" not in enabled:
        enabled.append("airt")
        changed.append("enabledMcpjsonServers")
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise OpError("hooks in settings.json is not an object; nothing was changed", "bad_config")
    stop = hooks.setdefault("Stop", [])
    if not isinstance(stop, list):
        raise OpError("hooks.Stop in settings.json is not a list; nothing was changed", "bad_config")
    if not _has_stop_hook(settings):
        stop.append(stop_hook_entry(command))
        changed.append("hooks.Stop")
    return changed


def integrate_into(folder: Path, kit) -> dict:
    """Wire AIRT into another project folder: the airt MCP server in .mcp.json and the Stop hook plus
    enabledMcpjsonServers in .claude/settings.json, with absolute paths to this kit. Existing keys stay;
    nothing else is written. Both files are read and checked before either is changed."""
    folder = Path(folder).expanduser().resolve()
    if not folder.is_dir():
        raise OpError(f"{folder} is not a folder", "bad_input")
    mcp_path, settings_path = folder / ".mcp.json", folder / ".claude" / "settings.json"
    mcp, settings = _read_json_object(mcp_path), _read_json_object(settings_path)
    mcp = {} if mcp is None else mcp
    settings = {} if settings is None else settings
    servers = mcp.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise OpError(f"mcpServers in {mcp_path} is not an object; nothing was changed", "bad_config")
    spec = server_spec(kit)
    changed = []
    if servers.get("airt") != spec:
        servers["airt"] = spec
        changed.append(f"{mcp_path}: mcpServers.airt")
    command = f'sh "{Path(kit).as_posix()}/airt.sh" hook-stop'
    changed += [f"{settings_path}: {k}" for k in merge_settings(settings, command)]
    if any(c.startswith(str(mcp_path)) for c in changed):
        _write_json(mcp_path, mcp)
    if any(c.startswith(str(settings_path)) for c in changed):
        _write_json(settings_path, settings)
    return {"into": str(folder), "changed": changed or ["nothing: already wired"],
            "note": "only .mcp.json and .claude/settings.json were touched; the skills and CLAUDE.md stay in the "
                    f"kit folder ({kit}); restart Claude Code in {folder} and approve the 'airt' MCP server"}


def ensure_kit_settings(kit) -> str:
    """The kit's own .claude/settings.json keeps the Stop hook (and stays valid JSON)."""
    path = Path(kit) / ".claude" / "settings.json"
    try:
        settings = _read_json_object(path) or {}
        if _has_stop_hook(settings):
            return "stop hook present"
        merge_settings(settings, STOP_COMMAND_KIT)
        _write_json(path, settings)
        return "stop hook added"
    except OpError as e:
        return f"left alone: {e}"


def main(argv=None) -> int:
    argv = list(argv or [])
    kit = kit_root()
    if "--into" in argv:
        i = argv.index("--into")
        if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
            raise OpError("--into needs a folder", "bad_input")
        print(json.dumps(integrate_into(Path(argv[i + 1]), kit), indent=1))
        return 0
    spec = server_spec(kit)
    (kit / ".mcp.json").write_text(json.dumps({"mcpServers": {"airt": spec}}, indent=2) + "\n", encoding="utf-8")
    skills = sync_skills(kit)
    hook = ensure_kit_settings(kit)
    codex = ["codex", "mcp", "add", "airt"] + [a for k, v in spec["env"].items() for a in ("--env", f"{k}={v}")] \
        + ["--", spec["command"], *spec["args"]]
    print(json.dumps({
        "claude_code": {"mcp_json": str(kit / ".mcp.json"), "skills": skills, "stop_hook": hook,
                        "next": "open this folder in Claude Code and approve the 'airt' MCP server; "
                                "for another project folder run: airt integrate --into <folder>"},
        "codex": {"reads": "AGENTS.md and .agents/skills automatically",
                  "optional_mcp": subprocess.list2cmdline(codex)},
        "api": "airt chat: any provider (start --builtin opens the setup wizard), or ANTHROPIC_API_KEY",
    }, indent=1))
    return 0
