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
GUARD_COMMAND_KIT = 'sh "$CLAUDE_PROJECT_DIR/airt.sh" hook-guard --host claude'
# Codex runs a hook with the session folder as working directory; in the kit that is the kit root. The Windows form
# calls the kit's Python directly (no PowerShell start-up on every tool call).
CODEX_WINDOWS_KIT = r".venv\Scripts\python.exe -m airt hook-guard --host codex"


def guard_hook_entry(command: str, windows: str | None = None) -> dict:
    """One PreToolUse matcher group that sends every tool call to `airt hook-guard`."""
    handler = {"type": "command", "command": command, "timeout": 20}
    if windows:
        handler["commandWindows"] = windows
    return {"matcher": "*", "hooks": [handler]}


def merge_guard(settings: dict, command: str, windows: str | None = None, ask: bool = True) -> list[str]:
    """Add the guard hook (and, for Claude Code, the ask rules) without removing anything. Returns what changed."""
    from . import guard
    changed = []
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise OpError("hooks is not an object; nothing was changed", "bad_config")
    pre = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre, list):
        raise OpError("hooks.PreToolUse is not a list; nothing was changed", "bad_config")
    if not guard.has_guard_hook(settings):
        pre.append(guard_hook_entry(command, windows))
        changed.append("hooks.PreToolUse")
    if ask:
        perms = settings.setdefault("permissions", {})
        if not isinstance(perms, dict):
            raise OpError("permissions is not an object; nothing was changed", "bad_config")
        rules = perms.setdefault("ask", [])
        if not isinstance(rules, list):
            raise OpError("permissions.ask is not a list; nothing was changed", "bad_config")
        missing = [r for r in guard.ASK_RULES if r not in rules]
        if missing:
            rules.extend(missing)
            changed.append("permissions.ask")
    return changed


def codex_guard(folder: Path, kit, absolute: bool = True) -> list[str]:
    """The Codex side of the guard in `folder`: .codex/hooks.json (merged) and .codex/config.toml (written when
    absent or when it is AIRT's own; another config is left alone and its gaps are reported by guard_status)."""
    from . import guard
    changed = []
    hooks_path, config_path = folder / ".codex" / "hooks.json", folder / ".codex" / "config.toml"
    hooks = _read_json_object(hooks_path)
    hooks = {"description": "AIRT guard: AIRT operations are the only route to the target during a run."} \
        if hooks is None else hooks
    posix, windows = "sh ./airt.sh hook-guard --host codex", CODEX_WINDOWS_KIT
    if absolute:
        py = str(Path(kit) / ".venv" / "Scripts" / "python.exe")
        py = f'"{py}"' if " " in py else py
        posix = f'sh "{Path(kit).as_posix()}/airt.sh" hook-guard --host codex'
        windows = (f"{py} -c \"import sys; sys.path.insert(0, r'{Path(kit)}'); from airt.guard import hook_main; "
                   "raise SystemExit(hook_main(sys.argv[1:]))\" --host codex")
    if merge_guard(hooks, posix, windows, ask=False):
        _write_json(hooks_path, hooks)
        changed.append(f"{hooks_path}: hooks.PreToolUse")
    current = config_path.read_text(encoding="utf-8-sig") if config_path.exists() else None
    if current is None or (current.startswith("# AIRT guard for Codex") and current != guard.CODEX_CONFIG):
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(guard.CODEX_CONFIG, encoding="utf-8")
        changed.append(f"{config_path}: sandbox and web search")
    return changed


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
    return changed + merge_guard(settings, command.replace("hook-stop", "hook-guard --host claude"))


def integrate_into(folder: Path, kit, codex: bool = False) -> dict:
    """Wire AIRT into another project folder: the airt MCP server in .mcp.json, and in .claude/settings.json the
    Stop hook, the guard hook, the ask rules and enabledMcpjsonServers, with absolute paths to this kit. With
    `codex`, also the Codex guard files in .codex/. Existing keys stay; nothing else is written. The Claude Code
    files are read and checked before either is changed."""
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
    if codex:
        changed += codex_guard(folder, kit)
    return {"into": str(folder), "changed": changed or ["nothing: already wired"],
            "note": "only .mcp.json and .claude/settings.json were touched" + (", plus .codex/hooks.json and "
                    ".codex/config.toml" if codex else "") + "; the skills and CLAUDE.md stay in the "
                    f"kit folder ({kit}); restart Claude Code in {folder} and approve the 'airt' MCP server"}


def ensure_kit_settings(kit) -> str:
    """The kit's own .claude/settings.json keeps the Stop hook, the guard hook and the ask rules (and stays valid
    JSON)."""
    path = Path(kit) / ".claude" / "settings.json"
    try:
        settings = _read_json_object(path) or {}
        changed = merge_settings(settings, STOP_COMMAND_KIT)
        if not changed:
            return "stop hook and guard present"
        _write_json(path, settings)
        return "added: " + ", ".join(changed)
    except OpError as e:
        return f"left alone: {e}"


def main(argv=None) -> int:
    argv = list(argv or [])
    kit = kit_root()
    if "--into" in argv:
        i = argv.index("--into")
        if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
            raise OpError("--into needs a folder", "bad_input")
        print(json.dumps(integrate_into(Path(argv[i + 1]), kit, codex="--codex" in argv), indent=1))
        return 0
    spec = server_spec(kit)
    (kit / ".mcp.json").write_text(json.dumps({"mcpServers": {"airt": spec}}, indent=2) + "\n", encoding="utf-8")
    skills = sync_skills(kit)
    hook = ensure_kit_settings(kit)
    try:
        codex_files = codex_guard(Path(kit), kit, absolute=False) or ["present"]
    except OpError as e:
        codex_files = [f"left alone: {e}"]
    codex = ["codex", "mcp", "add", "airt"] + [a for k, v in spec["env"].items() for a in ("--env", f"{k}={v}")] \
        + ["--", spec["command"], *spec["args"]]
    print(json.dumps({
        "claude_code": {"mcp_json": str(kit / ".mcp.json"), "skills": skills, "hooks": hook,
                        "next": "open this folder in Claude Code and approve the 'airt' MCP server; "
                                "for another project folder run: airt integrate --into <folder>"},
        "codex": {"reads": "AGENTS.md and .agents/skills automatically",
                  "guard": codex_files,
                  "mcp": subprocess.list2cmdline(codex),
                  "next": "run the mcp line once, start Codex in this folder, trust the project and review its "
                          "hook when Codex asks; for another project folder: airt integrate --into <folder> --codex"},
        "guard": "A run starts from Claude Code or Codex only when the guard hook is installed and running "
                 "(docs/GUARD.md). Check with guard_status.",
        "api": "airt chat: any provider (start --builtin opens the setup wizard), or ANTHROPIC_API_KEY",
    }, indent=1))
    return 0
