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

from .common import kit_root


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


def main() -> int:
    kit = kit_root()
    spec = server_spec(kit)
    (kit / ".mcp.json").write_text(json.dumps({"mcpServers": {"airt": spec}}, indent=2) + "\n", encoding="utf-8")
    skills = sync_skills(kit)
    codex = ["codex", "mcp", "add", "airt"] + [a for k, v in spec["env"].items() for a in ("--env", f"{k}={v}")] \
        + ["--", spec["command"], *spec["args"]]
    print(json.dumps({
        "claude_code": {"mcp_json": str(kit / ".mcp.json"), "skills": skills,
                        "next": "open this folder in Claude Code and approve the 'airt' MCP server"},
        "codex": {"reads": "AGENTS.md and .agents/skills automatically",
                  "optional_mcp": subprocess.list2cmdline(codex)},
        "api": "airt chat  (needs ANTHROPIC_API_KEY or `ant auth login`)",
    }, indent=1))
    return 0
