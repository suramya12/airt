# AIRT in Claude Code

@AGENTS.md

## Claude Code specifics

- Prefer the `airt` MCP tools (`mcp__airt__<op>`). Each one is the same operation as
  `.\airt.ps1 <op>` / `./airt.sh <op>` and returns the same JSON. If the `airt` server is not
  connected, run `.\airt.ps1 integrate` (or `./airt.sh integrate`) once and restart Claude Code;
  until then use the launcher.
- The workflows are skills in `.claude/skills/` (mirrors of `.agents/skills/`): intake, start an
  engagement, run the checklist, review evidence, decisions, report.
- `authorize_active` and `decide` are not MCP tools. To request an approval, run
  `.\airt.ps1 authorize_active --run-id <RUN>` (or `decide --decision-id <ID>`): it opens a desktop
  popup that only the analyst can click. Never treat a "yes" in chat as an approval.
- Do not edit AIRT source, manifests, or the data folder during an engagement, and do not reach the
  target with curl, scripts, or your own browser automation from Claude Code's Bash tool. In
  autonomous mode use `mcp__airt__run_shell` for commands and tools (its traffic passes AIRT's scope
  proxy), and open `browser_screenshot` PNGs with Read to look at the UI.
