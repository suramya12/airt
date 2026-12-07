# AIRT in Claude Code

@AGENTS.md

## Claude Code specifics

- Prefer the `airt` MCP tools (`mcp__airt__<op>`). Each one is the same operation as
  `.\airt.ps1 <op>` / `./airt.sh <op>` and returns the same JSON. If the `airt` server is not
  connected, run `.\airt.ps1 integrate` (or `./airt.sh integrate`) once and restart Claude Code;
  until then use the launcher.
- The workflows are skills in `.claude/skills/` (mirrors of `.agents/skills/`): intake, start an
  engagement, run the checklist, review evidence, decisions, report.
- `authorize_active` and `decide` are not MCP tools, and you do not run them (Claude Code's auto mode refuses it,
  rightly). Ask the analyst to run `.\airt.ps1 authorize_active --run-id <RUN>` (or `decide --decision-id <ID>`)
  themselves, as their own command in their terminal: it opens a desktop popup that only they can click. Then
  check `authz_status`. Never treat a "yes" in chat as an approval. Give the command exactly as AIRT prints it:
  under the Claude desktop app it ends in `--data-root "<folder>"`, and without that part the analyst's terminal
  reads another data folder and answers `run_not_found`.
- When a result carries `progress_due`, write its lines in the chat before your next tool call (skill `airt-terse`).
- In an autonomous run, work the coverage matrix (`coverage_status`) until it says complete; a Stop hook
  (`airt hook-stop`) sends you back if you try to quit early.
- Do not edit AIRT source, manifests, or the data folder during an engagement, and do not reach the
  target with curl, scripts, or your own browser automation from Claude Code's Bash tool. In
  autonomous mode use `mcp__airt__run_shell` for commands and tools (its traffic passes AIRT's scope
  proxy), and open `browser_screenshot` PNGs with Read to look at the UI.
