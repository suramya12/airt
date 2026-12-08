# Harness guard: one door in Claude Code and Codex

AIRT checks scope, budget and approval inside its own operations. A chat client also has tools of its own: a
shell, web fetch, browser tools. The guard closes those while a run is open, so an AIRT operation is the only route
to the target. [Back to the README](../README.md)

## What it does

Claude Code and Codex both run a command before every tool call and hand it the call as JSON. AIRT installs
`airt hook-guard` as that command. The hook answers "run it" or "refuse it" (exit code 2), and the client obeys.
The model's good behaviour plays no part.

A session comes under the guard when it makes its first AIRT call that names or starts a run. From then until that
run is finished or stopped, the hook decides like this:

| Tool call | Decision |
|---|---|
| An AIRT tool (`mcp__airt__...`) | Runs |
| The client's shell with one call of this kit's launcher (`./airt.sh <operation> ...`) | Runs |
| Any other shell command, including `curl`, a script, a pipe or a second command after the launcher | Refused |
| Web fetch | Refused |
| Any tool of another MCP server: browser, fetch, terminal, desktop control, SSH, and servers the guard has never heard of | Refused |
| Writing AIRT's source, skills, manifests, launcher, guard configuration or data folder | Refused |
| Reading files, searching, task lists, subagents, web search, writing notes elsewhere | Runs |
| The Claude desktop app's own task list, closing summary and chapter mark (`mcp__ccd_turn__update_plan`, `mcp__ccd_turn__wrap_up`, `mcp__ccd_session__mark_chapter`) | Runs |
| Any other tool, including one a later client version adds | Refused |

Both rules are allowlists. For the shell, the hook does not try to recognise network tools; it lets one command
shape through and refuses the rest. For tools, it keeps a short list of built-in tools that cannot reach a target
(`HARMLESS_TOOLS` in `airt/guard.py`) and refuses whatever is not on it. Commands and pentest tools go through the
`run_shell` operation, whose traffic passes the scope proxy.

Screen control for a handoff (`request_handoff`) is another server's tool, so it is closed too until the analyst
opens it by name (see The analyst's switch).

Each refusal tells the model why and which run is open, and AIRT writes it to the run's audit log as
`guard.blocked`.

Four rules hold in every session, run or not:

- The analyst's operations (`authorize_active`, `decide`, `amend_scope`, `review_finding` and the other four) are
  refused from the session's shell. The analyst runs them in their own terminal.
- A shell command that sets `AIRT_GUARD` or names the guard's state files is refused.
- The write tools cannot touch the guard's state files.
- The guard's configuration is closed: `.claude/`, `.codex/`, `.mcp.json` and the launchers, in the kit folder and
  in the session's own folder. The write tools are refused there, and so is a shell command that names the hook
  settings or `.mcp.json`. `integrate` writes these files, and the analyst.

## The startup self-test

`start_engagement` refuses to start a run from Claude Code or Codex unless the hook left a heartbeat tagged
`start_engagement` within the last 120 seconds. `branch_run`, which also creates a run, asks the same of a
heartbeat tagged `branch_run`. The hook leaves a heartbeat for every AIRT call it sees, and the
operation reads the latest one. It does not match the heartbeat to one call by an invocation ID. A missing, stale
or differently tagged heartbeat means the guard is not installed, not trusted or not loaded, and AIRT answers
`guard_missing` with the install steps. No run is created.

AIRT knows the client from the MCP handshake, and for launcher calls from the variables the client sets for the
commands it starts. A plain terminal, the built-in chat (`airt chat`) and other MCP clients need no guard: the
built-in chat gives the model AIRT's tools and nothing else.

For Codex the self-test also reads the Codex configuration and refuses when the sandbox is off, network access is
on, web search is on, or a browser MCP server is enabled.

`guard_status` reports the client, the last heartbeat, and what each client's configuration lacks.

## Install

The kit already carries the configuration. Setup and `integrate` write it; both are safe to repeat.

```
./airt.sh integrate                            # this kit folder
./airt.sh integrate --into <folder>            # another project folder, Claude Code
./airt.sh integrate --into <folder> --codex    # the same, plus the Codex files
```

**Claude Code.** `.claude/settings.json` gains a `PreToolUse` hook for every tool, and `permissions.ask` rules for
web fetch and common network commands as a second layer. Restart Claude Code in the folder so it loads the hook.

**Codex.** `.codex/hooks.json` gains the same hook. `.codex/config.toml` sets `sandbox_mode = "workspace-write"`,
`network_access = false` and `web_search = "disabled"`. Codex loads project configuration only for a trusted
project and asks you to review a new hook once: trust the folder and accept the hook. If you already have a
`.codex/config.toml`, AIRT leaves it alone and `guard_status` lists what it lacks.

Existing hooks, permissions and settings stay as they are. AIRT adds no `deny` rules, so a session that never
starts a run keeps all its tools.

## The analyst's switch

Three variables in the analyst's own environment change the guard. A session cannot set them.

- `AIRT_GUARD=off` turns the guard and the self-test off. The run's audit log records
  `guard: disabled_by_analyst`.
- `AIRT_GUARD_SHELL_ALLOW=<regex>` lets single shell commands through that match the whole pattern, for example
  `git (status|diff.*)`.
- `AIRT_GUARD_TOOL_ALLOW=<regex>` opens the tools whose whole name matches, for example
  `mcp__computer-use__\w+` for a handoff that needs screen control. Everything it does not name stays closed.

## What was proven, and what was not

- 32 tests drive the hook with the tool calls a client sends: a shell call to the target, web fetch, five browser
  tools, terminal, desktop and SSH servers, screen control, a background shell tool, a tool with an invented name,
  writes to AIRT's files and to the guard's configuration from a session with no run, launcher look-alikes,
  command chaining. One test starts the installed hook command as a real process and checks exit code 2.
- In a Claude Code session that had not loaded the hook, `start_engagement` answered `guard_missing` and created
  no run.
- The hook has not yet been watched refusing a call inside a running Claude Code session; the exit-code contract
  comes from Claude Code's hook documentation.
- Nothing here was run inside Codex. The hook schema, `commandWindows`, the configuration keys and the environment
  variables that mark a Codex shell come from the Codex documentation.

## Limits

- The guard covers a session from its first AIRT call that names or starts a run. Before that the session is an
  ordinary one with an open shell. A model set on cheating could prepare something then, for example forge the
  heartbeat. The guard removes the routes a model would take by habit or by mistake; it is no sandbox against
  a hostile local process. Use the sealed runner and a separate machine account for that.
- A client that ignores its hooks is not guarded. Codex full-access mode is refused by the self-test.
- Codex's hosted web search cannot be hooked. The configuration turns it off and the self-test checks the setting.
- If the hook itself fails, or cannot read the call, it refuses everything except AIRT's own tools and the
  built-in tools on the harmless list.
- In a session with no run the shell is open, so the rule on the guard's configuration stops the plain routes
  (a write tool, a command that names the file) and no more. A command that builds the file name at run time gets
  past it.
- Runs are matched to a session by the run ids it names and by start time. A second session in the same data
  folder that starts a run later can keep the first session's guard on until that run ends.
- During a guarded run, screen control for a handoff (`request_handoff`) is closed until the analyst's
  `AIRT_GUARD_TOOL_ALLOW` allowlist names the tool. The rules for using it are in `AGENTS.md`.
