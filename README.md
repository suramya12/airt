# AIRT: AI-run web security testing, with a human in charge

AIRT is a harness for AI-run web application security testing. You give it a target you're
authorized to test and a checklist. Then you drive it from chat in **Claude Code**, **Codex CLI**,
or a plain **API chat** in your terminal. The model works through typed AIRT operations. AIRT
enforces scope, runs the checks with Playwright, OWASP ZAP, Burp Suite, and Postman, and keeps
the checklist and evidence current. It asks you once before anything sends attack traffic.
Turn on autonomous mode and, after that one approval, the model works like a pentester on its
own: it looks at the UI, maps the attack surface, writes its own payloads, and runs shell tools.
Scope stays a hard stop the whole time.

![How AIRT works](docs/img/airt-architecture.png)

> **Use AIRT only on systems you own or have written permission to test.** Every engagement
> needs an authorization reference. Scope is enforced in code, down to redirects.

## What you get

- **Conversational intake.** Name a target and the model asks for the authorization reference,
  origins, environment, and credentials (or `none` for an open site). It then writes the scope
  manifest for you.
- **Passive work runs on its own.** Header, cookie, and cache checks, crawling, and ZAP passive
  scans start without prompting you.
- **Active work waits for you.** ZAP active scans, Burp scans, Postman runs, and state-changing
  browser steps stay blocked until you approve one desktop popup for the run. The model can open
  that popup but can't click it.
- **The model looks at the UI.** `browser_screenshot` saves a PNG the model can open, and
  `browser_attack_surface` lists forms and field types, query parameters, scripts, endpoints
  named in page code, hidden fields, uploads, cookie flags, and security headers.
- **Autonomous mode, one toggle.** Set `autonomy: full` for an engagement (intake asks; it's off
  by default). The run's one popup then says the model may also send payloads it wrote
  (`send_request`) and run shell commands and pentest tools (`run_shell`, PowerShell on
  Windows), and that it won't ask again. After you approve, nothing else interrupts you.
- **Hard stops, in every mode.** AIRT refuses out-of-scope hosts and paths and redirects that
  leave scope. It also stops at the engagement window, the request and command budgets, and
  pause or stop, and it never counts a "yes" in chat as approval. Shell traffic goes through
  AIRT's scope proxy, which blocks every connection to a host outside scope.
- **Your checklist, kept current.** Import CSV, JSON, or XLSX. AIRT maps rows to checks, records
  evidence and a verdict per row, and exports the filled checklist.
- **A tamper-evident trail.** AIRT writes every action to a hash-chained log. Secrets and cookie
  values stay out of chat, logs, and exports.

![What AIRT always does, what autonomous mode unlocks, and what it never does](docs/img/airt-guardrails.png)

## Requirements

- Python 3.11 or newer
- Internet access for the first setup (Python packages and the Playwright Chromium build)
- One chat client: Claude Code, Codex CLI, or an Anthropic API key
- Optional tools: OWASP ZAP (daemon with API), Burp Suite Professional (REST API), and Postman's
  `newman`. If a tool is missing, AIRT falls back to recorded sample data and labels the result.

## Install

```sh
git clone https://github.com/suramya12/airt.git
cd airt
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

macOS / Linux:

```sh
sh ./setup.sh
```

Setup creates `.venv`, installs pinned packages and Chromium, wires AIRT into Claude Code and
Codex (`airt integrate`), and finishes with `doctor`. Run `.\airt.ps1 doctor` (or `./airt.sh doctor`)
any time to check Python, the browser, the data folder, the scanners, and the chat integrations.
Set `AIRT_NO_API=1` before setup to skip the Anthropic SDK.

AIRT stores engagement data outside the repo: `%LOCALAPPDATA%\AIRT` on Windows,
`~/Library/Application Support/AIRT` on macOS, `~/.local/share/airt` on Linux. Override it with
`AIRT_DATA_ROOT` or a `config.yaml` (copy `config.example.yaml`).

## Pick your chat client

### Claude Code (subscription)

Open the repo folder in Claude Code. It reads `CLAUDE.md` (which imports `AGENTS.md`), the skills
in `.claude/skills/`, and the `airt` MCP server from `.mcp.json`. Approve the `airt` server when
Claude Code asks. The AIRT operations then show up as `mcp__airt__*` tools.

### Codex CLI (subscription or OpenAI API key)

Codex reads `AGENTS.md` and `.agents/skills/` on its own and calls the `airt` launcher. Start it in
the repo folder so the worker can write to the data folder and reach your target:

```powershell
codex -s workspace-write --add-dir "$env:LOCALAPPDATA\AIRT" -c sandbox_workspace_write.network_access=true
```

To give Codex the same typed tools as Claude Code, run the `codex mcp add ...` line that
`airt integrate` prints.

### API chat (Anthropic API key)

```powershell
$env:ANTHROPIC_API_KEY = "<your key>"
.\airt.ps1 chat
```

The chat runs Claude (`claude-opus-5-5` by default; set `AIRT_MODEL` and `AIRT_EFFORT` to change it)
with the same tools and rules. Type `/airt <op> --key value` to run an operation yourself. Use it
for approvals, for example `/airt authorize_active --run-id RUN-...`.

### Any other MCP client

Run `airt mcp` as a stdio MCP server. `.mcp.json` shows the exact command and environment for
this machine.

## Run an engagement

1. **Try the demo first.** Start the bundled vulnerable demo app in its own terminal:
   `.\.venv\Scripts\python.exe demo\app.py --build b1`. Then tell your chat client:
   *"Start a review of https://localhost:8443 using demo-local, demo-local, and
   examples/checklist-synthetic.csv. Run the supported checks and bring me anything that needs
   my decision."*
2. **Set up a real target.** Say *"I want to assess https://your-app.example"*. The `airt-intake`
   skill asks for the authorization reference, origins, environment, credentials or `none`,
   active-testing mode (`approve` or `auto`), and autonomous mode (`autonomy`: `off` or
   `full`). The model then calls `create_manifest`.
3. **Start the run.** Give the checklist file. AIRT imports it, maps rows to checks, and runs the
   passive work. On an open target, AIRT marks sign-in checks not applicable.
4. **Approve active testing once.** Before the first scan that sends attack traffic, the model
   asks you to run `.\airt.ps1 authorize_active --run-id <RUN>`. Read the popup and approve or
   decline. Setting `active_testing: auto` in the manifest pre-approves routine scans. It
   doesn't cover autonomous mode, which always needs this popup. In autonomous mode this is the
   only time AIRT asks you.
5. **Review.** Ask *"What is waiting on me?"*, *"Show me the evidence for row 4"*, *"List
   findings"*, *"Export the checklist"*, *"Pause"*, or *"Resume"*. Closing the chat doesn't stop
   the run. Give the run ID to pick it back up.

For a credentialed target, add `projects/<name>/journeys.yaml` (sign-in selectors) and
`projects/<name>/credentials/<profile>.yaml`. Credential profiles map account aliases to
`env:NAME` or `file:path#/pointer` references, so passwords never pass through chat.

## Scanner settings

| Tool | How AIRT reaches it | Setting |
|---|---|---|
| OWASP ZAP | local REST API | `AIRT_ZAP_ADDR` (default `http://127.0.0.1:8080`), `AIRT_ZAP_APIKEY` |
| Burp Suite Pro | local REST API | `AIRT_BURP_ADDR` (default `http://127.0.0.1:1337`) |
| Postman | `newman` on `PATH` | none |
| Browser | Playwright Chromium | installed by setup |
| Offline | recorded fixtures | `AIRT_ADAPTER_FIXTURES=<dir>` |

## Repository layout

```text
airt/              engine: typed ops, scope, checks, worker, approvals, adapters, MCP server, chat
airt/catalog/      check definitions and the tool-finding map
.agents/skills/    workflow skills (Codex); mirrored to .claude/skills/ for Claude Code
AGENTS.md          runtime rules for any model driving AIRT (CLAUDE.md imports it)
projects/demo/     sample engagement manifest, journeys, credential profile
demo/              local vulnerable demo app for practice and tests
docs/              design, trust boundary, status, diagrams
tests/             pytest suite (runs offline against the demo app and fixtures)
```

## Status and limits

The test suite runs offline against the demo app and recorded tool data:
`.\.venv\Scripts\python.exe -m pytest -q`. On Windows, if you cloned into a deep folder, add
`--basetemp=C:\airt-t` so evidence paths stay under the 260-character limit. [docs/STATUS.md](docs/STATUS.md) lists what we've
tested live, what we've tested only against recorded data, and what still needs verification.

- The ZAP, Burp, and newman adapters pass against recorded data. Nobody has run them against
  live tools yet, so check the findings from your first live scan.
- Approval uses a desktop popup. A process running as your OS user could forge an approval
  record, and `verify_log` would show the edit. [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md)
  describes the model and how to harden it.
- The catalog covers common header, cookie, cache, and session checks. AIRT routes other
  checklist rows to triage, specialist review, or analyst-supplied evidence.
- Autonomous mode on plain Windows: the scope proxy only sees programs that honor proxy
  settings. A tool that opens raw sockets gets past it. Over HTTPS the proxy checks the host,
  not the path. Commands run as your OS user. For a hard network boundary, run AIRT in WSL or a
  VM whose only way out is the proxy. [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md) has the
  details.
- `send_request` goes out without a signed-in session, so it reaches only what an anonymous
  visitor can. Neither it nor `run_shell` sets verdicts. The model reports what it found, with
  evidence IDs. With autonomy on, text on the target can steer what the model tries, inside the
  hard stops.
- No real pentest tool (sqlmap, ffuf, nuclei) has run through `run_shell` yet. The tests use the
  demo app and a small Python client.
- AIRT runs on Windows 11 today. The macOS and Linux launchers exist but haven't been tested yet.

Design notes: [docs/DESIGN-v2.md](docs/DESIGN-v2.md).

## Contributing

Issues and pull requests are welcome. Keep the guardrails intact. Every new operation needs an
exposure tag (`passive` or `active`). Shell and model-written HTTP stay behind the
`autonomy`/`model_requests` opt-in and go only through `run_shell` and `send_request`. Add a test
that runs offline.

## License

[MIT](LICENSE). Free to use, change, and share. Thanks to [T3 Code](https://github.com/pingdotgg/t3code)
and [pentest-harness](https://github.com/S1N6H/pentest-harness) for ideas. AIRT includes no code
from either.
