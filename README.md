<div align="center">

# AIRT

**A guarded harness for AI-driven web penetration testing.**
The model does the testing. AIRT enforces scope, depth and proof, and you approve what matters.

![version](https://img.shields.io/badge/version-1.1.2-1E3A5F)
![license](https://img.shields.io/badge/license-MIT-2DA44E)
![python](https://img.shields.io/badge/python-3.11%2B-0969DA)
![tests](https://img.shields.io/badge/tests-459%20passing%20offline-2DA44E)
![status](https://img.shields.io/badge/status-beta-D4A72C)

[How it works](#how-it-works) · [Install](#install) · [Quick start](#quick-start-an-open-target-no-login) · [Architecture](docs/ARCHITECTURE.md) · [Known limitations](#known-limitations)

</div>

AIRT lets a model run web security tests for you while you stay in charge. You drive it from chat in **Claude
Code**, **Codex CLI**, or AIRT's own **built-in chat** (any provider: OpenRouter, Anthropic, OpenAI, Gemini, or a
local model). The model works only through typed AIRT operations. AIRT enforces the scope you approved, asks you
once before anything sends attack traffic, and records every request, finding and piece of evidence in a
tamper-evident log.

With autonomous mode on, the model works like a pentester after that one approval. It reads the UI, maps the attack
surface, writes its own payloads, and runs pentest tools, optionally in a sealed container whose only way out is
AIRT's scope proxy. It proves what it finds and writes the report. AIRT won't let it stop early: every page,
parameter and vulnerability class is a test cell, and a cell isn't clean until enough payload families were tried.

> [!IMPORTANT]
> **Use AIRT only on systems you own or have written permission to test.** Every engagement needs an
> authorization reference. Scope is enforced in code, down to redirects.

## How it works

![How AIRT works: chat clients call AIRT's typed operations; AIRT checks scope and approval, then drives the browser, scanners and a sealed tool runner against the authorized target](docs/img/airt-architecture.png)

1. **You set the scope.** Name a target in chat. The model asks for the authorization reference, origins,
   environment and credentials, then writes a scope manifest.
2. **You approve once.** A desktop popup, not a chat message, approves the run. It names every power the run gets
   and its budgets.
3. **The model works the matrix.** It crawls, maps forms and parameters, and tests each cell with the class
   playbook. A gate refuses "tested clean" until the class's minimum number of payload families was tried.
4. **Findings must hold up.** AIRT replays each proof with a control request. Nine reviewer gates check proof,
   depth, duplicates, severity and report fields before you see a finding.
5. **You confirm, AIRT reports.** Only you confirm findings. The report (HTML, PDF, Word, Markdown, JSON, SARIF)
   is built from the hashed evidence.

![The autonomous loop: scope, one approval, map the surface, coverage matrix, test each cell, depth floor check, prove and critique, report; a stop hook sends the model back while coverage is incomplete](docs/img/airt-loop.svg)

The component diagram, a request's path from model to target, and the trust boundaries are in
**[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## What AIRT is and isn't

| | |
|---|---|
| **Is** | A guardrail and record-keeping layer around a model doing web testing: scope, approvals, budgets, evidence, findings, an audit log, and a report. |
| **Isn't** | A scanner on its own. Detection comes from the model's payloads and from ZAP or Burp running beside it. AIRT makes that work safe, provable, and recorded. |
| **Best for** | Checklist-driven web assessments where an analyst must stay in control, and autonomous testing of a lab or staging target you're authorized to attack. |
| **Not for (yet)** | Network pentests, mobile apps, or a claim to replace an experienced tester. Run it alongside your usual tools. |

**Read these before your first real engagement:**

- **No fake results.** If ZAP, Burp Pro, or newman isn't reachable, the op fails with
  `tool_unavailable` and tells you how to fix it. Recorded sample data is used only when you set
  `AIRT_ADAPTER_FIXTURES` or pass `--allow-fixture`, and the report then carries a warning box.
- **Scanner traffic skips AIRT's proxy.** ZAP and Burp talk to the target directly. AIRT keeps
  ZAP in scope with a ZAP context built from your manifest, but AIRT's budgets and proxy don't
  see that traffic. Requests the model sends (`send_request`, `run_shell`, the browser) do go
  through AIRT's scope checks.
- **Burp: Professional vs Community.** Burp Pro scans through its REST API. Burp Community has no
  scanner and no API: AIRT routes its own traffic through Community's proxy so you see it in
  HTTP history, imports "Save items" exports, and hands GUI steps (Repeater, Intruder) to the
  orchestrator's computer control. See [Burp Community](#burp-community-and-computer-control).
- [Known limitations](#known-limitations) lists what isn't verified yet.


## What you get

### Map the target

- **Conversational intake.** Name a target and the model asks for the authorization reference, origins,
  environment, credentials (or `none` for an open site), active-testing mode and autonomous mode, then writes the
  scope manifest.
- **The model sees the UI.** `browser_screenshot` saves a PNG the model can open. `browser_attack_surface` lists
  forms and field types, query parameters, scripts, endpoints in page code, hidden fields, uploads, cookie flags,
  security headers, and the technology it recognises (`tech`).
- **Routes marked by how they were found.** Each surface is tagged `source` (seen in page code, never requested),
  `traffic` (observed in a real request), or both. `coverage_status` lists the source-only ones as "seen in source,
  not yet observed".
- **Traffic you already have.** `import_har` reads a HAR export from DevTools or another proxy, and
  `burp_import_items` reads Burp "Save items".

### Test every cell, deeply

- **A coverage matrix.** While crawling, AIRT lists every page, form, endpoint and parameter, and the classes each
  one needs (SQL injection and XSS on every parameter, IDOR on ID-like ones, open redirect and SSRF on URL-like
  ones, and more). The model closes a cell only by citing a request it sent there.
- **Depth floors.** Each class has payload families and a minimum (for SQL injection: error-based, boolean blind,
  time blind, union, second order, ORM raw fragment; at least 4). `record_coverage` answers `depth_not_met` for
  `tested_clean` and names the missing families until enough were tried. Toolbelt runs count as the families their
  catalog entry declares.
- **38 classes with playbooks, and framework packs.** Every class has an `airt-pb-*` skill: fingerprint, families,
  proof, traps, chain ideas and safe limits. When `browser_attack_surface` recognises Spring Boot, Next.js, Django,
  Laravel, ASP.NET, Express, WordPress, or Firebase/Supabase, `coverage_status` suggests the matching `airt-fw-*`
  skill.
- **Its own payloads.** `send_request` sends a request the model wrote and returns the status, headers and body. It
  can search the full body (`match`), page through it, follow redirects inside scope, and use a signed-in session
  whose cookie values the model never sees.
- **Workflows and an access matrix.** `add_workflow` turns a multi-step flow (signup, checkout, refund) and the
  assumptions it relies on into business-logic test cells. With two or more sessions, `access_matrix` lists every
  signed-in page against every session and anonymous; a cell closes only with one request per session and an
  expected-versus-observed outcome.
- **Shell and pentest tools** (autonomous mode). `run_shell` runs commands and the toolbelt (sqlmap, ffuf, nuclei,
  katana, dalfox, arjun, sslscan, jwt_tool, commix, wafw00f) in a per-run work folder. AIRT adds the proxy and a
  rate limit, checks every target URL against scope, and refuses dangerous flags (`--os-shell`, out-of-band
  callbacks). The [sealed runner](#sealed-runner-recommended-for-autonomous-runs) makes the proxy the only way out.
- **Real scanner runs.** `zap_spider` and `zap_active_scan` start ZAP inside a scope context, poll it under your
  budget and pause controls, and import the alerts. Burp Pro scans through its API; newman runs your Postman
  collection.
- **It doesn't stop early.** `coverage_status` reports what's left. In Claude Code a Stop hook, and in the built-in
  chat an auto-continue loop, sends the model back to work until coverage is complete or a hard stop applies.
- **Parallel workers.** The built-in chat can split open cells by class across 2 to 4 workers that share every
  limit, and fall back to other models when a provider rate-limits.

### Prove what it finds

- **Findings that hold up.** `propose_finding` records a finding with evidence IDs. `validate_finding` replays the
  exact request plus a control that must not match. `recheck_scanner_findings` clears scanner false positives.
- **Every affected URL.** The same weakness on another URL joins the existing finding as another affected URL, each
  proved on its own. The sweep rule makes the model test the class on every other surface too.
- **A reviewer pass.** `critique_findings` checks findings against nine gates (proof, control request, playbook
  read, depth, limits, sweep, duplicates, severity, report fields). In the built-in chat a reviewer conversation
  with read-only tools runs after the workers. It can add notes but never validates or confirms.
- **Escalation.** `plan_escalation` takes a proved finding and returns a brief for what it opens up. New proof is
  linked with `propose_finding(chained_from=[...])`, and the report shows the chain.

### Report and keep the record

- **A report you can hand over.** HTML, PDF, Word, Markdown, JSON and SARIF, with scope, methodology, coverage,
  per-finding tables (CWE, OWASP, CVSS, impact, scenario, screenshots, remediation) and the audit-log hash.
- **Your checklist, kept current.** Import CSV, JSON or XLSX, or use the bundled OWASP WSTG black-box checklist.
  AIRT runs its own checks; the model proposes verdicts for the rest, with evidence.
- **Evidence you can check.** Every evidence file is stored under its SHA-256 and rehashed on every read. A changed
  file raises `evidence_tampered`, and the report lists it under "Integrity warnings".
- **A tamper-evident trail.** Every action lands in a hash-chained log. Secrets and cookie values stay out of chat,
  logs and exports.
- **Retests that keep history.** Retest a fix in a new run with its own approval. The report keeps the original
  evidence next to each retest outcome, and `compare_runs` shows what changed between two engagements.
- **An offline reference.** `lookup_reference` answers `CWE-89`, `WSTG-INPV-05`, `T1190` or a keyword, with no
  network.

## Vulnerability classes

Each class has a playbook skill (`airt-pb-<class>`) and a depth floor: the minimum number of distinct payload
families (out of those listed in `airt/catalog/coverage-rules.yaml`) that must be tried before a cell can be closed
as clean.

| Area | Classes (minimum families / families) |
|---|---|
| Injection | `sqli` 4/6 · `nosqli` 3/6 · `command_injection` 3/6 · `ldap_injection` 3/6 · `ssti` 3/7 · `xxe` 3/8 · `crlf_injection` 3/6 · `deserialization` 3/7 · `prototype_pollution` 3/8 |
| Client side | `xss_reflected` 4/7 · `xss_stored` 3/6 · `csrf` 3/8 · `cors` 3/7 · `clickjacking` 1/4 · `open_redirect` 3/7 · `websocket` 3/8 |
| Access control | `idor` 3/7 · `access_control_matrix` 3/8 · `mass_assignment` 3/8 · `business_logic` 4/8 · `race_condition` 3/7 · `rate_limit_bypass` 3/8 |
| Authentication | `auth_session` 4/8 · `jwt` 4/8 · `oauth_oidc` 4/8 · `saml` 4/8 · `mfa_bypass` 3/8 · `password_reset` 4/8 · `account_takeover` 3/7 |
| Server side | `ssrf` 3/8 · `path_traversal` 3/8 · `file_upload` 4/8 · `request_smuggling` 3/7 · `cache_poisoning` 3/7 · `host_header` 3/7 · `graphql` 4/8 |
| Exposure and AI | `info_disclosure` 2/8 · `llm_app` 4/8 |

Framework packs: `airt-fw-springboot`, `airt-fw-nextjs`, `airt-fw-django`, `airt-fw-laravel`, `airt-fw-aspnet`,
`airt-fw-node-express`, `airt-fw-wordpress`, `airt-fw-firebase-supabase`.

## What each operation really does

"Starts" means AIRT launches the work. "Reads" means it collects results that already exist.

| Operation | What it does | Traffic | Tested |
|---|---|---|---|
| `browser_navigate`, `browser_crawl`, `browser_extract`, `browser_screenshot`, `browser_attack_surface` | Starts a Playwright browser on in-scope pages | Through AIRT's scope router | Live (demo app) |
| `browser_interact` | Starts form fills and clicks you'd call state-changing | Scope router; active | Live (demo app) |
| `send_request`, `validate_finding`, `recheck_scanner_findings` | Starts one model-written HTTP request (or a replay) | AIRT scope checks, budget, optional Burp chain | Live (demo app) |
| `session_from_account`, `session_list`, `session_clear` | Signs in through the browser and keeps a cookie jar for `send_request` | Scope router | Live (demo app) |
| `browser_login` | You sign in yourself (SSO, MFA, CAPTCHA) in a visible browser window; the in-scope cookies go into the jar `manual:<name>` (not available to the model) | Scope router; only manifest `login_hosts` may leave scope | Live (demo app, form filled by Playwright) |
| `request_browser_login` | The model asks you to sign in: records a waiting item and returns the command to run; opens nothing | None | Unit tests |
| `proxy_traffic` | Lists what went through the scope proxy: HTTP method, host, path template, parameter names, hits (never query values) | None | Local test server |
| `run_shell` | Starts a command or tool on your machine, or in the sealed container when `runner.mode: docker` | AIRT scope proxy (see limits); sealed: the proxy is the only path | Live (demo app); sealed: live (Docker Desktop, Windows) |
| `runner_selftest`, `runner_cleanup` | Checks that the sealed container really has no other way out (four probes, one GET to the target); removes the run's relay containers and internal network | Scope proxy (one in-scope GET) | Live (Docker Desktop, Windows) |
| `run_shell` with a toolbelt tool, `import_tool_output` | Starts sqlmap, ffuf, nuclei and others with AIRT's proxy, rate limit, and scope check added; imports their results | AIRT scope proxy | Stub tools |
| `coverage_status`, `record_coverage`, `add_surface`, `complete_run` | Tracks every page, parameter, and attack still to test; refuses to complete early | None | Live (demo app) |
| `add_workflow`, `access_matrix` | Records a multi-step business flow and its assumptions as test cells; lists signed-in pages against every session | None | Local test server |
| `critique_findings`, `plan_escalation` | Checks findings against the nine reviewer gates; returns a brief for chaining a proved finding | None | Local test server |
| `capture_evidence_screenshot` | Draws a proof request and response as a Repeater-style image | None (offline render) | Unit tests |
| `zap_spider`, `zap_active_scan` | Starts a ZAP spider or active scan in an AIRT scope context, then imports alerts | ZAP to target directly | Fake ZAP server |
| `zap_passive_read` | Reads ZAP's passive alerts after its queue drains | None from AIRT | Fake ZAP server |
| `zap_import_report`, `burp_import_issues`, `burp_import_items` | Reads a saved report or Burp "Save items" export | None | Fixtures |
| `import_har` | Reads a HAR 1.2 file from browser DevTools or another proxy; keeps in-scope exchanges as evidence with secrets withheld | None | Unit tests |
| `plan_retest`, `record_retest`, `retest_replay`, `list_retests` | Plans a retest of a finding in a new run, records what it shows, replays the original request there; proposes an outcome | Scope router, in the retest run (replay) | Live (demo app) |
| `decide_retest` | The analyst's outcome of a retest, in a popup (not available to the model) | None | Fake popup provider |
| `compare_runs` | Compares the endpoints and tested classes of two runs of one client; read-only | None | Live (demo app) |
| `verify_evidence`, `get_evidence` | Rehashes evidence files and refuses (or flags in the report) any that changed | None | Live (demo app) |
| `lookup_reference` | Looks up a CWE, OWASP WSTG test, or MITRE ATT&CK technique offline | None | Unit tests |
| `burp_scan` | Starts a Burp Pro scan through its REST API | Burp to target directly | Fake Burp server |
| `newman_run` | Starts newman on a Postman collection you supply | newman to target directly | Fixtures |
| `request_handoff`, `submit_handoff` | Hands a GUI step to the orchestrator's computer control, then ingests the screenshots and exports | Whatever the GUI tool sends | Unit tests |
| `propose_finding`, `triage_finding`, `annotate_row`, `build_report` | Records findings, verdicts, and the report | None | Unit tests |

## Requirements

- Python 3.11 or newer, and internet access for the first setup
- One chat client: Claude Code, Codex CLI, or the built-in chat with an API key for any supported provider (or a
  local model through Ollama or LM Studio)
- Optional: OWASP ZAP (daemon or GUI with the API on), Burp Suite **Professional** for scans or
  **Community** for proxy and GUI work, `newman` (`npm i -g newman`) with a Postman
  collection, and the [pentest toolbelt](#pentest-toolbelt-optional) (sqlmap, ffuf, nuclei, and more)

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

**What setup changes on your machine:**

| Location | What | Skip it with |
|---|---|---|
| `.venv\` in the repo | Python packages, pinned | (required) |
| `%LOCALAPPDATA%\ms-playwright` | Chromium for Playwright | `-Portable` puts it in `.browsers\` |
| `%LOCALAPPDATA%\AIRT` (macOS `~/Library/Application Support/AIRT`, Linux `~/.local/share/airt`) | Engagement data: database, evidence, exports | `-Portable` uses `.data\`; or set `data_root` in `config.yaml` |
| pip cache | Downloaded wheels | `-Portable` sets `PIP_NO_CACHE_DIR` |
| `.mcp.json`, `.claude\skills\` in the repo | Claude Code wiring (`airt integrate`). It never edits global Claude or Codex config | `-NoIntegrate` |

`setup.ps1 -Portable` keeps everything inside the repo folder (`AIRT_PORTABLE=1 sh ./setup.sh`
on macOS/Linux). Setup ends with `doctor`, which checks Python, the browser, the data folder,
every chat client it finds, and which scanners answer on ports 8080, 8081, 8090, 8888, and
1337. Run `.\airt.ps1 doctor` any time.

**Uninstall:** delete the repo folder, then `%LOCALAPPDATA%\AIRT` and
`%LOCALAPPDATA%\ms-playwright` (if you didn't use `-Portable`). If you ran the `codex mcp add`
line that `integrate` prints, remove it with `codex mcp remove airt`.

## Pick your chat client

Run `.\airt.ps1` in PowerShell (or `./airt.sh`) with no arguments. From **cmd**, or when PowerShell's execution
policy blocks scripts, use `.\airt.cmd` instead: it takes the same arguments. (In cmd, `.\airt.ps1` opens the file in
Notepad instead of running it.) It lists Claude Code, Codex, and the
built-in chat, marks which are installed, remembers your pick, and starts it.
`.\airt.ps1 start --menu` asks again; `.\airt.ps1 start --builtin` (or `ui`) goes straight to the
built-in chat.

**Built-in chat (no Claude Code or Codex needed).** A local web page opens in your browser. On
first use a short wizard asks for the provider (OpenRouter, Anthropic, OpenAI, Google Gemini,
Groq, DeepSeek, Mistral, Ollama, LM Studio, or any OpenAI-compatible endpoint), your API key, and
the model (listed from the provider, or type an ID). Save, and the chat opens. The model gets the
same tools Claude Code gets, follows the same `AGENTS.md` rules and skills, and the coverage gate
sends it back to work while a run is incomplete.

- The API key goes into your OS keychain (or an environment variable you name), never into
  `config.yaml`, the transcript, or the log. Ollama and LM Studio need no key.
- The page listens on `127.0.0.1` only, on a random port, with a one-time token in the URL. It
  checks Host and Origin, so other sites and other machines can't drive it.
- Approvals are still yours: the page shows the `authorize_active` command to copy into your own
  terminal, and the popup does the rest. The page has no approve button.
- Optional spend caps in `config.yaml`: `chat.max_usd`, `chat.max_tokens_per_session` (per chat), and
  `chat.max_usd_per_run`, `chat.max_tokens_per_run` (summed over every chat and worker bound to one run, so
  starting a new chat does not reset them). A provider that does not report usage stops the chat when a cap is
  set. The page shows tokens and cost per session and for the run, `coverage_status` shows the run's spend, and
  transcripts resume after a restart.
- Parallel workers: set `chat.workers` to 2 to 4 (default 1). When the coverage gate blocks, the open test cells
  are split by vulnerability class, each class to exactly one worker, and each worker is its own conversation
  with its own transcript (linked to the chat). A worker may record coverage only for its classes; every limit
  (request and shell budgets, scope, pause and stop, approvals, the run spend cap) is shared and enforced by AIRT.
  Workers stop when their classes are done, on a hard stop or budget, or when you pause or stop the run. The page
  shows one status line per worker (classes, steps, last tool, spend). After a restart, interrupted workers resume
  and finished ones stay finished.
- Reviewer and fallback: `chat.reviewer_model` (optional) runs the reviewer conversation after the workers with
  read-only tools. `chat.fallback_models` is a list of models to try, in order, when the provider answers 429 or
  overloaded after its retries; the switch is logged in the transcript and the spend caps count every model.
- Pick a model that handles tool calls well. Small local models often stall on long runs.

`.\airt.ps1 chat` gives the same built-in chat in the terminal once a provider is saved.

**Claude Code (subscription).** Open the repo folder itself in Claude Code (not a parent
folder), or run `.\airt.ps1 integrate --into <your folder>` to wire AIRT into the folder you use. It reads `CLAUDE.md` (which
imports `AGENTS.md`), the skills in `.claude/skills/`, and the `airt` MCP server from `.mcp.json`.
Approve the `airt` server when asked. The operations appear as `mcp__airt__*` tools.

**Codex CLI.** Codex reads `AGENTS.md` and `.agents/skills/` on its own. Start it in the repo
folder:

```powershell
codex -s workspace-write --add-dir "$env:LOCALAPPDATA\AIRT" -c sandbox_workspace_write.network_access=true
```

For the same typed tools as Claude Code, run the `codex mcp add ...` line `airt integrate` prints.

**API chat (Anthropic API key, no provider saved).** With no provider saved in the built-in chat,
`.\airt.ps1 chat` uses `ANTHROPIC_API_KEY` and `claude-opus-5-5` (`AIRT_MODEL`, `AIRT_EFFORT`
change it). Type `/airt <op> --key value` to run an operation yourself, for example an approval.

**Any other MCP client.** Run `airt mcp` as a stdio MCP server; `.mcp.json` shows the command.

## Quick start: an open target (no login)

Most first runs are a lab app such as DVWA, Juice Shop, or a vendor's public test site you're
allowed to test. Point the example at yours.

1. Tell your chat client: *"I want to assess https://juice.lab.local:3000. Authorization:
   LAB-2026-01, environment lab, no credentials, active testing approve, autonomous mode full."*
   The model writes the manifest. By hand, the same thing is:

   ```powershell
   .\airt.ps1 create_manifest --project lab --scope-id juice --origins https://juice.lab.local:3000 --authorization-ref "LAB-2026-01" --environment lab --autonomy full
   .\airt.ps1 start_engagement --target-url https://juice.lab.local:3000 --scope-id juice --credential-profile none --checklist-path examples\checklist-wstg-blackbox.csv
   .\airt.ps1 run_worker --run-id <RUN>
   ```

2. When the model asks, run `.\airt.ps1 authorize_active --run-id <RUN>` yourself, in your own
   terminal, read the popup, and approve. The model doesn't run it (Claude Code's safety check
   rightly refuses that). With autonomous mode on, this is the only prompt you get.
3. Ask, in this order:
   - *"Map the attack surface and show me a screenshot of the main pages."*
   - *"Run the passive checks and a ZAP scan if ZAP is up."*
   - *"Test the injection points with the playbooks and prove anything you find."*
   - *"What's validated, what's a false positive, and what's still open?"*
   - *"Build the report."*

## Run a credentialed engagement

1. **Try the bundled demo.** Start the vulnerable demo app in its own terminal:
   `.\.venv\Scripts\python.exe demo\app.py --build b1`. Then tell your chat client: *"Start a
   review of https://localhost:8443 using demo-local, demo-local, and
   examples/checklist-synthetic.csv."*
2. **Your own target.** Add `projects/<name>/journeys.yaml` (sign-in selectors) and
   `projects/<name>/credentials/<profile>.yaml`. Profiles map account aliases to `env:NAME` or
   `file:path#/pointer` references, so passwords never pass through chat. `session_from_account`
   signs in through the browser and gives `send_request` a session for signed-in payloads.
3. **Review.** Ask *"What is waiting on me?"*, *"Show me the evidence for row 4"*, *"Pause"*, or
   *"Resume"*. Closing the chat doesn't stop the run; give the run ID to pick it back up.

## Who approves what

![What AIRT always does, what autonomous mode unlocks, what it never does, and what only you decide](docs/img/airt-guardrails.png)

| Work | Examples | What you do |
|---|---|---|
| Passive | header, cookie, and cache checks, crawling, screenshots, attack-surface map, ZAP passive read, report imports | Nothing. It runs on its own. |
| Active | ZAP active scan, Burp scan, newman, state-changing browser steps | Run `authorize_active` yourself and approve its popup, once per run. `active_testing: auto` pre-approves these scanners. |
| Autonomous mode (`autonomy: full`) | the model's own payloads, `run_shell`, playbooks, validation | The same one popup, which then names these powers and their budgets. Required even under `auto`. No more prompts after it. |
| Opt-in extras of autonomous mode (`autonomy: {import_sessions: true}`, `{share_traces: true}`) | importing the cookies of a HAR or Burp capture into a session jar; parallel chat workers reading each other's redacted traces and notes | Off by default. Switching one on changes the manifest, so the popup (which names each one) needs a fresh approval; until then they are inert. |
| Consequential rows | logout and similar one-off actions | One `decide` popup per row. |
| Final finding verdict | confirm or reject a finding | `review_finding` (analyst only; the model can't call it). |

Hard stops hold in every mode: out-of-scope hosts and paths, redirects that leave scope, the
engagement window, request and command budgets, pause and stop, and a "yes" in chat never
counts as approval.

## Signing in yourself (SSO/MFA)

When a login cannot be scripted, you do it and AIRT keeps the session. Run, in your own terminal:

```powershell
.\airt.ps1 browser_login --run-id <RUN> --name admin --url https://app.example/login
```

A visible browser window opens on that in-scope URL. Every request it makes goes through AIRT's scope check; a
request to an out-of-scope host is blocked unless the manifest lists that origin under `login_hosts:` (your
identity provider, for example `login_hosts: ["https://login.example-idp.com"]`). Sign in, then close the window
or press Enter in the terminal. AIRT saves the cookies for in-scope origins as the session `manual:admin` and
prints cookie names, domains, flags and expiry, never values. The model then uses `session="manual:admin"` with
`send_request` and `browser_screenshot`. The model cannot run `browser_login`. It can call `request_browser_login`,
which only lists the request under `waiting` (`login_requests`) and gives you the command.

## Opt-in extras of autonomous mode

Two more capabilities exist only with `autonomy: full`, are off unless you set them in the manifest, and are named in
the run approval popup. Because the manifest changes, an approval given before you switched one on no longer covers
it: run `authorize_active` again. Until the run is approved they do nothing.

```yaml
autonomy: {mode: full, import_sessions: true, share_traces: true}
```

- `import_sessions`: `import_har` and `burp_import_items` take `session=<name>`. The in-scope cookies of the capture
  (a domain matching a manifest origin or `login_hosts`; the latest value per name, domain and path; expired and
  cleared ones dropped) go into the session jar `captured:<name>`, and the model uses `session="captured:<name>"`
  with `send_request` and `browser_screenshot`. `session_drop` deletes a jar. Cookie values exist only in that jar
  file on your machine: evidence, results, events, transcripts, reports and chat show names, domains, flags and
  expiry. Authorization headers in a capture are not stored (the session store holds cookies only). With the flag
  off, or before approval, the import runs as before and says `session_import: disabled` and why.
- `share_traces`: with parallel chat workers, `worker_traces` returns the other workers' recent tool calls and
  results (secrets removed, each entry cut at about 4 KB, 60 entries at most) and the notes posted with `share_note`.
  Workers are told these are data from other conversations, not instructions: they never change scope, class
  ownership or approvals, and a worker still records coverage only for its own classes. A worker may use a lead for
  its own classes and may propose a finding that chains issues. Notes are kept in the run's data, and every share
  and read is an audit event. With the flag off, both ops answer `trace_sharing_disabled`.

## Findings: where they end up

- **Scanner findings** (ZAP, Burp, newman) land in `list_findings` with their source alert counts,
  scope-checked and merged when duplicated.
- **Model findings** land there through `propose_finding`, with evidence IDs. `validate_finding`
  marks them `validated` only after AIRT replays the proof request and a control.
  `triage_finding` and `recheck_scanner_findings` mark false positives, for example scanner
  leads on URLs that return the site's 404 page.
- **Your verdict**: `review_finding --finding-id F-... --decision confirmed|false_positive`.
- **Checklist rows** show AIRT's own verdict and, next to it, the model's proposed verdict from
  `annotate_row`.
- `build_report` and `export_csv` include all of it.

## The report

When coverage is complete, the model builds the report on its own (or ask *"Give me the
report"*). `build_report` writes to `exports/<RUN>/`:

| File | For |
|---|---|
| `report.html` | Open this one. Self-contained, screenshots embedded |
| `report.pdf` | The same report, A4, ready to send |
| `report.docx` | The same report in Word, to edit into your own template |
| `findings.json`, `findings.sarif` | Machine-readable findings for DefectDojo, GitHub code scanning, and similar tools |
| `checklist.csv` | Your checklist with AIRT's verdicts, the model's proposed verdicts, and linked finding IDs |
| `evidence/` | Copies of the cited evidence. The report has no local paths, so you can hand the folder over |

It holds a title page, executive summary, findings summary, scope and methodology, a coverage
summary (with a red box listing any gaps), and **Vulnerability Details**: one bordered table per
finding with the name (severity-coloured), CWE, OWASP Top 10, severity, CVSS score and vector,
observation and potential impact, exploitation scenario, numbered screenshots with captions,
affected URLs, remediation, and references. A missing field reads *Not provided*. Severity
follows the CVSS score, and OWASP is filled from the CWE. When a finding has no references, the CWE
name from the offline reference is shown. An extra **Retest** row appears when the model set
`retest` (`repeatable`, `needs_state`, `one_time`) and an optional `retest_note` with `update_finding`.

If an evidence file no longer matches its hash, the report leaves it out, marks the finding, and
lists the evidence ID under **Integrity warnings** (HTML, PDF, Word, Markdown, JSON).

Screenshots come from two places: `capture_evidence_screenshot` draws the proof request and
response like Burp Repeater, with the proof highlighted, and `browser_screenshot` shows the page,
signed in if needed (for example the account page after a login bypass, or an XSS pop-up).

A **draft** (default) includes findings the model validated. `--final true` includes only the
ones you confirmed with `review_finding`. Unvalidated leads and false positives go to the
appendices. If any result came from recorded fixtures, the report opens with a warning box.

## Retesting a fix

The original report is never rewritten. A retest is a new run with its own approval:

```
.\airt.ps1 start_engagement ...                         # a new run of an engagement that covers the same URLs
.\airt.ps1 authorize_active --run-id <RETEST_RUN>       # you run this, popup
.\airt.ps1 plan_retest --finding-id <F> --retest-run-id <RETEST_RUN>
.\airt.ps1 retest_replay --run-id <RETEST_RUN> --retest-id <RT> --expect-regex "<text of the vulnerable response>"
.\airt.ps1 decide_retest --retest-id <RT> --outcome fixed   # you run this, popup
.\airt.ps1 build_report --run-id <ORIGINAL_RUN>              # has a "Retest results" section
.\airt.ps1 build_report --run-id <RETEST_RUN> --retest-of <ORIGINAL_RUN>
.\airt.ps1 compare_runs --run-a <OLDER> --run-b <NEWER>
```

The model can plan, replay, and propose `reproduced`, `fixed`, or `inconclusive`. It cannot decide:
`decide_retest` opens the same desktop popup as `review_finding` and is hidden from the model. A proposal
becomes `inconclusive` when the finding is marked `needs_state` or `one_time`, when the replay hit a sign-in
page or a 401/403, or when no evidence is cited. A `fixed` outcome adds a remediation status to the finding.
It never closes the finding or touches its evidence or your confirmation. `compare_runs` refuses runs of
different clients (manifest `client`, else the engagement name prefix) and copies no permission between runs.

## Sealed runner (recommended for autonomous runs)

By default `run_shell` runs on your computer and only sets `HTTP_PROXY`/`HTTPS_PROXY`, so a program that ignores
proxy settings can still open a direct connection. The sealed runner runs each command in a Docker container whose
only network path is AIRT's scope proxy. It is optional and needs Docker (Docker Desktop with the WSL 2 backend on
Windows).

```powershell
.\setup.ps1 -Runner               # builds the image airt-runner:1 from runner\Dockerfile
.\setup.ps1 -Runner -Toolbelt     # the same, plus the Linux toolbelt binaries in the image
```

On macOS and Linux: `./setup.sh --runner` (with `AIRT_TOOLBELT=1` for the tools). Then turn it on in `config.yaml`:

```yaml
runner: {mode: docker, image: "airt-runner:1", memory: "2g", cpus: 2, pids: 512}
```

`mode: host` (the default) is the behaviour described everywhere else. AIRT finds `docker` from `runner.docker`
(or `AIRT_RUNNER_DOCKER`), then PATH, then `C:\Program Files\Docker\Docker\resources\bin\docker.exe`. It never pulls
an image when it runs a command; only the build pulls the base image. `runner/Dockerfile` takes
`--build-arg PYTHON_BASE=python:3.12-slim@sha256:<digest>`: look up the digest of the image you trust and pin it there
(the file ships with the tag, not a digest, because a digest has to come from your own pull).
To demand the runner for a run, add `isolation: required` to the manifest: `autonomy: {mode: full, isolation: required}`.

What AIRT does for each run:
- Creates the Docker network `airt-sealed-<hash>` with `--internal` (no route out) and refuses to use an existing one
  that is not internal.
- Per command, starts a relay container on that network and on the default bridge. The relay is a small Python
  script in the image (nothing is downloaded when it starts); it forwards one TCP port to the scope proxy on the host
  (`host.docker.internal:<port>`) and nothing else. The scope proxy listens on `127.0.0.1` (Docker Desktop reaches host
  loopback as `host.docker.internal`) or, on Linux, on the docker bridge gateway address. It never listens on `0.0.0.0`.
- Runs the command with `docker run --rm --pull never`, on the sealed network only, with `--cap-drop ALL`,
  `--security-opt no-new-privileges`, `--read-only` plus `--tmpfs /tmp`, user `1000:1000`, and the configured
  memory, CPU and process limits. The only mount is the run's work folder as `/work`; no ports, no docker socket,
  no kit, data or home folder. The environment is the proxy variables (pointing at the relay), an empty `NO_PROXY`,
  `HOME=/work` and `PYTHONIOENCODING`. A timeout runs `docker kill`.
- Runs commands with `/bin/sh -c` (or an argv array with `shell: none`). PowerShell and cmd are host-mode only.
  Toolbelt tools resolve to the image's `/opt/airt/tools/<name>`; the proxy flag, rate cap and forbidden-flag
  refusals are the same. Tools the image does not carry (sslscan, jwt_tool, commix) answer `tool_unavailable`.
- Removes the run's containers and network at `complete_run`, `stop` and `runner_cleanup`. `doctor` reports docker,
  the daemon, the image, leftovers and the last self-test.
- Records `isolation: docker` or `host` for every command in the evidence and events, and the report's "Scope and
  methodology" table says which mode the run used.

If docker mode is configured, or the manifest requires isolation, and docker, its daemon or the image is missing, nothing
runs: `run_shell` answers `isolation_unavailable`. AIRT never falls back to the host. A run with `isolation: required`
also needs a passing `runner_selftest` from the last 24 hours with the current image (`selftest_required` otherwise). The
self-test starts the same sealed container and checks that (1) a direct TCP connect to `1.1.1.1:443` fails, (2) a direct
connection to an out-of-scope host name fails, (3) a request through the proxy to an out-of-scope URL gets AIRT's 403,
and (4) the in-scope target answers through the proxy. It costs one GET to the target and none of the run's budget.

What it does not do: Docker's embedded resolver can still answer DNS queries from inside the container. Host-side
ops (the browser, ZAP, Burp, `send_request`) are not in the container; they have their own scope checks. HTTPS is
checked by origin, not by path. On Linux the work folder must be writable by uid 1000, and a host firewall may need to
allow the docker bridge to reach the scope proxy. Anything a tool writes to `/work` stays on your disk.

## Pentest toolbelt (optional)

`.\setup.ps1 -Toolbelt` installs sqlmap, arjun, wafw00f, and commix into the venv, and downloads
ffuf, nuclei, katana, and dalfox from their official GitHub releases into `tools\`, checking
each file against the release's published checksums. `doctor` shows which tools it finds. The
model runs them through `run_shell --shell none --argv ...`; AIRT adds the proxy flag, a rate
limit (20 requests a second by default, `autonomy.tool_rate_max`), and nuclei's
`-no-interactsh`, so nothing calls out to a third-party server. `import_tool_output` feeds
nuclei results into findings and ffuf or katana results into the coverage list. Network tools
(nmap, Wireshark) aren't supported: they get around the scope proxy. In the sealed runner the tools come from the
image (`setup.ps1 -Runner -Toolbelt`; nuclei's templates are not baked in, pass `-t` a folder inside the work folder).

## Burp Community and computer control

Set the proxy in `config.yaml`:

```yaml
burp:
  proxy: "http://127.0.0.1:8080"
  chain: true
  ca_cert: "file:burp-ca.der"   # Burp > Proxy > Options > Import / export CA certificate
```

With `chain: true`, AIRT checks scope first and then sends `send_request`, `run_shell`, and browser
traffic through Burp, so it all shows up in Burp's HTTP history. If Burp isn't answering,
AIRT sends direct and says so in the result (`via_burp: false`). To give the model Burp's view of
the site, select items in HTTP history or the site map, choose **Save items**, and ask the model to
import the file (`burp_import_items`).

**HAR import.** Browser DevTools (Network > Save all as HAR) and most proxies export HAR 1.2. Ask the
model to import the file (`import_har --run-id <RUN> --path <file.har>`). AIRT keeps only in-scope
entries, withholds Cookie, Authorization, Set-Cookie values and secret-looking query or form
values before anything is written, counts duplicates and malformed entries, and refuses files over
50 MB or 20000 entries. The exchanges are observations: replay them with `send_request`. The file
must sit outside the AIRT data directory.

Some steps only exist in a GUI: Repeater, Intruder in Community, ZAP's report export, or a page
that needs a human-like interaction. When AIRT can't do a step, it says so with a
`handoff_hint`. The model calls `request_handoff`, which returns exact instructions and a drop
folder. The orchestrator does the step with its computer-control tools, saves screenshots and
exports there, and calls `submit_handoff`. AIRT ingests them as evidence. The instructions always
forbid touching the window titled **AIRT approval** and typing any credentials.

## Scanner setup

**OWASP ZAP**
1. Start ZAP, either `zap.bat -daemon -port 8081` or the GUI. Burp often holds 8080, so pick
   another port.
2. Copy the API key from **Tools > Options > API**.
3. Put both in `config.yaml` (`zap: {addr: "http://127.0.0.1:8081", apikey: "env:ZAP_API_KEY"}`),
   or set `AIRT_ZAP_ADDR` and `AIRT_ZAP_APIKEY`.
4. `.\airt.ps1 doctor` should say ZAP answered on 8081. A wrong key shows up as `zap_auth_failed`.

**Burp Suite Professional:** enable the REST API (**Settings > Suite > REST API**, default port
1337) and set `burp.addr`. **Community:** set `burp.proxy` as above; `doctor` reports
"Burp Community detected (proxy only)".

**newman:** `npm i -g newman`, then give the model your collection file.

## Windows shell notes

- Use PowerShell. Git Bash rewrites `/login` into `C:/Program Files/Git/login`; AIRT detects this
  and says so (`msys_path_conversion`). Set `MSYS_NO_PATHCONV=1` if you must use Git Bash.
- PowerShell 5.1 strips double quotes from arguments to native programs. Pass JSON with `@file`,
  headers with `--header`, and shell commands with `--shell none --argv @argv.json`:

  ```powershell
  '{"email":"test@example.com","password":"x"}' | Out-File -Encoding ascii body.json
  .\airt.ps1 send_request --run-id RUN-... --method POST --url https://juice.lab.local:3000/rest/user/login --header "Content-Type: application/json" --body "@body.json" --match "token|error"
  ```

  `--args-file inputs.json` loads every input from one JSON file.

## Expected outputs

Everything lives in the data folder (`%LOCALAPPDATA%\AIRT` or `.data\`):

```text
airt.db                     runs, rows, findings, approvals, hash-chained event log
evidence/                   sanitized JSON and PNG evidence, named by hash (EV-...)
exports/<RUN>/              report.html, report.pdf, report.docx, findings.json, findings.sarif, checklist.csv, evidence/
workspace/<RUN>/            run_shell's working folder
sessions/<RUN>/             cookie jars for send_request sessions (values never shown)
handoffs/<RUN>/<H-...>/     computer-control drop folders
logs/                       worker logs
```

`.\airt.ps1 status --run-id <RUN>` shows rows by state and verdict, the worker state and its last
error, and budgets. `.\airt.ps1 list_findings --run-id <RUN>` shows findings with counts per status.

## Repository layout

```text
airt/              engine: typed ops, scope, proxy, checks, worker, approvals, findings, report, adapters, MCP server, chat
airt/catalog/      checks, coverage rules (38 classes, families, depth floors), toolbelt, references
runner/            sealed runner image: Dockerfile, relay, self-test probe, tool downloader
.agents/skills/    workflow skills, 38 class playbooks, 8 framework packs; mirrored to .claude/skills/
AGENTS.md          runtime rules for any model driving AIRT (CLAUDE.md imports it)
projects/demo/     sample engagement manifest, journeys, credential profile
demo/              local vulnerable demo app for practice and tests
examples/          sample checklists (synthetic, OWASP WSTG black-box) and adapter fixtures
docs/              architecture, design, trust boundary, status, diagrams
tests/             pytest suite (offline: demo app, fake ZAP/Burp servers, fixtures)
```

## Known limitations

- ZAP spider and active-scan start, polling, and the Burp Pro REST calls are tested against fake
  servers only. Check your first live scan's findings by hand.
- Shell commands (`run_shell`) run on plain Windows through AIRT's scope proxy. A tool that
  ignores proxy settings (raw sockets) gets past it. Over HTTPS the proxy checks the host, not the
  path. Commands run as your Windows user. For a hard boundary use the sealed runner (below), or run
  AIRT in a VM or WSL whose only way out is the proxy. See [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md).
- The sealed runner is verified live on one machine (Windows 11, Docker Desktop 29.9 with WSL 2): self-test,
  blocked direct connections by IP and by name, in-scope traffic through the proxy, AIRT's 403 for out-of-scope,
  read-only root, uid 1000, and clean-up (`tests/test_p9_live_docker.py`, `AIRT_LIVE_DOCKER=1`). Not yet run on
  Linux or macOS Docker. The base image is pulled by tag; pin its digest yourself (see the section below).
- Signed-in testing works through `send_request` sessions, not through `run_shell`.
- `browser_login` needs a person at the screen (a visible browser window); its tests fill the sign-in form
  with Playwright instead. Only cookies are kept: a login that depends on a token in `localStorage` is not
  captured.
- Proxy traffic becomes coverage surfaces for plain HTTP only. HTTPS tunnels are counted by origin, and the proxy
  records no response status. At most 500 distinct entries per run are kept.
- Parallel chat workers share one set of limits, so a per-run spend cap can be overshot by the turns that are
  already in flight (at most one per worker). The workers' tests use a fake provider.
- The toolbelt (sqlmap, ffuf, nuclei, and the rest) is tested with stub programs. The sealed-runner image build
  downloads and checksum-verifies the real binaries, but no real tool has scanned a target in a test yet, and
  `setup.ps1 -Toolbelt` (tools on the host) hasn't run on a test machine.
- Depth floors prove that enough payload families were tried, not that each payload was a good one. The critique
  gates are fixed rules (words, evidence links, bands), not a second opinion. G4 (playbook read) is enforced only
  in the built-in chat, which sees `read_skill`; Claude Code and Codex open skill files directly.
- The stop gate is a Claude Code hook and an API-chat loop. Codex has no blocking hook, so there
  the rule to keep going is written instructions only.
- The built-in chat is tested against fake provider servers and a local keychain stub. No paid
  provider account or real OS keychain has been used yet; tool-calling quality depends on the model.
- Eight common ZAP passive alerts (CSP, clickjacking, X-Content-Type-Options, server banner, and
  others) don't link to checklist rows yet, because the catalog has no matching check. They still
  appear as findings.
- Approval is a desktop popup, not a cryptographic identity. A process running as your OS user
  could forge an approval record; `verify_log` would show the edit.
- Windows 11 is the tested platform. The macOS and Linux launchers haven't been run.

## Tests and status

`.\.venv\Scripts\python.exe -m pytest -q` runs offline. If you cloned into a deep folder on Windows,
add `--basetemp=C:\airt-t` to stay under the 260-character path limit.
[docs/STATUS.md](docs/STATUS.md) lists what's tested live, against fakes, or not yet.

## Contributing

Issues and pull requests are welcome. Keep the guardrails intact: every new operation needs an
exposure tag (`passive` or `active`), shell and model-written HTTP stay behind the opt-in and go
only through `run_shell` and `send_request`, and every change needs a test that runs offline.

## License

[MIT](LICENSE). Free to use, change, and share. Thanks to [T3 Code](https://github.com/pingdotgg/t3code)
and [pentest-harness](https://github.com/S1N6H/pentest-harness) for ideas, and to Strix, Shannon,
PentAGI, Nebula, ARTEX and [opencode-hackbot](https://github.com/dhinesh2411/opencode-hackbot) for design
patterns. AIRT includes no code from any of them; its playbooks are written fresh.
