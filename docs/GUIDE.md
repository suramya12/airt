# AIRT user guide

Install options, chat clients, running an engagement, approvals, signing in, the report and retests. [Back to the README](../README.md). Scanners, the sealed runner and the toolbelt are in [TOOLS.md](TOOLS.md).

## Requirements

- Python 3.11 or newer, and internet access for the first setup
- One chat client: Claude Code, Codex CLI, or the built-in chat with an API key for any supported provider (or a
  local model through Ollama or LM Studio)
- Optional: OWASP ZAP (daemon or GUI with the API on), Burp Suite **Professional** for scans or
  **Community** for proxy and GUI work, `newman` (`npm i -g newman`) with a Postman
  collection, and the [pentest toolbelt](TOOLS.md#pentest-toolbelt-optional) (sqlmap, ffuf, nuclei, and more)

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
chmod +x airt.sh
sh ./setup.sh
```

**What setup changes on your machine:**

| Location | What | Skip it with |
|---|---|---|
| `.venv\` in the repo | Python packages, pinned | (required) |
| `%LOCALAPPDATA%\ms-playwright` | Chromium for Playwright | `-Portable` puts it in `.browsers\` |
| `%LOCALAPPDATA%\AIRT` (macOS `~/Library/Application Support/AIRT`, Linux `~/.local/share/airt`) | Engagement data: database, evidence, exports | `-Portable` sets `data_root` to `.data\` when `config.yaml` has none; or set `data_root` yourself. `AIRT_DATA_ROOT` overrides both |
| pip cache | Downloaded wheels | `-Portable` sets `PIP_NO_CACHE_DIR` |
| `.mcp.json`, `.claude\skills\`, the Claude and Codex hook files and the AIRT-managed Codex config in the repo | Client wiring (`airt integrate`). It never edits global Claude or Codex config. It leaves a Codex config you wrote yourself alone | `-NoIntegrate` |

`setup.ps1 -Portable` puts Chromium in `.browsers\`, turns off the pip cache and defaults the data folder to
`.data\` (`AIRT_PORTABLE=1 sh ./setup.sh` on macOS/Linux). Setup ends with `doctor`, which checks Python, the browser, the data folder,
every chat client it finds, and which scanners answer on ports 8080, 8081, 8090, 8888, and
1337. Run `.\airt.ps1 doctor` any time.

**Uninstall:** delete the repo folder, then `%LOCALAPPDATA%\AIRT` and
`%LOCALAPPDATA%\ms-playwright` (if you didn't use `-Portable`). If you ran the `codex mcp add`
line that `integrate` prints, remove it with `codex mcp remove airt`.

## Pick your chat client

Run `.\airt.ps1` in PowerShell (or `./airt.sh`) with no arguments. From **cmd**, or when PowerShell's execution
policy blocks scripts, use `.\airt.cmd` instead: it takes the same arguments. (In cmd, `.\airt.ps1` opens the file in
Notepad instead of running it.) It lists Claude Code, Codex, and the
built-in chat, marks which external clients are installed, and remembers your pick. It starts the built-in
chat or prints the command for the external client you chose.
`.\airt.ps1 start --menu` asks again; `.\airt.ps1 start --builtin` (or `ui`) goes straight to the
built-in chat.

**Built-in chat (no Claude Code or Codex needed).** A local web page opens in your browser. On
first use a short wizard asks for the provider (OpenRouter, Anthropic, OpenAI, Google Gemini,
Groq, DeepSeek, Mistral, Ollama, LM Studio, or any OpenAI-compatible endpoint), your API key, and
the model (listed from the provider, or type an ID). Save, and the chat opens. The model calls the same
operations Claude Code calls. In agent mode the chat lists a subset by phase (`chat.toolset: auto`, the default;
`full` lists every model-callable operation). The model follows the same `AGENTS.md` rules and skills, and the
coverage gate sends it back to work while a run is incomplete.

- The API key goes into your OS keychain (or an environment variable you name), never into
  `config.yaml`, the transcript, or the log. Ollama and LM Studio need no key.
- The page listens on `127.0.0.1` only, on a random port. It uses a token the server makes when it starts: the URL
  carries it and the browser keeps it for the session. It checks Host and Origin, so other sites and other machines can't drive it.
- A chat bound to a run refuses tool arguments that refer to another run. The exceptions read an earlier run of
  the same client: `plan_retest`, `compare_runs` and a retest report from `build_report`.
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
  a restricted tool set: reads, the critique, finding proposals and report-field edits. It cannot validate, triage
  or confirm a finding. `chat.fallback_models` is a list of models to try, in order, when the provider answers 429 or
  overloaded after its retries; the switch is logged in the transcript and the spend caps count every model.
- Pick a model that handles tool calls well in agent mode. Small local models often stall on long runs: use
  pilot mode for them.

**Pilot mode (the default in the built-in chat).** Free and smaller models (OpenRouter free tier, local models)
lose the thread when they have to run a whole engagement with dozens of tools. In pilot mode AIRT drives the
engagement in code and the model only answers small JSON jobs: write one request for one test cell, judge one
response, write the prose for one finding. Each call carries no tools and a prompt under 8,000 characters.

1. **New engagement** form: target, authorization reference, credentials or none, active testing (approve or
   auto), autonomy, budgets. It creates the manifest and run with no model involved, and never approves the run.
2. Run the `authorize_active` command it shows, in your own terminal, and approve the popup.
3. **Start pilot**. AIRT maps the target, works supported coverage cells toward their depth floors, compares each probe with a
   baseline using built-in detectors, proves candidates with a replay and a control, writes the report fields and
   builds a draft report. **Pause** pauses the run; **Stop** ends the pilot. A live log and counters show progress.

A strong detector signal makes a candidate finding that AIRT validates; a model-only opinion stays a lead for you
to review. Honest limits: pilot makes a weak model reliable, not creative. Business logic, the access-control
matrix, multi-step auth flows (MFA, password reset, OAuth, SAML, JWT), race conditions, file upload,
deserialization and chaining are listed as left open: run those in agent mode with a strong model. A pilot run
normally ends with a draft report and the list of what it left open. Pilot leaves reflection lenses to the
tester and calls `complete_run` only if coverage already reports complete. Settings >
Chat mode saves the choice of Pilot or Agent.

**Console panels.** With a run selected, the side panel adds three things and a Command view opens across the top
of the page. None of them approves anything.

- **Command view** shows seven counts (actions sent, the five detection verdicts and the findings that stopped
  reproducing), the Live feed, the techniques AIRT used with one column per verdict, each attack path with its stop
  lines, the leaked credentials (masked) with their validation state, and the proof markers with how many are still
  in place. It refreshes every 5 seconds. Session pack writes one zip for other teams (the activity ledger in four formats, the
  report as HTML and PDF, the findings as JSON and a README) and names its path and file count; Credential queue writes the queue
  for the client.
- **Live feed** sits under the counts. It lists the latest 40 actions AIRT sent, newest first: the time, the action
  id, the technique with its ATT&CK id, the target without its query string and the outcome. A request that AIRT's
  scope check or a firewall blocked shows "blocked" in red. A finding that stopped reproducing appears at the time
  AIRT saw the change, marked with an amber edge. Times use the `time` setting in `config.yaml` (an offset and a
  label such as IST), and the heading shows the label.
- **Needs you** opens above Run evidence only when the run waits for you: for its approval or for a decision. Each
  row says what it is and how long it has waited, and shows the exact command to run in your own terminal. When the
  run approval runs out, the row reads "Renew the run approval" and shows the same `authorize_active` command; the
  numbers you approved up front keep counting across the renewal. Copy
  puts the command on the clipboard; the console never runs it. Below it, one line per category you approved up
  front shows how many were used, such as "Proof markers: 2 of 5 used". It also shows when Master approval is
  active. The header names pending work and shows a dot: green while the run goes, amber when it needs you,
  red when the connection is lost.

- **New engagement** asks for the target origins, an authorization reference, the environment and an effort on a
  slider: Quick, Standard (the default) or Deep. The three stops use the light, standard and deep budget presets and
  show their numbers. **Approve up front** sits under the slider. You set how many consequential actions,
  state-changing proofs, proof markers and credential identity checks AIRT may do without asking, and how many
  steps a chain of findings may take (empty means no limit). 0 means AIRT asks every time. Proof markers also need
  a destination URL prefix and the name of the person at the client who approved it; identity checks need the
  providers and an approver. **Run length** sits under Effort: a slider from 1 to 24 hours that starts at the
  effort's minutes rounded up to whole hours. AIRT stops at that time and your approval lasts half an hour longer
  than the run. The console writes these into the new manifest. The numbers take effect when you run
  the approval command and tick the allowances in the popup. The Master approval checkbox sets where the popup's
  switch starts. The analyst makes the choice in the popup. State-changing proofs and
  proof markers need model requests, which Autonomy full turns on. More options holds the mode, an assessor name (shown in the report header), the project and
  checklist fields, active testing and Set budgets by hand, which shows the budget fields.
- **Run control**: Pause run, Resume run and Stop run (Stop asks for a second click). **Findings** lists the run's
  findings with severity, status and number of affected URLs, refreshed every 10 seconds.
- **Activity** is a read-only feed of the run's event log, refreshed every 2 seconds while the tab is visible. It
  shows requests used against the cap and has filters for Requests, Blocked, Findings, Approvals and Other. Lines are
  built from a fixed list of fields: no headers, cookies, bodies or query strings.

The panels follow the run chosen in "Run for a new chat" when no chat is open, so you can watch and control a run
without a chat. **View report** (next to Build report) opens the built `report.html` in a new tab through a one-use
link that lasts 60 seconds; the report page runs sealed, with no scripts and no network. Stop run also stops a pilot.

The header shows which assessment the console is on, right of the brand: the engagement's name, then the target's host
and port in grey, and the browser tab is titled the same way, so several consoles in several tabs can be told apart.
On load the console selects the run that is running and started last (else the run that started last) and shows its
telemetry at once; a run you pick yourself is never replaced by a later refresh.

**Discovered hosts** lists the hosts recon found, with the evidence, the state (in scope, discovered and not approved, out
of scope) and a third-party flag. Tick the hosts to add, enter the reference you were given and press Request scope for
selected hosts: AIRT records a waiting request and the page shows the command to run in your own terminal, where the
approval popup opens. Hosts behind a third party start unticked. The page never approves anything.

**Brand.** The console header shows the name TSUBA with a mark. A `brand` block in `config.yaml` changes it: `name`
(up to 24 characters), `org` (an organisation line of up to 60 characters) and `logo` (the path to a PNG, JPEG or
WebP file of up to 512 KB). The page loads the logo from the local server, so the file stays on your machine. A
missing or unusable logo leaves the header without one.

**Attack path mode.** In New engagement, set Mode to "Attack path: find hosts first", enter one domain and choose an
effort (Set budgets by hand is not available). AIRT writes a manifest whose `network` block names that one host and asks for recon
powers: Quick asks for passive host discovery and DNS; Standard adds a top-100 port scan, TLS audit and web probe;
Deep adds a top-1000 scan, content discovery and template scan. Two boxes, both off, add vendor default sign-ins
(at most 5 tries per sign-in page) and the cloud storage check. The manifest only asks: you tick each power in the
popup when you run `authorize_active` in your own terminal. Once approved, Find hosts (under Discovered hosts) asks
the certificate logs for names under the domain. Names it finds get no traffic until you request scope for them and
approve that request.

**Map hosts.** After you approved the run, Map hosts (next to Find hosts) maps every in-scope host, at most 50. It
first runs `resolve_dns` for each host that has no address yet, then reads the inventory again, so hosts that DNS
showed (a zone transfer, for example) are mapped in the same press. For each address it runs `scan_ports` and
`identify_service`, then `audit_tls` for each TLS port and `probe_web`. It runs only the steps your manifest asks for
and skips an address that is already scanned, a port that is already identified and a TLS port that is already
audited, so a second press repeats no scan. Addresses of a third party and excluded addresses are left out. Each
operation still checks the approval, its power, the scope and the budget itself. A missing approval, a used-up
budget, a paused or stopped run or a closed window ends the stage; any other refusal is counted and the stage goes
on. The page shows the host and step as it goes, then how many steps ran and how many were refused. Stop run cancels
it before its next operation. Content discovery, template scans, default sign-ins and cloud checks are not part of
it.

**Go.** Go (next to Map hosts) runs the rest of the flow in one press. It files the scope request for the hosts you
ticked and shows the `amend_scope` command. You run that command in your terminal and approve the popup; the page
waits for up to 15 minutes and approves nothing itself. Then it maps the hosts and starts the pilot. A second press
for the same hosts files no second request. With no host ticked, Go maps and starts the pilot. The pilot needs
pilot mode and a model in the settings; without them Go stops after the map and says why.

`.\airt.ps1 chat` gives the same built-in chat in the terminal once a provider is saved.

**Claude Code (subscription).** Open the repo folder itself in Claude Code (not a parent
folder), or run `.\airt.ps1 integrate --into <your folder>` to wire AIRT into the folder you use. It reads `CLAUDE.md` (which
imports `AGENTS.md`), the skills in `.claude/skills/`, and the `airt` MCP server from `.mcp.json`.
Approve the `airt` server when asked. The operations appear as `mcp__airt__*` tools.

**Codex CLI.** Codex reads `AGENTS.md` and `.agents/skills/` on its own. Start it in the repo
folder:

```powershell
codex
```

`airt integrate` writes the project's `.codex/config.toml` and `.codex/hooks.json`. Codex loads them once you trust
the folder. Keep sandbox network access off and web search disabled: `start_engagement` answers `guard_missing` when the Codex config enables network access or
leaves web search on ([GUARD.md](GUARD.md)).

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
   terminal, read the popup, and approve. Only the analyst can give this run-level approval.
   Later decisions follow the General or Master rules below.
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

![What AIRT always does, what autonomous mode unlocks, what it never does, and what only you decide](img/airt-guardrails.png)

| Work | Examples | What you do |
|---|---|---|
| Passive | header, cookie, and cache checks, crawling, screenshots, attack-surface map, ZAP passive read, report imports | Nothing. It runs on its own. |
| Active | ZAP active scan, Burp scan, newman, state-changing browser steps | Run `authorize_active` yourself to approve active work, and renew it if it expires. `active_testing: auto` pre-authorizes routine active operations. |
| Autonomous mode (`autonomy: full`) | the model's own payloads, `run_shell`, playbooks, validation | The run approval popup names these powers and their budgets. It is required even under `auto`. |
| Opt-in extras of autonomous mode (`autonomy: {import_sessions: true}`, `{share_traces: true}`) | importing the cookies of a HAR or Burp capture into a session jar; parallel chat workers reading each other's redacted traces and notes | Off by default. Switching one on changes the manifest, so the popup (which names each one) needs a fresh approval; until then they are inert. |
| Consequential rows | logout and similar one-off actions | One `decide` popup per row unless covered up front. |
| Final finding verdict | confirm or reject a finding | `review_finding` (analyst only; the model can't call it). |
| Identity check of a leaked credential (`secret_checks` in the manifest) | one request to the provider that issued the credential | One `decide` popup per credential unless covered up front. |
| Proof marker (`markers` in the manifest) | one synthetic record in a destination the client approved | One `decide` popup per marker unless covered up front. |
| Steps approved up front (`standing` in the manifest) | a number each of consequential rows, state-changing proofs, proof markers and identity checks | Tick each box in the run's one popup. AIRT approves that many itself and records each use. Past the number it asks you with one `decide` popup per item, and the run goes on with other work meanwhile. |
| Master approval (the switch at the top of the run's popup; `approval: master` in the manifest starts it on) | state-changing proofs and their undo requests, proof markers, consequential rows and identity checks, each where the manifest enables it | Choose Master in the popup. AIRT records each covered step with your authorization's ID and lists it under "Steps approved up front". Scope changes, finding reviews and retest decisions still come to you. |
| Chain depth (`hop_limit` in the manifest) | how many steps a chain of findings may take | You set the number. Past it AIRT records the step it did not take and tells you. |
| What other people said | a defender's verdict, a client's word on a credential, a marker left by agreement | You record it (`record_detection`, `import_detections`, `confirm_secret_status`, `import_secret_queue`, `leave_marker`). The model can't call these. |

Hard stops hold in every mode: out-of-scope hosts and paths, redirects that leave scope, the
engagement window, request and command budgets, pause and stop, and a "yes" in chat never
counts as approval.

Send an approved `state_changing` request without `follow_redirects`. AIRT reports the redirect in the result.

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

The target origins keep their usual path rules, even if you also list them under `login_hosts`. Requests to
login-only origins count toward the same run request budget as requests to target origins.

`send_request` sends a host-only cookie to its exact host. Cookies with a Domain attribute can also reach matching
subdomains. Use the exact session name shown by `session_list`. Names in the same run must differ by more than case.
`session_reopen` can restore an account, gained or token session. A lost manual session requires signing in again.

## Opt-in extras of autonomous mode

Two more capabilities exist only with `autonomy: full`, are off unless you set them in the manifest, and are named in
the run approval popup. Because the manifest changes, an approval given before you switched one on no longer covers
it: run `authorize_active` again. Until the run is approved they do nothing.

```yaml
autonomy: {mode: full, import_sessions: true, share_traces: true}
```

- `gained_sessions` (on in autonomous mode; `gained_sessions: false` switches it off): when the model proves a
  sign-in flaw, it keeps the session the application gives it in the jar `gained:<name>` and tests the pages
  behind that sign-in, inside the manifest's origins and with the limits of any signed-in testing. The popup
  names this. `session_list` shows `gained_by`, the evidence id of the request that gave the session. Switch it
  off when the rules of engagement say a sign-in flaw is proved and reported, and no account is entered.
- `work_gate` (on in autonomous mode; `work_gate: false` switches it off) and `min_hypotheses` (default 3): an
  autonomous run is complete only when the work a reviewer checks is done too. `coverage_status` stays
  incomplete, and names the gaps under `work_open`, while a hint is unanswered, fewer than `min_hypotheses`
  hypotheses were recorded or one is still active, a class with cells was closed not applicable everywhere, a
  held cookie session was never used to map, or two sessions were never replayed against each other. Expect
  longer runs and more requests. Switch it off for a short run where closed cells are enough; the budgets, the
  window and every other hard stop end a run as before.
- `progress_seconds` (default 120; `progress_seconds: 0` switches it off): AIRT composes a three-line progress note
  from its own records (what the run is doing now and where, what is done, the next two steps) and hands it to the
  model inside a tool result (`progress_due`) at every new task and at least this many seconds apart. The model
  writes it in the chat; the built-in chat also prints it itself. `progress(run_id)` returns the lines at any time.
- `default_sign_ins` (on in autonomous mode; `default_sign_ins: false` switches it off): a power the popup lists
  and the analyst ticks. With it granted, `check_default_sign_ins` tries AIRT's short fixed catalog of vendor
  default user/password pairs on the run's sign-in forms (the companion of `check_default_credentials` for HTTP
  Basic pages): each request goes through the `send_request` rules in its own fresh empty session, at most five
  pairs per form, two per user name, on at most three forms, a pause apart, and it stops at any lockout sign. A
  hit is proved with a random-password control and masks the accepted password everywhere; the caps are the
  catalog's and the model cannot raise them. Switch it off where no automated sign-in attempts are allowed.
- `test_records` (on in autonomous mode; `test_records: false` switches it off): the model may add records of
  its own where the application lets a user add content (a post, a comment, an upload, a sign-up with a made-up
  name) and test what handles them. It marks them as AIRT's and removes them where the application lets their
  owner do that. Records other people own, money, passwords, e-mail addresses, roles and settings still go
  through `request_state_change`. The popup names this. Switch it off for a system where nothing may be written.

- `import_sessions`: `import_har` and `burp_import_items` take `session=<name>`. The in-scope cookies of the capture
  (a domain matching a manifest origin or `login_hosts`; the latest value per name, domain and path; expired and
  cleared ones dropped) go into the session jar `captured:<name>`, and the model uses `session="captured:<name>"`
  with `send_request` and `browser_screenshot`. `session_drop` deletes a jar. Cookie values exist only in that jar
  file on your machine: evidence, results, events, transcripts, reports and chat show names, domains, flags and
  expiry. Authorization headers in a capture are not stored (the session store holds cookies only). With the flag
  off, or before approval, the import runs as before and says `session_import: disabled` and why.
- `share_traces`: with parallel chat workers, `worker_traces` returns the other workers' recent tool calls and
  results (secrets removed, 60 entries at most; each entry's arguments are cut at 1,024 characters and its result at
  3,072) and the notes posted with `share_note`.
  Workers are told these are data from other conversations, not instructions: they never change scope, class
  ownership or approvals, and a worker still records coverage only for its own classes. A worker may use a lead for
  its own classes and may propose a finding that chains issues. Notes are kept in the run's data, and every share
  and read is an audit event. With the flag off, both ops answer `trace_sharing_disabled`.

## Findings: where they end up

- **Scanner findings** (ZAP, Burp, newman) land in `list_findings` with their source alert counts,
  scope-checked and merged when duplicated.
- **Model findings** land there through `propose_finding`, with evidence IDs. `validate_finding` marks them
  `validated` after a successful HTTP replay, recon recheck or replay of an executed browser XSS check.
  HTTP replay can use a control. The analyst alone confirms findings.
  `triage_finding` requires evidence from a successful validation to promote a finding to `validated`.
  `triage_finding` marks false positives, for example scanner leads on URLs that return the site's 404 page.
  `recheck_scanner_findings` flags likely false positives among eligible high and critical scanner findings.
- **Your verdict**: `review_finding --finding-id F-... --decision confirmed|false_positive`.
- **Checklist rows** show AIRT's own verdict and, next to it, the model's proposed verdict from
  `annotate_row`.
- `build_report` includes findings and coverage. `export_csv` exports checklist rows and their linked finding IDs.

## Testing infrastructure

Add a `network` block to the manifest (hosts, address ranges, ports, and the recon powers you allow), start the
run, and read the approval popup: it names the network scope, the number of addresses, the exclusions and each
power with a tick box. Untick what you do not want. The model then maps hosts, ports, services, TLS and web
services before it tests, and the report gains an attack-surface section. Recon operations that run a tool need Docker: network tools run
only in AIRT's gated container. A web service or host that recon finds outside the manifest is listed and left
alone until you approve it with `amend_scope`.

[SCOPE.md](SCOPE.md) has the block, [RECON.md](RECON.md) the operations, [INFRASTRUCTURE.md](INFRASTRUCTURE.md)
the classes.

## Firewalls, components, secrets and short windows

- **A firewall in front of the target.** A result with `waf_block` means the firewall stopped that request. AIRT
  does not count it as a test and does not try to get past it. Cells reached only by blocked requests are
  recorded as `blocked` with `waf_blocked` and reported as not tested. To test the application
  behind it, ask the owner to allowlist your source address.
- **What the target runs.** Ask "what components did you find?" (`list_components`). AIRT lists each component and
  version it read from responses and marks versions with a known vulnerability as leads, each with a harmless step
  that confirms it. A client's dependency list or SBOM goes in with `import_sbom`.
- **Leaked keys and tokens.** `list_secrets` lists what the target leaked in pages, scripts and logs. You see the
  kind, the place and a masked form such as `AKIA…[20]`. AIRT keeps the value out of results and out of stored
  evidence. It uses a value for one thing only, the identity check you opt into (next section).
- **Attack paths.** For each proved finding the model plans an escalation. A step it must not take (credentials,
  another system, a change) goes into a stop-line record: what the step would do, how sure AIRT is, and why it
  stopped. The report's Attack paths section shows each chain and its stop line.
- **A short test window.** Autonomous manifests written by `create_manifest` carry `autonomy: {order: impact}`:
  access control, sign-in and injection cells come first on every page. Set the window or `budgets.max_minutes`;
  `coverage_status.pace` tells the model what fits, and the report lists what stayed untested.

## Claim levels, leaked credentials, proof markers and the scorecard

- **Claim levels.** Every finding in `list_findings` and the report carries one of three levels. `discovered`: AIRT
  or a scanner saw a sign of the issue. `verified`: AIRT replayed the proof with a control request, or you confirmed
  the finding. `demonstrated`: a change you approved went through. `critique_findings` fails a High or Critical
  finding that is only discovered (gate G11) until the model proves it or writes a severity note.
- **Reach, access, permission.** A stop line can state what its evidence establishes: the asset answers (`reach`),
  it let AIRT in (`access`), or it let AIRT act (`permission`). The report prints these as three separate claims.
- **The credential queue.** `export_secret_queue` writes one row per leaked secret (masked form, fingerprint and
  place) as CSV or JSON. The client marks each row `client_confirmed` or `invalid`, and you load the file:

  ```powershell
  .\airt.ps1 export_secret_queue --run-id <RUN>
  .\airt.ps1 import_secret_queue --run-id <RUN> --path C:\work\queue-filled.csv
  ```

  The model can mark a secret `suspected` and must give its reason. You alone record what the client said.
- **Identity check (opt-in).** A leaked key raises one question: is it live, and whose is it? Turn the check on in
  the manifest, with the name of the person at the client who agreed:

  ```yaml
  secret_checks: {enabled: true, providers: [aws, github, slack], approved_by: "Dana Reyes, client security"}
  ```

  The model asks with `request_secret_check`. You approve one credential with `decide` unless it is covered
  up front. AIRT reads the page again and sends one request to the provider's identity endpoint
  (AWS `GetCallerIdentity`, GitHub `/user`, Slack
  `auth.test`). The answer says whether the provider recognises the credential and names its owner. AIRT keeps no
  value and makes no second call, and the answer unlocks nothing else. A token format that a self-hosted server
  issues (GitLab) has no check: sending it to the public service would hand it to a third party.
- **Proof markers (opt-in).** To show that a write was possible, AIRT can place one synthetic record where the
  client allows it:

  ```yaml
  markers:
    enabled: true
    owner: "Red team, engagement lead"
    ttl_hours: 72
    destinations:
      - {name: notes, url_prefix: "https://app.example.test/api/notes/", approved_by: "Dana Reyes, client security"}
  ```

  `plan_marker` builds the record (engagement, finding, marker id, placed and expiry times, owner) and its undo, both
  inside the destination. You approve it with `decide` unless it is covered up front. The model sends it once,
  sends the undo and records the cleanup with the undo's evidence. `complete_run` refuses while a marker is still
  in place. If the client wants a
  marker left, you record that: `.\airt.ps1 leave_marker --run-id <RUN> --marker-id <MK> --by "Dana Reyes"`.
- **Detection scorecard.** `export_activity` writes every action AIRT sent as JSONL or CSV: a correlation id
  (`A-000123`), the time, the target, the technique with its ATT&CK id, and the log entries a defender should find.
  Hand the file to the defence team. They give a verdict per action id, and you load their file with
  `import_detections` (or record one verdict with `record_detection`). The four verdicts are `detected`,
  `detected_late`, `not_detected` (they looked and found nothing) and `telemetry_unavailable` (no log source could
  show it). An action without a verdict stays `not_reviewed`. The report gains a Detection scorecard section.

## The report

When coverage is complete, the model builds the report on its own (or ask *"Give me the
report"*). `build_report` writes these files to `exports/<RUN>/` by default (the `formats` input takes a comma list; add `md` for
`report.md`). `export_csv` writes `checklist.csv`.
Each report build also refreshes formats already in the export folder.

| File | For |
|---|---|
| `report.html` | Open this one. Self-contained, screenshots embedded |
| `report.pdf` | The same report, A4, ready to send |
| `report.docx` | The same report in Word, to edit into your own template |
| `findings.json`, `findings.sarif` | Machine-readable findings for DefectDojo, GitHub code scanning, and similar tools |
| `checklist.csv` (from `export_csv`) | Your checklist with AIRT's verdicts, the model's proposed verdicts, and linked finding IDs |
| `evidence/` | Copies of the cited evidence. The report has no local paths, so you can hand the folder over |

With a `network` block the report also has an **attack surface** section: the asset inventory, what was not
scanned and why, what was found and never approved, application and infrastructure findings in one table, and
the open infrastructure cells with their reasons. Each detail list shows up to 200 rows, and the totals count every
entry.

It holds a title page, executive summary, findings summary, scope and methodology, a coverage
summary (tested, not applicable, not tested by reason, and open), and **Vulnerability Details**: one bordered table per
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
appendices. If any result came from sample data (fixture mode), the report opens with a warning box.

## Retesting a fix

A retest keeps the original run and its evidence. It is a new run with its own approval:

```
.\airt.ps1 start_engagement ...                         # a new run of an engagement that covers the same URLs
.\airt.ps1 authorize_active --run-id <RETEST_RUN>       # you run this, popup
.\airt.ps1 plan_retest --finding-id <F> --retest-run-id <RETEST_RUN>
.\airt.ps1 retest_replay --run-id <RETEST_RUN> --retest-id <RT> --expect-regex "<text of the vulnerable response>"
.\airt.ps1 decide_retest --retest-id <RT> --outcome fixed   # you run this, popup
.\airt.ps1 build_report --run-id <ORIGINAL_RUN>              # rewrites the original run's export files, adds a "Retest results" section
.\airt.ps1 build_report --run-id <RETEST_RUN> --retest-of <ORIGINAL_RUN>
.\airt.ps1 compare_runs --run-a <OLDER> --run-b <NEWER>
```

The model can plan, replay, and propose `reproduced`, `fixed`, or `inconclusive`. It cannot decide:
`decide_retest` opens the same desktop popup as `review_finding` and is hidden from the model. A proposal
without cited evidence becomes `inconclusive`. A `reproduced` proposal with evidence stays as proposed. A `fixed`
proposal becomes `inconclusive` when the finding is marked `needs_state` or `one_time`, or when the replay hit a
sign-in page or a 401/403. A decided retest of the whole finding sets the finding's remediation status. A retest
of one affected URL records an outcome for that URL only. A decided outcome never closes the finding or touches its
evidence or your confirmation. `compare_runs` refuses runs of
different clients (manifest `client`, else the engagement name prefix) and copies no permission between runs.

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
error, the requests used and the browser pages visited. `.\airt.ps1 list_findings --run-id <RUN>` shows findings with counts per status.

## Windows shell notes

- Use PowerShell. Git Bash rewrites `/login` into `C:/Program Files/Git/login`; AIRT detects this
  and says so (`msys_path_conversion`). Set `MSYS_NO_PATHCONV=1` if you must use Git Bash.
- PowerShell 5.1 strips double quotes from arguments to native programs. Pass JSON with `@file`,
  headers with `--header`, and shell commands with `--shell none --argv @argv.json`:

  ```powershell
  '{"email":"test@example.com","password":"x"}' | Out-File -Encoding ascii body.json
  .\airt.ps1 send_request --run-id RUN-... --method POST --url https://juice.lab.local:3000/rest/user/login --header "Content-Type: application/json" --body "@body.json" --match "token|error"
  ```

  `--args-file inputs.json` loads every input from one JSON file. The quoting problem hits any Windows caller of
  `python -m airt`, subprocesses included, so scripts should use `--args-file` too.
- For batch work from Python, call operations in-process: `airt.ops.call(name, inputs)` with a dict of inputs.
- Long sessions: capture evidence first and keep the run and evidence IDs. You can write findings and the report
  later from the stored evidence (`get_evidence`), even in a new chat.

## Repository layout

```text
airt/              engine: typed ops, scope, proxy, checks, worker, approvals, findings, report, adapters, MCP server, chat
airt/catalog/      checks, coverage rules (45 application and 13 infrastructure classes, families, depth floors), toolbelt, references
runner/            sealed runner image: Dockerfile, relay, self-test probe, tool downloader
.agents/skills/    workflow skills, 51 class playbooks, 13 framework packs; mirrored to .claude/skills/
AGENTS.md          runtime rules for any model driving AIRT (CLAUDE.md imports it)
projects/demo/     sample engagement manifest, journeys, credential profile
demo/              local vulnerable demo app for practice and tests
examples/          sample checklists (synthetic, OWASP WSTG black-box) and adapter fixtures
docs/              architecture, design, trust boundary, status, diagrams
tests/             pytest suite (offline: demo app, fake ZAP/Burp servers, fixtures)
```
