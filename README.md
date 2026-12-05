<div align="center">

# AIRT

**A guarded harness for AI-driven web penetration testing.**
The model does the testing. AIRT enforces scope, depth and proof. You approve what matters.

![version](https://img.shields.io/badge/version-2.6.0-1E3A5F)
![license](https://img.shields.io/badge/license-MIT-2DA44E)
![python](https://img.shields.io/badge/python-3.11%2B-0969DA)
![ci](https://img.shields.io/github/actions/workflow/status/suramya12/airt/ci.yml?label=ci)
![status](https://img.shields.io/badge/status-beta-D4A72C)

[How it works](#how-it-works) · [Quick start](#quick-start) · [Guardrails](#guardrails) · [What it tests](#what-it-tests) · [Documentation](#documentation)

</div>

AIRT lets an AI model run a web security assessment while you stay in charge. You talk to the model in
**Claude Code**, **Codex CLI** or AIRT's **built-in chat** (OpenRouter, Anthropic, OpenAI, Gemini, or a local
model). The model works through AIRT's typed operations, and AIRT checks each one against the scope you approved,
records it, and refuses to call a test finished until it went deep enough.

> [!IMPORTANT]
> Use AIRT only on systems you own or have written permission to test. Every engagement needs an authorization
> reference, and AIRT enforces the scope in code, down to redirects.

## How it works

![How AIRT is built: you chat with a model in Claude Code, Codex CLI or the built-in chat; the model calls AIRT's typed operations; AIRT applies scope, approval and budget checks to each operation, records evidence, and drives requests, the browser, scanners and sealed shell tools against the authorized target; ZAP and Burp send their own traffic and AIRT scope-checks what it imports from them; the report is built from the evidence](docs/img/airt-architecture.svg)

Three ideas carry the design.

- **One door.** The model reaches the target through AIRT operations, and each one runs through the registry's
  scope, approval and budget checks and the log. ZAP and Burp send their own traffic: AIRT scope-checks what it
  imports from them, and the report says so. The built-in chat gives the model no other tools. In Claude Code and
  Codex a guard hook refuses any other route while a run is open ([docs/GUARD.md](docs/GUARD.md)).
- **One approval.** One run-level desktop popup that you click covers the run's active work. A manifest with
  `active_testing: auto` pre-authorizes routine automated scans. Model-written requests, autonomous mode and recon
  powers always need the popup, which names each power and its budgets. A "yes" typed in chat approves nothing.
- **Evidence for every claim.** AIRT stores each request and response under its hash, replays a finding's proof
  next to a control request, and builds the report from that record.

### A run, start to finish

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant Model
    participant AIRT
    participant Target

    You->>Model: Assess this site, authorization LAB-2026-01
    Model->>AIRT: Write the scope manifest, start the run
    AIRT-->>You: Popup with scope, powers and budgets
    You->>AIRT: Approve, once per run

    loop Until every test cell is closed
        Model->>AIRT: next_task
        AIRT-->>Model: One cell, playbook guidance, hints
        Model->>AIRT: send_request with its own payload
        AIRT->>Target: Sent only if in scope and within budget
        Target-->>AIRT: Response
        AIRT-->>Model: Evidence id, new hints
    end

    Model->>AIRT: propose_finding, validate_finding
    AIRT->>Target: Replay the proof and a control request
    Model->>AIRT: build_report
    You->>AIRT: Confirm or reject each finding in a popup
```

### The coverage matrix

AIRT turns the target into a grid of test cells: each page, form and endpoint, for each parameter, for each
vulnerability class that applies. A `tested_clean` or `vulnerable` cell closes only on matching evidence: a request the model sent there, or a recon operation's evidence for a host or service. A `not_applicable` or `blocked` cell needs a recorded reason. AIRT refuses
"tested clean" until the model tried enough distinct payload families, for example 4 of the 6 for SQL injection.

```mermaid
flowchart LR
    cell["Test cell<br/>page, parameter, class"] --> test["Send one<br/>payload family"]
    test --> floor{"Depth floor<br/>met?"}
    floor -- "no" --> test
    floor -- "yes" --> clean(["Tested clean"])
    test -- "a response<br/>proves it" --> finding["Finding"]
    finding --> replay{"Proof and control<br/>replay hold?"}
    replay -- "yes" --> validated(["Validated, then<br/>confirmed by you"])
    replay -- "no" --> lead(["Lead or<br/>false positive"])
```

AIRT also takes a first pass itself: a **payload sweep** sends curated payloads at a parameter and repeats each hit
against a control, so even a small model starts from candidates instead of a blank page.

Two more mechanisms keep the model thinking like a tester. AIRT attaches **hints** to results when it notices
something worth a question (a value that looks like a URL: "does it reach a redirect, a fetch or an include?").
Before a run can complete, the model answers six **reflection lenses** per group of pages, such as "what does
the client hold that the server trusts?". Claude Code's stop hook and the built-in chat send the model back while
cells or lenses are open.

## Two ways to drive it

| | Agent mode | Pilot mode |
|---|---|---|
| Who picks the next step | The model | AIRT |
| The model's job | Plan, test, prove and report, using AIRT's typed operations | Answer small JSON jobs: write one request, judge one response |
| Works with | Claude Code, Codex CLI, or the built-in chat with a strong model | The built-in chat with free, small or local models |
| Covers | All 38 application classes, chains and business logic | Classes it can judge from one request and response. The rest stays open for agent mode |

Run `.\airt.ps1` (or `./airt.sh`) with no arguments to pick a client. The built-in chat opens a local page, asks
for a provider and key on first use, and keeps the key in your OS keychain. See the
[guide](docs/GUIDE.md#pick-your-chat-client) for each client.

## Quick start

You need Python 3.11 or newer and one chat client. ZAP, Burp, Docker and the pentest toolbelt are optional.

```sh
git clone https://github.com/suramya12/airt.git
cd airt
```

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1    # Windows
```

```sh
sh ./setup.sh                                           # macOS, Linux
```

1. **Start a client.** Run `.\airt.ps1` and pick Claude Code, Codex or the built-in chat.
2. **Name a target you may test**, such as a lab copy of Juice Shop or DVWA: *"I want to assess
   https://juice.lab.local:3000. Authorization: LAB-2026-01, environment lab, no credentials, active testing
   approve, autonomous mode full."* The model writes the scope manifest and starts the run.
3. **Approve once.** When the model asks, run `.\airt.ps1 authorize_active --run-id <RUN>` in your own terminal,
   read the popup and approve it. The model cannot run this command.
4. **Let it work.** The model maps the site, works the matrix and proves what it finds. Ask *"What's validated
   and what's still open?"* at any time.
5. **Read the report.** `build_report` writes `report.html` plus PDF, Word, JSON and SARIF by default (add `md` for Markdown), and
   `export_csv` writes `checklist.csv`.

No lab at hand? Start the bundled vulnerable app with `.\.venv\Scripts\python.exe demo\app.py --build b1` and
say: *"Start a review of https://localhost:8443 using demo-local, demo-local, and
examples/checklist-synthetic.csv."*

The [guide](docs/GUIDE.md) covers install options, signed-in testing, SSO and MFA logins, retests and Windows
shell notes.

## Guardrails

![What AIRT always does, what autonomous mode unlocks, what it never does, and what only you decide](docs/img/airt-guardrails.png)

| Work | Examples | What you do |
|---|---|---|
| Passive | Header and cookie checks, crawling, screenshots, the attack-surface map | Nothing. It runs on its own. |
| Active | ZAP or Burp scans, the model's own payloads, shell tools | Approve one popup per run. `active_testing: auto` pre-authorizes routine scans. The model's own payloads, autonomous mode and recon powers always need the popup. |
| Consequential | A request that changes real data, a wider scope | Approve a popup for that one item. |
| Verdicts | Confirm a finding, decide a retest | Yours alone. The model cannot call these. |

Hard stops hold in every mode: out-of-scope hosts and paths, redirects that leave scope, the engagement window,
request and command budgets, pause and stop. Secrets and cookie values stay out of chat, logs and reports.
[docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md) says what each boundary does and does not stop.

## What it tests

38 application vulnerability classes. Each has a playbook (fingerprint, payload families, proof, traps, safe limits)
and a depth floor. Reflected and stored XSS share one playbook.

| Area | Classes |
|---|---|
| Injection | SQL, NoSQL, command, LDAP, template (SSTI), XXE, CRLF, deserialization, prototype pollution |
| Client side | Reflected and stored XSS, CSRF, CORS, clickjacking, open redirect, WebSocket |
| Access control | IDOR, the access-control matrix, mass assignment, business logic, race conditions, rate-limit bypass |
| Authentication | Sessions, JWT, OAuth and OIDC, SAML, MFA bypass, password reset, account takeover |
| Server side | SSRF, path traversal, file upload, request smuggling, cache poisoning, host header, GraphQL |
| Exposure and AI | Information disclosure, LLM applications |

AIRT also ships framework packs (Spring Boot, Next.js, Django, Laravel, ASP.NET, Express, WordPress, Firebase and
Supabase, Cognito, GitLab, build pipelines, Kubernetes ingress, the AWS edge), drives ZAP, Burp and newman, and can run sqlmap, ffuf, nuclei and other tools in a sealed container
whose only way out is AIRT's scope proxy. [docs/FEATURES.md](docs/FEATURES.md) has the full list.

**Infrastructure too.** Give the manifest a `network` block (hosts, address ranges, ports) and AIRT maps what is
there before it tests: DNS, ports, services, TLS and web services, each a typed operation that runs in a gated
container whose firewall passes only the approved addresses and ports. Every host and open port gets cells for
13 infrastructure classes, such as weak TLS, exposed data services, default sign-ins, forgotten hosts and
dangling names. A host AIRT finds that nobody approved gets no traffic and is listed in the report as untested.
The attack-surface section of the report shows totals and up to 200 rows per list. See [docs/RECON.md](docs/RECON.md).

**How far in can someone get?** Name the positions the client provisioned in the manifest's `vantages`, and
`measure_reach` sweeps the approved addresses and ports from each one and records what answered. Every edge is
confirmed by a second pass, the position proves itself against a control pair first, and answered, refused,
filtered and unstable stay four different results: only a measured edge says reachable. AIRT never makes itself a
new position, so a system behind a finding stays an untaken step until the client provisions it.
See [docs/DESIGN-reach.md](docs/DESIGN-reach.md).

```mermaid
flowchart LR
    S[Scope<br/>hosts, ranges, ports] --> R[Recon<br/>DNS, ports, services, TLS, web]
    R --> I[Inventory]
    I --> M[Matrix<br/>hosts and services x classes]
    M --> T[Test, prove, report]
    R -. found, not approved .-> U[Listed as untested<br/>until you approve it]
```

On the [lab](lab/README.md)'s infrastructure targets the scripted run finds 16 of 16 planted issues with no false
positive. Model runs are not measured yet: [docs/BENCHMARK.md](docs/BENCHMARK.md).

## What you get at the end

- **A report you can hand over**: scope, methodology, coverage, and one table per finding with CWE, CVSS, impact,
  an exploitation scenario, screenshots and remediation.
- **Evidence you can check**: AIRT stores evidence under its SHA-256 and checks the hash when evidence is retrieved, verified or exported,
  and every action sits in a hash-chained log.
- **Your checklist, filled in**: bring your own (CSV, JSON, XLSX) or use the bundled OWASP WSTG checklist.
- **Retests that keep history**: a fix is retested in a new run, and the original evidence stays next to the
  retest outcome.
- **A reach map with proof of depth**: each in-scope asset with what was measurably reached from each authorized
  position, the assets that gave no answer, the steps left untaken, and for the deepest ones the proof the client
  can check in their own logs: the correlation ids of the probes that got there, or a proof marker with the time
  it was removed. AIRT reaches, marks and retreats: a marker stays only where the client agreed to keep it.

## Documentation

| Read this | For |
|---|---|
| [docs/GUIDE.md](docs/GUIDE.md) | Install options, chat clients, engagements, approvals, sign-in, the report, retests |
| [docs/FEATURES.md](docs/FEATURES.md) | Every feature by stage, and the classes with their depth floors |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Every operation, what it sends and how it is tested |
| [docs/TOOLS.md](docs/TOOLS.md) | The sealed runner, the pentest toolbelt, ZAP, Burp and newman |
| [docs/SCOPE.md](docs/SCOPE.md) · [docs/RECON.md](docs/RECON.md) · [docs/INFRASTRUCTURE.md](docs/INFRASTRUCTURE.md) | The scope model, the recon operations, the infrastructure classes |
| [docs/GUARD.md](docs/GUARD.md) | The guard hook for Claude Code and Codex: what it refuses and how to install it |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | The lab, how runs are scored, the published numbers and how to reproduce them |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, a request's path, the coverage loop |
| [docs/TRUST-BOUNDARY.md](docs/TRUST-BOUNDARY.md) | What each guardrail stops and what it does not |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | What AIRT does not do and what is not verified yet |
| [docs/STATUS.md](docs/STATUS.md) | What is tested live, against fakes, or not yet |
| [AGENTS.md](AGENTS.md) | The runtime rules any model follows when it drives AIRT |
| [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) | Releases, reporting a vulnerability, contributing |

## Limits you should know

- AIRT is a guardrail and record-keeping layer, and detection comes from the model's payloads and from ZAP or
  Burp. Results depend on the model you pick. Run AIRT next to your usual tools.
- ZAP and Burp send their own traffic. AIRT keeps ZAP inside a scope context, and that traffic bypasses AIRT's
  proxy and budgets.
- Without the sealed runner, a shell tool that ignores proxy settings can reach hosts outside the scope.
- Pilot mode leaves business logic, the access-control matrix and multi-step auth flows open, and its tests use a
  scripted provider. Live free models have not run it yet.
- Windows 11 is the tested full-engagement platform. Linux has launcher and test coverage. A full Linux setup and engagement and macOS are not verified.

[docs/LIMITATIONS.md](docs/LIMITATIONS.md) has the full list.

## Tests and contributing

`.\.venv\Scripts\python.exe -m pytest -q` runs the suite offline. Issues and pull requests are welcome. Keep the
guardrails intact: each new operation needs an exposure tag, and each change needs a test that runs offline. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Thanks to [T3 Code](https://github.com/pingdotgg/t3code) and
[pentest-harness](https://github.com/S1N6H/pentest-harness) for ideas, and to Strix, Shannon, PentAGI, Nebula,
ARTEX and [opencode-hackbot](https://github.com/dhinesh2411/opencode-hackbot) for design patterns. AIRT includes
no code from any of them, and its playbooks are written fresh.
