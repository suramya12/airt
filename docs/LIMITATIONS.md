# AIRT limitations

What AIRT does not do, and what is not verified yet. [Back to the README](../README.md). [STATUS.md](STATUS.md) lists what is tested live, against fakes, or not yet.

## Read before your first real engagement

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
  orchestrator's computer control. See [Burp Community](TOOLS.md#burp-community-and-computer-control).

## Known limitations

- Shared public test sites carry other testers' stored payloads. AIRT's browser aborts out-of-scope scripts, images
  and XHR, but treat everything such a site shows as untrusted, and expect findings that are not yours.
- The state-changing approval (`request_state_change`) covers requests the model declares state-changing. AIRT
  cannot tell on its own whether a POST changes real data: keep the manifest's method list tight on production-like
  targets.
- Pilot mode tests the classes it can judge from one request and one response. It leaves business logic, the
  access-control matrix, multi-step auth flows, race conditions, file upload and deserialization open for agent
  mode, and it has been tested with a scripted provider against the demo app, not yet with live free models.
- ZAP spider and active-scan start, polling, and the Burp Pro REST calls are tested against fake
  servers only. Check your first live scan's findings by hand.
- Shell commands (`run_shell`) run on plain Windows through AIRT's scope proxy. A tool that
  ignores proxy settings (raw sockets) gets past it. Over HTTPS the proxy checks the host, not the
  path. Commands run as your Windows user. For a hard boundary use the [sealed runner](TOOLS.md#sealed-runner-recommended-for-autonomous-runs), or run
  AIRT in a VM or WSL whose only way out is the proxy. See [TRUST-BOUNDARY.md](TRUST-BOUNDARY.md).
- The sealed runner is verified live on one machine (Windows 11, Docker Desktop 29.9 with WSL 2): self-test,
  blocked direct connections by IP and by name, in-scope traffic through the proxy, AIRT's 403 for out-of-scope,
  read-only root, uid 1000, and clean-up (`tests/test_sealed_runner_docker.py`, `AIRT_LIVE_DOCKER=1`). Not yet run on
  Linux or macOS Docker. The base image is pinned by digest (see [TOOLS.md](TOOLS.md#sealed-runner-recommended-for-autonomous-runs)).
- Signed-in testing works through `send_request` sessions, not through `run_shell`.
- `browser_login` needs a person at the screen (a visible browser window); its tests fill the sign-in form
  with Playwright instead. Only cookies are kept: a login that depends on a token in `localStorage` is not
  captured.
- Proxy traffic becomes coverage surfaces for plain HTTP only. HTTPS tunnels are counted by origin, and the proxy
  records no response status. At most 500 distinct entries per run are kept.
- Parallel chat workers share one set of limits, so a per-run spend cap can be overshot by the turns that are
  already in flight (at most one per worker). The workers' tests use a fake provider.
- The shell toolbelt tests (sqlmap, ffuf, nuclei, and the rest through `run_shell`) use stub programs. The
  sealed-runner image build downloads and checksum-verifies the real binaries. The scripted lab has run the pinned
  template scanner through gated recon (`scan_templates`): `lab/results/scripted-infra.json` records all 16
  infrastructure issues, including the three that only the scanner's templates read. `setup.ps1 -Toolbelt` (tools on
  the host) hasn't run on a test machine.
- Depth floors prove that enough payload families were tried, not that each payload was a good one. The critique
  gates are fixed rules (words, evidence links, bands), not a second opinion. G4 (playbook read) is enforced only
  in the built-in chat, which sees `read_skill`; Claude Code and Codex open skill files directly.
- The coverage stop gate is a Claude Code `Stop` hook and an API-chat loop. Codex has a `PreToolUse` guard, but no
  coverage `Stop` hook, so there the rule to keep going is written instructions only.
- The built-in chat is tested against fake provider servers and a local keychain stub. No paid
  provider account or real OS keychain has been used yet; tool-calling quality depends on the model.
- Eight common ZAP passive alerts (CSP, clickjacking, X-Content-Type-Options, server banner, and
  others) don't link to checklist rows yet, because the catalog has no matching check. They still
  appear as findings.
- Approval is a desktop popup, not a cryptographic identity. A process running as your OS user
  could forge an approval record. `verify_log` verifies the event chain only, so it does not show that edit.
  Protect the approval records and the data folder separately.
- Windows 11 is the tested platform. On Linux the checks and both test suites pass in a Debian 12 container
  (Python 3.12); `setup.sh` and a full engagement have not been run there. Nothing has run on macOS.
- Infrastructure testing is new in 2.1.0. Scans are TCP connect scans (no UDP, no SYN scans). The version check
  matches a short list and runs no exploit. Default sign-ins are tried on HTTP Basic pages only. The cloud storage
  check has never run against a lab target.
- The lab result is a scripted run, with no model: it shows what the operations can see, not what a model finds.
  No model has been benchmarked, and no public benchmark suite has been run. See [BENCHMARK.md](BENCHMARK.md).
- The CI workflow runs on GitHub (Ubuntu and Windows; Python 3.11, 3.12 and 3.13). The release workflow and
  the nightly lab workflow have not run there yet, and nothing has run on macOS.
- The guard hook has been tested as a process. A refusal has not been watched inside a running Claude Code
  session, and nothing was run inside Codex.

## Open gaps from the 2.1.0 code review

A review of AIRT's own checks found seventeen gaps. Fourteen are closed, each with regression tests
(`tests/test_hardening.py`, `tests/test_hardening_budget.py`, see the changelog). Three are open:

- **Redirects in the browser.** AIRT walks a redirect chain with its own requests, then lets Chromium follow it. A
  hop AIRT cannot check is refused. A server that answers Chromium differently from AIRT's own request can still
  lead it to a hop AIRT did not check.
- **HTTPS through the shell proxy.** One tunnel counts as one request, however many requests pass through it, and
  path rules cannot apply inside a tunnel. A tunnel is closed when the window ends. The sealed runner and a
  live newman run against an HTTPS target have the same limit.
- **The same path on two origins.** A coverage surface is keyed by method and path, not by origin. With two
  origins in scope, one surface stands for both and evidence from one origin can close it.

Two of the closed gaps leave a smaller limit:

- **Excluded addresses.** `send_request` and the shell proxy connect only to an address they checked. The
  browser and a connection chained through Burp resolve the name themselves: AIRT checks the name's addresses
  before the request (an answer is kept for 30 seconds), and an answer that changes after the check is not seen.
- **Budgets under parallel use.** The run's request budget is reserved before each send in one database
  statement, so it cannot be passed. The separate cap on model-written requests (`model_requests.max_requests`)
  is counted from the log: senders running at once can each pass it by one request.
