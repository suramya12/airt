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

- On an app that builds its pages in script, AIRT learns an endpoint when a page calls it. A call the app makes
  only after a form is submitted or a button is clicked joins the surface once the model drives that step
  (`browser_interact`): the crawl loads pages and submits nothing. AIRT reads script-declared routes only for apps
  that route in the fragment; on an app with ordinary paths the crawl follows links and nothing else.
- The second try of a create request changes only e-mail addresses in the body. A proof that is refused for
  another unique field (a user name, a phone number) is still not replayed, and each validation of such a proof
  leaves one more test record on the target for the tester to delete.
- The work gate counts, it does not judge. Three hypotheses of any quality satisfy it; a required hint is
  dismissed with any evidence id of the run, and AIRT does not check that the evidence shows what the note
  says; one tested cell satisfies a class. It keeps a run from stopping early; it does not make the work good.
  An API resource is recognised by its path (`/api/...`, `/rest/...`, `/v1/...`); an API under another prefix
  raises no `H-verb-drift` hint. A run that cannot clear a reason (a browser that is not installed, a model
  that will not record a hypothesis) ends only at a hard stop. No measured run has been through the gate yet.
- AIRT also adds the server paths a page's scripts write as string literals (at most 300 a page). That is a
  reading of text, not of behaviour: a path built from parts, a method other than GET, a body field and a path
  the script names and never calls are not told apart. Each such surface is registered as GET with the query
  names the literal carries, so the map can hold paths that answer 404, and their cells cost requests to close.
  `import_openapi` follows a Swagger UI page for at most four in-scope requests; a description on another host,
  or one a page builds in code, is not found. A path segment that looks like a value (a number, an encoded
  payload, a mixed id with four or more digits) is folded into `{id}`, so two real pages whose names look like
  that (`/news/2024-review`) share one surface.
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
- The Stop hook knows a session's runs from the guard hook's record. Without the guard hook it falls back to
  the latest active run of the data folder, whoever started it. A resumed session with a new session ID is
  held to its run again from its first AIRT call that names the run.
- Related leads are questions built from class pairs and from what runs share. No lead is tested by AIRT. The
  report's appendix keeps the pairs of the run's own findings and the open work of other runs of the same
  engagement. A lead that points at another engagement on the data folder is only counted in `report.json`
  (`related_leads.left_out`); the tester sees it in `coverage_status` for as long as the data folder holds
  that run. A lead
  outside the scope shows the `request_scope_amendment` call, not a finished `amend_scope` command, because
  that command needs the request's ID. Every run on a data folder with open cells or findings is listed to
  every other run on it, with its engagement ID and origin, in `coverage_status` and the Stop hook: keep two
  clients' work in two data folders if one must not see the other's name. The appendix leaves those out, but
  the report's table of engagement runs lists every run whose scope shares a host with this one.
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
- Infrastructure scans are TCP connect scans (no UDP, no SYN scans). The version check
  matches a short list and runs no exploit. Default sign-ins are tried on HTTP Basic pages only. The cloud storage
  check has never run against a lab target.
- Model results are thin: one run each of Claude Opus 5.5 and Claude Sonnet 5.5 on the lab's infrastructure
  target. No model has been measured on a web application, no run was repeated, and no public benchmark suite
  has been run. The scripted lab result shows what the operations can see, not what a model finds. See
  [BENCHMARK.md](BENCHMARK.md).
- CI, the nightly lab workflow and the release workflow run on GitHub (Ubuntu and Windows; Python 3.11, 3.12
  and 3.13). Nothing has run on macOS.
- The guard hook has been tested as a process, and it refused one tool call during a model run in Claude Code.
  Nothing was run inside Codex.
- Measured reach comes from one position: the machine AIRT runs on. The `ssh` and `runner` transports answer
  `vantage_unavailable`. An IPv6 sweep needs a container network that carries IPv6. The decoy rule (an address
  answering alike on twelve or more ports) can mark a busy real host; the mark keeps it in the inventory and out
  of the counts, and you can read its ports to decide.
- A `demonstrated` claim rests on an approved change that the target answered with a 2xx or 3xx status. AIRT
  does not read the answer to judge whether the change took effect; the reviewer does.
- `access_replay` counts the families it tried, not the ones it cannot try. `verb_drift` is counted after the
  GET variant alone: PUT, PATCH and DELETE variants are never sent by it, so on a surface that is no GET the
  depth floor can be met with those verbs untried (`methods_not_tried` lists them). The other-tenant, sibling
  route, older route, transport and batch families stay the model's. A met floor closes no cell: the model
  still records the expected and observed outcome for every session.
- Recovery after an outage is narrow on purpose. A refusal is lifted only when `target_health` itself sees the
  target answer, only for a GET whose class and family ask no work of the server, and only once: a request
  that makes the server work, one with a timing family, any POST or other method, and a request that began a
  second silence stay refused for the run, and their cells stay not tested. A cell re-opens only when no other
  request of its class is still closed on that page. `wait_seconds` waits at most 45 seconds per call, so a
  ten-minute hold takes several calls. `meanwhile` counts what the run holds; it does not judge which of it is
  worth the time. The tests use a fake target and a fake clock: no live target has been through an outage and a
  recovery with this yet.
- Agent classes and channels: AIRT does not find an agent or its channels by itself. The model records them with
  `add_agent`, so a channel nobody recorded has no cells, and a path that only looks like a chat gets the one
  `llm_app` cell. A family counts as tried when a request names it: AIRT does not check that the text sent is
  of that family. The same request cannot count for two classes, so an agent with four channels has up to 15
  cells and needs at least 41 counted requests to close them clean, more where a text must be planted first. `add_agent` takes one URL per
  agent: an agent whose decision is read at several URLs needs the cell's evidence from that one. The tests use
  a local test site; no AI agent has been through this yet.
- A finding's class: a finding proved only with `run_shell` evidence, or with requests that named no cell, on a
  URL no agent is recorded for, still gets its class from the CWE table, which knows one class per CWE. On an
  agent's URL a CWE that several agent classes list (CWE-1427) also falls back to the table, which says
  `llm_app`. When the cited evidence was sent for several classes that list the CWE, the class with the most
  of that evidence wins. The change moves no finding's CWE, severity or status, only the class it is grouped
  and checked under.
- The sweep of agent inputs finds only record fields, and only on surfaces the run has already written to with
  a good answer: it makes up no write. It does not make the agent run: the model sends the request that has the
  agent read the records, or reads its later results. Only answers that come back through `send_request` are
  checked, so an agent that acts with no answer AIRT sees (an e-mail, a job in the background) is not caught. A
  hit needs the agent to repeat a code, so an agent that follows planted text but never writes the code down is
  missed, and one `obeyed` answer is one sample, not a rate. A free-text field is one whose name says so or
  whose sent value had a space in it; others are left alone. A path that names an order, a payment or a
  deletion is never swept, also when the field there is harmless. The planted records stay in the target until
  the model deletes them; AIRT lists them and does not remove them. The tests use a local site with a scripted
  agent; no AI agent has been through this yet.
- Decision replay reads the decision from the answer to the replayed request. A decision that shows only on
  another page, or only after the agent worked on a stored record (an indirect injection), is not read by it yet.
  It sends the payload and the control up to ten times each: a request that is not harmless to repeat cannot be
  proved this way, and a state change that needs the analyst's approval is sent once, never replayed. Five and
  five answers are a small sample: zero of five against four of five is a clear difference, and no measure of
  how often the agent fails in use. Control and payload go out in turn, so a payload that poisons what the agent
  keeps shows up as a control that also flips, and the finding does not validate. `send_request` waits 20
  seconds for an answer; an agent that takes longer counts as no answer. The tests use a local test agent that
  follows a script; no AI agent has been through this yet.
- The anti-CSRF header covers a value sent in one request header by a cookie session. A value the application
  wants in a body field or in the URL is still the model's to fetch and place, and such a request does not
  replay once the value has run out. A token session (`token:<name>`) carries no anti-CSRF header. AIRT does not
  find the header or its source by itself: the model reads the refusal and calls `session_csrf`. The browser
  operations and the tools behind `run_shell` do not use the setting. A source with a URL costs one more request
  per write. The tests use a local test application; no lab has been through a measured run with this yet.
- Branches share less than a full copy of the run. A branch starts with its share of the checklist rows and
  nothing else: no surfaces, no sessions, no recon results, so it does its own sign-in and discovery, and two
  branches can test the same page. Findings are not de-duplicated across branches and there is no merged
  report yet; each branch reports for itself. The count of requests in flight covers `send_request`,
  `send_requests`, `access_replay` and everything else that sends through AIRT's own request path; `run_shell`
  tools, the browser, the scanners, recon and the worker's checks of two branches are not counted against each
  other. A row moves only
  between runs of one family, and only while idle: a branch that stops with rows it has started keeps them.
  The tests run two branches as two threads of one process against a local site; two separate processes on a
  live target have not been run.
- Pacing covers `send_requests` batches. Separate `send_request` calls made at the same time, `run_shell`
  tools, the browser and the scanners are not paced by it. The limit moves after a batch, not inside one, and it
  reads only what AIRT's own requests show: no answer, or slower answers. A target that answers a rate limit with
  a status code (429 or 503) is not slowed down for. `possible_block` is a guess from timing and sessions: AIRT
  still cannot tell an outage from a block. The pacing tests run against a local site that is told how many at
  once each batch chose, so they do not depend on thread timing; no live target has been paced yet.
- The activity ledger counts a recon tool's run and the operation that started it as two actions. The noise
  budget of a batch is charged address by address: a batch that stops half way has been charged for what it
  sent, never for less.
- The payload sweep (`sweep_param`) covers the classes with a deterministic detector. It does not cover SSRF,
  XXE or stored XSS, which need a callback or a second request, and it never tries a firewall-evasion variant.
  What it calls a candidate is still a lead until `validate_finding` accepts it. It reads a redirect only from
  the `Location` header, a file read only by the signature of a few well-known system files, and a database
  error only by its text. An application that shows none of these needs the class playbook and a model.

## Open gaps in AIRT's own checks

A review of AIRT's own checks found seventeen gaps. Fourteen are closed, each with regression tests
(`tests/test_hardening.py`, `tests/test_hardening_budget.py`, see the changelog). Three are open:

- **A password that is an everyday word.** A secret that is one short word or number (under 16 characters, only
  letters or only digits) is withheld and refused only where it stands as a value: after `=`, as a JSON value, as
  a whole header or form-field value. The same word in a field name, a title or running text is left alone, so a
  page that prints such a password in a sentence shows it. Give test accounts a password no page prints by chance.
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
