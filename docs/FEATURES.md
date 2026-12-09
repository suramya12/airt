# AIRT features

Everything AIRT does, by stage of an engagement, and the 45 application classes with their depth floors. The 13
infrastructure classes are in [INFRASTRUCTURE.md](INFRASTRUCTURE.md). [Back to the README](../README.md).

[Run and coverage diagrams](../README.md#a-run-from-scope-to-report)

## What AIRT is and isn't

| | |
|---|---|
| **Is** | A guardrail and record-keeping layer around a model doing web testing: scope, approvals, budgets, evidence, findings, an audit log, and a report. |
| **Detection** | AIRT runs its own checks and sweep detectors, accepts evidence from model-written tests, and imports alerts from tools such as ZAP and Burp. |
| **Best for** | Checklist-driven web assessments where an analyst must stay in control, and autonomous testing of a lab or staging target you're authorized to attack. |
| **Not for** | Mobile apps, or a claim to replace an experienced tester. AIRT covers web assessments and the infrastructure classes in [INFRASTRUCTURE.md](INFRASTRUCTURE.md). Run it alongside your usual tools. |

## What you get

### Map the target

- **Conversational intake.** Name a target and the model asks for the authorization reference, origins,
  environment, credentials (or `none` for an open site), active-testing mode and autonomous mode, then writes the
  scope manifest.
- **The model sees the UI.** `browser_screenshot` saves a PNG the model can open. `browser_attack_surface` lists
  forms and field types, query parameters, scripts, endpoints in page code, hidden fields, uploads, cookie flags,
  security headers, and the technology it recognises (`tech`).
- **Apps built in script are mapped from their own traffic.** Each browser operation waits for the page to load
  its data, then adds the API calls the page made to the surface, with parameter and field names. `browser_crawl`
  follows fragment routes (`#/orders`) and visits the routes the app's scripts declare.
- **Routes marked by how they were found.** Each surface is tagged `source` (seen in page code, never requested),
  `traffic` (observed in a real request), or both. `coverage_status` lists the source-only ones as "seen in source,
  not yet observed".
- **Traffic you already have.** `import_har` reads a HAR export from DevTools or another proxy, and
  `burp_import_items` reads Burp "Save items".

### Map the infrastructure

- **Network scope.** A `network` block in the manifest lists hosts, wildcards, addresses, ranges and ports, with
  exclusions that always win. The approval popup names each recon power with a tick box. See [SCOPE.md](SCOPE.md).
- **Recon as typed operations.** `discover_hosts`, `resolve_dns`, `scan_ports`, `identify_service`, `audit_tls`,
  `probe_web`, `discover_content`, `match_known_vulns`, `check_cloud_exposure` and `check_default_credentials`. dig,
  nmap, sslscan and the HTTP client run in a gated container whose firewall passes only the approved addresses
  and ports; AIRT's own process sends nothing to a target. See
  [RECON.md](RECON.md).
- **An inventory.** `inventory` lists every host, address, open port, service and web service with its scope
  state. A host nobody approved gets no traffic and is reported as untested.
- **Infrastructure cells.** Each host and open port is a surface in the coverage matrix. AIRT refuses a
  `tested_clean` or `not_applicable` result on a host or service cell until the host's ports are scanned, its
  services identified and its TLS ports audited. Record work that a refusal stopped as `blocked`, with its reason.

### Test every cell, deeply

- **A coverage matrix.** While crawling, AIRT lists every page, form, endpoint and parameter, and the classes each
  one needs (SQL injection and XSS on every parameter, IDOR on ID-like ones, open redirect and SSRF on URL-like
  ones, and more). A `tested_clean` or `vulnerable` cell needs evidence that matches the surface, including
  recon evidence for host and service cells. A `not_applicable` cell of a page needs a recorded reason and one
  request of that class at the cell (`not_shown` until then; the report says how many were closed by AIRT, after
  a request, or stated with no request by an earlier build), and
  a `blocked` cell needs a note naming the refusal. A `blocked` cell is reported as not tested, never as done: the report
  counts tested, not applicable, not tested and open cells, and lists the untested ones by reason.
- **Not applicable only where a class has nothing to work on.** An injection class on a parameter the page
  takes, object access on a route with an id and a token class on a page that wants the token are tested, never
  closed with a note (`applies_here`). The evidence named for a cell is that page's own answer, and a page that
  turned a stranger away is tried signed in before its cells close (`session_untried`).
- **A run is complete when its work is done.** In an autonomous run, closed cells are not enough: every hint is
  answered, at least three hypotheses are recorded and none is left active, every class with cells was tested
  once, the pages behind a sign-in were mapped signed in, and two identities were replayed against each other.
  `coverage_status` lists what is missing under `work_open`; `autonomy.work_gate: false` turns this off.
- **A payload sweep.** `sweep_param` and `sweep_surface` cover ten classes, including XPath injection. A
  deterministic detector reads each response. A candidate needs a strong signal that repeats and differs from
  the fresh control. The sweep records evidence for review. A firewall block ends the family. Browser checks
  can provide script-execution evidence: `browser_xss_check` and `browser_xss_sweep` use a baseline, and
  `browser_xss_watch` observes the page that displays stored content.
- **Depth floors.** Each class has payload families and a minimum (for SQL injection: error-based, boolean blind,
  time blind, union, second order, ORM raw fragment; at least 4). `record_coverage` answers `depth_not_met` for
  `tested_clean` and names the missing families until enough were tried. Toolbelt runs count as the families their
  catalog entry declares.
- **45 application classes with playbooks, and framework packs.** Every class has an `airt-pb-*` skill (reflected and stored XSS share one, the six agent classes share one): fingerprint, families,
  proof, traps, chain ideas and safe limits. When `browser_attack_surface` recognises Spring Boot, Next.js, Django,
  Laravel, ASP.NET, Express, WordPress, or Firebase/Supabase, `coverage_status` suggests the matching `airt-fw-*`
  skill.
- **Its own payloads.** `send_request` sends a request the model wrote and returns the status, headers and body. It
  can search the full body (`match`), page through it, follow redirects inside scope, and use a signed-in session
  whose cookie values the model never sees. Bearer tokens work the same way: `capture_token` keeps a token from a
  login response host-side and `session=token:<name>` sends it. A token jar belongs to the origin that issued it
  and is never sent to another one. `session_reopen` can restore account, gained and token sessions. `send_requests`
  batches up to 100 within the request budget. After an unanswered item, items that have yet to start return `not_sent`.
- **API descriptions as a map.** `import_openapi` turns an OpenAPI or Swagger file into surfaces with parameters and
  example bodies, and adds access-matrix cells when you have two or more sessions. Given a Swagger UI page it
  follows the page's script to the description. The server paths a page's scripts name join the map too, so an
  application that builds its requests in a script bundle shows its API before any click reaches it.
- **A realistic matrix.** Static files collapse into one surface per folder, and classes whose technology never
  appeared (JWT, GraphQL, websockets, XML, SAML, OAuth) start not applicable and re-open the moment it does.
  Injection, XSS, access-control and auth cells are never closed automatically.
- **AI agents, by what they read.** `add_agent` records an agent and its input channels: what a user types, a
  field of a stored record, an attached file, a tool description. Each channel gets a test cell for every agent
  class of its kind (prompt injection, indirect injection, goal hijack, policy bypass, tool poisoning, excessive
  agency), and each class has its own depth floor. A request to any URL counts for the channel it names, and a
  cell closes only with a request to the agent itself. `sweep_agent_inputs` finds the record fields an agent
  reads: it plants a tagged instruction in every free-text field the run has written to and checks every later
  answer for the tag. An answer that followed the planted text cannot be mistaken for an echo of the record.
- **Workflows and an access matrix.** `add_workflow` turns a multi-step flow (signup, checkout, refund) and the
  assumptions it relies on into business-logic test cells. With two or more sessions, `access_matrix` lists every
  signed-in page against every session and anonymous; a cell closes only with one request per session and an
  expected-versus-observed outcome. `access_replay` records observations from eligible signed-in requests as
  anonymous and under other available sessions. Similar responses are leads for review. Each answered replay
  counts toward the cell's depth floor as the family it tried.
- **Shell and pentest tools** (autonomous mode). `run_shell` runs commands and the toolbelt (sqlmap, ffuf, nuclei,
  katana, dalfox, arjun, sslscan, jwt_tool, commix, wafw00f) in a per-run work folder. AIRT adds the proxy and a
  rate limit, checks every target URL against scope, and refuses dangerous flags (`--os-shell`, out-of-band
  callbacks). The [sealed runner](TOOLS.md#sealed-runner-recommended-for-autonomous-runs) makes the proxy the only way out.
- **Real scanner runs.** `zap_spider` and `zap_active_scan` start ZAP inside a scope context, poll it under your
  budget and pause controls, and import the alerts. Burp Pro scans through its API; newman runs your Postman
  collection.
- **It thinks like a pentester, not a checklist.** AIRT watches what it sees and asks questions without answering
  them: a value that looks like a URL gets "does it reach a redirect, a fetch or an include?"; an API next to a
  web form gets "are the same rules enforced on both?"; a cookie that decodes gets "does the server trust it?".
  Each hint fires once per target, `coverage_status` lists the open ones, and the model tests or dismisses each
  with a reason (`ack_hint`). The `airt-method` skill teaches the thought process, and every playbook family says
  how to read the response (hit, miss, ambiguous).
- **It writes its ideas down.** The model records each suspicion with what would disprove it before testing
  (`hypothesis`), then closes it with evidence (`hypothesis_verdict`). Open ideas show in the progress note; the
  report lists the killed and deferred ones under "Considered and ruled out".
- **It reflects before it finishes.** Once the other coverage requirements are met, AIRT asks six reflection
  lenses per group of pages (inputs and sinks, client state, channels, identities, business rules, exposure).
  The completion gate checks for evidence or a reason for each answer. A hard stop can end the run with gaps.
- **Built for mid-tier models too.** `next_task` hands the model one focused work packet at a time (the cell, the
  parameter's role, families tried and missing, open hints, the playbook guidance, the baseline): small, sharp
  decisions that Sonnet-, Haiku- and open-model-class models handle well. Pilot prompts use the same packets.
- **It doesn't stop early.** `coverage_status` reports what's left. In Claude Code a Stop hook, and in the built-in
  chat an auto-continue loop, sends the model back to work until coverage is complete or a hard stop applies.
  The Stop hook decides on the session's own runs: the runs that Claude Code session named in an AIRT call.
  Another session's run on the same data folder never holds a session back.
- **It looks beside the run, and says so.** `coverage_status` and the Stop hook carry a separate list, "Related
  leads": pairs of the run's own findings that fit together (a way in beside a function that needs one, a
  server-side fetch beside a service that should not answer from outside; the pairs are in
  `airt/catalog/chain-leads.yaml`), other runs of the same engagement with what they found and the endpoints
  they mapped that this run has not, and other runs on the same data folder with what they share with this one
  (host, address, technology, component, a leaked secret). Every lead names the run it came from and says
  `in scope` or `out of scope`. A lead is never an order: it keeps no run open and never enters `next`. A lead
  outside the scope comes with the `request_scope_amendment` call that prints the analyst's `amend_scope`
  command, and nothing is sent there before the analyst approves it. When a turn ends without a block, the hook
  shows the analyst the list once, and again only when a lead is new. The report keeps the leads of its own
  engagement in the appendix "Related leads (not tested)", beside the unvalidated leads, and `report.json` holds
  them as `related_leads`. A lead that points at another engagement is counted there and never listed.
- **Parallel workers.** The built-in chat can split open cells by class across 2 to 4 workers that share every
  limit, and fall back to other models when a provider rate-limits.
- **Pilot mode for free and small models.** In the built-in chat AIRT can drive the whole loop itself and give the
  model only small JSON jobs, so OpenRouter free models and local models finish a run. See
  [Pick your chat client](GUIDE.md#pick-your-chat-client).
- **A finding against an AI agent can be verified.** An agent does not answer the same request alike every
  time. AIRT sends the request with the payload and the one without it several times each, reads the agent's
  decision from every answer, and verifies the finding only when the payload changes the decision at the stated
  rate and the plain request never does. The counts are kept as evidence.
- **Writes behind an anti-CSRF header work, and their proofs replay.** `session_csrf` tells a signed-in session
  which header the application wants on a write and where the value comes from. AIRT adds a fresh value to
  every write of that session, also when it checks a finding again, and never stores the value.
- **Several sessions can work one engagement at once.** `branch_run` makes a branch of an open run on the
  same manifest. The branch needs its own approval in the popup. Each checklist row belongs to one run, so
  two sessions never do the same row, and the branches share the target's pace and holds: together they never
  have more requests in flight than one run alone would. Surfaces and findings are not shared yet.
- **It paces itself before a target struggles.** A `send_requests` batch starts at 2 at once, whatever
  `budgets.max_concurrency` allows. The limit halves when a request gets no answer or when answers slow to three
  times the first batch's median (and to 1.5 seconds or more), and grows by one after 25 answered requests, up
  to the manifest's limit. A concurrency at which a request went unanswered is not tried again in the run. Items
  that carry a session go one at a time, whichever session. `pace` in the batch result says when the limit moved
  and why. When the target is silent, `target_health` adds `possible_block` if the requests just before came
  fast or carried a session: the silence may be a rate limit or a block, not an outage.
- **It backs off a struggling target.** After five network errors in a row AIRT holds model requests (30 seconds,
  doubling up to 10 minutes); `target_health` shows the hold. When nothing has answered for ten minutes the run
  reaches a hard stop. The report lists the requests and other active steps before the silence.
  AIRT refuses repeats of suspect tests with `preceded_outage`.
- **It picks up again when the target does.** `target_health` with `wait_seconds` waits out a hold on the host
  and then probes, so the model does not fill a hold with a sleeping command. During a hold, `meanwhile` lists
  work that sends nothing to the target: report fields, reading stored answers, related leads. Once the target
  answers again, the unanswered GET requests that asked no work of the server may go out once more (`lifted`),
  and the cells recorded blocked with `preceded_outage` for them re-open.

### Prove what it finds

- **Findings that hold up.** `propose_finding` records a finding with evidence IDs. `validate_finding` supports
  HTTP replay with an optional control, recon rechecks and replay of an executed browser XSS check.
  `recheck_scanner_findings` flags likely false positives among eligible high and critical scanner
  findings, and `review_finding` records the analyst's verdict.
- **Every affected URL.** The same weakness (same CWE, same endpoint, same parameter) on another URL joins the
  existing finding as another affected URL, each proved on its own; a near match becomes its own finding linked as
  `related`, and `split_instance` separates a URL later. A model finding takes precedence over a scanner lead. The
  sweep rule makes the model test the class on every other surface too.
- **Scanner noise grouped.** ZAP and Burp alerts become one finding per rule and CWE with its affected URLs and
  alert counts, and common ZAP passive rules map to the WSTG checklist rows.
- **Severity you can defend.** `update_finding` takes `severity_override` with a required reason; the report shows
  both next to the CVSS band.
- **A proved flaw shows what it gives an attacker.** A validated finding of a class that leads somewhere (injection,
  tokens, sign-in and session flaws, access control, file handling, server-side requests) keeps the run open until
  its impact step is on record: a gained session that answered a later request, a chained finding, `record_impact`
  with evidence, or a stop line or a stated reason. `coverage_status` lists `impact_open` with the question and the
  harmless step for each; the report says per finding whether the impact was shown or why it was not taken.
- **A reviewer pass.** `critique_findings` checks findings against twelve gates (proof, control request, playbook
  read, depth, limits, sweep, duplicates, severity, report fields, open hints, a high severity on an unverified claim,
  a proved finding with no impact step). In the built-in chat a reviewer conversation
  with a restricted tool set runs after the workers. The set includes finding proposals and report-field edits. It
  never validates or confirms a finding.
- **Escalation.** `plan_escalation` takes a proved finding and returns a brief for what it opens up. New proof is
  linked with `propose_finding(chained_from=[...])`, and the report shows the chain.
- **Master approval.** The run popup can cover manifest-enabled state-changing proofs and their undo requests,
  proof markers, consequential checklist steps and identity checks. AIRT records each decision and lists it in
  the report. Scope changes, finding reviews and retest decisions still need the analyst.
- **Approvals given once, at the start.** The manifest's `standing` section holds a number for each kind of step
  that asks every time: consequential checklist actions, state-changing proofs, proof markers and identity checks.
  The run's popup lists each one with its own tick box. AIRT approves a step under a ticked box until its number
  runs out, records each use, and asks you again past the number.
- **A limit on chains.** `hop_limit` in the manifest caps how many steps a chain of findings may take. Past it
  `propose_finding` refuses, and the model records the step it did not take.
- **A fix made during the test shows up.** `recheck_findings` replays a proved finding's request once, unchanged.
  A finding that stops reproducing gets a `changed` record with the time, and AIRT tries no other route.
  `list_drift` and the report's "Changes seen during the test" table list each one.

### Report and keep the record

- **A report you can hand over.** HTML, PDF, Word, Markdown, JSON and SARIF, with scope, methodology, coverage,
  per-finding tables (CWE, OWASP, CVSS, impact, scenario, screenshots, remediation) and the audit-log hash.
- **Your checklist, kept current.** Import CSV, JSON or XLSX, or use the bundled OWASP WSTG black-box checklist.
  AIRT runs its own checks; the model proposes verdicts for the rest, with evidence.
- **Evidence you can check.** AIRT stores evidence under its SHA-256 and checks the hash when evidence is retrieved, verified or exported. A
  changed file raises `evidence_tampered`, and the report lists it under "Integrity warnings".
- **A tamper-evident trail.** Every action lands in a hash-chained log. AIRT redacts registered secrets and
  protects session jar contents. Short non-session cookie values can remain visible in page evidence.
- **Retests that keep history.** Retest a fix in a new run with its own approval. The report keeps the original
  evidence next to each retest outcome, and `compare_runs` shows what changed between two engagements.
- **A pack for the defence team.** `export_session_pack` writes one zip: the activity as JSONL, CSV, OCSF Detection
  Finding events and Google SecOps UDM events, with the PDF and HTML report and the findings JSON. Set `time` in
  `config.yaml` and each record carries your zone's time next to UTC.
- **An offline reference.** `lookup_reference` answers `CWE-89`, `WSTG-INPV-05`, `T1190` or a keyword, with no
  network.

## Vulnerability classes

Each class has a playbook skill (`airt-pb-<class>`) and a depth floor: the minimum number of distinct payload
families (out of those listed in `airt/catalog/coverage-rules.yaml`) that must be tried before a cell can be closed
as clean.

| Area | Classes (minimum families / families) |
|---|---|
| Injection | `sqli` 4/6 · `nosqli` 3/6 · `command_injection` 3/6 · `ldap_injection` 3/6 · `xpath_injection` 3/4 · `ssti` 3/7 · `xxe` 3/8 · `crlf_injection` 3/6 · `deserialization` 3/7 · `prototype_pollution` 3/8 |
| Client side | `xss_reflected` 4/7 · `xss_stored` 3/6 · `csrf` 3/8 · `cors` 3/7 · `clickjacking` 1/4 · `open_redirect` 3/7 · `websocket` 3/8 |
| Access control | `idor` 3/7 · `access_control_matrix` 3/8 · `mass_assignment` 3/8 · `business_logic` 4/8 · `race_condition` 3/7 · `rate_limit_bypass` 3/8 |
| Authentication | `auth_session` 4/8 · `jwt` 4/8 · `oauth_oidc` 4/8 · `saml` 4/8 · `mfa_bypass` 3/8 · `password_reset` 4/8 · `account_takeover` 3/7 |
| Server side | `ssrf` 3/8 · `path_traversal` 3/8 · `file_upload` 4/8 · `request_smuggling` 3/7 · `cache_poisoning` 3/7 · `host_header` 3/7 · `graphql` 4/8 |
| Exposure and AI | `info_disclosure` 2/8 · `llm_app` 4/8 |
| AI agents (cells by input channel, from `add_agent`) | `prompt_injection` 3/6 · `indirect_injection` 3/6 · `goal_hijack` 2/4 · `policy_bypass` 3/5 · `tool_poisoning` 2/4 · `excessive_agency` 3/6 |

Framework packs: `airt-fw-springboot`, `airt-fw-nextjs`, `airt-fw-django`, `airt-fw-laravel`, `airt-fw-aspnet`,
`airt-fw-node-express`, `airt-fw-wordpress`, `airt-fw-firebase-supabase`, and five for what sits around an
application: `airt-fw-cognito`, `airt-fw-gitlab`, `airt-fw-build-pipeline`, `airt-fw-k8s-ingress`, `airt-fw-aws-edge`.
`plan_escalation` names the packs that match the target, so an escalation pass reads what a flaw opens on that stack.

## Paths, reach and the defence side

- **Claim levels.** Each finding says how far its claim goes: discovered, verified or demonstrated. Gate G11 holds
  a High or Critical severity to a verified claim.
- **Reach, access, permission.** A stop line states which of the three its evidence establishes.
- **Reach map.** `record_reach` and `reach_map`: each in-scope asset with what the run showed about it (it
  answered, it let an account in, it allowed a named operation), the assets that gave no answer and the steps
  left untaken. AIRT draws it from its own position.
- **Measured reach from a declared position.** `measure_reach` sweeps addresses and ports inside the network
  scope from a vantage the manifest declares, checks reach in two passes, and tells answered, refused, no answer
  and unstable apart. It checks a control pair when it can measure one. Only a confirmed answer says
  reachable. The map, the report and the console carry the position each edge came from and the proof the client
  can check in their own logs: the correlation id of the probes that reached each asset, and any proof marker
  with the time it was removed.
- **Credential queue.** `export_secret_queue` and `import_secret_queue`: the client marks each leaked secret as
  real or not. AIRT masks leaked keys in stored evidence as well as in results.
- **Identity check (opt-in).** `request_secret_check` and `check_secret`: one approved request asks the issuing
  provider whose credential it is.
- **Proof markers (opt-in).** `plan_marker`, `list_markers`, `record_marker_cleanup`: a synthetic record in an
  approved destination, removed before the run can close.
- **Detection scorecard.** `export_activity`, `import_detections`, `detection_scorecard`: every action has a
  correlation id, and the defenders' verdicts land in the report.
- **Command view.** TSUBA shows the selected assessment and its live scorecard, attack paths, credential queue
  and markers. It selects the most recently started run that is still running, or the newest run if none is running.

- **Firewall awareness.** A response a firewall blocked is labelled `waf_block` and never counted as a test.
- **Component inventory.** `list_components` and `import_sbom`: what the target runs, and which versions have a
  known vulnerability.
- **Leaked-secret leads.** `list_secrets`: keys and tokens the target leaked, masked.
- **Attack paths.** `record_stop_line` and `list_paths`: each chain of findings and the step AIRT left untaken.
- **Impact-first order.** `autonomy.order: impact` and `coverage_status.pace` for short windows.
