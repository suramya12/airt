# AIRT build status

Updated 2026-12-07. v2.6.5 (what each release added is in the [changelog](../CHANGELOG.md); this page says how each part was tested).

Tested on: Windows 11 Home (build 26300), Python 3.12.10, Playwright 1.49.1 (Chromium 1148),
Codex CLI 0.172.0. Linux: lint, type check, release checks, 703 unit tests and 109 live tests pass in a Debian 12
container (Python 3.12, 2026-12-04); `setup.sh` and a full engagement are **untested** there. macOS: **untested**.

## What AIRT is now

A checklist-driven web-assessment engine the analyst drives from chat. Ops are a typed
registry. Each op/check is tagged **passive** (runs autonomously against the authorized
target) or **active** (attack / state change; gated by one run-level authorization, or a
manifest `active_testing: auto`). Offensive traffic comes from vetted tools (ZAP, Burp,
Postman/newman) inside approved scope. With the opt-in **autonomous mode** (`autonomy: full`)
and the run's popup approval, the model also sends its own payloads (`send_request`) and runs
shell commands and pentest tools (`run_shell`, traffic through AIRT's scope proxy) without
further prompts.

## Verification

Legend: **live** = run against the real thing on this machine; **fixture** = run against
recorded responses (no tool, no network); **awaiting** = not yet verified end to end.

| Capability | Status | Evidence |
|---|---|---|
| Full test suite | see `pytest -q`. Skips depend on the private checklist, the platform, installed tools, a display, and optional Docker or lab configuration | tests/ |
| **MCP server** (`airt mcp`): initialize, tools/list, tools/call; human-only ops hidden | live (stdio subprocess) | tests/test_bridge_mcp_chat.py |
| **API chat** (`airt chat`): tool loop, all results in one message, refusal/fallback params | fake API client (no spend) | tests/test_bridge_mcp_chat.py |
| Claude Code wiring: CLAUDE.md imports AGENTS.md, skills mirrored, `.mcp.json` written by `integrate` | file checks | tests/test_bridge_mcp_chat.py |
| **Pilot mode** (built-in chat): intake form, engine, detectors, pilot panel, mode switch | scripted fake provider against the demo app (finds and validates its SQL injection and reflected XSS) | tests/test_pilot_engine.py, test_pilot_detectors.py, test_intake_ui.py |
| Pilot mode with a live free or local model | **awaiting** | first OpenRouter free-tier run pending |
| Field-test fixes 1.2.0: ZAP bare-origin context, run_shell redaction, grouped scanner findings, WSTG mapping, attach rules and `split_instance`, `control_session`, `save_body`, budget presets, severity override, authz expiry agreement | unit and local test server | tests/test_approval_popup_context.py, tests/test_evidence_redaction.py, tests/test_finding_grouping.py, test_control_session_and_save_body.py, test_zap_live.py |
| Batch finding ops, target back-off, analyst `attach_artifact` | unit, fake popup provider | tests/test_attach_artifact.py, tests/test_finding_batches_and_backoff.py |
| **P13 agentic hints**: hint catalog and observations, hint delivery on 7 ops, `ack_hint`, gate G10, reflection lenses gating `complete_run`, work packets (`next_task`), `Read:` guidance on 322 of the 325 catalog families, `airt-method` skill | unit and demo app; benchmark against top-tier models **awaiting** | tests/test_hint_catalog.py, tests/test_hints.py, tests/test_lenses.py, tests/test_observations.py, tests/test_work_packets.py, tests/test_pilot_hints.py, tests/test_bridge_schema.py, tests/test_skill_mirrors.py |
| Token jars and jar priming, `import_openapi`, coverage realism, target canaries, scope amendment, state-changing proof, `send_requests`, agent-mode `chat.toolset` | unit, local test server, fake popup provider | tests/test_token_jars.py, tests/test_import_openapi.py, tests/test_coverage_applicability.py, tests/test_scope_amendment.py, tests/test_state_change_approval.py, tests/test_send_requests_batch.py, tests/test_chat_toolset.py |
| Claude Code / Codex actually connecting to `airt mcp` | **awaiting** | no `claude` CLI on the build machine; Codex MCP registration is printed, not run |
| Live Anthropic API session through `airt chat` | **awaiting** | needs an API key; not run to avoid spend |
| CSV/JSON/XLSX import, 109-row PT checklist, duplicates kept with distinct IDs | live (CSV private file) / fixture | tests/test_importer.py |
| Category alone never selects a check | fixture | tests/test_mapping.py |
| Cookie HttpOnly/Secure, HSTS, cache-control, logout, session timeout on demo | live (demo app) | tests/test_live_e2e.py (b1: 4 pass, 2 fail) |
| Set-Cookie metadata only (no value) in evidence; no secret in any data byte | live (demo app) | tests/test_live_e2e.py |
| Out-of-scope redirect (single + multi-hop) blocked and logged | live (demo app) | tests/test_redirect_and_lock.py |
| Stop cancels a waiting row; `run_worker` idempotent | live | tests/test_live_e2e.py, test_redirect_and_lock.py |
| Hash-chained audit log detects tampering | fixture | tests/test_auditlog.py |
| CSV export keeps source columns, formula-guarded | fixture | tests/test_ops_export.py |
| **Popup approval** (per-row decision): approve/decline/expire/stale, no forged provider | live (headless FakeProvider) | tests/test_decisions.py (14) |
| **Run-level active-testing authorization**: approve/decline/revoke/digest/expiry/stale | live (headless FakeProvider) | tests/test_authz.py (12) |
| Active op blocked until authorized; `active_testing: auto` bypasses the popup | fixture | tests/test_adapters_zap.py, test_authz.py |
| **Model-written requests** (`send_request`): off by default; popup required even under `auto`; scope, redirect, method, header, budget, pause limits; evidence + log | live (demo app) | tests/test_send_request.py (4) |
| **Autonomous mode** (`autonomy: full`): one toggle + one popup (even under `auto`); `run_shell` via scope proxy; out-of-scope hosts and 2-hop redirect blocked; no inherited env secrets; timeout kill; pause; budget | live (demo app, Windows PowerShell) | tests/test_autonomy.py (5) |
| **UI**: `browser_screenshot` (PNG evidence), `browser_attack_surface` (forms, params, scripts, endpoints, cookie flags, headers) | live (demo app) | tests/test_autonomy.py |
| **ZAP** spider / active scan start + poll in an AIRT context, passive read, import; `zap_auth_failed`, no silent fixtures | fake ZAP server | tests/test_zap_live.py, test_adapters_zap.py |
| **Findings**: propose, validate by replay + control, triage, recheck scanner leads, dedupe, analyst-only review | live (demo app) | tests/test_review_report.py |
| **Report**: build_report md/html/json/sarif, coverage adds up, fixture warning, HTML escaping | fixture + demo | tests/test_review_report.py |
| **Signed-in send_request**: session jars, `session_from_account` on demo user-a, no cookie values in output | live (demo app) | tests/test_sessions_burp_handoff.py |
| **Burp Community**: chaining for send_request, run_shell, browser; out-of-scope never reaches Burp; `burp_import_items` | fake upstream proxy | tests/test_sessions_burp_handoff.py |
| **Coverage gate**: surface/frontier/cell matrix from crawl and recon, record_coverage rules, coverage_status, complete_run, Claude Code Stop hook and API-chat auto-continue with release valves | live (demo app) + unit | tests/test_coverage_report.py, test_field_fixes.py, test_stop_gate_session.py, test_related_leads.py |
| **Per-finding report**: html/pdf/docx/md/json/sarif, nine-row table per finding, numbered figures, affected-URL instances, draft vs final, portable (no local paths) | live (demo app) | tests/test_coverage_report.py, test_report_rendering.py |
| **Built-in chat** (`airt ui`, launcher menu): provider wizard (OpenRouter, Anthropic, OpenAI, Gemini, Groq, DeepSeek, Mistral, Ollama, LM Studio, custom), keychain-only keys, same tool set as MCP, coverage-gate auto-continue, spend caps, loopback UI with token + Host/Origin checks, no approve route | fake provider servers + headless Chromium | tests/test_builtin_chat.py |
| **Toolbelt** through run_shell: proxy flag, rate limit, scope check on URL args, forbidden flags, nuclei -no-interactsh, import_tool_output | stub tools | tests/test_toolbelt.py |
| **Computer-control handoff**: request/submit, drop-folder only, PNG/JPEG/Burp XML/ZAP JSON ingest, popup title fixed | unit | tests/test_sessions_burp_handoff.py |
| Open target end to end via worker; worker crash surfaces in status; `@file`, `--args-file`, `--header`, `shell: none` | live (demo app) | tests/test_worker_startup.py, test_doctor_and_launchers.py |
| **Burp** issue import + scan; HSTS/TLS-cookie mapped, offsite dropped | fixture | tests/test_adapters_burp.py (6 w/ postman) |
| **Postman/newman** run; failed assertions recorded (unmapped, no CWE) | fixture | tests/test_adapters_postman.py |
| **Browser** navigate / crawl / extract (passive) + interact (active) | live (demo app) | tests/test_browser.py (5) |
| Crawl refuses offsite + state-changing links; URLs stored without query/fragment | live (demo app) | tests/test_browser.py |
| Crawl of a page built in script: fragment routes and script-declared routes visited, API calls become surface, in-scope WebSocket connects, another host's is refused | live (demo app) + unit | tests/test_browser.py, tests/test_browser_spa.py (5) |
| **Intake**: create_manifest (open + credentialed), list_scopes, describe_scope | live (no network) | tests/test_intake.py (6) |
| **Open target** (no credentials): sign-in checks → not_applicable, passive checks run | live (no network) | tests/test_intake.py |
| Release zip from allowlist + leak scan; extract into a spaced path, setup, doctor green | live | `scripts/build_release.py` |
| Codex discovers skills/AGENTS.md; runs dry_run + start_engagement from first message | live | codex exec log; run RUN-20261201-193942 |
| Codex drives worker/row/evidence end to end | **awaiting** | Codex usage limit hit after start; same commands passed by hand |
| Detached worker inside Codex `workspace-write` sandbox | **awaiting** | detached worker tested outside Codex only |
| Retest history: plan/record/replay in a separately authorized run, scope refusal, evidence from another run refused, `decide_retest` human-only through the popup path, original finding unchanged after `fixed`, retest report states (html/md/json/docx) | live (demo app, fake popup provider) | tests/test_retest.py |
| `compare_runs`: templated path matching, class differences, findings without retest, read-only, refusal across clients | live (demo app) | tests/test_retest.py |
| Evidence integrity: tampered JSON/PNG evidence and a stale export copy caught by `get_evidence`, `verify_evidence`, `build_report` (html/md/json/docx) | live (demo app) | tests/test_evidence_integrity.py |
| HAR 1.2 import: scope, duplicates, malformed entries, size caps; no cookie/Authorization/token value in any data byte | live (demo app, synthetic HAR) | tests/test_evidence_integrity.py |
| Offline reference lookup (CWE, WSTG, ATT&CK) by ID and keyword; report References row falls back to the CWE name | unit | tests/test_evidence_integrity.py |
| Per-run chat spend cap (`max_usd_per_run`, `max_tokens_per_run`) summed over chats and workers, restart, unknown usage fails closed, shown in `coverage_status` | fake provider server | tests/test_chat_budget_and_workers.py |
| `browser_login` (human-only, hidden from the model): out-of-scope requests aborted except `login_hosts`, in-scope cookies saved in the host-side session jar `manual:<name>`, the operation returns cookie metadata only, no value in any output, log or evidence; `request_browser_login` waiting item. The human step is simulated by filling the form with Playwright | live (demo app, Chromium) | tests/test_chat_budget_and_workers.py |
| Proxy traffic as `traffic` surfaces: query names become cells, values never stored, dedupe and 500-entry cap, CONNECT counted by origin, `proxy_traffic` | live (local HTTP test server) / unit | tests/test_chat_budget_and_workers.py |
| Parallel chat workers (2 to 4): disjoint classes, foreign `record_coverage` refused, concurrent ops without database errors, pause stops all, interrupted workers resume | fake provider server | tests/test_chat_budget_and_workers.py |
| Opt-in flags `import_sessions` / `share_traces`: change the digest and the popup text, inert before approval and when off; captured jar from HAR and Burp items (scope and domain filter, latest value wins, expired dropped), no cookie value in any file outside the session store, jar used by `send_request`, `session_drop` | live (local HTTP test server) | tests/test_optin_sessions_and_traces.py |
| Gained sessions (2.6.3): a `gained:` jar keeps the session a sign-in request is answered with, `session_gained` and `gained_by` name the request, the jar reaches the page behind the sign-in, no cookie value in any output; refused with `gained_session_disabled` before anything is sent when the run is not autonomous or the manifest sets `gained_sessions: false`; the approval text names it only when on | live (demo app) | tests/test_gained_session.py |
| Plain-word secrets (2.6.3): a registered secret that is one short word or number is refused in a request and withheld in output only where it stands as a value; field names, titles, attributes and dict names keep it; a value split across stream chunks is held back | live (demo app) | tests/test_plain_word_secret.py |
| Master approval (2.6.4): the popup's switch, recorded with the authorization; under it state-changing proofs, proof markers and consequential rows are approved at once with no number, each use logged with `mode: master`; off by default, never granted by a popup that cannot show it, gone when the authorization is revoked, kept across a scope amendment that still needs its own popup; the recorded undo sent once with `undo_of`, past the method list only under master approval; a step with no undo recorded with its reason; the report section | live (local site) and fake provider | tests/test_master_approval.py, tests/test_console.py |
| Honest cell states and the engagement summary (2.6.4): four states in `coverage_status` and the report (tested, not applicable, not tested with the reason, open); `needs_session` refused after a lost session; cells recorded before the sign-in keep the run open; the report names the other runs on the target; a report file of an earlier build is written again | live (local site) | tests/test_honest_cells.py |
| Session re-open (2.6.4): `session_reopen` replays the request that gave a gained session or a captured token and signs an account in again; the status warning when the run holds no session; `other_sign_ins` on the request that gained a session; no token or cookie value in any result or event | live (local site) | tests/test_session_reopen.py |
| Token checks (2.6.4): `send_request` takes `token_variant` with a token jar and AIRT builds the changed token (signature changed as the control, signature removed, none algorithm in three casings, expiry removed or extended, a claim set, with or without a signature) and sends it; the token and the variant stay out of every output and file, the jar keeps the original; `token_facts` shows algorithm, claim names and expiry; sweeps send a token session | live (local site) | tests/test_token_variants.py |
| What ran before the target stopped answering (2.6.4): the report section and `target_health` `before_silence` list the last 20 answered requests before a streak of failed requests (path only, no query, body, header or cookie), the class count and other active steps in the five minutes before; a streak that ended shows when; nothing is sent | live (local site) | tests/test_silence.py |
| Script execution proved in the browser (2.6.4): `browser_xss_check` opens the page with a library entry in a query or fragment parameter after a baseline load and reports a dialog or an exposed-function call; `browser_xss_sweep` is resumable over open cells and recorded routes; `browser_xss_watch` reads a stored value; `validate_finding` replays an executed check; entries and values stay out of results and events | live (local site) | tests/test_browser_xss.py |
| XPath injection class (2.6.4): four families, an engine-error detector for Java, .NET, PHP and libxml2 text, a true and false pair for the boolean, sign-in and blind families, a 30-entry hand-written payload file, the sweep with an error and a clean parameter, the playbook, WSTG-INPV-09 and CWE-643 mapping | unit and live (local site, fake answers) | tests/test_xpath_injection.py, tests/test_payloads.py, tests/test_playbook_skills.py |
| Console assessment header (2.6.4): `/state` carries `run_details` (engagement name, target as scheme, host and port only, status, start time) for each run; the header and the tab title name the assessment; the newest running run is preselected, a manual pick is never replaced | live (local site, browser) | tests/test_console.py |
| GraphQL import (2.6.4): `import_graphql` makes one surface per query and mutation from a schema file or one introspection request; arguments are typed parameters with the usual cells; a second call adds nothing; introspection off sends one request and adds nothing; sweeps, access replay and operation-carrying requests land on the operation; a destructive-looking mutation is never swept | unit (local fake endpoint) | tests/test_graphql_import.py |
| GraphQL limits (2.6.4): `graphql_limits` sends fixed `__typename` and `ofType` probes one at a time (aliases, batch, repeats, depth, suggestions, IDE paths, GET and form transport), records each family on the endpoint's graphql cell, reports accepted, rejected or error, sets no verdict, stops when a probe gets no answer and selects no application field | unit (local fake endpoint) | tests/test_graphql_import.py |
| Cookie facts, header match, Host, TRACE (2.6.3): `set_cookie_facts` (length, alphabet, same as last, step, counter or clock) in the result and the evidence with no value; `header_matches`; a `Host` header only with a reserved name or a scope host and never with `follow_redirects`; TRACE in the default methods, DELETE still not | live (demo app) | tests/test_cookie_facts_host_trace.py |
| Test records and the session check (2.6.3): the approval names `test_records` only when on, `authz_status` shows it; `needs_session` is refused once the run holds a session; the guard lets the desktop app's task-list tools run and still closes its session tools | live (demo app) | tests/test_gained_session.py, tests/test_harness_guard.py |
| Effort level in the approval (2.6.3): `Effort: Minimal / Medium / Maximum` from the run budgets, `Custom` when they match no level; the stored approval text and `authz_status` carry it | unit | tests/test_effort_in_approval.py |
| `worker_traces` / `share_note`: other workers' calls redacted and capped, `since` / `worker` / `limit`, notes visible to all workers, audit events, `trace_sharing_disabled`; two fake workers exchange leads and ownership still holds | fake provider server | tests/test_optin_sessions_and_traces.py |
| **Sealed runner** (`runner.mode: docker`): every docker call from one argv builder; `--internal` network, relay to the scope proxy port only, `--cap-drop ALL` / `no-new-privileges` / read-only / tmpfs / uid 1000 / limits, one `/work` mount, no ports, minimal env, `--pull never`; toolbelt `container_path`; `isolation_unavailable` fail closed (no docker, daemon down, image missing, non-internal network, host mode); `isolation: required` + `runner_selftest` within 24 h and same image; docker kill on timeout; cleanup at `complete_run`, `stop`, `runner_cleanup`; doctor; report states the mode | fake `docker` executable, and **live on Docker Desktop 29.9 / Windows 11** (self-test, IP and name leaks blocked, in-scope via proxy, out-of-scope 403, read-only root, uid 1000, cleanup) | tests/test_sealed_runner.py, tests/test_sealed_runner_docker.py |
| **Depth floors** (1.1.0): `test_family` validated and stored, `depth_not_met` names missing families, toolbelt imports count their declared families, legacy `tested_clean` rows migrate as `depth: legacy`, `next` cells with gaps first | live (local HTTP test server) | tests/test_depth_floors_and_critique.py |
| Workflows (`add_workflow`) and the access matrix (`access_matrix`, matrix rules in `record_coverage`) | live (local HTTP test server) | tests/test_depth_floors_and_critique.py |
| Access replay (2.6.4): `access_replay` sends one plain signed-in request of each surface as anonymous and under each other session, records status, length, `same_as_owner` and `denied` on the matrix cell with no body text, returns the pairs that got the owner's answer as leads, skips state-changing and probe requests, asks OPTIONS, tries a GET on a non-GET surface, sends no state-changing variant, and a second call sends nothing new | live (local HTTP test server) | tests/test_access_replay.py |
| Outage containment (2.6.4): a request with no answer is kept as evidence with purpose, class, family and fingerprint; a batch stops at the first unanswered item (`not_sent`, `stopped_at`) and goes one at a time when an item makes the server work; `suspects` in `target_health` and the report; a suspect is refused `preceded_outage`, also in `validate_finding` | unit (fake target) | tests/test_outage_containment.py |
| Pacing: a `send_requests` batch starts at 2 at once, halves on an unanswered request or slowing answers, grows after 25 answered requests up to `budgets.max_concurrency`; items with a session go one at a time; `pace` in the result; `possible_block` in `target_health` | unit (local site) | tests/test_pacing.py, tests/test_send_requests_batch.py |
| Outage recovery: `target_health` with `wait_seconds` waits on the host for the hold's remaining seconds (at most 45 per call) and then probes; `meanwhile` during a hold (report fields, stored answers, related leads); once the target answers again `lifted` lets an unanswered GET that asked no server work go out once more and re-opens its cells blocked with `preceded_outage`; server-work, timing-family and non-GET suspects stay refused, and so does one that began a second silence | unit (fake target, fake clock) | tests/test_outage_recovery.py |
| Progress notes (2.6.4): `progress.note` composes three lines from the run's records and attaches `progress_due` to a result at a new task and every `autonomy.progress_seconds` (0 is off); `progress` op; the built-in chat prints the lines; never on a failing operation or an approval operation, at most 600 characters | unit (fake target, fake clock) | tests/test_progress.py |
| Small fixes (2.6.4): `token:` sessions count in `access_replay`, `access_matrix`, `record_coverage` matrix and the hints; a suspect of a server-work class closes its class and family on the same method and path (`preceded_outage`, a blocked code); `target_health` restart advice for a loopback or private target; `not_sweepable` for stored XSS carries `next` | unit / live (local HTTP test server) | tests/test_access_replay.py, tests/test_outage_containment.py, tests/test_silence.py, tests/test_sweep.py |
| Default sign-ins on forms (2.6.4): `check_default_sign_ins` needs the `default_sign_ins` power (popup tick, refused cleanly without it); `not_a_sign_in` on a search or password-change form; two differing baselines send nothing more; a lockout sign stops the call and later forms are untouched; caps per form, per user and forms per call; a test-account user name is skipped; a working pair with a refusing control and a protected page gives `confirmed` with the password nowhere in the result, events or evidence; a form that accepts any password gives `accepts_any_password`; a body-length difference alone is a lead; the anti-forgery hidden field is carried; `validate_finding` re-runs the check | unit (fake app) | tests/test_default_signin.py |
| Hypothesis ledger (2.6.4): `hypothesis` needs `disprove_if` (15 to 300 characters), a known class and surface; `hypothesis_verdict` enforces evidence for `confirmed` and `killed`, a 20-character note for `killed`, a revisit condition and no evidence for `deferred`; evidence of another run refused; `list_hypotheses` filters by status; the progress Done line shows `ideas open`; the report section "Considered and ruled out" lists killed and deferred ideas and is absent without any | unit | tests/test_hypothesis.py, tests/test_progress.py |
| Impact step (2.6.4): a validated or confirmed finding of a class in `catalog/impact-steps.yaml` keeps `coverage_status` incomplete (`impact_open`) and `complete_run` refuses with `impact_open`; a gained session that answered a later request, a chained finding, `record_impact` (`shown` needs evidence beyond the proof's own; `not_reachable` and `not_permitted` need a 20-character reason) or a stop line closes it; an unlisted class asks nothing; critique gate G12 fails until then; a hard stop still ends the run; the report line "Impact shown" | unit | tests/test_impact_step.py |
| Not applicable is shown (unreleased): `record_coverage` refuses `not_applicable` on a page's cell with `not_shown` until a request of the class reached that cell (a family attempt, a sweep entry, a tool run, an attached request for a class without families, an access pair); a firewall-blocked request does not count; host and service cells and AIRT's automatic closing are unchanged; `cells.not_applicable_by` and the report sentence split automatic, shown and stated | live (local HTTP test server) | tests/test_not_applicable_shown.py |
| Run isolation (unreleased): an engagement record is keyed by its ID and its manifest folder, so two kit folders sharing a data folder keep separate records, approvals and browser state; `create_manifest` refuses with `manifest_in_use` under an open approved run and names it; `start_engagement` warns `other_run_open`; `authz_status.stale` says which manifest changed and when; analyst command `cleanup_runs` lists never-approved idle runs and closes only the ones named | unit | tests/test_run_isolation.py |
| Data folder under a desktop app (unreleased): the folder a write really lands in is resolved (a packaged app redirects `%LOCALAPPDATA%`); every analyst command and `active_not_authorized` message carries `--data-root` when a plain terminal would not reach it; `run_not_found` and `finding_not_found` name the folder searched; a choice input lists its values; `review_finding` returns `read_back` | unit | tests/test_data_root_commands.py |
| Critique gates G1 to G9, scanner findings left out, reviewer conversation with a restricted tool set (reads, critique, finding proposals, report-field edits), "Reviewer checks" in the report | live / fake provider server | tests/test_depth_floors_and_critique.py |
| Escalation brief and `chained_from` chain in the report; `chat.fallback_models` switch on 429, spend counts all models | fake provider server | tests/test_depth_floors_and_critique.py |
| Route provenance (`source` / `traffic` / both) with old-DB migration; `retest` field on findings | live (demo app) / unit | tests/test_evidence_integrity.py |
| **Network scope** (2.1.0): hosts, wildcards, addresses, ranges, ports, exclusions, three asset states, amendments | live (no network) | tests/test_network_scope.py |
| **Gated container firewall**: default-deny rules, pinned names, counted drops; a blocked address is unreachable and the tool cannot lift the rules | unit on every platform; **live** on Docker Desktop (Windows) | tests/test_netgate_firewall.py |
| **Recon operations** (12) and `inventory` | fixture offline; **live against the lab** (dig, nmap, sslscan in the gated container) | tests/test_recon_ops.py, tests/test_lab_live.py |
| **Infrastructure matrix and 13 classes**: surfaces per host and port, depth floors, `recon_incomplete` gating | unit; **live against the lab** | tests/test_recon_inventory.py, tests/test_lab_live.py |
| **Re-check of infrastructure findings** with a control | unit; **live against the lab** (13 true claims validated, 1 false claim rejected) | tests/test_lab_live.py |
| **Approval popup with powers** | stand-in provider in tests; a person clicked the real popup in the two model runs ([BENCHMARK.md](BENCHMARK.md)) | tests/test_recon_powers.py |
| **Guard hook** for Claude Code and Codex | live as a process; it refused one call during a model run inside Claude Code; nothing run inside Codex | tests/test_harness_guard.py |
| **Attack-surface section of the report** | unit; **live against the lab** (both layers, untested assets) | tests/test_report_attack_surface.py, tests/test_lab_live.py |
| **Payload sweep**: `sweep_param` and `sweep_surface` (curated payloads, deterministic detectors, a repeat and a control before anything is called a candidate, no evasion entries) | unit (demo app); **live** in the lab: six planted web issues found without a model, no candidate on five clean parameters; no model run | tests/test_sweep.py, tests/test_lab_live.py |
| **Reach map**: `record_reach` and `reach_map` (reach, access and permission as separate claims for each in-scope asset, assets with no answer, untaken steps, likely decoys), report section, console panel, `reach-map.json` in the session pack | unit; the console test drives a real run; no model run | tests/test_reach.py, tests/test_console_real_run.py |
| **Measured reach**: `vantages` in the manifest and in the approval popup, `measure_reach` (two-pass confirmation, control pair, answered/refused/no_answer/unstable kept apart, decoy marks, one ledger action per address), the map's vantage axis and proof block, the report's Proof column and sweep sentences | unit; **live** in the lab (2026-12-05): a sweep of the outer segment agrees with the port scan, and a sweep from inside the inner segment finds its seven hosts, flags the decoy and shows the core silent; no model run | tests/test_vantage.py, tests/test_reach_probe.py, tests/test_lab_live.py |
| **Lab**: 15 containers, 29 planted issues, an inner segment (one real path, four decoys, a request log), presence checks, scorer, `python lab/bench.py` | **live**: 29 of 29 present and 7 of 7 reach checks pass (2026-12-05); scripted run 16 of 16 infrastructure issues, no false positive, six runs | lab/, tests/test_lab.py, docs/BENCHMARK.md |
| **Model benchmark** on the infrastructure lab, one run each: Claude Opus 5.5 found 15 of 16, Claude Sonnet 5.5 11 of 16, one false positive each | run with a person at the popup; three runs per model, the web targets and a public suite are **not run** | docs/BENCHMARK.md |
| **CI workflow** | **live** on GitHub (Ubuntu and Windows; Python 3.11 to 3.13). [Green run on `6dc0353`](https://github.com/suramya12/airt/actions/runs/47347029713), every job | .github/workflows/ci.yml |
| **Lab workflow** | **live** on GitHub: nightly and on pushes that touch the lab or recon code. [Green run on `6dc0353`](https://github.com/suramya12/airt/actions/runs/47347029721) | .github/workflows/lab.yml |
| **Release workflow** | **live** on GitHub: it has run green twice, from release tags. It refuses a tag whose commit CI did not pass | .github/workflows/release.yml |
| **Pull request gate** | **live**: `main` needs a pull request and the `All checks` job, with no bypass for admins. [Pull request 1](https://github.com/suramya12/airt/pull/1) carried a test that fails on purpose: the merge was blocked and it was closed unmerged | .github/workflows/ci.yml |

## Honest limitations

- **Adapters are tested against fake servers.** No real ZAP daemon, Burp, or newman run has been
  exercised. Burp chaining was tested against a fake upstream proxy, not real Burp or its CA. ZAP
  XML reports from a handoff are stored as text evidence (the importer reads JSON).
- **Approval is a desktop popup, not a cryptographic identity.** AIRT and the model run as the
  same OS user, so a model with write access to the data folder could write an approval record
  directly (fails the spec's "runtime identity alone cannot authorize" bar). Accepted for a
  local single-user tool; every approval is logged and `verify_log` detects mid-log edits. See
  docs/TRUST-BOUNDARY.md.
- **example.com is not a sanctioned scan target.** It is IANA-reserved. All autonomous work
  here used the local demo app and fixtures. Live testing against a real authorized target is
  the analyst's to run.
- Redirect gate probes later hops with an extra GET; add a network-level block as a second
  layer.
- Many PT checklist titles are still unmapped and route to triage/specialist/artifact.
- `run_shell` on plain Windows: proxy-ignoring programs are not blocked, HTTPS paths are not
  visible to the proxy (origin-level check only), commands run as the analyst's OS user. See
  docs/TRUST-BOUNDARY.md. No real pentest tool (sqlmap, ffuf, nuclei) has been run through it yet.
- Sealed runner: live-verified on Windows Docker Desktop only; Linux/macOS Docker not run. The base image is
  pinned by digest.
- `run_shell` gets no session; signed-in payloads go through `send_request`. The worker's own
  sign-in check gives no MFA/CAPTCHA handoff hint.
- Approvals given up front: a unit of a number is spent when AIRT approves the step, also when the model never
  sends it. The chain limit counts the links a model declares with `chained_from`. A recheck of a finding validated
  without a pattern compares the status code only, and the record says so. The Google UDM export follows the
  published field list; no Google SecOps instance has ingested a file.
- Eight ZAP passive plugins (10020, 10021, 10036, 10037, 10038, 10054, 10055, 10202) have no
  matching catalog check, so they don't link to rows.

## Next

[ROADMAP.md](ROADMAP.md) lists what comes after 2.6.3, in order.
