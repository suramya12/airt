# AIRT build status

Updated 2026-12-05. v2.6.0 (claim levels and gate G11, reach/access/permission on stop lines, the reach map with measured sweeps from declared positions, the credential validation queue, leaked keys masked in stored evidence, the opt-in identity check, opt-in proof markers, the detection scorecard with its activity export, the console's Command view, approvals given up front with a number each, the chain limit, rechecks of proved findings, the session pack with OCSF and UDM exports, and the TSUBA console; on top of 2.5.0: firewall-block detection, component inventory with known-vulnerable leads, masked leaked-secret leads, stop-line records and attack paths in the report, impact-first order, five more stack packs, console Go and host mapping, the lab's inner segment; on top of 2.1.0: network scope, recon operations, gated container firewall, infrastructure classes, attack-surface report, guard hook, lab and scorer). No model has driven 2.5.0 or 2.6.0 against the lab yet: the benchmark numbers are from 2.1.0. Resume work from "Next" below; the package table is in [ROADMAP.md](ROADMAP.md).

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
| **Coverage gate**: surface/frontier/cell matrix from crawl and recon, record_coverage rules, coverage_status, complete_run, Claude Code Stop hook and API-chat auto-continue with release valves | live (demo app) + unit | tests/test_coverage_report.py, test_field_fixes.py |
| **Per-finding report**: html/pdf/docx/md/json/sarif, nine-row table per finding, numbered figures, affected-URL instances, draft vs final, portable (no local paths) | live (demo app) | tests/test_coverage_report.py, test_report_rendering.py |
| **Built-in chat** (`airt ui`, launcher menu): provider wizard (OpenRouter, Anthropic, OpenAI, Gemini, Groq, DeepSeek, Mistral, Ollama, LM Studio, custom), keychain-only keys, same tool set as MCP, coverage-gate auto-continue, spend caps, loopback UI with token + Host/Origin checks, no approve route | fake provider servers + headless Chromium | tests/test_builtin_chat.py |
| **Toolbelt** through run_shell: proxy flag, rate limit, scope check on URL args, forbidden flags, nuclei -no-interactsh, import_tool_output | stub tools | tests/test_toolbelt.py |
| **Computer-control handoff**: request/submit, drop-folder only, PNG/JPEG/Burp XML/ZAP JSON ingest, popup title fixed | unit | tests/test_sessions_burp_handoff.py |
| Open target end to end via worker; worker crash surfaces in status; `@file`, `--args-file`, `--header`, `shell: none` | live (demo app) | tests/test_worker_startup.py, test_doctor_and_launchers.py |
| **Burp** issue import + scan; HSTS/TLS-cookie mapped, offsite dropped | fixture | tests/test_adapters_burp.py (6 w/ postman) |
| **Postman/newman** run; failed assertions recorded (unmapped, no CWE) | fixture | tests/test_adapters_postman.py |
| **Browser** navigate / crawl / extract (passive) + interact (active) | live (demo app) | tests/test_browser.py (4) |
| Crawl refuses offsite + state-changing links; URLs stored without query/fragment | live (demo app) | tests/test_browser.py |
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
| `worker_traces` / `share_note`: other workers' calls redacted and capped, `since` / `worker` / `limit`, notes visible to all workers, audit events, `trace_sharing_disabled`; two fake workers exchange leads and ownership still holds | fake provider server | tests/test_optin_sessions_and_traces.py |
| **Sealed runner** (`runner.mode: docker`): every docker call from one argv builder; `--internal` network, relay to the scope proxy port only, `--cap-drop ALL` / `no-new-privileges` / read-only / tmpfs / uid 1000 / limits, one `/work` mount, no ports, minimal env, `--pull never`; toolbelt `container_path`; `isolation_unavailable` fail closed (no docker, daemon down, image missing, non-internal network, host mode); `isolation: required` + `runner_selftest` within 24 h and same image; docker kill on timeout; cleanup at `complete_run`, `stop`, `runner_cleanup`; doctor; report states the mode | fake `docker` executable, and **live on Docker Desktop 29.9 / Windows 11** (self-test, IP and name leaks blocked, in-scope via proxy, out-of-scope 403, read-only root, uid 1000, cleanup) | tests/test_sealed_runner.py, tests/test_sealed_runner_docker.py |
| **Depth floors** (1.1.0): `test_family` validated and stored, `depth_not_met` names missing families, toolbelt imports count their declared families, legacy `tested_clean` rows migrate as `depth: legacy`, `next` cells with gaps first | live (local HTTP test server) | tests/test_depth_floors_and_critique.py |
| Workflows (`add_workflow`) and the access matrix (`access_matrix`, matrix rules in `record_coverage`) | live (local HTTP test server) | tests/test_depth_floors_and_critique.py |
| Critique gates G1 to G9, scanner findings left out, reviewer conversation with a restricted tool set (reads, critique, finding proposals, report-field edits), "Reviewer checks" in the report | live / fake provider server | tests/test_depth_floors_and_critique.py |
| Escalation brief and `chained_from` chain in the report; `chat.fallback_models` switch on 429, spend counts all models | fake provider server | tests/test_depth_floors_and_critique.py |
| Route provenance (`source` / `traffic` / both) with old-DB migration; `retest` field on findings | live (demo app) / unit | tests/test_evidence_integrity.py |
| **Network scope** (2.1.0): hosts, wildcards, addresses, ranges, ports, exclusions, three asset states, amendments | live (no network) | tests/test_network_scope.py |
| **Gated container firewall**: default-deny rules, pinned names, counted drops; a blocked address is unreachable and the tool cannot lift the rules | unit on every platform; **live** on Docker Desktop (Windows) | tests/test_netgate_firewall.py |
| **Recon operations** (12) and `inventory` | fixture offline; **live against the lab** (dig, nmap, sslscan in the gated container) | tests/test_recon_ops.py, tests/test_lab_live.py |
| **Infrastructure matrix and 13 classes**: surfaces per host and port, depth floors, `recon_incomplete` gating | unit; **live against the lab** | tests/test_recon_inventory.py, tests/test_lab_live.py |
| **Re-check of infrastructure findings** with a control | unit; **live against the lab** (13 true claims validated, 1 false claim rejected) | tests/test_lab_live.py |
| **Approval popup with powers** | stand-in provider; **awaiting** a person clicking the real popup with the new tick boxes | tests/test_recon_powers.py |
| **Guard hook** for Claude Code and Codex | live as a process; **awaiting** a refusal watched inside Claude Code; nothing run inside Codex | tests/test_harness_guard.py |
| **Attack-surface section of the report** | unit; **live against the lab** (both layers, untested assets) | tests/test_report_attack_surface.py, tests/test_lab_live.py |
| **Reach map**: `record_reach` and `reach_map` (reach, access and permission as separate claims for each in-scope asset, assets with no answer, untaken steps, likely decoys), report section, console panel, `reach-map.json` in the session pack | unit; the console test drives a real run; no model run | tests/test_reach.py, tests/test_console_real_run.py |
| **Measured reach**: `vantages` in the manifest and in the approval popup, `measure_reach` (two-pass confirmation, control pair, answered/refused/filtered/unstable kept apart, decoy marks, one ledger action per address), the map's vantage axis and proof block, the report's Proof column and sweep sentences | unit; **live** in the lab (2026-12-05): a sweep of the outer segment agrees with the port scan, and a sweep from inside the inner segment finds its seven hosts, flags the decoy and shows the core silent; no model run | tests/test_vantage.py, tests/test_reach_probe.py, tests/test_lab_live.py |
| **Lab**: 15 containers, 29 planted issues, an inner segment (one real path, four decoys, a request log), presence checks, scorer, `python lab/bench.py` | **live**: 29 of 29 present and 7 of 7 reach checks pass (2026-12-05); scripted run 16 of 16 infrastructure issues, no false positive, six runs | lab/, tests/test_lab.py, docs/BENCHMARK.md |
| **Model benchmark** on the infrastructure lab, one run each: Claude Opus 5.5 found 15 of 16, Claude Sonnet 5.5 11 of 16, one false positive each | run with a person at the popup; three runs per model, the web targets and a public suite are **not run** | docs/BENCHMARK.md |
| **CI workflow** | **live** on GitHub (Ubuntu and Windows; Python 3.11 to 3.13). [Green run on `6dc0353`](https://github.com/suramya12/airt/actions/runs/47347029713), every job | .github/workflows/ci.yml |
| **Lab workflow** | **live** on GitHub: nightly and on pushes that touch the lab or recon code. [Green run on `6dc0353`](https://github.com/suramya12/airt/actions/runs/47347029721) | .github/workflows/lab.yml |
| **Release workflow** | **awaiting**: never run on GitHub (no tag yet). It refuses a tag whose commit CI did not pass | .github/workflows/release.yml |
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

## Next (in order)

The first items are the open proofs of 2.5.0 and 2.6.0 (details per package in [ROADMAP.md](ROADMAP.md)):

- Drive 2.6.0 with a model: the identity check, a proof marker with its undo, a scorecard filled from a defence
  team's file, the approvals given up front, a recheck of a finding the defenders fixed, and the session pack have
  unit tests and no model run. The identity check has never called a real provider.
- Run the XBOW validation benchmarks with `lab/xbow.py`: the adapter has unit tests, and no challenge has been
  built or run.

- Drive 2.5.0 with a model against the lab and against a web application behind a firewall, and fix what the runs
  show: firewall labelling, component leads, secret leads and stop-line records have unit tests and no model run.
- Score the lab's outdated library and leaked key with a model run: `lab/verify.py` shows both present, and no
  model has reported them yet.
- A reach claim cites evidence of the run. AIRT checks that the asset is in scope and that the evidence belongs to
  the run; it does not check that the evidence came from that asset. The reviewer reads the evidence.
- Drive the reach map with a model: `record_reach`, `measure_reach` and `reach_map` have unit tests, two live
  lab sweeps and no model run. A sweep measures only from a position the client provisioned: the lab's inner
  segment is mapped by placing AIRT inside it, never by sending requests through a system AIRT got into
  ([DESIGN-reach.md](DESIGN-reach.md)).
- Reach from a remote position: the `ssh` and `runner` transports answer `vantage_unavailable`, so a second
  vantage is declared and approved but not yet measured from. Config-derived reach and the disagreement finding
  are not built either; a config edge may never say reachable.
- Run a strong and a small model three times per target in the lab (the analyst clicks the approval popup for
  each run), and a public benchmark suite; publish the numbers in [BENCHMARK.md](BENCHMARK.md).
- Click the real approval popup with the recon powers, and watch a guard refusal inside Claude Code and Codex.

0. Roadmap 0.8 to 1.1 is complete: evidence integrity and HAR intake (0.8), retest history (0.9), run budgets, analyst
   browser sign-in, proxy traffic and parallel chat workers (0.10), sealed shell runner, live on Windows Docker Desktop
   (1.0), depth floors, 38 class playbooks, framework packs, workflows, access matrix, critique gates, escalation and
   model fallback (1.1).
1. Pilot mode with a live free model (OpenRouter) on the demo app and one vulnerable app; P13 agentic hints,
   reflection lenses and work packets; the benchmark (top-tier against mid-tier models).
2. First live run of the built-in chat with a paid provider (workers, reviewer, fallback on a real 429).
3. Sealed runner on Linux and macOS Docker.
4. Live adapter runs: one real ZAP passive+active, one Burp scan, one newman collection, each against the demo or an
   authorized target; confirm findings map and scope-drop as in fixtures.
5. Triage catalog for remaining checklist titles; specialist result import.
6. Stronger approval path (org channel or OS key signature) for non-demo use; manifest signing.
7. Verify `airt mcp` inside Claude Code and Codex end to end on an authorized target.
8. Catalog checks for CSP, X-Frame-Options, X-Content-Type-Options, server banners, SameSite.
9. Live run of sqlmap / ffuf / nuclei through `run_shell` in the sealed runner against the demo app.
