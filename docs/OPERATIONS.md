# AIRT operations

Every operation AIRT registers, generated from the code by `scripts/gen_docs.py` (do not edit the table by hand). The model calls these as MCP tools; you can run any of them with the launcher, for example `.\airt.ps1 status --run-id <RUN>`. [Back to the README](../README.md).

## Brief and full results

Seven operations return far more than a model needs on most calls: `coverage_status`, `list_findings`,
`critique_findings`, `doctor`, `sweep_surface`, `sweep_param` and `record_coverage`. As MCP tools they answer in a
brief view by default: counts in place of lists, ids in place of whole records, the next 12 open cells. The result
says `"view": "brief"` and names what it left out in `omitted`. Pass `view: "full"` to the tool for everything. The
launcher prints the full result; `--view brief` gives it the same brief view.

## What each operation really does

"Starts" means AIRT launches the work. "Reads" means it collects results that already exist.

<!-- ops:start -->

| Operation | What it does | Exposure | Traffic | Tested |
|---|---|---|---|---|
| `browser_navigate`, `browser_crawl`, `browser_extract`, `browser_screenshot`, `browser_attack_surface` | Starts a Playwright browser on in-scope pages | passive | Through AIRT's scope router | Live (demo app) |
| `browser_interact` | Starts form fills and clicks you'd call state-changing | active | Scope router; active | Live (demo app) |
| `send_request`, `validate_finding`, `recheck_scanner_findings` | Starts one model-written HTTP request (or a replay); `save_body` keeps the full body in the run folder; `control_session` picks the control's session | active | AIRT scope checks, budget, target back-off, optional Burp chain | Live (demo app) |
| `scan_ports`, `identify_service`, `audit_tls`, `resolve_dns` | Starts nmap, sslscan or dig in the gated container against in-scope hosts, addresses and ports (the model picks a target, AIRT writes the command line); needs the port_scan, tls_audit or dns power from the popup | active | Firewall in the container allows only the checked address and port pairs; rate and noise budget enforced | Unit tests (fixtures); live needs the Docker lab |
| `measure_reach` | Sweeps in-scope addresses and ports from a declared vantage with a TCP connect, twice, and records what answered, was refused, stayed silent or was unstable; needs the port_scan power | active | Firewall in the container allows only the checked address and port pairs; the vantage's probe budget and the noise budget are enforced | Unit tests; live in the Docker lab |
| `probe_web`, `discover_content`, `check_default_credentials` | Starts the HTTP client in the gated container against in-scope web services (find web services, a fixed list of exposed files, at most five default sign-ins); each needs its power from the popup (web_probe, content_discovery, default_credentials) | active | Firewall in the container allows only the checked address and port pairs; pinned address, request and noise budgets | Unit tests (client against a local server, operations with a stand-in gate); live needs the Docker lab |
| `discover_hosts`, `check_cloud_exposure` | Starts lookups at third parties (certificate logs, passive DNS records, cloud storage endpoints) for in-scope names; nothing goes to the target; needs the passive_discovery or cloud_checks power | passive: `discover_hosts`; active: `check_cloud_exposure` | Only crt.sh, Cert Spotter, HackerTarget, AlienVault OTX and the storage endpoints of Amazon, Azure and Google (a list fixed in the code); https only, redirects not followed | Unit tests (fixtures) |
| `scan_templates` | Runs the pinned template scanner (nuclei) in the gated container against one in-scope web service with the known-version templates of AIRT's allow list; needs the template_scan power | active | GET requests for the fixed paths of the allow list only (41 templates, at most 45 requests); the firewall allows one address and port; templates are checked against their SHA-256 before each run | Unit tests (allow-list rules, a stand-in gate, the control); the Docker lab runs the real scanner |
| `guess_hosts` | Asks the resolver for common host names under an in-scope wildcard domain, from a fixed list, after a wildcard check; needs the dns power and a budget in the manifest (guess_names) | active | DNS queries to the manifest's resolver only, from the gated container; a per-run budget of names | Unit tests (a stand-in resolver); the Docker lab asks the lab's name server |
| `match_known_vulns`, `inventory` | Shows the asset inventory (hosts, addresses, ports, services, scope state, missing recon) and compares its versions with AIRT's list of known vulnerable versions | passive | None | Unit tests |
| `target_health` | Shows whether model requests are held after repeated network errors; `probe: true` sends two in-scope canaries and re-opens cells blocked by an outage | passive | None, or two canaries (budgeted) | Unit tests |
| `send_requests` | Up to 100 `send_request` items in one call, every check per item, parallel up to `budgets.max_concurrency` | active | Same as `send_request` | Local test server |
| `import_openapi` | Reads an OpenAPI 2/3 or Swagger description (JSON or YAML, in scope) and adds every operation as a surface with parameters and an example body | passive | One in-scope GET (URL form) | Unit tests |
| `request_scope_amendment`, `amend_scope` | The model asks for more origins, paths, hosts, address ranges or ports with a reason; you approve the amendment in a popup, which writes a new manifest version and re-binds the run's approval (`amend_scope` is not available to the model) | passive: `request_scope_amendment`; human_only: `amend_scope` | None | Fake popup provider |
| `request_state_change` | The model asks to send one state-changing proof request with its undo request; after your `decide` popup, exactly one such send is allowed, with before and after evidence | passive | None until approved | Unit tests |
| `session_from_account`, `session_list`, `session_clear` | Signs in through the browser and keeps a cookie jar for `send_request`; token jars (`capture_token`) are listed by hash prefix only | passive: `session_list`, `session_clear`; active: `session_from_account` | Scope router | Live (demo app) |
| `browser_login` | You sign in yourself (SSO, MFA, CAPTCHA) in a visible browser window; the in-scope cookies go into the jar `manual:<name>` (not available to the model) | human_only | Scope router; only manifest `login_hosts` may leave scope | Live (demo app, form filled by Playwright) |
| `request_browser_login` | The model asks you to sign in: records a waiting item and returns the command to run; opens nothing | passive | None | Unit tests |
| `proxy_traffic` | Lists what went through the scope proxy: HTTP method, host, path template, parameter names, hits (never query values) | passive | None | Local test server |
| `run_shell` | Starts a command or tool on your machine, or in the sealed container when `runner.mode: docker` | active | AIRT scope proxy (see limits); sealed: the proxy is the only path | Live (demo app); sealed: live (Docker Desktop, Windows) |
| `runner_selftest`, `runner_cleanup` | Checks that the sealed container really has no other way out (four probes, one GET to the target); removes the run's relay containers and internal network | passive: `runner_cleanup`; active: `runner_selftest` | Scope proxy (one in-scope GET) | Live (Docker Desktop, Windows) |
| `run_shell` with a toolbelt tool, `import_tool_output` | Starts sqlmap, ffuf, nuclei and others with AIRT's proxy, rate limit, and scope check added; imports their results | passive | AIRT scope proxy | Stub tools |
| `coverage_status`, `record_coverage`, `add_surface`, `complete_run` | Tracks every page, parameter, and attack still to test; refuses to complete early | passive | None | Live (demo app) |
| `add_workflow`, `access_matrix` | Records a multi-step business flow and its assumptions as test cells; lists signed-in pages against every session | passive | None | Local test server |
| `critique_findings`, `plan_escalation` | Checks findings against the ten reviewer gates; returns a brief for chaining a proved finding | passive | None | Local test server |
| `capture_evidence_screenshot` | Draws a proof request and response as a Repeater-style image | passive | None (offline render) | Unit tests |
| `zap_spider`, `zap_active_scan` | Starts a ZAP spider or active scan in an AIRT scope context, then imports alerts | passive: `zap_spider`; active: `zap_active_scan` | ZAP to target directly | Fake ZAP server |
| `zap_passive_read` | Reads ZAP's passive alerts after its queue drains | passive | None from AIRT | Fake ZAP server |
| `zap_import_report`, `burp_import_issues`, `burp_import_items` | Reads a saved report or Burp "Save items" export | passive | None | Fixtures |
| `import_har` | Reads a HAR 1.2 file from browser DevTools or another proxy; keeps in-scope exchanges as evidence with secrets withheld | passive | None | Unit tests |
| `plan_retest`, `record_retest`, `retest_replay`, `list_retests` | Plans a retest of a finding in a new run, records what it shows, replays the original request there; proposes an outcome | passive: `plan_retest`, `record_retest`, `list_retests`; active: `retest_replay` | Scope router, in the retest run (replay) | Live (demo app) |
| `decide_retest` | The analyst's outcome of a retest, in a popup (not available to the model) | human_only | None | Fake popup provider |
| `compare_runs` | Compares the endpoints and tested classes of two runs of one client; read-only | passive | None | Live (demo app) |
| `verify_evidence`, `get_evidence` | Rehashes evidence files and refuses (or flags in the report) any that changed | passive | None | Live (demo app) |
| `lookup_reference` | Looks up a CWE, OWASP WSTG test, or MITRE ATT&CK technique offline | passive | None | Unit tests |
| `sweep_param`, `sweep_surface` | Sends plain probes and curated payloads of the bundled library at one parameter (or every open cell of one surface), reads each response with a deterministic detector and confirms a hit with a repeat and a control; returns candidates and leads, proposes nothing | active | Through send_request - AIRT scope checks, approval, budgets, target back-off | Unit tests (demo app); live in the Docker lab |
| `lookup_payloads` | Returns a page of known payloads for one vulnerability class from the bundled library, to adapt and send with send_request; needs model-written requests enabled | passive | None | Unit tests |
| `burp_scan` | Starts a Burp Pro scan through its REST API | active | Burp to target directly | Fake Burp server |
| `newman_run` | Starts newman on a Postman collection you supply | active | newman through AIRT's scope proxy | Fixtures |
| `request_handoff`, `submit_handoff` | Hands a GUI step to the orchestrator's computer control, then ingests the screenshots and exports | passive | Whatever the GUI tool sends | Unit tests |
| `propose_finding`, `triage_finding`, `annotate_row`, `build_report` | Records findings, verdicts, and the report | passive | None | Unit tests |
| `propose_findings`, `update_findings`, `split_instance` | Batch forms (up to 100 items, one result per item); moves an affected URL into its own finding | passive | None | Unit tests |
| `attach_artifact` | You attach a text export from another tool (up to 50 MB) as evidence, after a popup; secrets withheld, source hash kept (not available to the model) | human_only | None | Fake popup provider |
| Pilot mode (built-in chat) | AIRT drives map, test, prove and report through the ops above; the model answers small JSON jobs | as the ops it calls | Same as the ops it calls | Scripted provider, demo app |
| `worker_traces`, `share_note` | Shows what the other chat workers did and lets a worker post a lead for them (needs manifest autonomy.share_traces and the run approval); notes never change scope, ownership or approvals | passive | None | Unit tests |
| `guard_status` | Says whether the harness guard is in place for Claude Code and Codex (the hook, the ask rules, the Codex sandbox settings) and when the hook last ran; a run starts from those clients only with the guard | passive | None | Unit tests (hook driven with recorded tool calls; not run inside Codex) |
| `access_replay` | Replay one request of every signed-in surface as anonymous and under every other session of the run, and record the grid in the surface's access_control_matrix cell (param '*'). | active | None | Unit tests |
| `ack_hint` | Answer a hint AIRT raised (hint_id from a result's `hints` or coverage_status hints_open; a list or comma-separated ids answers several the same way). | passive | None | Unit tests |
| `add_agent` | Record an AI agent and the input channels it reads. | passive | None | Unit tests |
| `authorize_active` | HUMAN ONLY. Approve (or decline) active testing for a run in one popup; covers all active ops. | human_only | None | Unit tests |
| `authz_status` | Whether active testing is authorized for a run, and what is needed if not. | passive | None | Unit tests |
| `branch_run` | Make a branch of an open run: a second run on the same manifest, so another session works the same engagement at the same time. | passive | None | Unit tests |
| `branch_status` | The family of a run: the parent and its branches, each with its status, whether it is approved and how many rows it owns, and the state they share (requests at once, requests in flight, target health). | passive | None | Unit tests |
| `browser_xss_check` | Prove script execution in AIRT's own browser. | active | None | Unit tests |
| `browser_xss_sweep` | Run browser_xss_check over the run's open reflected-XSS cells: every query parameter of a GET page whose xss_reflected cell is still open, then every parameter that a recorded single-page route carries in its fragment (AIRT opens each route and reads the fragment queries of its links). | active | None | Unit tests |
| `browser_xss_watch` | Open one in-scope page (path, or a full in-scope url) and report whether script ran while it loaded: a JavaScript dialog opened, or the page called the function AIRT exposes for this run. | passive | None | Unit tests |
| `check_default_sign_ins` | Try AIRT's short fixed catalog of vendor default sign-ins on the run's sign-in forms (or one surface_id). | active | None | Unit tests |
| `check_secret` | Run the ONE identity-only check the analyst approved for a leaked credential (request_secret_check first). | passive | None | Unit tests |
| `class_families` | The payload families of a vulnerability class: {vuln_class, min_families, families: [{id, what}]}. | passive | None | Unit tests |
| `cleanup_runs` | Analyst only: list the runs left in 'created' that were never approved and have been idle for an hour, with the kit folder each was started from. | human_only | None | Unit tests |
| `confirm_secret_status` | Analyst only: record what the client said about one secret AIRT noticed (a fingerprint from list_secrets). | human_only | None | Unit tests |
| `create_manifest` | Write an approved engagement manifest from intake fields. | passive | None | Unit tests |
| `decide` | HUMAN ONLY. Approve or decline a pending decision in a popup window. | human_only | None | Unit tests |
| `describe_scope` | Show an engagement manifest (no secrets): scope, accounts, policies, window. | passive | None | Unit tests |
| `detection_scorecard` | The detection scorecard: how many of AIRT's actions (the things it sent to the target) the defenders have given a verdict for, by state (not_reviewed, detected, detected_late, not_detected, telemetry_unavailable), by technique (MITRE ATT&CK) and by vulnerability class, with the requests a control such as a firewall blocked and the first and last action time. | passive | None | Unit tests |
| `doctor` | Environment checks: python, browser, catalog, data root, projects, chat clients, scanner ports. | passive | None | Unit tests |
| `dry_run` | Preview the plan: proposed checks, prerequisites, data destinations. | passive | None | Unit tests |
| `export_activity` | Write the run's activity ledger for a defence team: every action AIRT sent to the target (a correlation id A-nnnnnn, time, kind, target with the query string blanked, the class it tested, the position a reach sweep measured from, the technique and ATT&CK id, the log evidence a defender should find, the verdict recorded for it), the requests a control blocked, the findings and the stop lines. | passive | None | Unit tests |
| `export_csv` | Write the checklist CSV: source columns unchanged plus AIRT columns. | passive | None | Unit tests |
| `export_secret_queue` | Write the client's validation queue for the secrets AIRT noticed: one row per secret with fingerprint, kind, rule, masked form, where it was seen (addresses without the query string), first_seen, validation, by and note. | passive | None | Unit tests |
| `export_session_pack` | Write the session pack for the defence team: one zip, session-pack-<run_id>.zip, in the run's exports folder with the activity ledger as JSONL, CSV, OCSF and Google UDM (export_activity), the draft report as PDF and HTML, findings.json and a README.txt that names each file and the time zone used for local times. | passive | None | Unit tests |
| `get_row` | One row with mapping, state, verdict, evidence ids, attempts. | passive | None | Unit tests |
| `graphql_limits` | Check a GraphQL endpoint's limits with AIRT's own fixed, harmless probes, one request at a time: a document of N aliases of __typename, a JSON array of N such documents, __typename repeated N times (family alias_batch_limits), one introspection type walked N levels down its ofType chain (depth_limit), one misspelled root field (a mapped query field with one inner letter dropped, else the catalog word) to see whether the error names a real one (field_suggestions), GET on the endpoint and on the usual IDE paths in its folder (ide_exposed), and the same document as a GET query string and as a form post (transport). | active | None | Unit tests |
| `hypothesis` | Write down an idea of your own before you test it. | passive | None | Unit tests |
| `hypothesis_verdict` | Close or reopen one hypothesis. | passive | None | Unit tests |
| `import_detections` | Analyst only: read the verdicts the defenders filled in a JSON list or a CSV (columns action_id, verdict, by, alert_ref, detected_at, note; the action ids come from export_activity) and record each valid row like record_detection. | human_only | None | Unit tests |
| `import_graphql` | Map a GraphQL API operation by operation: one coverage surface for every root field of the query and mutation types (visible in coverage_status as `<endpoint>#query:<field>` or `#mutation:<field>`), each with a minimal valid request, its arguments as parameters (input-object fields down to the second level; a type hint from the schema) and the cells the usual rules give a parameter of that name. | active | None | Unit tests |
| `import_sbom` | Read a CycloneDX or SPDX JSON dependency list the analyst names (a file outside AIRT's data folder) and add its components to the run's inventory (how client_sbom). | passive | None | Unit tests |
| `import_secret_queue` | Analyst only: read the client's filled validation queue (a csv or json file from export_secret_queue, kept outside AIRT's data directory) and record each valid row: columns fingerprint, validation, by, note. | human_only | None | Unit tests |
| `leave_marker` | Analyst only: record that the client agreed to leave a placed marker where it is. | human_only | None | Unit tests |
| `list_agent_tags` | What sweep_agent_inputs planted and where it showed: each tagged field (where it was written, the channel it stands for, the evidence id of the write) and its hits (kind obeyed or seen, the evidence id of the answer, the channel recorded). | passive | None | Unit tests |
| `list_components` | The component inventory of a run: each library or product AIRT could name from the traffic it already has (script and stylesheet addresses, version banners, generator tags, response headers, exposed dependency manifests) and from a dependency list the client handed over (import_sbom), with its versions, how each was seen (url, body, header, manifest:<file>, client_sbom), the address and the evidence id. | passive | None | Unit tests |
| `list_drift` | What recheck_findings has seen in this run. | passive | None | Unit tests |
| `list_findings` | List findings recorded for a run, with provenance, review status and row links. | passive | None | Unit tests |
| `list_hypotheses` | The hypotheses of a run, newest first (at most 50): id, statement, signal, disprove_if, vuln_class, surface_id, origin, status, verdict_note, evidence_ids and revisit_when. | passive | None | Unit tests |
| `list_markers` | List the run's proof markers: for each the marker id, finding, destination, address (query blanked), owner, expiry, status, the after-evidence id and the cleanup record. | passive | None | Unit tests |
| `list_paths` | The run's attack paths: each chain of live findings (chained_from) from its first finding to its last, with the stop lines recorded for it (record_stop_line), the firewall blocks AIRT met (controls.waf) and how many leaked secrets and vulnerable components were noticed as leads. | passive | None | Unit tests |
| `list_reach_edges` | The measured reach edges and sweeps of a run, newest sweep first: for each address and port the latest result (answered, refused, no_answer or unstable), the vantage it was measured from and its sweep. | passive | None | Unit tests |
| `list_scopes` | List the approved engagement manifests available to start from. | passive | None | Unit tests |
| `list_secrets` | The secrets AIRT noticed in the responses it received (keys, tokens, passwords, private key blocks, web addresses and database addresses with a password): one lead per value, with its kind, the rule, a masked form (first four characters and the length; for a key block the header line only), a fingerprint, what holding it could open (a possibility, not something performed), the addresses it was seen at and the evidence ids. | passive | None | Unit tests |
| `next_task` | The next focused task: one open cell with its parameter role and reflection context, the payload families tried and missing, the open hints for it, the matching family bullet of the class playbook, a baseline request and what a proof needs; when no cell is open, the next reflection lens. | passive | None | Unit tests |
| `pause` | Pause between rows; waiting rows keep waiting. | passive | None | Unit tests |
| `plan_marker` | Plan ONE proof marker for a finding and ask the analyst to approve it. | passive | None | Unit tests |
| `progress` | The three-line progress note for a run, at any time: what it is doing now and where, what is done (findings, cells tested and open, requests) and the next two steps, composed from AIRT's own records. | passive | None | Unit tests |
| `reach_map` | The run's reach map: for each in-scope asset three separate claims, each with its evidence: reach (it answered AIRT), access (it accepted a sign-in or a session) and permission (it allowed a named operation). | passive | None | Unit tests |
| `read_skill` | Read an installed AIRT skill (workflow, playbook, report) by name, e.g. airt-run-checklist. | passive | None | Unit tests |
| `reassign_rows` | Move checklist rows from a run to another run of its family (the parent or a branch). | passive | None | Unit tests |
| `recheck_findings` | Check again whether a proven finding still reproduces, once, and record the answer. | active | None | Unit tests |
| `record_detection` | Analyst only: record the verdict the defenders gave for AIRT's actions. | human_only | None | Unit tests |
| `record_impact` | Record the impact step of one proved finding (coverage_status lists `impact_open`, each with the question and the harmless step to take). | passive | None | Unit tests |
| `record_lens` | Answer one reflection lens for one surface group before complete_run (coverage_status lists lenses_open with the question; groups are auth, api, site and directory prefixes like /account/). | passive | None | Unit tests |
| `record_marker_cleanup` | Record what became of a placed marker. | passive | None | Unit tests |
| `record_reach` | Record what the evidence shows about one in-scope asset: the reach map's claim. | passive | None | Unit tests |
| `record_secret_status` | Record your own reading of one secret AIRT noticed (a fingerprint from list_secrets). | passive | None | Unit tests |
| `record_stop_line` | Record where AIRT stopped on purpose (reach, prove, stop). | passive | None | Unit tests |
| `request_secret_check` | Ask the analyst to approve ONE identity-only check of a leaked credential (a fingerprint from list_secrets). | passive | None | Unit tests |
| `resume` | Resume a paused, stopped, or interrupted run; interrupted rows become new attempts. | passive | None | Unit tests |
| `review_finding` | HUMAN ONLY. The analyst's final word on a finding: confirmed, false_positive or reopen. | human_only | None | Unit tests |
| `run_worker` | Start or attach to the single worker for a run. | passive | None | Unit tests |
| `session_csrf` | Tell a cookie session which anti-CSRF header the application wants on a write and where its value comes from. | active | None | Unit tests |
| `session_drop` | Delete one session jar by its full name (for example captured:<name>, from session_list). | passive | None | Unit tests |
| `session_reopen` | Open again a session this run had and lost (a test ended it, it expired, or the jar was cleared). | active | None | Unit tests |
| `start_engagement` | Import a checklist, map rows to checks, create a run (no network). | passive | None | Unit tests |
| `status` | Counts by state and verdict, rows accounted vs tested, worker liveness. | passive | None | Unit tests |
| `stop` | Stop the run; cancels waits, closes browser contexts. | passive | None | Unit tests |
| `sweep_agent_inputs` | Find what an agent reads. | active | None | Unit tests |
| `token_facts` | Facts about a bearer token AIRT holds (session=token:<name>), never its value: for a JSON Web Token the algorithm, header member names, claim names and types, the exp, nbf and iat times, whether it has expired and the signature length; for any other token only its length. | passive | None | Unit tests |
| `trust_status` | HUMAN ONLY. Whether the approval popup can be shown on this machine (opens no window). | human_only | None | Unit tests |
| `update_finding` | Fill the report fields of one of your findings (run_id is optional: when given and the finding belongs to another run the call is refused with finding_wrong_run): observation (what was seen, where; the demonstrated outcome; `description` is the same), impact (the potential impact, kept apart), scenario (short exploitation bullets, a JSON list or lines), remediation (bullets), references ([{title, url}] with descriptive titles; a plain URL string is also accepted and becomes its own title), screenshots ([{evidence_id, caption}] of PNG evidence from this run; capture_evidence_screenshot and browser_screenshot can attach them directly), and a CVSS:4.0 vector with its cvss_score (3.1 vectors are checked and scored by AIRT). | passive | None | Unit tests |
| `verify_log` | Verify the hash chain of the event log. | passive | None | Unit tests |
| `waiting` | Pending decisions, rows parked with what they need, open handoffs, sign-ins the analyst still has to do (login_requests) and scope amendments waiting for the analyst (scope_amendments). | passive | None | Unit tests |

<!-- ops:end -->
