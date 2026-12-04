# AIRT design (v0.1)

Historical design note. For current paths, operations and arguments see `ARCHITECTURE.md`, `OPERATIONS.md` and `GUIDE.md`.

AIRT is a deterministic assessment engine with a thin chat surface. The model interprets the
analyst, picks registered operations, and explains evidence. Code owns scope, execution,
approvals, state, and verdicts.

```
 analyst ── chat ──> model host (Codex CLI session, or org API host via bridge)
                         │  typed operations only (airt/ops.py registry)
                         ▼
   airt CLI (JSON out) ── ops registry ── store (SQLite, per-user data root)
                                   │
                         worker (detached, one per run, lock in DB)
                                   │
                  browser adapter (Playwright, scope-enforcing router)
                                   │
                          approved application only
```

## 1. Layout

```
airt/                       Python package (3.11+)
  ops.py                    operation registry: name -> (input schema, output schema, fn)
  cli.py                    `airt <op> --args-json` and human subcommands; prints JSON
  checklist/importer.py     CSV / JSON / XLSX -> normalized rows
  checklist/mapping.py      row -> check matching (title + aliases, never category alone)
  catalog/checks/*.yaml     versioned declarative check definitions
  catalog/taxonomy/owasp-top10-2021.yaml
  scope.py                  manifest load/validate, URL + time + budget gate
  credentials.py            alias -> secret resolution on host (env / file refs)
  redact.py                 secret registry + text/JSON redaction
  browser/adapter.py        Playwright context per engagement, router enforcing scope
  browser/journeys.py       declarative journey runner (goto/fill/click/wait/expect)
  checks/*.py               verdict logic per check kind
  store.py                  SQLite schema + transactional helpers
  evidence.py               sanitized evidence by id + sha256
  auditlog.py               append-only hash-chained events + verify
  worker.py                 background run loop, checkpoints, pause/stop
  decisions.py              proposals + trusted approval verification
  export/                   checklist CSV, findings.json, events.jsonl, report.html
  bridge/server.py          HTTP bridge exposing the ops registry (API mode)
  bridge/client.py          reference chat client (OpenAI-compatible endpoint)
demo/app.py                 local demo application (stdlib, HTTPS self-signed)
projects/demo/              example project: manifest, journeys, policies, aliases
.agents/skills/*/SKILL.md   Codex skills
AGENTS.md                   runtime rules for the model
```

## 2. Data root

`AIRT_DATA_ROOT` env or `--data-root`, else per-user: Windows `%LOCALAPPDATA%\AIRT`,
macOS `~/Library/Application Support/AIRT`, Linux `${XDG_DATA_HOME:-~/.local/share}/airt`.
Contains `airt.db`, `evidence/<sha256[:2]>/<sha256>.json|.png`, `profiles/<engagement>/`,
`exports/<run_id>/`. Not inside the kit by default; portable setup defaults it to `.data` in the kit when no
`data_root` is set.

## 3. Checklist import

Input: any filename; `.csv`, `.json` (list of objects), `.xlsx` (the workbook's active sheet).
Column mapping (project file or defaults) maps logical fields to source headers:
`title, severity, category, cwe, status, observation`. Header match = strip + casefold.
Defaults match the example: `Testcase Description | Severity | Owasp Top 10 Category (2021) |
CWE ID | Status (Pass/Fail/In progress) | Observation`. Unnamed/unknown columns are kept
verbatim under their original header (empty header -> `__col<N>`).

NormalizedRow:
```
row_id        "R002".. = spreadsheet row number (header is row 1), zero-padded 3
source_index  int
title         stripped text (original kept in fields)
fields        ordered {original_header: original_value}  (exact, untouched)
taxonomy      {edition: "OWASP Top 10:2021", code: "A01"|None, label: raw}
prior         {status, observation}  (historical input, never the current verdict)
```
Revision = sha256 of file bytes; stored in `inputs`. Imported text is data: never
interpolated into prompts as instructions; HTML-escaped and formula-guarded on export.

## 4. Check catalog and mapping

`airt/catalog/checks/<check_id>.yaml`:
```
id: cookie-httponly            version: 1
kind: live | artifact | specialist
match: {titles: ["Testing for Cookie without HTTPOnly Flag"], aliases: []}
taxonomy: {edition: "OWASP Top 10:2021", codes: [A02, A05]}   # informational only
prerequisites: [manifest.session_cookie, account_role: user]
journey: sign_in            # named journey from the project
policy_key: session_cookie  # project policy consulted
expected: "designated session cookie has HttpOnly"
verdict_rule: "pass if httponly==true; fail if false; inconclusive if cookie not observed"
evidence_fields: [route, build, account_alias, cookie_name, attributes]
```
Mapping: normalize (casefold, collapse whitespace, strip punctuation at ends). A row maps to
a check only if its normalized title equals a title/alias in the check or in the project's
`aliases.yaml`. Category membership never selects a check. Unmatched rows -> `unmapped`
(visible, not assessed, reason "no registered check; needs analyst triage").
Specialist rows: `catalog/specialist.yaml` lists titles routed to specialist review
(e.g. SQL Injection); they can link an imported result with provenance.

## 5. State model (SQLite)

Tables: `engagements, inputs, runs, rows, attempts, evidence, decisions, events, workers`.
- run: `run_id` (`RUN-YYYYMMDD-HHMMSS-xxxx`), engagement, manifest digest, input revision,
  build, status (`created|running|paused|stopping|stopped|finished|interrupted`).
- row state: `queued|running|waiting|finished|interrupted|not_applicable`.
- row verdict: `pass|fail|inconclusive|not_assessed`, plus `reason`, `needs`
  (what evidence/decision resolves it), `prior_status`, `evidence_ids` (json list).
- attempts: one per execution; `started_at, ended_at, outcome`. An attempt left `running`
  at worker start becomes `interrupted` (never success); completed rows are not re-run.
- All state changes in one transaction with the matching event row.

## 6. Scope

Manifest `projects/<p>/engagements/<scope-id>.yaml`:
```
engagement_id, authorization_ref, environment, build_source (header|page|fixed)
origins: ["https://localhost:8443"]; path_allow: ["/"]; path_deny: ["/admin"]
identity_providers: []            # extra allowed origins for sign-in only
login_hosts: []                   # IdP origins allowed only inside the analyst's browser_login window
accounts: {user-a: {role: user, credential_ref: "env:AIRT_DEMO_USER_A"}}
window: {start: ISO, end: ISO}; budgets: {max_requests, max_concurrency, max_minutes}
journeys_allowed: [sign_in, open_account, sign_out]
policies: {session_cookie: sid, hsts: {route: /, min_max_age: 15552000},
           cache: {route: /account, expect_no_store: true}, session_timeout_idle_s: 120}
tls: {verify: true}               # demo sets false (self-signed)
```
Gate (`scope.check_url`) is applied by the browser router to every request including
redirect hops and subresources; out-of-scope requests are aborted and logged as
`scope.blocked` events. Window expiry or budget exhaustion stops new work.

## 7. Operations (single registry; CLI, skills, and API bridge call the same functions)

| op | input | output |
|---|---|---|
| start_engagement | target_url, scope_id, credential_profile, checklist_path, column_map? | run summary (engagement, target, account alias, checklist name+digest, run_id, rows total / executable / artifact / specialist / unmapped, next_action) |
| dry_run | same as start | proposed checks, prerequisites, data destinations; no network |
| run_worker | run_id | starts or attaches to the single worker (idempotent) |
| status | run_id | counts by state/verdict, rows accounted vs tested, worker alive |
| waiting | run_id | pending decisions + rows parked with needs |
| get_row | run_id, row ("18" / "R018") | row, mapping, state, verdict, evidence ids |
| get_evidence | evidence_id | sanitized evidence JSON (+ screenshot path) |
| pause / resume / stop | run_id | new run status |
| compare | run_id, baseline_run_id | per-row before/after with comparable evidence |
| decide (human only) | decision_id | via trusted confirmation, never model-callable in bridge |
| export | run_id | paths of CSV, findings.json, events.jsonl, report.html |
| verify_log | — | hash chain ok / first bad event |
| doctor | — | checks of python, browser, skills, data root, bridge, integrations |

Excluded on purpose: shell execution, arbitrary HTTP construction/replay, proxy forwarding,
model-authored plugins.

## 8. Live checks (v0.1)

| check | journey | evidence | verdict |
|---|---|---|---|
| hsts | open designated HTTPS route | response headers (route, status, build) | pass if `max-age>=min` (+includeSubDomains if required); fail if absent/weak; inconclusive if route not HTTPS or not fetched |
| cookie-secure / cookie-httponly | sign_in | cookie name + flags from context cookies and Set-Cookie metadata; value discarded | per attribute; inconclusive if cookie not observed |
| cache-control | sign_in, open designated authenticated page | Cache-Control/Pragma/Expires of that response | compare to policy |
| logout | sign_in, open own page, sign_out, revisit own page | final URL, status, login-form present, screenshot (redacted) | pass if revisit lands on login / 401/403 without own data |
| session-timeout | dedicated isolated context: sign_in, idle N s (no requests), navigate own page | as logout | pass if session expired |

Redaction: every resolved secret and every cookie value is registered in the run's
redaction set; evidence JSON is scrubbed before hashing; screenshots are taken only on pages
whose DOM contains no registered secret in input values; else omitted with reason.

## 9. Decisions and analyst confirmation

A consequential check (v0.1: `logout`, which ends the test account's sessions) runs only
after the analyst approves a proposal in a desktop popup, like a permission prompt.

Proposal (table `decisions`): `decision_id` (`D-` + 10 hex), run_id, row_id, check_id,
action, account_alias, environment, manifest_digest, reason, effect_if_declined,
created_at, expires_at = min(created + manifest `decisions.ttl_minutes` (default 480),
window end), nonce, status (pending|approved|declined|superseded|used), approved_digest,
approved_via, approver_os_user, decided_at. `proposal_digest` = sha256 of the canonical
proposal JSON, written in the hash-chained `decision.proposed` event.

`decide --decision-id D-..` opens a topmost popup (stdlib tkinter) showing the action,
account, environment, row, check, reason, expiry, and the effect of declining, with
Approve and Decline buttons. Closing it or 10 minutes without an answer leaves the
decision pending. There is no console fallback, because a model can type into a console.
Without a display the decision stays pending. `AIRT_TRUST_DISABLE=1` forces that
fail-closed state.

Before acting, the worker checks: approved status with an `approved_digest`; that digest
equals the current proposal and the `decision.proposed` event (no edits after approval);
not expired; same run, check, and unchanged manifest; not used before (single use).
Otherwise the row stays `waiting` and independent rows continue. When only
decision-waiting rows remain, the worker exits `idle_waiting_on_analyst`; `run_worker`
resumes after the analyst answers.

`decide` and `trust_status` are `human_only`: they are never exposed by the API bridge.

Accepted limitation (this release): the model cannot click the popup, but it runs as
the same OS user, so it could write an "approved" record straight into the database. The
hash-chained log still records every approval with who and how. Stronger options, such as
an organisation approval channel or an OS key signature, plug into
`airt/trust/provider.py`.
