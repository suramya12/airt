# AIRT design v0.2 — orchestrated assessment harness

Historical design note. For current paths, operations and arguments see `ARCHITECTURE.md`, `OPERATIONS.md` and `GUIDE.md`.

This supersedes the original build spec's sections 2 and 4 where they conflict, by the
analyst's explicit direction (orchestrate established tools; run routine work
autonomously; gate active payloads). The v0.1 engine is kept whole: checklist as the unit
of work, scope manifest + network-boundary enforcement, SQLite state, evidence by digest,
hash-chained audit log, resumable background worker, sanitized exports. What changes is
breadth: the model may now drive vetted security tools (ZAP, Burp, Postman) and a richer
browser, through **typed operations** — never raw shell, never model-authored payloads,
never an arbitrary HTTP builder. Offensive traffic originates only from the tools, inside
approved scope, with a single human authorization before active testing begins.

## A. Retained guardrails (non-negotiable)

- Every target host must be inside an approved engagement manifest. Scope is enforced at
  the network boundary for the browser and asserted before every tool scan.
- No general shell execution exposed to the model; no arbitrary request construction; no
  model-generated executable plugins. Tools are called through fixed typed ops.
- No destructive or denial-of-service behaviour. Active scans use the tools' standard
  safe profiles and the manifest's rate/concurrency budgets. Spidering and scanning stop
  at scope and at the assessment window.
- Secrets, cookie values, and API keys stay out of chat, model inputs, logs, screenshots,
  and exports (existing redaction).

## B. Exposure and the autonomy model

Every check and every tool operation declares `exposure`:

- **passive** — observes without sending attack traffic: header/cookie/cache checks,
  crawling and reading pages in scope, ZAP spider and passive alerts, importing a saved
  ZAP/Burp report, reading existing proxied alerts. **Runs autonomously**, no approval.
- **active** — sends crafted/attack traffic or changes state: ZAP active scan, Burp active
  audit, a Postman/Newman collection run, form submission with test payloads, logout.
  **Requires an active-testing authorization for the run** before any of it executes.

Manifest key `active_testing: approve | auto` (default **approve**):

- `approve`: before the first active operation, the worker parks active rows and raises one
  run-level proposal — "Run active security tests (ZAP/Burp active scan, API collection
  runs, payload checks) against <origins> as <account|anonymous> until <window end>". The
  analyst approves once in the popup (or declines, so all active rows become not_assessed
  "active testing declined", and passive results are still delivered). After approval, every
  active op runs without further prompts; each is logged. `stop`/`pause` revokes it.
- `auto`: the analyst pre-authorized active testing in the manifest itself (a deliberate,
  signed-off engagement setting). No popup; active ops run autonomously. Use only when the
  manifest is protected from the chat session.

This is the analyst's "proceed / stop / change approach" decision, made once at the point
active traffic would start, not per request. Passive assessment never waits. The per-row
`decision:` block from v0.1 remains for individually sensitive actions and still uses
single-use popup approval (v0.2 keeps `logout` there as the worked example); default active
scanner ops use the run-level authorization instead so the analyst is not nagged.

Authorization record (table `authorizations`): auth_id, run_id, exposure_class ("active"),
scope_digest (manifest digest), origins, account_alias or anonymous, created_at, expires_at
(min(now+ttl, window end)), status (pending|approved|declined|revoked), approved_digest,
approver_os_user, decided_at. Verified before each active op by the same fail-closed checks
as decisions: approved, digest matches the live proposal and the `authorization.proposed`
event, not expired, same run + manifest, not revoked. Reusable within the run (not single
use). All transitions are hash-chained events.

## C. Adapter framework (`airt/adapters/`)

`base.py` — `Adapter` with `name`, `version`, `available() -> (bool, detail)` (probe only,
never scans), and typed methods. Adapters never receive untyped input from the model.
Fixture mode: when `AIRT_ADAPTER_FIXTURES=<dir>` is set, or a tool is absent, adapters read
a recorded response from the fixture dir instead of the network, so the base workflow and
the whole test suite run with no tool installed. A run records, per finding,
`source_adapter`, `live_or_fixture`, tool version, UTC time. `registry.py` maps adapter op
name to method, exposure, and whether it needs the active authorization.

Findings (`airt/findings.py`, table `findings`): finding_id, run_id, source (observed|
imported|tool|specialist), adapter, tool_ref (plugin id / issue type), title, severity,
cwe, url (scope-checked, sanitized), evidence_id, row_id or null, confidence. A tool finding
is linked to a checklist row by `catalog/findings-map.yaml` (ZAP pluginId/CWE to check id;
Burp issue type to check id). Unmapped tool findings are kept as candidate findings for
analyst triage — never dropped. Provenance is always visible in exports.

### C1. ZAP (`adapters/zap.py`, default scanner — free, Apache-2.0 client)
Talks to a user-run ZAP daemon over its REST API at a loopback address + API key from
config/credentials. Ops: `zap_spider` (passive, crawl in scope), `zap_passive_read`
(passive, pull current passive alerts), `zap_active_scan` (active), `zap_import_report`
(passive, parse a saved ZAP JSON/XML report — fully offline). AIRT sets ZAP's context to the
manifest origins and refuses any scan whose target is out of scope. Fixture: a recorded ZAP
alerts JSON.

### C2. Burp (`adapters/burp.py`)
`burp_import_issues` (passive, parse a Burp issue-export XML — offline, the default path,
needs no licence or proxy) and `burp_scan` (active, launch via the Burp REST API when a
licensed instance is reachable). Fixture: a recorded Burp issues XML.

### C3. Postman / Newman (`adapters/postman.py`)
`newman_run` (active by default; a collection may be marked passive in the manifest) runs a
Postman collection through the `newman` CLI with the JSON reporter, maps failed assertions
to rows. Fixture: a recorded newman JSON report + a sample collection. Doctor probes
`newman`/`node`.

MCP variants (PortSwigger Burp MCP, etc.) are a future adapter shape; v0.2 uses the stable
REST/CLI interfaces and marks MCP as not built.

## D. Richer browser (`airt/browser/`)
Scope-gated typed ops, every request still passing the network router: `browser_crawl`
(passive — discover same-origin links and forms to a depth, in scope), `browser_navigate`,
`browser_extract` (passive — DOM/text/redacted screenshot), `browser_interact` (click/fill
from structured steps; active when it submits data). Named journeys (sign in / open / sign
out) remain for authenticated flows. No arbitrary page JS is exposed as an op.

## E. Conversational intake and open targets
Skill `airt-intake` + ops `create_manifest`, `list_scopes`, `describe_scope`. The model
collects, conversationally, the fields of a manifest: target origins; **authorization
reference (required** — the analyst asserts written permission; recorded verbatim);
environment/build; credentials or "no credentials"; assessment window; allowed journeys;
tools available (ZAP/Burp/Postman); `active_testing` approve|auto. `create_manifest`
validates and writes `projects/<p>/engagements/<scope>.yaml`; `start_engagement` then uses
it. Open target: `accounts` empty, so sign-in checks are marked not_applicable "no
credentials provided" (still accounted); passive checks and, after authorization, active
scans still run. A URL alone never creates scope; `create_manifest` with an authorization
reference does.

## F. Operation taxonomy (v0.2 additions)
model-callable, passive (autonomous): start_engagement, dry_run, status, waiting, get_row,
get_evidence, list_scopes, describe_scope, create_manifest, zap_spider, zap_passive_read,
zap_import_report, burp_import_issues, browser_crawl, browser_extract, compare, export*.
model-callable, active (need run authorization): zap_active_scan, burp_scan, newman_run,
browser_interact(submit), and any check with exposure active.
human_only (never on the API bridge): decide, authorize_active (the popup path),
trust_status.
Run control stays: run_worker, pause, resume, stop, verify_log, doctor.

## G. Build order for v0.2 (and what is verifiable without the analyst's tools)
1. Exposure tags + run-level active authorization + worker enforcement. Local-testable on
   the demo app.
2. Adapter base + registry + findings model + findings map. Local-testable.
3. ZAP, Burp, Postman adapters with sample fixtures, doctor probes, row mapping.
   Fixture-testable; live scanning is the analyst's to verify.
4. Richer browser crawl/interact. Local-testable on the demo app.
5. Intake + create_manifest + open-target. Local-testable.
6. Docs, STATUS honesty table, a live-testing guide, release rebuild, local commit.
Anything that sends real attack traffic at a real target is marked awaiting the analyst's
hands-on verification; it is never exercised autonomously.
