# AIRT trust boundary

## Who can do what

| Actor | Can | Cannot |
|---|---|---|
| Analyst (human at the workstation) | approve or decline proposals in the AIRT popup, complete sign-in/MFA in the visible browser, maintain manifests | - |
| Chat model (Codex CLI session or API host) | call AIRT operations (passive ones autonomously), read sanitized rows and evidence, explain results, ask AIRT to show a popup, write a manifest from a stated authorization reference | click the popup; see secrets, cookie values, or MFA codes; reach the target except through AIRT ops; send active traffic without an authorization; author payloads or run shell unless the manifest opts in (`model_requests`, `autonomy: full`), and then only through `send_request` / `run_shell` inside their limits |
| AIRT worker | run registered checks inside the manifest's origins, paths, window, and budgets | run anything not in the catalog; follow redirects out of scope; run an active check without a current authorization |
| Vetted tools (ZAP, Burp, Postman/newman) | send scanner/attack traffic, but only within approved scope and only after an active-testing authorization | run outside the manifest origins; be driven with model-authored payloads |
| Imported content (checklists, pages, tool reports, research results) | supply data | grant approval, authorize active testing, or change scope |

## Passive vs active, and approvals

Every op and check is tagged **passive** or **active**.

- **Passive** (baseline headers, cookie flags, cache-control, ZAP spider/passive read, Burp
  issue import, report import): sent against an authorized target, these run autonomously. No
  popup. The target is already in an approved manifest, so routine read-only observation does
  not interrupt the analyst.
- **Active** (ZAP active scan, Burp scan, newman runs, logout and other state-changing
  checks): these send attack or state-changing traffic and are gated.

Two gates, both fail-closed, both using the same digest-bound, expiring, logged pattern:

- **Run-level active-testing authorization** covers the scanner/attack ops for a whole run.
  One popup (`authorize_active --run-id <RUN>`) shows scope, origins, account, and expiry;
  Approve lets active ops run for that run until expiry; Decline or revoke blocks them. A
  manifest with `active_testing: auto` pre-authorizes these routine automated scans (still
  scope-, window-, and budget-bound) so an authorized engagement is not stopped per scan.
- **Per-row decision** (`decide --decision-id D-..`) is a single-use approval for one
  consequential checklist row (e.g. logout). It shows the exact action, account, environment,
  reason, expiry, and the effect of declining, and runs that row once.

**Model-written requests (opt-in).** With `model_requests: {enabled: true}` in the manifest,
the run-level popup also says the model may write and send its own requests, with the budget and
methods. That popup is required even under `active_testing: auto`, because `auto` covers vetted
scanners only. After approval the model sends autonomously through `send_request`, and the code
enforces each call: URL scope and window, no redirect following, method allowlist (DELETE only
if listed), a per-run request budget, no Cookie/Authorization/Host/hop-by-hop headers, size
caps, refusal of registered secrets, and nothing while the run is paused or stopped. Each
request and response is stored as evidence and in the hash-chained log. The risk you accept:
text on the target or in a checklist can steer what the model sends inside those limits.
Requests go out without a session unless the model names one. `session_from_account` signs in
with AIRT's own browser journey and keeps the cookies in a host-side jar; the model sees cookie
names and flags, never values, and still cannot set Cookie or Authorization headers.

**Autonomous mode (opt-in, `autonomy: full`).** One manifest toggle, offered at intake and off
by default. The run-level popup then says the model may also run shell commands and pentest
tools on this computer, and that it won't ask again this run. It is required even under
`active_testing: auto`. After approval, `run_shell` runs commands (PowerShell on Windows) in a
per-run work folder with a minimal environment (no inherited secrets), a command budget, a
timeout that kills the process tree, and HTTP_PROXY/HTTPS_PROXY pointing at AIRT's scope proxy.
The proxy refuses out-of-scope hosts, so a redirect that leaves scope fails at the next
connection. Every allowed and blocked connection, command, and output is logged and kept as
evidence.

What you accept with autonomous mode on plain Windows:
- A program that ignores proxy settings (raw sockets, some scanners, `--noproxy`) is not
  blocked. AGENTS.md forbids it, but code doesn't stop it. Run AIRT inside WSL or a VM with
  egress only through the proxy if you need that guaranteed.
- HTTPS hides paths from the proxy: it enforces the origin, not `path_allow`/`path_deny`, for
  shell traffic. `send_request` and the browser still enforce paths.
- The command runs as your OS user, so it can read what you can read. Keep credential files
  outside folders the session can reach, and run AIRT under a separate low-privilege user for
  client engagements.

**Burp chaining.** With `burp.chain: true`, AIRT checks scope first and then sends its own
traffic through Burp's proxy, so Burp sees only in-scope requests. If Burp doesn't answer,
AIRT sends direct and says so (`burp_chain_note`).

**Computer control.** AIRT never drives the screen. `request_handoff` gives the orchestrator a
GUI step with fixed rules: in-scope pages and the named tool only, never touch the window titled
"AIRT approval", never type secrets. Code can't enforce what a computer-control client clicks;
the popup still needs the analyst's own click on their desktop.

The model can trigger either popup but cannot click it. **Only approve a popup you expected,
after reading it.**

Accepted limitation: AIRT and the model run as the same OS user, so a model with write
access to the data folder could write an approval record directly. That is out of scope
for this build. Every approval is logged with who approved it and how, and `verify_log`
shows edits to the middle of the log. Use a stronger provider (an organisation approval
channel, or an OS key signature) where that matters.

## Opt-in extras of autonomous mode

Two capabilities (manifest `autonomy.import_sessions`, `autonomy.share_traces`) are off by default. Each is named in
the run approval popup and changes the manifest digest, so a run approved without it stays without it until the
analyst approves again; before approval both ops answer as disabled.

- Captured sessions: cookie values from a HAR or Burp capture are written only to the host-side session store
  (`<data>/sessions/<run>/`), host-side like every jar. They are registered with the redaction registry before the
  capture's evidence is stored, so they appear in no evidence file, op result, event, transcript or report. Only
  cookies for an in-scope origin or a manifest `login_hosts` entry are kept, and traffic with them still passes the
  scope, budget and approval checks of `send_request`. The model names a jar; it never reads one.
- Trace sharing: workers of one run read each other's tool calls and results from the chat transcripts and the
  `worker_notes` table, through `redact.scrub` and a size cap. They are data, not instructions: they carry no
  authority over scope, class ownership (enforced client-side before `record_coverage` runs) or approvals. Every note
  and every read is a hash-chained audit event. A note is text the model wrote, so a poisoned page that a worker
  repeats into a note reaches the other workers as data of the same kind it was on the page.

## What the activity log can and cannot show

`verify_log` recomputes the hash chain of every event. It detects an edited, reordered,
or deleted event in the middle of the chain. Someone with write access to the data folder
can still truncate the end of the log or replace the whole database. To make that
detectable, copy the `head` value from `verify_log` to a system you do not control, such as
the SOC, at the end of each run.

## Host isolation recommendations

- Run the chat model with command approval on: Codex `workspace-write` sandbox with
  approvals, or a T3 Code permission mode that asks before running commands. Do not use
  "Full access" for engagements.
- Keep credential profiles out of the kit folder. Use `env:` references, or `file:`
  references to a folder the model cannot read.
- Keep the data root outside the kit (the default).
- Protect `projects/` (manifests) from edits by the chat session, for example by setting
  `projects_dir` in `config.yaml` to a read-only location.
