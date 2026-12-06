# AIRT trust boundary

## Who can do what

| Actor | Can | Cannot |
|---|---|---|
| Analyst (human at the workstation) | approve or decline proposals in the AIRT popup, complete sign-in/MFA in the visible browser, maintain manifests | - |
| Chat model (Codex CLI session or API host) | call AIRT operations (passive ones autonomously), read sanitized rows and evidence, explain results, ask AIRT to show a popup, write a manifest from a stated authorization reference | click the popup; see secrets, cookie values, or MFA codes; reach the target except through AIRT ops; send active traffic without an authorization; author payloads or run shell unless the manifest opts in (`model_requests`, `autonomy: full`), and then only through `send_request` / `run_shell` inside their limits |
| AIRT worker | run registered checks inside the manifest's origins, paths, window, and budgets | run anything not in the catalog; follow redirects out of scope; run an active check without a current authorization |
| Vetted tools (ZAP, Burp, Postman/newman) | send scanner/attack traffic, but only after an active-testing authorization. ZAP and Burp send their own traffic: it does not pass AIRT's scope proxy or request budget, AIRT keeps ZAP inside a scope context, and AIRT scope-checks every URL it imports from them. The report says so. Newman runs behind the scope proxy and its requests count toward the request budget | be driven with model-authored payloads |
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

**Payload library.** When model-written requests are on, the model can call `lookup_payloads` with a
vulnerability class (and optionally a family and a context) to get a page of known payloads. The library is
data bundled with AIRT (`airt/catalog/payloads/`), taken from two MIT-licensed public repositories by
`scripts/import_payloads.py`; `NOTICE.md` in that folder names them and their commits. The importer keeps one-line
entries only and drops anything that changes or removes data, runs operating-system commands, writes files,
opens a reverse shell, downloads and runs code, exhausts resources or waits longer than 10 seconds. Entries that
name an outside host are dropped; a known placeholder host is replaced by the token `{CALLBACK_HOST}`. The
operation sends no traffic and is refused when model-written requests are off. The log records the class,
family, context and counts, never the payloads. Entries that need a callback listener are returned only when
`callback_host` names a host that is in the run's scope; AIRT never points a payload at a public callback service. Whatever the model then sends still goes through `send_request`
and all its limits, so the library adds no reach the model did not already have.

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
  blocked. AGENTS.md forbids it, but code doesn't stop it. Turn on the sealed runner (below), or run
  AIRT inside WSL or a VM with egress only through the proxy, if you need that guaranteed.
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

**Master approval (your choice in the popup).** The run-level popup has one switch with two positions. General
approval works as the rest of this section describes: a step that changes state asks you each time, or draws on a
number you ticked. Master approval approves all of those steps for the whole run when you click Approve:
state-changing proofs and their undo requests, proof markers, consequential checklist actions and identity checks,
each only where the manifest switches that kind of step on. AIRT writes an `authorization.master` event with your
authorization's id and a `standing.used` event with `mode: master` for each step, and marks each decision
`approved_via: master`. The report lists them under "Steps approved up front". The manifest key
`approval: master` (the console's Master approval box writes it) only sets where the switch starts. A popup that
cannot show the switch never grants it. A model has no operation that sets it, and a "yes" in chat does not set
it. Master approval does not widen the scope, lift a budget or the engagement window, confirm a finding, decide a
retest or record a detection verdict. On a manifest whose environment is production the popup says so in capitals.

**Approvals given up front (opt-in, `standing`).** The manifest names a number for each kind of step that opens
a popup every time: consequential checklist actions, state-changing proofs, proof markers and identity checks.
The run-level popup lists each one with its own tick box, and you untick what you do not grant. AIRT records your
ticks with the authorization. During the run it approves a step of a ticked kind until the number runs out, and it
writes a `standing.used` event for each one. Past the number the step waits for your `decide` popup. A model has
no operation that ticks a box, raises a number or writes these records. A grant belongs to the authorization you
approved, and each number counts for the whole run. An approval that ran out (`decisions.ttl_minutes`, 8 hours
unless the manifest says otherwise) is renewed with `authorize_active`: the popup lists the boxes again and says
how many of each are used. A scope amendment re-issues the approval with the same ticks and the same count, and
its popup says so. A request the model asks for twice spends one unit, as long as the first approval is unused.

The model can trigger either popup but cannot click it. **Only approve a popup you expected,
after reading it.**

Accepted limitation: AIRT and the model run as the same OS user, so a model with write
access to the data folder could write an approval record directly. That is out of scope
for this build. Every approval is logged with who approved it and how. `verify_log` checks
the event chain only: it does not compare the approval records in the database with the chain, so it does not show
a forged approval record. Protect the data folder separately. Use a stronger provider (an organisation approval
channel, or an OS key signature) where that matters.

## Opt-in extras of autonomous mode

Two capabilities (manifest `autonomy.import_sessions`, `autonomy.share_traces`) are off by default. Each is named in
the run approval popup and changes the manifest digest, so a run approved without it stays without it until the
analyst approves again; before approval both ops answer as disabled.

- Leaked credentials: a key or token the target leaked is masked before the response body is stored, so the
  value is in no evidence file, result, event or report. The identity check (manifest `secret_checks`, off by
  default) is the one use AIRT makes of a found value: after one `decide` approval for that credential, AIRT reads
  the page again in memory, sends one HTTPS request to a fixed provider endpoint with redirects refused, and drops
  the value. The approval is used up before the request leaves, so a failure cannot be retried.
- Proof markers (manifest `markers`, off by default): a marker goes only to a URL under a destination prefix the
  manifest lists, compared by path segment, and its undo is held to the same destination. The write passes the
  state-change approval. The marker event keeps a hash of the marker text.
- Statements of other people: a defender's verdict, a client's word on a credential and a client's agreement to
  leave a marker enter the log through analyst-only operations. The model's session cannot call them.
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

## Sealed runner

`runner: {mode: docker}` in `config.yaml` moves `run_shell` into a container. The manifest can demand it with
`autonomy: {isolation: required}`. `airt/runner.py` builds every docker call; the image is `runner/Dockerfile`.

What holds, by construction:
- The command's only network is a per-run Docker network created with `--internal` (no route out). AIRT checks that
  the network it finds is internal and refuses it otherwise. A relay container on that network and on the default
  bridge forwards one TCP port to the host's scope proxy and nothing else; the scope proxy still decides what leaves
  (origin and path for HTTP, origin for HTTPS, window, budget). The proxy listens on `127.0.0.1` (Docker Desktop) or
  the docker bridge gateway (Linux), never on all interfaces.
- The container has no capabilities, `no-new-privileges`, a read-only root plus a `/tmp` tmpfs, user 1000, memory,
  CPU and process limits, no published ports, no docker socket, and exactly one mount: the run's work folder. Its
  environment is the proxy variables and nothing from the host.
- Fail closed: docker mode that is configured but unavailable, or `isolation: required` without docker mode or without
  a passing self-test from the last 24 hours with the current image, makes `run_shell` answer `isolation_unavailable` /
  `selftest_required`. It never runs the command on the host instead. `runner_selftest` proves it for this machine
  (direct IP and name connections fail; an out-of-scope URL gets AIRT's 403; the target answers through the proxy).
- Evidence and events record `isolation: docker|host` per command; the report states which mode the run used.

What it does not stop:
- DNS queries reach Docker's embedded resolver (the resolver does not forward from an internal network in the usual
  setup, but the self-test only proves that connections fail, not that no query leaves).
- Anything inside the work folder is on your disk. A tool can write there and read what is there.
- A container escape (a kernel or Docker vulnerability) breaks the boundary, as for any container. Run Docker
  Desktop's WSL 2 VM, not a shared host, for client work.
- Host-side ops (the browser, ZAP, Burp, `send_request`, sessions) are not in the container.
- The relay's listening port is reachable by other containers on the default bridge; what it reaches is still only the
  scope proxy.
- Verified live on Windows 11 with Docker Desktop (WSL 2): the self-test passes and direct connections by IP and by
  name fail. Not yet run on Linux or macOS Docker; run `runner_selftest` there before relying on it.

## What the activity log can and cannot show

`verify_log` recomputes the hash chain of every event. It detects an edited, reordered,
or deleted event in the middle of the chain. Someone with write access to the data folder
can still truncate the end of the log or replace the whole database. To make that
detectable, copy the `head` value from `verify_log` to a system you do not control, such as
the SOC, at the end of each run.

## Gated container for recon

Recon tools speak DNS and raw TCP, which the scope proxy cannot see. They run in a container that starts with a
gate (`runner/netgate.py`):

What holds, by construction:
- The firewall is default-deny for IPv4 and IPv6. It has one accept rule per approved address and port set, with
  the rate limit in the rule, and a final counted drop.
- A run with no IPv6 target starts the container with IPv6 switched off. If the IPv6 firewall cannot be installed
  and the container still has an IPv6 address or route, the gate refuses to start the tool.
- The default route leads nowhere; only the approved addresses have a route.
- Host names are resolved once by AIRT and pinned. The container has no resolver of its own; `resolve_dns` asks
  only the DNS server the manifest names.
- The gate sets the rules as root, then drops to an unprivileged user without `NET_ADMIN` before the tool
  starts. If the firewall cannot be set, the tool does not start.
- Dropped packets are counted and logged as `scope.blocked`.
- Network tools never run on the host. Without Docker, an operation that runs a tool in the container answers
  `isolation_unavailable`.
- The HTTP requests of `probe_web`, `discover_content` and `check_default_credentials` are sent by a client inside
  the gated container (`runner/httpprobe.py`), so the same firewall holds them. AIRT's own process has no client
  for a target (`tests/test_recon_ops.py`).

What it does not stop:
- Traffic to an approved address and port is allowed whatever it carries. The scope is the limit, not the content.
- `discover_hosts` and `check_cloud_exposure` ask third-party services from AIRT's own process, not from the
  gated container. They are held by a list fixed in the code: four passive-discovery services (crt.sh, Cert
  Spotter, HackerTarget, AlienVault OTX) and three cloud providers (Amazon S3, Azure Blob, Google Cloud Storage).
  Lookups use https only, and redirects are not followed. They never send to a target.
- A person with access to the Docker daemon can change any container.

Proven on Docker Desktop (Windows): with one address allowed, connections to other addresses fail, the drop
counter rises, and the tool cannot change the rules (`tests/test_netgate_firewall.py`, marker `lab`).

## Host isolation recommendations

- Run the chat model with command approval on: Codex `workspace-write` sandbox with
  approvals, or a T3 Code permission mode that asks before running commands. Do not use
  "Full access" for engagements.
- Engagement profiles hold credential references, not values. Use `env:` references for secrets that live outside
  the kit. A `file:` reference resolves inside the kit: AIRT rejects a file outside it.
- Keep the data root outside the kit. That is the default; `setup -Portable` defaults it to `.data` in the kit
  when no `data_root` is set.
- Protect `projects/` (manifests) from edits by the chat session, for example by setting
  `projects_dir` in `config.yaml` to a read-only location.
