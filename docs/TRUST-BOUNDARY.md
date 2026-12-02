# AIRT trust boundary

## Who can do what

| Actor | Can | Cannot |
|---|---|---|
| Analyst (human at the workstation) | approve or decline proposals in the AIRT popup, complete sign-in/MFA in the visible browser, maintain manifests | - |
| Chat model (Codex CLI session or API host) | call AIRT operations (passive ones autonomously), read sanitized rows and evidence, explain results, ask AIRT to show a popup, write a manifest from a stated authorization reference | click the popup; see secrets, cookie values, or MFA codes; reach the target except through AIRT checks; author payloads, run arbitrary HTTP or shell, or send active traffic without an authorization |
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

The model can trigger either popup but cannot click it. **Only approve a popup you expected,
after reading it.**

Accepted limitation: AIRT and the model run as the same OS user, so a model with write
access to the data folder could write an approval record directly. That is out of scope
for this build. Every approval is logged with who approved it and how, and `verify_log`
shows edits to the middle of the log. Use a stronger provider (an organisation approval
channel, or an OS key signature) where that matters.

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
