---
name: airt-intake
description: Run a conversational intake and write an approved engagement manifest before a review. Use when the analyst names a new target to assess, says "set up a scope", "add an engagement", "intake", or gives a URL with no manifest yet. Supports open (no-credentials) and credentialed targets.
---

# Intake a new engagement

Trigger: the analyst wants to assess a target that has no manifest yet, or asks to set up /
add a scope. A URL alone is not authorization — you must collect an authorization reference.

Ask once, in one message, only for what is missing:
- **Authorization reference** (required): ticket, signed scope, or written permission. A URL
  alone never creates scope. Record it verbatim; do not paraphrase.
- **Target origins**: one or more `https://host[:port]` the analyst is authorized to test.
- **Environment**: e.g. staging, production-with-authorization, local.
- **Credentials**: the profile name, or **none** for an open/unauthenticated target. For
  "none", accounts stay empty and sign-in checks are later marked not applicable.
- **Active testing**: `approve` (default — one popup authorizes active scans/attacks per run)
  or `auto` (routine automated scans run without a popup; still scope- and window-bound).
- **Autonomous mode**: `off` (default) or `full` (`--autonomy full`). Full lets you look at the
  UI, map the attack surface, send your own payloads, and run shell commands and pentest tools
  (traffic forced through AIRT's scope proxy) without asking again after the run's one popup
  approval, even under `auto`. Out-of-scope hosts, out-of-scope redirects, the window, budgets,
  and pause still stop you. Explain this before the analyst chooses; never pick `full` for them.
  The one popup is the analyst's: you do not run `authorize_active` (Claude Code refuses it, rightly). Tell the
  analyst to run `.\airt.ps1 authorize_active --run-id <RUN>` themselves, as their own command, and click the
  popup (in `airt chat` they type `/airt authorize_active --run-id <RUN>`); then check `authz_status`.
  (`--model-requests on` allows only the payloads, without shell.)
- **Tools on this machine**: say what the analyst has. Burp Suite **Community** (proxy, Repeater, no
  scanner; see `airt-burp-community`) or **Professional** (REST API, `burp_scan`); ZAP; newman. A tool
  that is missing is not faked: its op fails with `tool_unavailable` and a `handoff_hint`.
  If your client has **computer control** (screenshots, mouse, keyboard) in a controlled test
  environment, say so: AIRT can hand GUI-only steps to it (`airt-computer-use`). Computer control never
  touches the "AIRT approval" window and never types credentials.
- Optional: allowed paths, denied paths, assessment window, allowed journeys, identity
  providers, request/time budgets.

Never ask for a password, token, or MFA code in chat. Profiles under
`projects/<project>/credentials/` hold credential **references**, not values, and the manifest and chat hold none. Use `env:`
references for secrets managed outside the kit. A `file:` reference resolves inside the kit: AIRT rejects a file
outside it.

Commands:
- List existing approved scopes: `.\airt.ps1 list_scopes`
- Show one scope (no secrets): `.\airt.ps1 describe_scope --scope-id <scope>`
- Write the manifest:
  `.\airt.ps1 create_manifest --project <project> --scope-id <scope> --origins "<https://host:port>" --authorization-ref "<ref>" --environment <env> [--accounts '{"user-a":{"role":"user"}}'] [--active-testing approve] [--path-allow "/,/app"] [--window-start <iso>] [--window-end <iso>]`
  - Open target: pass no `--accounts` (or `--accounts none`).
  - On POSIX use `./airt.sh` with the same flags.

Output to the analyst (from the JSON only): project, scope ID, manifest path, origins,
environment, open-target or accounts, active-testing mode, and the `next_action` line to
start the engagement. Then offer to continue with the `airt-start-engagement` skill using the
printed credential profile (`none` for open targets).

Recovery:
- `authorization_ref is required`: you have a URL but no permission reference. Stop and ask
  for it; do not invent one.
- `manifest already exists`: show it with `describe_scope`; only pass `--overwrite` if the
  analyst explicitly wants to replace it.
- `manifest_in_use`: a run of this engagement ID is open and approved (the message names the run and the kit
  folder it was started from). Nothing was written. Stop and give the analyst the message; the way out is theirs
  to choose. Never retry with another scope ID on your own.
- Validation error on load: the manifest was not saved. AIRT validates a temporary manifest before it atomically replaces the destination, so a failure leaves the destination untouched.
  Report the field the error names and re-collect it.
- Never widen scope on your own: new origins or paths mean a new authorization reference.
