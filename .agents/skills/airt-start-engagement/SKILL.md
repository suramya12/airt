---
name: airt-start-engagement
description: Start an AIRT security review of an approved web application from a target URL, scope ID, credential profile, and checklist file. Use when the analyst says "start a review", "start an engagement", or gives a target plus a checklist.
---

# Start an engagement

Trigger: the analyst asks to start a review/assessment of a target with a scope ID, a
credential profile, and a checklist (CSV, JSON, or XLSX; any filename).

Inputs (ask once, in one message, only for what is missing):
- target URL; scope ID (manifest name); credential profile name; checklist path
- optional: column mapping (`column_map`) for non-standard headers. For XLSX, start and preview use the workbook's active sheet

Commands:
1. Preview without contacting the application:
   `.\airt.ps1 dry_run --target-url <url> --scope-id <scope> --credential-profile <profile> --checklist-path "<path>"`
2. Create the run:
   `.\airt.ps1 start_engagement --target-url <url> --scope-id <scope> --credential-profile <profile> --checklist-path "<path>"`
3. If the analyst asked to run the checks, continue with the `airt-run-checklist` skill.
4. Active work (and every autonomous run) needs one approval first. You do not run `authorize_active`: ask the
   analyst to run `.\airt.ps1 authorize_active --run-id <RUN>` themselves, as their own command in their
   terminal, and click the popup (in `airt chat` they type `/airt authorize_active --run-id <RUN>`). Then
   check `.\airt.ps1 authz_status --run-id <RUN>`.

Output to the analyst (from the JSON only, no invented numbers): engagement, target,
account alias, checklist file + short digest, run ID, rows total, executable, needing other
evidence, specialist, unmapped, next action. Tell them to keep the run ID.

Recovery:
- `target not in approved scope`: report it; do not try other scopes or URLs. Scope changes
  need a new approved manifest.
- `credential profile not found` / missing alias: tell the analyst which alias is missing;
  never ask for the secret in chat.
- `outside assessment window`: report the window from the error.
- Import error (headers not recognised): show the headers AIRT found and ask for a column
  mapping, then retry with `--column-map '{"title": "<header>", ...}'`.
- `not_installed`: tell the analyst to run `setup.ps1` / `setup.sh` once.
