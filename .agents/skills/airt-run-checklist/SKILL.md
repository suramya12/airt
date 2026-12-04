---
name: airt-run-checklist
description: Run, monitor, pause, resume, or stop an AIRT checklist run by run ID. Use for "run the supported checks", "status", "pause", "resume", "stop", or when the analyst returns with a run ID.
---

# Run and control a checklist run

Trigger: the analyst wants checks executed, progress, or run control, or reopens chat with a
run ID.

Inputs: run ID (ask if absent; `status` reports an unknown run ID and does not list runs, so use the ID the analyst gave).

Commands:
- Start or attach to the background worker (safe to repeat; never starts a second one):
  `.\airt.ps1 run_worker --run-id <RUN>`
- Progress: `.\airt.ps1 status --run-id <RUN>` (an autonomous run stays `active` after the worker ends: keep going
  with `coverage_status`, then `complete_run`)
- Active ops and own payloads need the run's one approval. You do not run `authorize_active`: ask the analyst to run
  `.\airt.ps1 authorize_active --run-id <RUN>` themselves, as their own command, and click the popup (in `airt chat`:
  `/airt authorize_active --run-id <RUN>`); then check `authz_status`.
- Pause / resume / stop: `.\airt.ps1 pause --run-id <RUN>` (also `resume`, `stop`)

- Own payloads (only if `authz_status` shows `model_requests: true` and authorized):
  `.\airt.ps1 send_request --run-id <RUN> --method GET --url <in-scope URL> --row-id <R0NN> --purpose "<what you test>"`
  (add `--headers "{\"X-Name\":\"v\"}"` and `--body ...` as needed). Work the rows routed to
  specialist review one at a time, minimal and non-destructive, and cite each evidence ID.
- Look at the UI (any mode): `.\airt.ps1 browser_screenshot --run-id <RUN> --path /login`
  (open the returned PNG) and `.\airt.ps1 browser_attack_surface --run-id <RUN> --path /login`.
- Autonomous mode only (`authz_status` shows `autonomy: full`, authorized): run tools with
  `.\airt.ps1 run_shell --run-id <RUN> --command "<command>" --purpose "<why>"`. Traffic goes
  through the scope proxy; a 403 `X-AIRT-Blocked` or refused tunnel is final. Do not ask the
  analyst before each step: plan, attack in-scope points, and report findings with evidence.

- Signed-in testing: `.\airt.ps1 session_from_account --run-id <RUN> --account <alias>` (active) keeps the
  account's cookies in the jar `account:<alias>`; pass `--session account:<alias>` to `send_request`.
  `session_list` shows names and flags, never values.
- End-to-end autonomous loop: `airt-autonomous`. Per-class test steps and proof: `airt-playbooks`.
  Burp Community setup and "Save items": `airt-burp-community`. GUI-only steps through computer control:
  `airt-computer-use` (`request_handoff`, then `submit_handoff`; open handoffs show in `waiting`).
- A tool op that fails with `tool_unavailable` is not replaced by recorded data. Its message has a
  `handoff_hint`; use it, or report the gap. Fixtures run only if the analyst set `AIRT_ADAPTER_FIXTURES` or passed `allow_fixture`.

Outputs: report rows accounted for vs rows tested, counts by state and verdict, the worker
state, and anything waiting (then use `airt-decisions`). Closing chat does not stop the
worker; say so when the analyst leaves.

Notes:
- The browser runs in the background. Use `--headed` on `run_worker` only when the analyst
  must see it (sign-in or MFA handoff).
- Stop prevents new work and requests worker shutdown: a live worker moves to `stopping`, then cancels waiting and
  running rows and closes its browser contexts. Check the run status and the cancellation log, and report any
  operation AIRT logged as not cancellable.
- Compare: a finding missing from the later run is not "fixed" unless the later run has
  comparable evidence for that row (same check, route, role). Say which rows lack it.

Recovery:
- `worker not running` after a restart: rows marked interrupted are not successes. Ask the
  analyst before `resume`, which re-queues them as new attempts.
- `assessment window expired` / budget exhausted: the run stopped by design; report it.
- Repeated `scope.blocked` events: report the blocked URLs; do not work around them.
