---
name: airt-run-checklist
description: Run, monitor, pause, resume, or stop an AIRT checklist run by run ID. Use for "run the supported checks", "status", "pause", "resume", "stop", or when the analyst returns with a run ID.
---

# Run and control a checklist run

Trigger: the analyst wants checks executed, progress, or run control, or reopens chat with a
run ID.

Inputs: run ID (ask if absent; `status` errors list recent runs).

Commands:
- Start or attach to the background worker (safe to repeat; never starts a second one):
  `.\airt.ps1 run_worker --run-id <RUN>`
- Progress: `.\airt.ps1 status --run-id <RUN>`
- Pause / resume / stop: `.\airt.ps1 pause --run-id <RUN>` (also `resume`, `stop`)

- Own payloads (only if `authz_status` shows `model_requests: true` and authorized):
  `.\airt.ps1 send_request --run-id <RUN> --method GET --url <in-scope URL> --row-id <R0NN> --purpose "<what you test>"`
  (add `--headers "{\"X-Name\":\"v\"}"` and `--body ...` as needed). Work the rows routed to
  specialist review one at a time, minimal and non-destructive, and cite each evidence ID.

Outputs: report rows accounted for vs rows tested, counts by state and verdict, the worker
state, and anything waiting (then use `airt-decisions`). Closing chat does not stop the
worker; say so when the analyst leaves.

Notes:
- The browser runs in the background. Use `--headed` on `run_worker` only when the analyst
  must see it (sign-in or MFA handoff).
- Stop prevents new work and cancels in-flight work; report any operation AIRT logged as not
  cancellable.
- Compare: a finding missing from the later run is not "fixed" unless the later run has
  comparable evidence for that row (same check, route, role). Say which rows lack it.

Recovery:
- `worker not running` after a restart: rows marked interrupted are not successes. Ask the
  analyst before `resume`, which re-queues them as new attempts.
- `assessment window expired` / budget exhausted: the run stopped by design; report it.
- Repeated `scope.blocked` events: report the blocked URLs; do not work around them.
