---
name: airt-retest
description: Retest findings after the client says they fixed them, keep the history next to the original report, and compare two engagements of the same client. Use for "retest", "is it fixed", "verify the fix", "remediation check", "compare this engagement with the last one", or "what changed since last time".
---

# Retest a fix

Trigger: the analyst says an issue was fixed, asks for a retest report, or wants this engagement compared with an earlier one for the same client.

The original run and its evidence stay as they are. Rebuilding the original run's report replaces its export files and can include the linked retest results. The retest is a new run with its own manifest check and its own approval. You plan, observe and propose; only the analyst decides the outcome.

Inputs: the finding IDs, the original run ID, and a new retest run (start it like any engagement with `start_engagement`; the analyst runs `authorize_active --run-id <RETEST_RUN>` themselves, as their own command in their terminal).

Steps:
1. `.\airt.ps1 plan_retest --finding-id <F> --retest-run-id <RETEST_RUN>` (add `--instance-id` to retest one affected URL). It refuses a finding whose URLs the retest run's manifest does not cover (`out_of_scope`), a finding that is not validated or confirmed, and the original run itself. It copies no permissions.
2. Check the finding's `retest` field in `list_findings` or the report. `needs_state` or `one_time` means a plain replay proves nothing without fresh state (a new reset token, a new account); say so to the analyst before you replay.
3. Observe, in the retest run:
   - `.\airt.ps1 retest_replay --run-id <RETEST_RUN> --retest-id <RT> --expect-regex "<text the vulnerable response shows>"` replays the original request under the usual scope, budget and approval rules. A match proposes `reproduced`; no match proposes `fixed`.
   - or send your own requests with `send_request` and attach them: `.\airt.ps1 record_retest --retest-id <RT> --evidence-ids EV-... --proposed-outcome fixed --note "..."`.
4. Read the proposal and its `reason`. A conclusive proposal needs evidence: without it AIRT turns the proposal into `inconclusive`. AIRT keeps an evidence-backed `reproduced` proposal. It turns a `fixed` proposal into `inconclusive` when the finding needs state, or when the evidence is a 401/403 or a redirect to sign-in. Never argue it back to `fixed`; fix the cause (sign in with `session_from_account`, set up the state) and record again.
5. Ask the analyst to decide, in their own terminal: `.\airt.ps1 decide_retest --retest-id <RT> --outcome fixed|reproduced|inconclusive`. A desktop popup opens; you cannot answer it and `decide_retest` is not one of your tools. Check `list_retests --finding-id <F>` before you call anything decided.
6. `.\airt.ps1 build_report --run-id <ORIGINAL_RUN>` rewrites that run's export files and adds a "Retest results" section. For a report about the retest run itself: `.\airt.ps1 build_report --run-id <RETEST_RUN> --retest-of <ORIGINAL_RUN>` lists every confirmed finding of the original run with its state (not retested, planned, observed, decided). A draft shows your proposals; `--final true` shows only the analyst's decisions.

What a decision means: a decided retest of the whole finding sets the finding's remediation status, so `fixed` adds `remediation_status: fixed` to the finding in `list_findings` and the report. A retest of one affected URL (`--instance-id`) records an outcome for that URL only. A decision does not close the finding, and it never touches the original evidence or the analyst's confirmation. `reproduced` shows as open; `inconclusive` stays inconclusive.

# Compare two engagements

`.\airt.ps1 compare_runs --run-a <OLDER> --run-b <NEWER> --write-markdown true`. Both runs must be for the same client (manifest `client`, else the engagement name prefix); otherwise it is refused and you ask the analyst to set `client` in the manifests. It lists endpoints new in B, gone in B and in both (numeric and UUID-like path segments match as `{id}`), classes tested in A but not in B, and findings from A whose endpoint still exists in B and that have no retest. The run records stay unchanged and the command writes a Markdown export; seeing an endpoint in the old run gives no permission to test it now. Use the output to plan `plan_retest` calls and new coverage in B.

Output to the analyst: the retest IDs with status, your proposed outcomes and their reasons, which outcomes still wait for `decide_retest`, and what is not established (for example a clean replay that needed state).
