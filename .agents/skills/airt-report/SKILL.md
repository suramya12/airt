---
name: airt-report
description: Build the engagement report (HTML, PDF, Word, Markdown, JSON, SARIF), export the filled checklist CSV, summarise findings, and verify the activity log. Use for "report", "give me the report", "final report", "export", "findings", "give me the filled checklist", "verify the log", or when an engagement is finished.
---

# Report and export

Trigger: the analyst asks for a report, the filled checklist, findings, SOC events, or log
integrity, or the engagement is finished (all rows accounted for, or the analyst says it's done).
At the end of an engagement, build the report without being asked.

Inputs: run ID.

Steps:
1. In an autonomous run, `.\airt.ps1 coverage_status --run-id <RUN>` must say `complete` (or a hard
   stop), then `.\airt.ps1 complete_run --run-id <RUN>`. Findings need their report fields first:
   `update_finding --finding-id <F> --observation ... --impact ... --scenario ... --remediation ...
   --references ... --cvss-vector ...` and figures from `capture_evidence_screenshot` or
   `browser_screenshot --finding-id <F>`. Add `--retest repeatable|needs_state|one_time` (and
   `--retest-note`) so the report shows whether a retest can replay the proof.
2. `.\airt.ps1 recheck_scanner_findings --run-id <RUN>` if scanner findings exist and it hasn't
   run (needs model requests on and the run authorized; skip it otherwise and say so).
3. `.\airt.ps1 list_findings --run-id <RUN>` (counts per status, affected URLs per finding).
4. `.\airt.ps1 verify_log` and `.\airt.ps1 verify_evidence --run-id <RUN>` (rehashes the evidence files).
5. `.\airt.ps1 export_csv --run-id <RUN>` (checklist with AIRT verdicts, model-proposed verdicts,
   and linked finding IDs).
6. `.\airt.ps1 build_report --run-id <RUN>` writes to `<data_root>/exports/<RUN>/`:
   `report.html` (one self-contained file), `report.pdf`, `report.docx`, `findings.json`,
   `findings.sarif` by default; `--formats md,html` picks others (`html,pdf,docx,md,json,sarif`).
   The report is portable: screenshots are embedded and cited evidence is copied to
   `exports/<RUN>/evidence/`. It has no absolute paths. A format built earlier and still in the folder is
   written again (`refreshed`), so every report file there is from this build.

**Draft vs final.** The default is a DRAFT: validated and confirmed findings, each with a table
(name, CWE, OWASP, severity, CVSS, observation, impact, scenario, figures, affected URLs,
remediation, references; a missing field reads "Not provided"). `--final true` makes a FINAL report
with analyst-confirmed findings only (and only their validated affected URLs); run it after the
analyst has confirmed findings with `review_finding`. Unvalidated leads and false positives go to
appendices. Other sections: executive summary, scope and methodology, coverage summary (with the
gaps), the audit-log check and known limitations.

Output to the analyst:
- The paths of `report.html` (open this one first), `report.pdf`, `report.docx`, `findings.json`,
  `findings.sarif`, and the checklist CSV, exactly as the ops returned them, and whether it is a
  draft or final.
- Findings by severity and status: validated, proposed, likely false positive, and how many are
  still waiting for the analyst's `review_finding`. Never call a finding confirmed unless
  `list_findings` shows `confirmed`.
- Coverage: rows accounted for vs rows tested, counts by verdict, rows with model-proposed
  verdicts only, and the four cell states from `coverage_status.cells.summary`: tested (and the share of the cells
  that apply), not applicable, not tested with each reason, and open. A `blocked` cell was not tested: say so, and
  never count it as done.
- Other runs on the same target: when `build_report` returns `other_runs`, each run has its own report. Name
  every run, what it tested and how many findings it validated, and say which report to open for the findings
  (`other_runs_note`). A run that only mapped hosts and services is not the result of the engagement.
- Whether any result came from fixtures (the report shows a warning box), and the
  `verify_log` result.
- Exports stay on this machine; sending them to clients, SOC, or remediation teams is the
  analyst's action.

Retests: if findings were retested, `build_report` adds "Retest results" (original evidence, retest run, build,
the model's proposed outcome, the analyst's outcome or "awaiting analyst decision"). For a retest run use
`--retest-of <ORIGINAL_RUN>`. Follow the skill `airt-retest`; a draft shows proposals, `--final true` only decisions.

Integrity warnings: if `build_report` returns `integrity_warnings` or `get_evidence` says
`evidence_tampered`, the proof file changed after it was stored. The report omits it and lists the evidence ID
under "Integrity warnings". Tell the analyst which IDs, do not describe those findings as proven by that
evidence, and do not rebuild around it.

Recovery: if `verify_log` reports a break, give the first bad event ID and stop making claims
about the run's integrity until the analyst reviews it. If `build_report` fails, still give the
CSV path and the findings summary, and quote the error.
