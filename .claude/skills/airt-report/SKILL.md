---
name: airt-report
description: Build the engagement report (Markdown, HTML, JSON, SARIF), export the filled checklist CSV, summarise findings, and verify the activity log. Use for "report", "give me the report", "final report", "export", "findings", "give me the filled checklist", "verify the log", or when an engagement is finished.
---

# Report and export

Trigger: the analyst asks for a report, the filled checklist, findings, SOC events, or log
integrity, or the engagement is finished (all rows accounted for, or the analyst says it's done).
At the end of an engagement, build the report without being asked.

Inputs: run ID.

Steps:
1. `.\airt.ps1 recheck_scanner_findings --run-id <RUN>` if scanner findings exist and it hasn't
   run (needs model requests on and the run authorized; skip it otherwise and say so).
2. `.\airt.ps1 list_findings --run-id <RUN>` (counts per status, duplicates grouped).
3. `.\airt.ps1 verify_log`
4. `.\airt.ps1 export_csv --run-id <RUN>` (checklist with AIRT verdicts, model-proposed verdicts,
   and linked finding IDs).
5. `.\airt.ps1 build_report --run-id <RUN>` (writes `report.md`, `report.html`, `findings.json`,
   `findings.sarif` to `<data_root>/exports/<RUN>/`; `--formats md,html` limits it).

Output to the analyst:
- The paths of `report.html` (open this one first), `report.md`, `findings.json`,
  `findings.sarif`, and the checklist CSV, exactly as the ops returned them.
- Findings by severity and status: validated, proposed, likely false positive, and how many are
  still waiting for the analyst's `review_finding`. Never call a finding confirmed unless
  `list_findings` shows `confirmed`.
- Coverage: rows accounted for vs rows tested, counts by verdict, rows with model-proposed
  verdicts only.
- Whether any result came from fixtures (the report shows a warning box), and the
  `verify_log` result.
- Exports stay on this machine; sending them to clients, SOC, or remediation teams is the
  analyst's action.

Recovery: if `verify_log` reports a break, give the first bad event ID and stop making claims
about the run's integrity until the analyst reviews it. If `build_report` fails, still give the
CSV path and the findings summary, and quote the error.
