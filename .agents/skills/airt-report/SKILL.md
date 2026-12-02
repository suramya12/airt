---
name: airt-report
description: Export the filled checklist CSV, list tool findings, and verify the activity log. Use for "export", "report", "findings", "give me the filled checklist", "verify the log".
---

# Report and export

Trigger: the analyst asks for the filled checklist, a report, SOC events, or log integrity.

Inputs: run ID.

Commands:
- `.\airt.ps1 list_findings --run-id <RUN>` (scanner/tool findings with provenance and row links)
- `.\airt.ps1 export_csv --run-id <RUN>` (checklist only)
- `.\airt.ps1 verify_log`

Output: the CSV path, rows accounted for vs rows tested, counts by verdict, and which
findings were observed directly, imported from tools, or supplied by specialists. State that
exports stay on this machine; sending them to SOC or remediation teams is the analyst's
action.

Recovery: if `verify_log` reports a break, give the first bad event ID and stop making
claims about the run's integrity until the analyst reviews it.
