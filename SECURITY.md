# Security policy

## Authorized use only

AIRT is a tool for security testing that you are allowed to do. Use it only against systems where you have
written authorization from the owner. The engagement manifest records that authorization; AIRT refuses anything
outside its scope. ZAP and Burp send their own traffic, which does not pass AIRT's scope proxy or request budget.
AIRT scope-checks what it imports from them, and the report says so. You are responsible for what you test.

## Reporting a vulnerability in AIRT itself

Use GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a
vulnerability**. Please do not open a public issue or pull request for a security problem.

Include the AIRT version (`pyproject.toml`), your operating system, the steps to reproduce, and what you expected.
Do not include real secrets or data from a target. We aim to answer within a week and will credit you if you wish.

## What is in scope

- **Scope bypass:** AIRT sends traffic to a host, path or port that the manifest does not allow, or follows a redirect
  out of scope.
- **Approval bypass:** a model, a script or a web page approves a decision, authorizes active testing, amends scope or
  confirms a finding without the analyst's popup.
- **Power bypass:** a recon operation runs without its power ticked in the popup, or scans an address or port the
  manifest's network block does not allow.
- **Guard bypass:** while a run is open in Claude Code or Codex, the model reaches the target or changes AIRT's
  files through the client's own shell, fetch or browser tools (`docs/GUARD.md` lists the known limits).
- **Secret leakage:** a password, token, cookie value, API key or MFA code appears in a result, evidence file, log,
  report or transcript.
- **Audit log tampering:** an event can be changed or removed without `verify_log` noticing, or evidence can change
  without `verify_evidence` noticing.
- Escapes from the sealed runner, and the built-in chat page accepting requests from other sites or machines.

## Out of scope

- Findings AIRT reports about a target you test.
- Problems that need an attacker who already controls your machine or your data folder.
- Missing hardening on the demo app (`demo/`), which is intentionally vulnerable.
