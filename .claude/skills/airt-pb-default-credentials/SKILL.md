---
name: airt-pb-default-credentials
description: Test playbook for vendor default sign-ins in AIRT runs. Use for HTTP Basic pages (check_default_credentials, the default_credentials power) and for sign-in forms and JSON endpoints (check_default_sign_ins, the default_sign_ins power); AIRT sends a short fixed list, capped and lockout-aware.
---

# Default credentials

Closes: `default_credentials` on SERVICE surfaces (HTTP Basic) and on sign-in FORM surfaces (see `inventory` for the surface ids). These cells are filled by AIRT's own operations, not by your own send_request: each operation records the families it ran and returns evidence IDs. Close the cell with record_coverage (param `*`) and those evidence IDs once the families below are met.

## Fingerprint
- HTTP Basic: probe_web shows a 401 with an HTTP Basic challenge on an admin panel, a device page or a middleware console. Run `check_default_credentials` once per URL; it needs the `default_credentials` power.
- Sign-in form: the map holds a surface with exactly one password field and at least one identity field that is not a credential-change or sign-up form (the `H-default-sign-in` hint points at it). Run `check_default_sign_ins` on it (or with no surface_id to take every sign-in form on the map); it needs the `default_sign_ins` power, which the manifest offers only under `autonomy: full` with `model_requests` on.
- Both powers are ticked by the analyst in the approval popup. A run approved before the power existed is refused cleanly.

## Families
- `vendor_defaults` (Vendor defaults): AIRT tries its fixed list (at most five pairs, catalog `default_credentials`) in order and stops at the first that works. Read: `accepted` with a user name is a hit; all refused is a miss.
- `lockout_respected` (Lockout respected): AIRT stops the whole call at a 423, a 429, a lockout message that the baseline did not already show, or a request with no answer, and reports `stopped`. Read: a stop means the cell is `blocked`, not clean, and later forms are not touched.
- `default_account_review` (Default account review): what the product documents as its default accounts, read from the vendor's manual. Read: an account the list does not cover is a note for the analyst, never a reason to guess.

## Proof
- HTTP Basic: the evidence names the user that worked, never the password. validate_finding with that evidence ID and `expect_regex` `default_credentials accepted user`; a random password as the control must be refused.
- Sign-in form: a try is a signal only when it differs from two failing baselines in status class, redirect target, a new cookie name, or a new token-shaped JSON key (a body-length difference alone is a lead, not a signal). A signal is confirmed with three more requests: a random password for the same user must give the failing shape (if it gives the signal too the form accepts any password — open access, not a default sign-in), the pair must reproduce the signal in a fresh empty session, and a page the run saw refuse an anonymous caller must then answer differently. All three: `confirmed`. The first two and no such page: `candidate`. validate_finding on the summary evidence re-runs the signal and the confirmation; it does not replay a stored request.
- A confirmed or candidate form is a finding: propose_finding with the accepted evidence_ids, then validate_finding. Tags: CWE-798 or CWE-521, OWASP A07:2021. Usually critical on an admin interface.

## Traps
- A form or service that accepts any password is open access, not default credentials: the random-password control catches it and the verdict is `accepts_any_password`, not a finding.
- A 200 with a sign-in form back in the body is not a success on its own; read the status, redirect and cookies the evidence records, not the body length.
- Two failing baselines that differ (`unstable_baseline`) mean a signal could not be told apart: AIRT sends nothing more to that form and reports it. Judge it by hand before claiming anything.
- The accepted password is masked in the result, the events, the stored evidence and the report. Never echo it anywhere.

## Chain ideas
- After a hit in an autonomous run with `gained_sessions` on, AIRT keeps the session (`session=gained:<name>`, named in the result) and you test what the sign-in protects. Changing what the account can change still needs `request_state_change`. In any other run, stop at the hit.
- The same vendor panel or form on other hosts: sweep the inventory for the same product, and list every affected URL on the one finding.

## Safe limits
- Hard caps, enforced by AIRT and not raisable by the model: at most five attempts per form, at most two per user name, at most three forms per call for `check_default_sign_ins`, a pause between tries, and five attempts per URL for `check_default_credentials`. Never repeat an operation to get more attempts.
- A pair whose user name matches one of the run's credential-profile accounts is skipped, so a real test account is never locked out.
- Never write your own password list, never guess beyond the catalog, and never reshape a request after a lockout sign or a firewall block.
