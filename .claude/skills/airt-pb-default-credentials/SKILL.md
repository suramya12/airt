---
name: airt-pb-default-credentials
description: Test playbook for vendor default sign-ins in AIRT runs. Use only when the analyst granted the default_credentials power and a service asks for HTTP Basic authentication; AIRT sends a short fixed list.
---

# Default credentials

Closes: `default_credentials` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- probe_web shows a 401 with an HTTP Basic challenge on an admin panel, a device page or a middleware console.
- The cell exists only for services with a Basic challenge. Form sign-ins belong to `auth_session`.
- Run `check_default_credentials` once per sign-in URL. It needs the default_credentials power from the approval popup.

## Families
- `vendor_defaults` (Vendor defaults): AIRT tries its fixed list (at most five pairs) in order and stops at the first that works. Read: `accepted` with a user name is a hit; all refused is a miss.
- `lockout_respected` (Lockout respected): AIRT stops at a 423, a 429 or a lockout message and reports `stopped`. Read: a stop means the cell is `blocked`, not clean.
- `default_account_review` (Default account review): What the product documents as its default accounts, read from the vendor's manual. Read: an account the list does not cover is a note for the analyst, never a reason to guess.

## Proof
- The evidence names the user that worked and never the password. validate_finding with that evidence ID and `expect_regex` `default_credentials accepted user`: AIRT tries again, and a random password as the control must be refused.
- Tags: CWE-798 or CWE-521, OWASP A07:2021. Usually critical on an admin interface.

## Traps
- A service that accepts any password is open access, not default credentials: the control catches it and the finding is rejected.
- A 200 with a sign-in form in the body is not a success on its own; look at the status the evidence records.

## Chain ideas
- After a hit in an autonomous run with `gained_sessions` on, keep the session (`session=gained:<name>`) and test what the sign-in protects. Changing what the account can change still needs `request_state_change`. In any other run, stop at the hit.
- The same vendor panel on other hosts: sweep the inventory for the same product.

## Safe limits
- Hard cap of five attempts per URL, enforced by AIRT. Never repeat the operation to get more attempts.
- Never write your own password list, and never try a client's real user names.
