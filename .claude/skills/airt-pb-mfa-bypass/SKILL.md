---
name: airt-pb-mfa-bypass
description: Test playbook for MFA and 2FA bypass in AIRT runs. Use for OTP, TOTP and SMS code steps, backup codes, remember-this-device cookies, pre-MFA sessions, device authorization grants, step-up prompts and SSO flows that rely on an identity provider for the second factor.
---

# Multi-factor authentication bypass

Closes: `mfa_bypass`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Login flows with a code step, backup or recovery codes, "remember this device" cookies, a session cookie set after the password step but before the code.
- Verify endpoints that return a pass or fail verdict to the client; OAuth metadata with a device authorization endpoint; SSO where the identity provider performs MFA.
- Sensitive actions (password change, email change, MFA enrolment) without a fresh prompt.

## Families
- `otp_attempt_limit` (Wrong-code limit): Whether many wrong codes are allowed. Small sample on your own account, stop at the first lock or 429; do the keyspace arithmetic rather than exhausting it. Shapes: five wrong codes then the right one; the lockout response shape.
- `client_trusted_verdict` (Client-trusted result): The app proceeds on an edited failed-verification response or a client flag. Shapes: a `verified: true` member sent with the code; a client-side result flag in the verify body.
- `step_skip` (Skipping the second step): The pre-MFA session reaches post-login pages or APIs. Shapes: the account page and API routes with the pre-MFA jar; per-route gating compared with the SPA's own calls.
- `verify_race` (Parallel verification): The same single-use code posted in parallel: more than one success means the check is not atomic. Cap at 10 to 20 requests. Shapes: 10 simultaneous submissions of the same fresh code.
- `backup_code_review` (Backup codes): Format, length, entropy, reuse and regeneration. Shapes: the code format on your own account; reuse after consumption; a backup code shown by an info-leak endpoint.
- `trust_token_binding` (Device trust cookie): Whether the remember-device token is bound to the account, IP or user agent. Shapes: the token used from a different client of your own; the token after a password change.
- `device_code_grant` (Device flow parity): The device authorization flow skips the second factor the web flow enforces, or an SSO service provider ignores the MFA assurance claims (auth context, amr, acr) of the assertion or token. Shapes: the device flow on your test account without a code step.
- `step_up_gap` (Sensitive-action step-up): Password or email change, MFA disable or enrolment without fresh authentication. Shapes: the change call with a session older than the step-up window.

## Proof
- In a fresh session, a protected resource or sensitive action is reached without the second factor. Control: the same account with a wrong code is rejected and the normal path requires MFA. Races need more than one success on a single-use code and a failed replay afterwards.
- Tags: CWE-308, CWE-287, OWASP A07:2021. Password oracle plus no step-up is persistent takeover.

## Traps
- Direct URL access that the server still gates (a fresh-session check decides). Response edits the server ignores. Two-request races usually serialize and prove nothing.
- "Already used" is not success. Long backup codes cannot be guessed. Trust cookies that are scoped and expire are correct. SSO that re-prompts at the IdP is fine.

## Chain ideas
- Missing step-up plus a stolen session cookie: `account_takeover`. OTP race to takeover with one guess (`race_condition`).
- No limit on verify: `rate_limit_bypass`. Backup codes exposed by `info_disclosure`. Device-flow gap with `oauth_oidc`.

## Safe limits
- Never brute-force a full keyspace against a real account (lockout, victim alerts). Own accounts with a handful of attempts only.
- No SMS or email flooding; never trick a real user into giving a device code. Race bursts stay under 20 requests.
