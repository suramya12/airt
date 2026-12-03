---
name: airt-pb-password-reset
description: Test playbook for password reset flaws in AIRT runs. Use for forgot-password, reset-request, reset-confirm, magic-link and recovery-code endpoints, reset tokens, username enumeration through reset messages, token lifetime and token leakage through referrers.
---

# Forgot-password and account recovery

Closes: `password_reset`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Forgot-password forms, reset-request and reset-confirm endpoints, magic-link and recovery-code flows; JSON reset APIs when the login is JSON.
- Different messages, sizes or timing for known and unknown addresses; reset pages that load third-party scripts or fonts while the token is in the URL.
- Use your own test accounts only. Never request resets for real users' addresses.

## Families
- `enumeration_diff` (Enumeration by difference): Compare status, body, length and timing for an invalid address and your own known address; 20 or more samples. Shapes: a clearly invalid address vs your own; the registration and login messages for the same address. Read: valid and invalid addresses that differ in status, body, size or timing across 20 or more samples are a hit; identical responses within noise are a miss.
- `token_in_response` (Token or link in the response): The reset token or link appears in the request's own JSON or HTML. Shapes: scan the response body and headers of the reset request. Read: the token or link in the response of the request itself is a hit; a generic message is a miss.
- `token_replay` (Replay after use): A consumed token works a second time. Shapes: reuse the token after one completed reset on your account. Read: a consumed token that works again is a hit; a rejection is a miss.
- `token_binding` (Binding to requester): A token requested in one session works in another, or another account's id works with it. Shapes: the token in a clean session; the user id swapped in the confirm request. Read: a token from one session or account working in another is a hit; a bound token is a miss.
- `token_lifetime` (Lifetime): Use after a long delay on your own account, or read an expiry field. Shapes: the server-set expiry value; older tokens after a newer request. Read: a token that works after a long delay, or an expiry field that is far away, is a hit; a short expiry is a miss.
- `token_entropy` (Token quality): Sample your own tokens: counters, timestamps, short numeric codes. Show the keyspace arithmetic, never exhaust it. Shapes: five fresh tokens compared; a six-digit code with its attempt limit. Read: counters, timestamps or short numeric codes are a hit; long random values are a miss; show the arithmetic and never exhaust it.
- `confirm_step_skip` (Skipping the token): The confirm step with an empty or missing token. Shapes: an empty token; the token parameter removed; another user's marker. Read: the confirm step succeeding with an empty or missing token is a hit; an error is a miss.
- `referrer_leak` (Referrer leakage): The token in the URL leaks through outbound requests of the reset page. Shapes: the reset page's outbound requests; its referrer policy. Read: the token appearing in an outbound request or Referer is a hit; none is a miss.

## Proof
- Enumeration: a reproducible, server-state difference over at least 20 samples (not a generic text). Token in response: the token resets your own test account. Replay: the second use of a consumed token succeeds. Referrer: the token seen in a cross-origin request header captured on a host you control.
- Tags: CWE-640, CWE-620, OWASP A07:2021. Enumeration is medium; token replay or response exposure is high.

## Traps
- A generic "if the account exists we sent a link" is not enumeration. A rate limit alone on reset is usually rejected unless it allows guessing or inbox flooding with impact.
- A token that expires in minutes is correct. A strict referrer policy means no leak. Link poisoning through the Host header belongs to `host_header`.

## Chain ideas
- Enumeration to credential stuffing (`rate_limit_bypass`). Replay or leak plus a known address: `account_takeover`.
- A short code with no limit: `rate_limit_bypass`. A skipped step straight to setting a password (`auth_session`).

## Safe limits
- Own test accounts; small counts; stop at the first throttle. Do not flood inboxes, brute codes against real accounts or change real users' passwords.
