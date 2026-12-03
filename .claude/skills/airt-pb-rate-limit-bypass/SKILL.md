---
name: airt-pb-rate-limit-bypass
description: Test playbook for rate limiting and challenge gates in AIRT runs. Use for login, OTP, reset code, coupon and search endpoints, 429 responses, lockout or throttle behaviour, username enumeration, token entropy, CAPTCHA fields and batch or alias endpoints.
---

# Rate limits, brute-force resistance and CAPTCHA gates

Closes: `rate_limit_bypass`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Login, OTP, reset-code, magic-link and coupon or gift-card validation endpoints; short numeric codes (4 to 6 digits); registration and contact forms with captcha fields (`g-recaptcha-response`, `captcha`, `captcha_token`).
- Rate-limit headers, 429 responses, a challenge that appears after N failures, differing messages for valid and invalid users.
- Batch, GraphQL alias and legacy endpoints that may carry a separate or missing limit.

## Families
- `limit_state_classification` (What kind of limit): Classify from the full response (status, body, headers, latency): hard lockout, soft per-source throttle (429), challenge injection after N, or a silent shadow throttle. Shapes: 8 to 10 attempts on your own account with the response shape logged per attempt. Read: a clear classification of lockout, throttle, challenge or silent drop from the full response is the result; an unclear type is ambiguous, so sample more.
- `shadow_throttle_seed` (Valid value inside a burst): A known-valid value for your own account placed in the burst; if it stops working the limit is silent. Shapes: the right code between wrong ones. Read: a known-valid value that stops working inside the burst is a hit for a silent limit; one that keeps working is a miss.
- `limit_key_source` (What the limit keys on): Whether a client-controlled source value moves the limit. Show the mechanism once; do not rotate in a loop. Shapes: with and without a forwarded-source header, a handful of requests each. Read: a client-controlled value that resets or moves the limit is a hit; a fixed key is a miss; show the mechanism once.
- `batch_and_alias_limit` (Batch endpoints): Several operations per request, counted per request instead of per call. Shapes: a small array of 5 login calls; 5 aliased mutations in one GraphQL request. Read: many operations counted as one request is a hit; per-operation counting is a miss.
- `alternate_path_parity` (Other paths): The same action on the API, mobile or an older version without the limit. Shapes: the same action on `/api/` or `/v1/` paths. Read: an alternate path with no limit is a hit; the same limit everywhere is a miss.
- `keyspace_math` (Keyspace arithmetic): Combine code length, observed throughput and code lifetime: show the maths instead of exhausting it. Shapes: one throughput measurement of 20 requests; the lifetime of a code. Read: the arithmetic showing the code can be exhausted within its lifetime at observed throughput is the evidence; a longer or slower keyspace is a miss.
- `enumeration_stats` (Enumeration statistics): Status, body, length and timing diffs for valid and invalid users; medians over 20 or more samples. Shapes: the login, reset and registration responses. Read: valid and invalid users that differ in medians over 20 or more samples are a hit; identical within noise is a miss.
- `captcha_gate` (Challenge bypass): The field omitted, empty, replayed, accepted at another action, or an API path that skips it. Shapes: the captcha field removed; an empty or `null` value; a token reused once; the same action on a mobile path. Read: an omitted, empty, replayed or alternate-path request that passes the challenge is a hit; a refusal is a miss.

## Proof
- More accepted attempts than the stated limit within a window, shown with a fixed-identifier control that holds; for brute-force, an outcome or the arithmetic, not only a high attempt count. Enumeration: reproducible server-state difference over 20 or more samples. A challenge bypass must complete the gated action (account created, login succeeded).
- Control: the baseline with a valid challenge and the negative control with a bad one, both recorded.
- Tags: CWE-307, CWE-799, CWE-804, OWASP A07:2021. Demonstrated OTP or reset brute path to takeover is critical; enumeration alone low to medium; attacker-triggered hard lockout is medium.

## Traps
- 200 without 429 is not proof of no limit: check for a shadow throttle. A generic reset message is not enumeration. Single timing samples are noise.
- Linear slowdown is a slow endpoint, not ReDoS. A gap with no reachable impact is informational. Locking accounts is a denial-of-service finding.
- A button disabled in JavaScript is not a server gate: confirm with a direct request. A 200 with an error text can still be a rejection.

## Chain ideas
- OTP or reset brute to `mfa_bypass` and `account_takeover`. Enumeration to credential stuffing. Coupon guessing to `business_logic` loss.
- Challenge removed on login or reset, plus `race_condition` on single-use codes.

## Safe limits
- Cap throughput and stop once the behaviour is shown; never exhaust a quota, never lock out others, never trigger SMS or email to anyone else.
- Brute-force tests only on your own accounts and own test codes; no password lists against real users. No paid CAPTCHA solving services. Rotation loops to defeat limits are out of scope.
