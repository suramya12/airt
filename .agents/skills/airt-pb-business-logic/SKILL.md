---
name: airt-pb-business-logic
description: Test playbook for business logic flaws in AIRT runs. Use for workflows such as signup, checkout, refund, transfer, invite, coupon and plan upgrade, price and quantity fields, step order, single-use codes, payment callbacks and any assumption the server may not enforce.
---

# Business logic and workflow abuse

Closes: `business_logic`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. Cells for this class come from the workflow you register with add_workflow, one cell per written assumption.

## Fingerprint
- Checkout, order, subscribe, redeem, coupon, gift card, transfer, refund, invite, seat or plan changes; request bodies that carry price, amount, currency, quantity, discount, role or verified fields; payment-provider callbacks; phone or email verification gates.
- Scanners found nothing but the flow depends on implicit assumptions: one coupon per user, positive quantities, payment before download, owner-only transfers.
- Internal-looking storefront or staff pages reachable from JS, robots or the sitemap; client-side price math or client-side "verified" flags.
- Method: map the flow, write each assumption, break each one, prove with before and after state, on your own test accounts only.

## Families
- `step_skip` (Skip a step): Call the later step directly with an unpaid, unverified or incomplete session. Shapes: the confirmation endpoint right after the cart; the download route before payment; profile completion before verification. Read: a later step that completes without the earlier one is a hit; a refusal naming the missing step is a miss; a 200 that records nothing is ambiguous, so read the state back.
- `step_reorder` (Reorder steps): Steps called in another order, or a step repeated after a later one. Shapes: payment before shipping address; a coupon applied after the total is fixed. Read: a changed order that completes or repeats a one-time effect is a hit; a refusal is a miss; a harmless extra response is ambiguous.
- `replay` (Replay): A request, token, webhook or callback replayed. Shapes: the same redeem or confirm request twice; a captured payment callback with no idempotency; a verification token issued to account A used on account B. Read: a second use of the same request, token or callback that takes effect again is a hit; a duplicate error is a miss; an idempotent 200 with no extra effect is ambiguous.
- `parallel` (Parallel requests): A few simultaneous requests on a single-use resource; count total effect against face value. Cap at 20, see `airt-pb-race-condition`. Shapes: 10 parallel redemptions of your own test code; a price check racing the checkout. Read: more successes than the resource allows is a hit; exactly one success is a miss; mixed timings with a correct total are ambiguous, so repeat once.
- `parameter_tamper` (Parameter tampering): The server trusts a client value instead of recomputing. Shapes: a lowered `price` or `amount`; quantity `0`, `-1`, fractional, huge; a cheaper `currency` on the same amount; a string or array where a number is expected. Read: a stored amount, price or role that follows your value is a hit; a recomputed server value is a miss; a response that echoes your value but stores another is ambiguous.
- `identity_swap` (Identity swap): Another account's identifier in a source, beneficiary or owner field. Shapes: a transfer whose source account is the second test account's; a plan upgrade using a free token with a paid identifier. Read: an action accepted with another account's identifier in a source or owner field is a hit; an ownership error is a miss; a silent ignore of the field is ambiguous.
- `state_rollback` (State rollback): A later state returned to an earlier one, so a one-time benefit repeats. Shapes: cancel after a refund or after a trial; a downgrade after an upgrade that kept the benefit. Read: a one-time benefit granted again after returning to an earlier state is a hit; a state error is a miss; a changed status field with no effect is ambiguous.
- `time_shift` (Time manipulation): Server trusts a client time or a window can be stretched or replayed. Shapes: a client-supplied date or expiry member; an expired link or trial replayed. Read: a client time or stretched window that the server honours is a hit; a server-side clock is a miss; a rejected value with a vague error is ambiguous.

## Proof
- A state read after the action, through a separate call, shows the changed value (persisted, not echoed): an order shipped or credited at the wrong price, a feature unlocked without verification, funds moved between your own accounts, extra redemptions. Compare with the same action done legitimately.
- Payments: sandbox or test mode only; show a confirmed order at a tampered amount without real money. For ownership failures use a synthetic victim object the attacker cannot normally touch, with a negative control on the attacker's own object.
- Record every assumption you tested, including those that held (record those cells `tested_clean` with the evidence).

## Traps
- A client-side price the UI accepts but the server never persists; a discount in the cart rejected at payment; a success message with no state change.
- Server re-pricing means no bug. A UI-only limit is not a server bug unless the API accepts the bypass. A 500 on edge input without an inconsistent state.
- A race that works only with a per-request check; confirm with counts. Test-mode payment URLs are not a real charge. Rounding noise matters only when it accumulates.

## Chain ideas
- Step skip plus `idor` on a beneficiary or order id moves funds from another account. Verify skip plus `mass_assignment` of a verified or role field gives takeover.
- Coupon reuse plus a credit loop (single demonstrated gain). `race_condition` for multi-redeem; `rate_limit_bypass` for code guessing.

## Safe limits
- Test accounts, test products and sandbox payments only; no real purchases, no real currency movement; transfers only between accounts you own; stop value loops after one demonstrated gain; restore any changed balance or role.
- No SMS or calls to third-party numbers. Internal pages: read-only first; no ordering or exports without authorization. No session-forging work against production.
