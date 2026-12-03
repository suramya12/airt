---
name: airt-pb-race-condition
description: Test playbook for race conditions in AIRT runs. Use for single-use or limited actions such as coupon redeem, gift cards, votes, invites, transfers, withdrawals, OTP verify, email change plus verification, trial activation, rate-limit counters and parallel state-changing requests.
---

# Race conditions and limit overrun

Closes: `race_condition`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- One-time or limited actions: vote, like, coupon or gift-card redeem, referral claim, invite acceptance, trial or plan activation, transfer or withdrawal, resource-count limits, OTP verify, email change plus verification.
- Check-then-write patterns without a lock (balance, email, account creation); counters updated after the attempt; tokens derived from timestamps; queued fulfilment after a synchronous check.
- HTTP/2 offered by the target (ALPN h2), which allows tight bundling.
- Cap: at most 20 parallel requests, a few trials, resources you created. Never load tools.

## Families
- `limit_overrun` (Limit overrun): Several identical requests at once against a single-use resource. Shapes: 10 parallel redeems of your own one-time code; 10 parallel invite acceptances of an invite you made. Read: more successes than the limit allows is a hit; exactly one is a miss; repeat once before calling it noise.
- `single_endpoint_two_values` (Two values, one endpoint): Two different values sent together to skip a confirmation. Shapes: two different email changes together; two different coupon codes together. Read: a confirmation skipped by two values in one request is a hit; a validation error is a miss.
- `multi_endpoint_race` (Two endpoints): A price check in one request and the checkout in another; a create call and its confirm call. Shapes: add-to-cart racing a price update; transfer racing a balance check. Read: a price or state used by the second request that the first request changed is a hit; consistent results are a miss.
- `token_collision` (Token collision): Two resets in the same time tick produce the same token. Shapes: two parallel reset requests for your own account, tokens compared. Read: two resets with the same token in one time tick are a hit; distinct tokens are a miss.
- `partial_construction` (Partial construction): An object visible before its security constraint is applied. Shapes: a read of a fresh account or object during creation. Read: an object visible before its constraint is applied is a hit; an atomic creation is a miss.
- `rate_limit_race` (Counter race): A small batch lands before the counter increments; report the authorization outcome, not volume. Shapes: 10 parallel wrong codes then the right one on your own account. Read: a batch that lands before the counter moves is a hit; a counter that holds is a miss; report the outcome, not volume.
- `graphql_alias_batch` (Aliases in one request): Identical mutations as aliases, to see whether execution is serial. Shapes: 5 aliased copies of one redeem mutation. Read: aliased mutations that run in parallel and over-apply are a hit; serial execution is a miss.

## Proof
- The effect counted, not the status code: more successes than allowed (one coupon on two orders, balance credited twice, vote count +2), with before and after state read through a fresh call. Repeat the run: at least 3 of 5 trials show it. Control: a serial request shows the single-request limit holds.
- Time a single request, two sequential and two concurrent first (window estimate): a server that serializes needs no further test.

## Traps
- Two 200s from a pipelined client are not a race. One lucky hit is noise. A unique constraint that rejects the duplicate after the effect: check the effect happened.
- Row locks or transactions close the window. A race that only works under heavy load must be reported with its window. Errors that roll back the second write.
- Rate-limit bypass reports need an outcome, not a higher attempt count. Alias batches in one request are often serialized by the resolver.

## Chain ideas
- Coupon or credit double-spend (`business_logic`). OTP verify race (`mfa_bypass`). Email change race against verification (`account_takeover`).
- Quota bypass; a race on `mass_assignment` state; a double-withdraw from a balance.

## Safe limits
- Own test accounts, small amounts, one-time items you created; at most 20 parallel requests per trial; stop once the effect is shown; reverse any credit you cause.
- Never run high-volume PIN or OTP guessing against real accounts, and never burst shared infrastructure such as payment processors or queues beyond the proof.
