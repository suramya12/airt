---
name: airt-pb-access-control-matrix
description: Test playbook for the access-control matrix in AIRT runs. Use when two or more sessions exist (account, manual or captured jars), for every authenticated surface across anonymous, low-privilege, high-privilege and cross-tenant callers, verb and route drift, legacy and shadow routes, batch endpoints and GraphQL or websocket parity.
---

# Access-control matrix and function-level authorization

Closes: `access_control_matrix`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Runs with at least one session (`session_list` shows `account:`, `manual:` or `captured:` jars); the access_matrix view lists each authenticated surface against each session. Call `access_replay` first: AIRT replays one plain signed-in request of each surface as anonymous and under every other session, records the pairs on the cell and returns status, length, `same_as_owner` and `denied` for each, with `leads` for you to judge. Its answered pairs count toward the depth floor as `anonymous_replay`, `per_session_replay` and, for the GET variant, `verb_drift`. Send by hand only what it skips or leaves, and the verb and sibling checks it does not do.
- Several roles (admin, moderator, user), admin route families (export, delete, reset, impersonate, settings) beside ordinary routes, versioned or beta routes, batch and job endpoints, GraphQL, websocket or gRPC next to REST.
- Role checks applied per controller instead of per method; SPA bundles that name routes the UI never shows.

## Families
- `anonymous_replay` (No session): Every authenticated surface once with no session; record expected and observed outcome. Shapes: the request with no jar; expected 401 or 403 against what came back. Read: a 2xx with the same content the signed-in role sees is a hit; a redirect to sign-in, 401 or 403 is a miss; a 200 login page is a miss, so compare the body.
- `per_session_replay` (Each session): The same request as each available session; the differential between roles is the signal. Shapes: the same request under the low and the high privilege jar; a body diff, not only the status. Read: a lower role receiving the higher role's data or action effect is a hit; identical denials are a miss; equal responses for a page meant for everyone are not a finding.
- `cross_tenant_replay` (Other tenant): A session from a second organization against the first organization's ids. Shapes: org id swapped in the path; tenant header swapped. Read: the first tenant's records returned to the second tenant's session are a hit; an empty list or a denial is a miss; a 200 with no tenant data is ambiguous, so check the body.
- `verb_drift` (Verbs): A denied route replayed with other methods, including rare verbs; the method must be accepted and act. Shapes: PUT, PATCH, DELETE on a GET-denied route; `X-HTTP-Method-Override` on a POST. Read: a rare verb that is accepted and changes state or returns data the main verb denies is a hit; 405 or the same denial is a miss; a 200 with no effect is ambiguous, so read back.
- `sibling_route_gap` (Sibling functions): One privileged route in a family lacks the middleware the others have. Shapes: `/admin/export` next to `/admin/users`; the "me" route next to the list route. Read: one route answering where its siblings deny is a hit; all siblings denying alike is a miss; differing error text without a data difference is ambiguous.
- `legacy_or_shadow_route` (Older and shadow routes): An old version or alternate prefix serves the same action without the newer checks. Shapes: `/v1/` vs `/v2/`; `/internal/`, `/beta/` prefixes seen in bundles. Read: an old or alternate route performing the action that the current one refuses is a hit; a 404 or the same refusal is a miss; a catch-all page that always returns 200 is ambiguous.
- `transport_parity` (Other transports and parsers): GraphQL, websocket or gRPC performs the action that REST refuses, or the same action as XML or multipart skips the JSON-path check. Shapes: the GraphQL mutation for a refused REST action; the websocket action message; the JSON body re-sent as `application/xml`; as multipart. Read: the other transport completing what REST refused is a hit; the same refusal is a miss; a transport that answers but changes nothing is ambiguous until you read the state back.
- `batch_nested_action` (Batch and job endpoints): An action nested in a batch body or a job trigger runs without per-item authorization. Shapes: a batch array holding an admin-only sub-operation. Read: a nested item succeeding that the single endpoint refuses is a hit; per-item denials are a miss; a batch-level 200 with item errors inside is ambiguous, so read each item.

## Proof
- Per cell, one request as each session and as anonymous, with the recorded expected outcome and the observed one. A finding needs the action actually performed by the low-privilege caller (state changed, or privileged data returned), not just a different error; the standard path returning 403 is the control.
- Name the exact method, path, transport and session. A role-replay table (expected vs observed per session) is the report figure.
- Tags: CWE-862, CWE-863, OWASP A01:2021.

## Traps
- 405 is not missing authorization. A shadow route returning only public data is no finding. A multipart or XML 200 may be parser noise: confirm a side effect.
- Object-level problems (another user's object) are `idor`; this class is about functions and roles. A 200 that is a login page, a WAF challenge or a SPA shell is not access.
- A client may collapse dot segments before sending: confirm the raw request on the wire for path tricks.

## Chain ideas
- Admin export or delete plus `idor` to a cross-tenant action. A batch with an admin sub-operation to privilege escalation. `mass_assignment` on a role field.
- A legacy route with no auth to an unauthenticated admin action. `jwt` forgery to the privileged jar.

## Safe limits
- Write actions only on test objects you created, as test accounts; revert. No destructive admin verbs (delete, reset, purge) on real data; one safe read at most on cleanup or queue routes.
- gRPC reflection listing is read-only; do not invoke write methods on live services. Read-only methods by default on protected routes, a bounded set of candidates, every raw request recorded.
