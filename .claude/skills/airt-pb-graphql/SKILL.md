---
name: airt-pb-graphql
description: Test playbook for GraphQL flaws in AIRT runs. Use for graphql, gql and graph endpoints, introspection and schema discovery, node ids and relay global ids, mutations without authorization, field-level exposure, alias and batch abuse, query depth and cost limits, URL arguments and REST versus GraphQL state differences.
---

# GraphQL APIs

Closes: `graphql`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Paths `/graphql`, `/api/graphql`, `/gql`, `/graph`, `/query`; JSON POST bodies with a `query` field; `__typename` or `__schema` in responses; Apollo, Relay, graphene, strawberry, graphql-ruby, Lighthouse or gqlgen in bundles.
- Base64 global ids; shared types reused across many queries; the same resource editable through REST and GraphQL; URL, host or path arguments on fields.

## Families
- `introspection_discovery` (Schema discovery): Full introspection; if blocked, trimmed or minimal tiers, then "did you mean" suggestion errors to rebuild names; list mutations that change state. Shapes: the `__schema` query; `__type` for one type; the Query and Mutation field names only. Read: a schema returned in full or rebuilt from suggestions is a hit for exposure; a disabled schema with no suggestions is a miss; partial names are ambiguous, so use them as leads.
- `authz_matrix` (Per-operation authorization): Run each query and mutation as anonymous, low-privilege and second-tenant callers; the differential is the signal. Shapes: the same mutation under three sessions; the same query with and without a session. Read: a lower caller receiving the operation's data or effect is a hit; identical denials are a miss; the same data for everyone on a public query is not a finding.
- `node_id_swap` (Node and relay ids): A relay id of another type or tenant; the resolver must re-check ownership. Shapes: the global id of another test account's object; a decoded id with another type name. Read: an object of another type or tenant returned for a swapped id is a hit; a not-found or ownership error is a miss; a null result is ambiguous.
- `field_level_exposure` (Field-level exposure): A sensitive field readable nested under an unrelated query although the top-level query blocks it. Shapes: the field via a related object; the same field in a list connection. Read: a sensitive field readable through a nested path while the top query blocks it is a hit; a denial at every path is a miss.
- `mutation_authz_audit` (Mutation decorators): Sensitive mutations reachable without the auth directive or a role check. Shapes: an admin-shaped mutation under a normal session; a mutation with no session. Read: a sensitive mutation that runs without the role check is a hit; a denial is a miss; a validation error before authorization is ambiguous.
- `alias_batch_limits` (Alias and batch): A few aliased operations or an array batch in one request: per-operation limits and serial execution. Five aliases at most. Shapes: 5 aliased copies of a read query; an array of 3 operations. Read: every aliased or batched operation executing with no limit is a hit; a cap or an error at a small number is a miss; serial execution of a few is ambiguous.
- `url_argument` (URL-typed arguments): A field that fetches a server-supplied URL (see `airt-pb-ssrf`). Shapes: an in-scope page URL as the argument. Read: a field that fetches a supplied URL, shown by an in-scope marker request, is a lead for ssrf; a refused or fixed value is a miss.
- `rest_graphql_desync` (REST and GraphQL state): A permission revoked in one API stays effective in the other. Shapes: revoke through REST, then read through GraphQL. Read: a permission revoked in one API that still works in the other is a hit; both denying is a miss; a stale read that clears soon is ambiguous.

## Proof
- A concrete cross-tenant or cross-role read or write with before and after state, or a privileged mutation accepted from a low-privilege or anonymous caller and re-read. Introspection alone is informational and must link to a concrete action.
- Control: the same operation as its legitimate owner, and as a caller that is refused.
- Tags: CWE-285, CWE-200, OWASP A01:2021.

## Traps
- Introspection enabled without sensitive mutations is informational. A public field is not a leak. A `200` with an `errors` array is not success: read data and state.
- A consumer-facing delete of another user's object is `idor`. Alias batching does not beat per-resource serialization: use real parallel requests before claiming a race.

## Chain ideas
- Node-id `idor` to mass PII. Missing role check on a mutation to privilege escalation (`access_control_matrix`). URL argument to `ssrf`. Aliased redeem to `business_logic` and `race_condition`.

## Safe limits
- Write tests on objects you own, then revert. No depth or amplification payloads against live services; describe the risk only.
- No destructive mutations (delete, destroy, transfer) on real objects; no creation of admin accounts on production; sample introspection, no bulk extraction.
