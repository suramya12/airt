---
name: airt-pb-idor
description: Test playbook for insecure direct object references in AIRT runs. Use for ids in paths, queries and bodies, invoice or document downloads, order and profile objects, cross-tenant references, relay ids and any request where changing an identifier or the session changes whose data is returned.
---

# IDOR and object-level access control

Closes: `idor`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Numeric, UUID or encoded ids in paths, queries, bodies, headers, GraphQL arguments, websocket messages; download links; message threads; org, team, account or tenant identifiers.
- Two sessions exist (`session_list` shows `account:` or `manual:` jars) so owner and non-owner can be compared.
- Older API versions and mobile routes that skip checks the web app has.

## Families
- `horizontal_id_swap` (Neighbour or foreign id): Replay the owner's object id with another account's session, and with no session. Shapes: the owner's id under the other jar; the id plus or minus one on a sequential key; a uuid taken from another response.
- `cross_tenant` (Other organization): A second tenant's session references the first tenant's ids, especially management endpoints. Shapes: org or account id swapped in the path; tenant id in a header or body; member-list and export routes.
- `verb_sweep` (Verbs on the same path): Read is protected but a write verb is not. Shapes: GET, then PUT, PATCH, POST, DELETE on an object you own; HEAD and OPTIONS to learn the allowed set.
- `id_encoding` (Id decoding and re-encoding): Opaque ids that hide a plain counter. Shapes: base64 decode, change the number, re-encode; hex or hashed ids found leaked in other responses; relay global ids with another type.
- `parameter_relocation` (Other parameter names): Direct substitution is refused, but the same id works under another name or nesting. Shapes: `user` vs `user_id` vs `owner`; an id inside a JSON wrapper or array; a duplicate parameter, first and last value.
- `nested_child_reference` (Child objects): A permitted parent returns child ids that the child endpoint never checks. Shapes: an order item id from your order, requested under another order; attachment or comment ids under a foreign thread.
- `channel_parity` (Version or channel parity): The same action over GraphQL, websocket, a legacy version or a mobile route skips the check. Shapes: `/v1/` vs `/v2/` object route; the GraphQL node query for the same id; the websocket message that fetches it.

## Proof
- The non-owner or anonymous request returns 200 and the private data of the owner (`expect_regex` on one field such as the owner's username). Prove with one object and one field; read-write needs a before and after state on a test object.
- Control: the owner's own request to their own object; a denied object should return 401, 403 or 404; the victim object without a session is refused.
- Tags: CWE-639 and CWE-284, OWASP A01:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (6.5); write access raises integrity.

## Traps
- 200 with an empty list, redacted fields or an "access denied" text is not a leak. Own object under another id is not IDOR.
- Public-by-design resources are not IDOR. A uuid alone needs evidence of how an attacker obtains it.
- GraphQL deletion of another user's object is object-level (this class); a privileged route anyone can call is function-level (`airt-pb-access-control-matrix`).
- A write IDOR that also needs the victim session or a CSRF is a different risk: state it.

## Chain ideas
- Email or owner-field IDOR then password reset: `account_takeover`. Read IDOR that yields ids for a write IDOR (refund, role add).
- Node-id IDOR with nested relations feeds mass PII (`graphql`). Team-membership add plus `mass_assignment` on role gives privilege escalation.
- Removed-member token still valid: `auth_session`.

## Safe limits
- Two test accounts you own; at most one confirmation on data that is not yours. No id ranges: sample a few neighbours.
- Write tests only on objects you created, then revert. Redact personal data in evidence; no bulk file downloads.
- Do not complete a takeover chain on a real account: stop at proof on test accounts.
