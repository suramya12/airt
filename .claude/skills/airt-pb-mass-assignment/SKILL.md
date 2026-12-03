---
name: airt-pb-mass-assignment
description: Test playbook for mass assignment in AIRT runs. Use for JSON, form or XML bodies on signup, profile update, settings, checkout and create endpoints, responses that echo fields the UI never shows, PATCH and PUT writes, GraphQL input types and nested relation operators.
---

# Mass assignment

Closes: `mass_assignment`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Write endpoints that bind the request body straight onto a model: signup, profile, settings, create and update calls; Rails, Laravel, Django, Mongoose or Prisma style stacks.
- Responses that return a whole object with fields the UI never shows (`role`, `is_admin`, `plan`, `balance`, `verified`, `tenant_id`, `owner_id`).
- GraphQL input types that list more fields than the UI sends (from introspection).

## Families
- `extra_field_injection` (Extra fields): Add privilege or state fields to a normal write and read the object back. Shapes: `role`, `is_admin`, `admin`; `plan`, `balance`, `verified`, `banned`; `owner_id` or `tenant_id`. Read: the extra field stored and visible on read-back is a hit; an ignored or refused field is a miss; a 200 that echoes the field without storing it is ambiguous.
- `naming_variants` (Field name spellings): The same field as snake, camel and Pascal case. Shapes: `is_admin`, `isAdmin`, `IsAdmin`. Read: one spelling that is bound when the others are ignored is a hit; all ignored is a miss.
- `shape_variants` (Nesting and encoding): Dot paths, bracket keys and parent-resource nesting. Shapes: `user.role`; `user[role]`; `{"user": {"role": "admin"}}`. Read: a nested or bracket form bound to the field is a hit; none bound is a miss; an error that names the field is a lead.
- `orm_operator_smuggling` (Relation and update operators): Nested connect or create operators that re-point ownership. Shapes: a nested `connect` to another record id; an update-operator wrapper around a value. Read: a nested operator that changes ownership or relation is a hit; a validation error is a miss.
- `patch_format_variants` (Methods and patch formats): Different serializers per method. Shapes: the same body as PUT, PATCH and POST; JSON Patch `add` op; JSON merge-patch of the whole object. Read: a field bound by one method or serializer only is a hit; none is a miss.
- `duplicate_key_differential` (Duplicate keys): The validator reads one occurrence, the binder another. Shapes: a repeated `role` key with two values; a repeated form field. Read: the second occurrence stored while the first passed validation is a hit; one reading everywhere is a miss.
- `graphql_input_fields` (GraphQL input fields): Fields in the input type that the UI never sends. Shapes: an admin-shaped field found by introspection. Read: a hidden input field that is stored is a hit; an unknown-field error is a miss.
- `batch_mixed_ownership` (Batch bodies): An array where one item is yours and another targets a different object. Shapes: two items, the second naming a second test account's object. Read: an item of another owner changed by a batch is a hit; per-item denials are a miss.

## Proof
- Write the field, then read it back through a fresh GET or session: it persisted and a gained capability shows (admin view, other data, paid feature, verified state). Control: the same request with only normal fields.
- Tags: CWE-915, OWASP A08:2021. Use your own accounts and objects; revert changed fields.

## Traps
- Unknown fields silently dropped: persistence check fails. A 200 with no read-back, a field echoed but not stored, or stored but without effect.
- Some fields (for example verified) can be client-settable by design in a flow. Check the method-specific serializer before concluding.

## Chain ideas
- Owner-id takeover (`idor`), tenant isolation break, plan or payment bypass (`business_logic`), verification bypass to `account_takeover`.
- Merged objects in Node: `prototype_pollution`. Write endpoints without read auth: `access_control_matrix`.

## Safe limits
- Own test accounts and objects only; never set privileged flags on real users; keep batch writes to your own records; revert every change; no bulk balance or plan changes.
