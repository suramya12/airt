---
name: airt-pb-nosqli
description: Test playbook for NoSQL injection in AIRT runs. Use for MongoDB or Mongoose backed login and search endpoints, JSON bodies and bracket-style query keys, operator objects such as ne, gt, regex and where, CouchDB admin pages and Redis or Elasticsearch reached through SSRF.
---

# NoSQL injection

Closes: `nosqli`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- JSON login or search bodies, bracket-style query parameters (`user[name]=`), Express-style parsers, Mongo or Mongoose error text, CouchDB admin UI, Elasticsearch query endpoints.
- A scalar field that an operator object could replace.

## Families
- `operator_in_value` (Operator object): Replace a scalar with an operator object and see whether the query broadens. Shapes: `{"password": {"$ne": null}}`; `{"username": {"$gt": ""}}`; `{"user": {"$in": ["a"]}}`. Read: a broader result or accepted login from an operator object is a hit; a validation error or an unchanged result is a miss.
- `parser_shape` (Bracket or form shape): Operators passed through bracket keys when JSON is rejected. Shapes: `user[$ne]=x`; `password[$regex]=.*`; form body with the same keys. Read: operators accepted through bracket keys when JSON is refused is a hit; a type error is a miss.
- `regex_enumeration` (Anchored regex): Prefix regexes learn values one character at a time by boolean difference; on your own test record only. Shapes: `{"$regex": "^a"}` then `^ab`; length probe with `.{5}`. Read: a prefix regex that separates matching from non-matching values stably is a hit; identical responses are a miss; use your own record only.
- `where_js_timing` (Server-side JavaScript): A short, bounded delay in a where-style operator; three trials against a control. Shapes: `{"$where": "sleep(1000) || true"}` once, bounded; a true/false boolean inside `$where`. Read: a bounded delay that tracks the requested time against a control is a hit; overlapping timings are a miss; repeat three times.
- `nested_operator_placement` (Deeper placement): Operators nested deeper than the first level survive a top-level key filter. Shapes: an operator inside a sub-document; an array wrapper around the value. Read: a deeper operator that survives a top-level filter is a hit; a stripped key is a miss.
- `operator_filter_check` (Sanitizer check): A filter that strips `$` in one field but not another. Shapes: the same operator in each field of the body. Read: one field that keeps the operator while another strips it is a hit; the same filter everywhere is a miss.

## Proof
- A login succeeds with no valid password and yields a session for a real account (control: a wrong value on the same field is rejected); or records the caller should not see; or non-overlapping timing sets. State the privilege of the account you land in.
- Tags: CWE-943, OWASP A03:2021.

## Traps
- A 200 without session proof. A generic error on operator input is not injection. One timing sample is noise. SQL syntax and NoSQL operator syntax are different classes.
- "Logged in as the first user" may be a test account. A `$` stripped in one field may still work in another.

## Chain ideas
- Admin login bypass; regex enumeration to credential stuffing (do not run). `$where` to data extraction. SSRF to a store protocol (read-only probes).

## Safe limits
- No writes, config changes, flush or replication commands. Keep `$where` delays to one second or less and few. Enumeration only on your own test records or a small sample; no credential use against real users.
