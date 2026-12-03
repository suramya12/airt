---
name: airt-pb-prototype-pollution
description: Test playbook for prototype pollution in AIRT runs. Use for Node and JavaScript stacks that deep-merge JSON bodies or bracketed query keys, __proto__ and constructor.prototype keys, lodash style merge or set, client-side option objects and polluted properties that reach template, process or authorization logic.
---

# Prototype pollution

Closes: `prototype_pollution`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- `X-Powered-By: Express`, Node stack errors with JS file paths, `package.json` or lock files reachable, JSON bodies or nested query parsing (`a[b]=1`) on merge, clone, extend or settings endpoints.
- Template engines (EJS, Pug, Handlebars) or child-process options in the same runtime; client code that reads option objects or flags with no own-property check.

## Families
- `proto_key_json` (Proto key in JSON): A nested key that references the prototype, sent in a JSON body. Shapes: `{"__proto__": {"airtmark": "1"}}`; `{"a": {"__proto__": {"airtmark": "1"}}}`. Read: a unique key that shows on a later request that never sent it is a hit; the key kept as plain data is a miss.
- `constructor_prototype_path` (Constructor path): The constructor-then-prototype route when the proto key is filtered. Shapes: `{"constructor": {"prototype": {"airtmark": "1"}}}`. Read: the same persistence via the constructor path is a hit; a stripped path is a miss.
- `bracketed_query_key` (Query and form keys): Nested parsing of query strings or forms. Shapes: `?__proto__[airtmark]=1`; `?constructor[prototype][airtmark]=1`; the same as form fields. Read: a nested key parsed from the query or form and later visible is a hit; a flat key is a miss.
- `marker_persistence` (Marker persistence): The confirmation step: a unique key shows on a later, unrelated request that never sent it. Shapes: read a different endpoint and look for `airtmark` in an object or option output. Read: your unique key on an unrelated later request is a hit; absence is a miss; one new process may reset it, so recheck.
- `client_side_sink` (Client-side sink): A polluted option reaches an HTML sink, script source, URL or cookie setter. Shapes: the query form on a page that merges options from the URL; a headless-browser check of the polluted property. Read: a polluted option reaching an HTML sink, script source, URL or cookie setter is a hit; an unused option is a miss.
- `server_gadget_benign` (Server gadget): Only after confirmed pollution: a template or process option reads the polluted property. Shapes: a benign rendering-option property; a polluted shell option with an identity command on an owned instance. Read: a process or template option changed by the polluted property is a hit only after confirmed pollution; no effect is a miss.
- `privilege_flag_check` (Flag reads): A polluted flag read without an own-property check changes an authorization decision. Shapes: `{"__proto__": {"isAdmin": true}}` on your own session. Read: a flag read from the polluted object that changes an authorization result is a hit; an own-property check is a miss.
- `second_order_profile` (Stored then triggered): Pollution stored in a profile or settings field and triggered later by a job or admin view. Shapes: a settings object with a nested proto key, then the job's output. Read: a stored polluting value that takes effect in a later job or view is a hit; no effect is a miss.

## Proof
- A unique marker key appears on a fresh request that never sent it, while the same request with a benign key shows no change; or the gadget shows a behaviour change or benign output on your own instance.
- Tags: CWE-1321, OWASP A03:2021.

## Traps
- Pollution with no reachable gadget is a primitive only. Reflecting the key in your own request body is not pollution. Some runtimes and library versions block the proto path.
- `eval` or `exec` on static input is not exploitable. Server-side JavaScript injection is a different class. Pollution that touches only your own session is low.

## Chain ideas
- Pollution to a privilege flag (admin or auth bypass), to template or process options (code execution), to DOM XSS, to `mass_assignment` on merged objects.

## Safe limits
- Pollution is process-wide and can break the service for everyone: use a unique marker key on an own or staging instance, test once, remove it if the app allows, and never leave it on production.
- One benign callback or identity command at most. No long-running or resource-heavy payloads; second-order only on your own profile records.
