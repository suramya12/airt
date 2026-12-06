---
name: airt-method
description: How a strong pentester works a target, for AIRT runs. Read at the start of an autonomous run and again before complete_run. Use when choosing what to test next, when a hint arrives, when coverage looks done but the run feels thin, or when answering the reflection lenses.
---

# The pentester's method

AIRT keeps the matrix, the limits and the proof rules. This skill is about judgement: where weaknesses hide and how
to find the ones a checklist misses. Hints from AIRT point at the same habits; act on each or dismiss it with a
reason (`ack_hint`).

## 1. Map every way in

- Crawl signed out and signed in, once per identity. Menus built by scripts, pages linked only after login and
  routes named in JavaScript or API documentation are where coverage silently ends.
- Treat documentation (OpenAPI, Swagger, WSDL, GraphQL schemas) as both a finding to report if exposed and a map to
  import.
- Note every channel to the same data: web pages, API routes, other versions, mobile paths. They are separate
  attack surfaces with shared business rules.
- Read the client: comments, hidden fields, inline config, storage keys, cookies. Decode anything that looks encoded.

## 2. Work each parameter by its role

Before writing a payload, ask what the server does with the value:

- A URL, path, file or page name may be included, fetched, redirected to, rendered as a template, and echoed. Test
  each of those sinks, not just the first one that comes to mind.
- An id may belong to someone else: try another identity's id and no identity at all.
- An amount, quantity or date may be trusted from the client: try zero, negative, huge, fractional, out of order.
- Free text may be stored and shown to other users or to an administrator later.
- A flag or role field may never have been meant to be sent: add it and see if it sticks.

When a value comes back in the response, read the exact context (text, attribute, script, header, Location) and
write the breakout for that context. A generic payload that fails proves little.

## 3. Probe like an experiment

- Baseline first, then change one thing per request. Keep the baseline evidence as the control.
- Read status, length, timing and content together. A different length with the same status is a signal; so is a
  slower answer, a new error string or a missing element.
- An ambiguous result gets a second, sharper probe, not a verdict. A boolean pair (true and false) beats a single
  request; a repeated timing beats one slow answer.
- When a probe is refused by AIRT (scope, method, budget), that is final. Move on.
- Write your own ideas down before you test them: `hypothesis` takes what you suspect and `disprove_if`, what you
  will see if it is wrong, and every answer that surprised you (status, length, timing, header) gets one. Close each
  with `hypothesis_verdict`: a killed idea needs the evidence that refuted it, and a confirmed one still goes through
  `propose_finding`.

## 4. Compare identities and channels

- With two or more sessions, every privileged page and action is a cell per identity and anonymous. Record expected
  and observed.
- Rules enforced on the web form are often missing on the API, and the reverse. When you prove a rule on one
  channel, test it on the other.
- A parameter accepted by POST may also be accepted by GET or in the query string; secrets in URLs leak into logs.

## 5. Break the business rules

For any action that moves value or changes state, write down its assumptions: who owns the source, which amounts
are allowed, what order the steps run in, whether it can be repeated or run twice at once. Break one assumption at a
time with your own test accounts, using the smallest change you can undo, and only after the run's approval covers
it.

## 6. Turn one hit into the full picture

- Sweep: a weakness on one page usually exists on its siblings. Test the class on every surface built the same way
  and attach each hit as an affected URL.
- Escalate: a proved finding opens new questions (`plan_escalation`). What does this read, write or impersonate?
- After validate_finding, do the impact step for the class (coverage_status.impact_open): take the harmless step it
  names, then `record_impact` with the evidence, or record why it stops (`record_stop_line`, or `record_impact` with
  `not_reachable` / `not_permitted` and a reason).
- Re-open the parameter: a parameter weak in one class is worth testing for the others that apply.

## 7. Reflect before finishing

Before `complete_run`, answer the lenses for each surface group with evidence or a reason:

- **inputs_and_sinks**: every parameter, every sink it reaches, every class that applies to each sink.
- **client_state**: what the client holds and whether the server trusts it.
- **channels**: the same data or action reached another way, with the same rules tested.
- **identities**: every privileged action as every identity and anonymously.
- **business_rules**: every value-moving action and the assumptions you broke.
- **exposure**: what the app reveals unattacked (docs, errors, banners, headers, caching, transport, stray files).

If a lens makes you realise something was never tested, add the surface or send the request: that is what the
lens is for. Report what you found, what you tested clean with evidence, and what stayed open and why.
