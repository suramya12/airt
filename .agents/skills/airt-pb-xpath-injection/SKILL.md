---
name: airt-pb-xpath-injection
description: Test playbook for XPath injection in AIRT runs. Use for sign-in forms and account or customer lookups backed by an XML file or XML database, search boxes over XML data, and errors naming an XPath engine, an invalid expression or an unfinished string literal.
---

# XPath injection

Closes: `xpath_injection`. XPath injection is input that changes the query an application runs over an XML document, so the page shows data or grants a login it should not. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request.

## Fingerprint
- Sign-in forms, account or customer lookups and search boxes over data kept in an XML file or XML database; legacy and demo apps that read users from an XML document.
- Error text naming an XPath engine (Java, .NET, PHP or libxml2 wording), an invalid expression, an unfinished literal or an invalid token; parameters like `username`, `user`, `login`, `id`, `name`, `search`, `query`.
- Establish a baseline first: status, size and time for a valid-format request with a wrong password or an unknown name.

## Families
- `error_based` (Engine error): One unbalanced quote or bracket breaks the expression and the engine says so. Shapes: a single quote; a double quote; a quote then a closing parenthesis; an open square bracket. Read: engine error text that appears only with the broken input is a hit; a generic 500 is ambiguous; identical responses are a miss.
- `boolean` (True and false conditions): A paired always-true and always-false condition appended to a valid value. Shapes: a quoted always-true comparison against an always-false one; a numeric always-true against an always-false one. Read: a stable true response close to the baseline and a false response that clearly differs is a hit; identical responses are a miss; a noisy difference is ambiguous, so repeat.
- `auth_bypass` (Sign-in bypass): An always-true condition in a sign-in field, balanced so the rest of the expression still parses. Shapes: an always-true condition in the user field; the same in the password field; a condition that matches the first user node. Read: a session or a post-login page where the baseline failed, and the always-false twin failing, is a hit; no change is a miss; a parse error alone is a lead.
- `blind_extraction` (One fact at a time): A count or string-length condition that shows data can be read without any output. Shapes: a comparison on the count of child nodes; a comparison on the length of one value on your own entry. Read: true and false answers that differ and repeat three times are a hit; identical answers are a miss. Proof stops at one fact.

## Proof
- Error: the engine error text with the broken input only, and a clean response for the same request with the quote removed. Boolean: the true and false pair repeated three times with the baseline between rounds. Authentication bypass: a session and access to a post-login resource, while a logically false variant gets the failure response.
- Blind: one recovered fact on your own entry (a count or a length), reproduced three times, with the false control re-run between rounds and staying false.
- Tags: CWE-643, OWASP A03:2021.

## Traps
- XPath has no comment syntax and no escape for quotes inside a literal: a payload built for SQL or LDAP rarely fits, and quote style must match the application's literal.
- Length jitter from the injected text is the main false positive. If both the true and the false condition succeed the endpoint is broken, not injectable. XPath 1.0 engines have fewer functions than 2.0 ones, so an unknown-function error shows the engine, not the flaw.

## Chain ideas
- Always-true bypass to the first user node in the document, often an administrator. A readable user list to credential testing (`rate_limit_bypass`; authorization needed). An XML store behind the lookup also suggests `xxe` on the same service.

## Safe limits
- In-scope target only; a handful of probes per family, no document dumps. Blind extraction only on your own entry, and stop at one fact.
- Verify any recovered credential with one read-only call, redact, stop. No password spraying without written authorization.
