---
name: airt-pb-ldap-injection
description: Test playbook for LDAP and XPath injection in AIRT runs. Use for corporate SSO and intranet logins, directory or people search, address-book lookups, uid and cn filters, XML-backed stores, and errors naming a directory client or XPath engine.
---

# LDAP and XPath injection

Closes: `ldap_injection`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Corporate or intranet logins, directory and people search, "find a colleague" lookups, address books; XML-backed config or auth stores.
- Error text naming a directory client, filter parser or XPath engine; parameters like `uid`, `cn`, `dn`, `mail`, `filter`, `search`, `username`.
- Establish a baseline first: status, size and time for a valid-format request with a wrong password.

## Families
- `unbalanced_special_char` (One special character): A syntax error or a changed response suggests unescaped input. Shapes: `*`; `)`; `(`; a backslash; a NUL byte. Read: a syntax error or a changed response from one special character is a lead; identical responses are a miss; a generic 500 is ambiguous.
- `always_true_filter` (Always-true clause): Balance the parentheses of the final filter and use an always-true form on the uid clause. Shapes: `*)(uid=*))(|(uid=*`; `admin)(&)`; an `*` wildcard in the user field. Read: more entries returned or a login accepted with a balanced always-true form is a hit; no change is a miss; a different error is ambiguous.
- `blind_attribute_oracle` (Blind oracle): Paired true and false controls, then prefix search one character at a time on your own test entry. Shapes: `uid=a*` vs `uid=zz*`; a length or status marker per guess. Read: stable true and false responses that differ is a hit; identical responses are a miss; a noisy difference is ambiguous, so repeat.
- `wildcard_count` (Wildcard counts): Directory enumeration through counts against a control; read memberOf, description or info fields on your own entry. Shapes: prefix wildcards compared with a nonexistent prefix; a count per first letter. Read: counts that grow with a wildcard against a control are a hit; unchanged counts are a miss; an attribute read from your own entry is the proof limit.
- `xpath_predicate` (XPath predicate): A quote-balanced always-true predicate; XPath has no comment syntax. Shapes: `' or '1'='1`; `' or ''='`; `x' or 1=1 or 'a'='b`. Read: an always-true predicate that returns extra nodes or a login is a hit; no change is a miss; a parse error alone is a lead.
- `oob_referral` (Referral callback): Only with an in-scope listener host: a referral-style injection that shows a server lookup. Shapes: a filter value pointing at the in-scope listener. Read: a lookup that reaches your in-scope listener is a hit; none is a miss; traffic from another source is ambiguous.

## Proof
- Authentication bypass: a session and access to a post-login resource, while the same request with one parenthesis removed gives a filter syntax error and a logically false variant gets the failure response. Blind: each recovered character reproduces three times, and the false control, re-run between rounds, stays false.
- Tags: CWE-90, CWE-91, OWASP A03:2021.

## Traps
- Active Directory has no readable password hash (the password attribute is write-only): do not claim hash extraction; AD wins are enumeration, description or info secrets, or auth bypass. Anonymous bind returning public directory data is normal.
- Length jitter from the injected character is the main false positive. If both true and false payloads succeed the endpoint is broken, not injectable. DN-context payloads do not carry over to filter context.

## Chain ideas
- Always-true bypass to a privileged first directory record. Enumerated names to spraying (`rate_limit_bypass`; authorization needed). Readable hashes only on non-AD directories with a permissive ACL.

## Safe limits
- Test directory or in-scope target; a few enumeration probes, no full dumps. Blind extraction only on your own entries.
- Verify any recovered credential with one read-only call, redact, stop. No password spraying without written authorization.
