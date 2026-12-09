---
name: airt-pb-open-redirect
description: Test playbook for open redirects in AIRT runs. Use for parameters named next, url, redirect, return, continue, dest or callback on login, logout, SSO, checkout and language switch pages, Location headers and redirect_uri validation.
---

# Open redirect

Closes: `open_redirect`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Parameters named `next`, `url`, `redirect`, `return`, `continue`, `dest`, `callback`, `success_url`, `redirect_uri` on login, logout, SSO, checkout, payment and language pages.
- A 30x response whose Location contains the parameter value; meta refresh or script redirects after an action.
- Do not set follow_redirects: the Location header is all you need, and AIRT stops at the first out-of-scope hop anyway.

## Families
- `absolute_url` (Absolute external URL): The destination is taken verbatim. Shapes: `https://example.invalid/`; `https://example.invalid/path?x=1`. Read: a Location header or script redirect to the external host you supplied is a hit; the value ignored or rejected is a miss; an unchanged page showing your text is ambiguous.
- `scheme_relative` (Scheme-relative and backslash): Validators that only look for a scheme. Shapes: `//example.invalid`; `/\example.invalid`; `\\example.invalid`. Read: a redirect to your host from a scheme-relative or backslash form is a hit; a refusal or a local path is a miss.
- `userinfo_suffix` (Userinfo and suffix confusion): Prefix or suffix checks on the registered host. Shapes: `https://app.test@example.invalid/`; `https://app.test.example.invalid/`; `https://example.invalid/?app.test`. Read: a redirect to your look-alike host that passes a prefix or suffix check is a hit; a refusal is a miss.
- `encoded_delimiters` (Encoded delimiters and whitespace): Encoded slashes, tabs or dots that the validator and the browser read differently. Shapes: `/%2fexample.invalid`; a tab or newline inside the value; `//example%E3%80%82invalid` unicode dot. Read: an encoded form that the validator accepts but the browser reads as your host is a hit; a refusal is a miss.
- `post_action_redirect` (Post-action redirects): Login, logout, password reset and payment return pages that redirect after a state change. Shapes: the parameter on the logout route; the cancel and success URLs of checkout. Read: a post-login or post-logout redirect to your host is a hit; a local-only redirect is a miss.
- `server_follow` (Server-side follow): The server itself fetches the destination (preview, proxy), which becomes `ssrf`. Shapes: an in-scope page as the destination, checking whether its content appears. Read: the server fetching your in-scope URL, shown by a marker request, is a lead for ssrf; a client-side redirect only is a miss.
- `oauth_redirect_chain` (Under a registered domain): An open redirect on a registered OAuth host defeats redirect_uri matching. Shapes: the redirect parameter pointing at an out-of-scope marker host while used as redirect_uri. Read: a redirect on a registered host that defeats redirect_uri matching is a hit; a closed redirect is a miss.
- `allowlist_embedding` (Allowed URL or host carried by a foreign one): The destination is checked against an allowlist by a substring, a prefix or a suffix. Shapes: take the value the application itself sends (an allowed URL) and carry it inside a foreign one: in the query (`https://marker.invalid/?r=<allowed>`), in the fragment, as a subdomain prefix (`https://<allowed-host>.marker.invalid/`). The sweep does this with the parameter's own value. Read: a Location on the marker host is the redirect; a Location that stays on the allowed host is not.

## Proof
- `expect_status` 301, 302, 303, 307 or 308 and `expect_regex` `(?i)location: *https?://(example\.invalid|//)` in the headers; the control with an in-app path lacks it. Screenshot the headers with the Location line highlighted.
- Tags: CWE-601, OWASP A01:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1).

## Traps
- A standalone redirect is low severity. A redirect to a relative or same-host path is not open.
- `javascript:` or `data:` destinations are XSS: classify separately. A Location a browser never follows (a JSON API) is weak.
- A request the app rejects outright is a working defence.

## Chain ideas
- `oauth_oidc` redirect_uri bypass to code theft and `account_takeover`. A reset or logout link that carries a token in the destination.
- Line breaks in the value: `crlf_injection`. Server-followed redirects: `ssrf`.

## Safe limits
- Use only a placeholder host such as example.invalid; do not point real users anywhere or send anyone a link. No mass redirect scanning.
