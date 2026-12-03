---
name: airt-pb-csrf
description: Test playbook for CSRF in AIRT runs. Use for state-changing POST, PUT, PATCH and DELETE endpoints, profile, email, password, settings and transfer forms, anti-CSRF tokens, SameSite cookies, JSON APIs that accept form bodies and GET requests with side effects.
---

# Cross-site request forgery

Closes: `csrf`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Authenticated state-changing requests: profile, email, password, link account, API keys, delete, role, settings, import, OAuth authorize.
- Forms with no visible token, tokens identical across pages or sessions, or middleware that skips `/api/` or a method.
- Session cookie with `SameSite=None`, or Lax together with a GET that changes state; JSON endpoints that also accept form or text bodies; GraphQL over GET.
- You cannot set Cookie yourself: pass `session=<jar>`. Pick a harmless, reversible action such as a display name.

## Families
- `token_omission` (Token omitted or empty): Remove the token field or header, or send it empty. Shapes: no token field; `csrf=` empty; the token header removed.
- `token_substitution` (Token from another session): A token minted for another session or user is accepted. Shapes: a token from a second own account; a token from an earlier session.
- `token_static` (Token reuse): Compare tokens across page loads and sessions; one that never changes is no defence. Shapes: two page loads, same token; the same token after logout and login.
- `content_type_confusion` (Content type): A JSON endpoint that accepts a form or text body can be hit cross-site without preflight. Shapes: JSON body sent as `application/x-www-form-urlencoded`; as `text/plain`; multipart with the same fields.
- `method_swap` (Method swap): Middleware that covers only some methods. Shapes: the protected POST replayed as PUT or PATCH; `_method` override field; GET with the same query.
- `get_mutation` (GET with side effects): State change by GET or GraphQL query string. Shapes: the action URL as a GET; an image or link trigger from a test page.
- `origin_referer_check` (Origin and Referer): Weak string checks on Origin or Referer. Shapes: no Origin or Referer; `Origin: null`; a look-alike host containing the real name.
- `samesite_analysis` (Cookie SameSite): Cookie attributes decide whether a cross-site request carries the session. Shapes: read `SameSite` from browser_attack_surface; note sibling subdomains that could set a parent-domain cookie.

## Proof
- The tokenless request succeeds: same status, and the changed value visible on a later GET (before and after). The control is the request as the app's form sends it. State the SameSite value: Lax or Strict lowers the severity.
- A real browser proof on a test origin you host is the strongest evidence; a curl-style success alone does not prove browser behaviour.
- Tags: CWE-352, OWASP A01:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` (4.3).

## Traps
- Browsers apply SameSite and preflight rules that a raw request ignores. Removing the token and still getting 200 can mean a double-submit or custom-header defence.
- Logout CSRF and actions with no impact are informational. A CORS preflight bypass is not CSRF by itself.

## Chain ideas
- XSS on the same site defeats every CSRF defence. Password or email change without step-up: `account_takeover`.
- OAuth link CSRF attaches an attacker identity (`oauth_oidc`). A readable token via `cors` makes a forged request possible. Framing the same action: `clickjacking`.

## Safe limits
- Reversible actions on your own test account only. Never change passwords or e-mail, transfer, or delete; set a changed value back. No delivery of any proof page to real users.
