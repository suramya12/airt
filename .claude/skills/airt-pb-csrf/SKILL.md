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
- When the application wants a token header on every write, call `session_csrf` once for the session; AIRT then sends a fresh value with each write, and that request is your baseline. `token_omission`: the same write with that header set to null. `token_substitution`: the same write with a value of your own, read in a second session. The result's `anti_csrf` says what went out.

## Families
- `token_omission` (Token omitted or empty): Remove the token field or header, or send it empty. Shapes: no token field; `csrf=` empty; the token header removed. Read: the action succeeding with no token is a hit; a 403 or a token error is a miss; a 200 with no effect is ambiguous, so read the state back.
- `token_substitution` (Token from another session): A token minted for another session or user is accepted. Shapes: a token from a second own account; a token from an earlier session. Read: another session's token accepted is a hit; a rejected token is a miss; a token accepted but the action refused for another reason is ambiguous.
- `token_static` (Token reuse): Compare tokens across page loads and sessions; one that never changes is no defence. Shapes: two page loads, same token; the same token after logout and login. Read: a token that never changes across loads and sessions is a hit; a fresh value each time is a miss; a token that repeats only within one session is ambiguous.
- `content_type_confusion` (Content type): A JSON endpoint that accepts a form or text body can be hit cross-site without preflight. Shapes: JSON body sent as `application/x-www-form-urlencoded`; as `text/plain`; multipart with the same fields. Read: a form or text body accepted by a JSON endpoint is a hit; a 415 or a parse error is a miss; a 200 that ignores the body is ambiguous.
- `method_swap` (Method swap): Middleware that covers only some methods. Shapes: the protected POST replayed as PUT or PATCH; `_method` override field; GET with the same query. Read: an uncovered method that changes state is a hit; every method demanding the token is a miss; a method that answers but changes nothing is ambiguous.
- `get_mutation` (GET with side effects): State change by GET or GraphQL query string. Shapes: the action URL as a GET; an image or link trigger from a test page. Read: a GET that changes state is a hit; a read-only GET is a miss; a GET that returns a confirmation page is ambiguous.
- `origin_referer_check` (Origin and Referer): Weak string checks on Origin or Referer. Shapes: no Origin or Referer; `Origin: null`; a look-alike host containing the real name. Read: a foreign or look-alike Origin or Referer accepted is a hit; a refusal is a miss; a check that only runs when the header exists is a lead to try omitting it.
- `samesite_analysis` (Cookie SameSite): Cookie attributes decide whether a cross-site request carries the session. Shapes: read `SameSite` from browser_attack_surface; note sibling subdomains that could set a parent-domain cookie. Read: a session cookie with SameSite None, or Lax with a top-level GET action, makes a cross-site request viable; Strict is a miss; no attribute is ambiguous because browsers default to Lax.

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
