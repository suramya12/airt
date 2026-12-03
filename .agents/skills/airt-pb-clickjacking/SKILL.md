---
name: airt-pb-clickjacking
description: Test playbook for clickjacking in AIRT runs. Use for pages with state-changing buttons such as transfers, email or password change, 2FA disable, OAuth consent and admin actions, and for audits of the framing headers (the X-Frame-Options response header and the CSP frame-ancestors directive).
---

# Clickjacking and UI redress

Closes: `clickjacking`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- HTML pages with sensitive one-click actions: money transfer, email or password change, 2FA disable, OAuth authorize, admin role or delete; login pages that could be framed for forced login.
- No `X-Frame-Options` header and no `frame-ancestors` directive in the CSP, or only weak values of either.
- One request is enough to settle the header question; the family count is 1.

## Families
- `frame_protection_headers` (Frame headers): Read both framing controls on the sensitive page, as signed in. Absence is only a lead. Shapes: a GET of the page with the session jar; a note of both header values.
- `framebuster_check` (Frame-busting scripts): Top-versus-self comparisons that blank or redirect the frame. Shapes: search the page script for top or parent comparisons.
- `cookie_context` (Cookie context): Whether the session cookie is sent on a cross-site framed request: SameSite None or a Lax top-level rule; Lax or Strict makes a framed action fail. Shapes: `SameSite` from browser_attack_surface.
- `action_survival` (Framed action): The action completes while framed and authenticated, shown in a browser on a test origin. Shapes: a test page you host that frames the page, own account.

## Proof
- Three things together: the page renders in an attacker-origin frame in a real browser, the sensitive action completes with the victim session cookie in that cross-site context, and a screenshot or recording of the overlay. The header absence alone is not a finding.
- Tags: CWE-1021, OWASP A04:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` (4.3).

## Traps
- SameSite Lax or Strict (current default) usually defeats cross-site framed actions. Framebusting script may block rendering. Public read-only pages are informational. JSON and non-HTML endpoints are not targets.
- Framing a login page has limited impact if login needs credentials the attacker lacks.

## Chain ideas
- Framed OAuth consent to a token grant (`oauth_oidc`). Framed email or password change to `account_takeover`. Combined with CSRF gaps where SameSite is None (`csrf`).

## Safe limits
- Proof of concept against your own account only, on a test page you host; do not send it to real users. No real transfers: stop at the confirmation screen or use a test-mode action.
