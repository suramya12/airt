---
name: airt-pb-auth-session
description: Test playbook for authentication and session flaws in AIRT runs. Use for sign-in, sign-out, session cookies and their flags, fixation, logout and credential-change invalidation, refresh tokens, session identifier entropy, timeouts, legacy or alternate login endpoints and authentication bypass.
---

# Authentication and session handling

Closes: `auth_session`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Sign-in, sign-out, registration and account endpoints; Set-Cookie session identifiers (`sid`, `JSESSIONID`, `connect.sid`, `PHPSESSID`, `laravel_session`, `.ASPXAUTH`); refresh-token endpoints; JWT bearers.
- A branded or SSO login with a second, older entry (XML-RPC, SOAP, mobile or REST session endpoints, an auth provider or mode parameter).
- AIRT hides cookie values: cookie names and flags come from browser_attack_surface and session_list.

## Families
- `cookie_attributes` (Cookie flags): Secure, HttpOnly, SameSite and the `__Host-` prefix on session cookies. Shapes: read the `cookies` list of browser_attack_surface; compare flags before and after sign-in. Read: a session cookie missing Secure, HttpOnly or SameSite is a hit only when the cookie really carries the session; the full set is a miss; a cookie that is not the session is ambiguous.
- `fixation` (Session fixation): Whether the identifier changes at sign-in. You cannot compare values: record names and flags, mark the row `inconclusive`, ask the analyst to compare in their own browser. Shapes: pre-login and post-login cookie names; a client-chosen identifier accepted. Read: an identifier unchanged across sign-in would be a hit, but you cannot compare values here, so record flags and names and mark it inconclusive for the analyst.
- `logout_invalidation` (Logout invalidation): Call the sign-out route, then request an authenticated page with the same jar. Shapes: logout then the account page with the old jar; a body diff against the authenticated baseline. Read: the old jar still reaching signed-in pages after sign-out is a hit; a redirect or 401 is a miss; a 200 that shows a public page is ambiguous, so compare with a page that needs sign-in.
- `credential_change_invalidation` (Credential change): Two sessions for one test account: change the password or email in one, replay the other. Shapes: the second session after a password change; a refresh token after change. Read: the second session still working after the first changed the credentials is a hit; a forced sign-out is a miss; a session that survives with reduced access is ambiguous.
- `token_entropy` (Identifier entropy): A batch of fresh identifiers: duplicates, length, counters, timestamps, decodable structure. Shapes: a modest batch from your own test tenant; length and charset per sample. Read: duplicates, counters, timestamps or decodable structure across a batch are a hit; long unrelated random values are a miss; a few similar prefixes are ambiguous, so draw more.
- `refresh_rotation` (Refresh and rotation): Rotate a refresh token, replay the old one, check family revocation. Shapes: replay of the pre-rotation token; the newer token after the old is replayed. Read: the old refresh token still working after rotation is a hit; revocation of the whole family is a miss; an error that is not an auth error is ambiguous.
- `alternate_entry_points` (Alternate login paths): Native credentials on a legacy protocol endpoint skip the MFA, CAPTCHA or lockout of the UI; a provider or mode parameter may skip the password check. Shapes: the same own credentials through the XML-RPC or mobile endpoint; `auth_provider` or `mode` switched to another handler; a wrong-password control. Read: a legacy or alternate path accepting credentials without the second factor or lockout the UI enforces is a hit; the same checks everywhere are a miss; a path that exists but is closed is ambiguous.
- `step_skip` (Skipped steps): After the first factor, go straight to post-login URLs or APIs. Shapes: the account page with the pre-second-factor session; the API route that the SPA calls after step two. Read: a post-login page or API served after only the first factor is a hit; a redirect back to the challenge is a miss; a page that loads but shows no account data is ambiguous.

## Proof
- A post-logout or post-change replay that returns authenticated-only text (`expect_regex` for something like `Signed in as`), against a garbage-cookie control; flags from the `cookies` list. A bypass means the request signs you in without valid credentials; show a later action as that identity.
- For a bypass, send the request with `session=bypass` so the jar keeps the session, then take `browser_screenshot --run-id <RUN> --path /account --session bypass` as the figure (cookie values never print), and `session_clear` afterwards. Without `session`, nothing is kept.
- Tags: CWE-384, CWE-613, CWE-614, CWE-1004, OWASP A07:2021. Typical `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N` (5.3 to 6.5).

## Traps
- A bare 200 on a SPA route or a cached page proves nothing. A changed cookie value may still sit on a fixed server session.
- Missing HttpOnly or SameSite alone is low; timeouts are policy. A session id in a URL needs a demonstrated leak path.
- A "no auth" endpoint by design is not a bypass. 401 direct but 200 through a proxy route: map the routing first.

## Chain ideas
- Fixation of an admin or SSO user. Sessions that survive a credential change give persistent `account_takeover`.
- Alternate entry with no lockout feeds `rate_limit_bypass`. Weak tokens: `jwt`. SSO flaws: `saml`, `oauth_oidc`. Second-factor skips: `mfa_bypass`.

## Safe limits
- No brute force or guessing of passwords or tokens, no lockout testing by hammering, no accounts you were not given.
- Two-session flows only on test accounts you control; never log out or change credentials of real users.
- Entropy sampling modest and slow; refresh replay only with tokens you minted.
