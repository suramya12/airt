---
name: airt-pb-oauth-oidc
description: Test playbook for OAuth and OIDC flaws in AIRT runs. Use for authorize, token and callback routes, redirect_uri, state, nonce, PKCE, response_type, social login buttons, openid-configuration metadata, device authorization and mobile deep links.
---

# OAuth 2.0 and OpenID Connect

Closes: `oauth_oidc`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Authorization, token and callback routes (for example under `/oauth/`, `/connect/` or `/auth/`); login URLs with `redirect_uri`, `state`, `code`, `response_type`, `client_id`; social login buttons.
- `/.well-known/openid-configuration` or an authorization-server metadata document (note the device authorization endpoint if listed).
- Libraries: Doorkeeper, OmniAuth, Passport, Spring Security, Devise. Client ids or secrets in JS bundles or app resources; tokens in callback URLs or fragments.

## Families
- `redirect_uri_matching` (Redirect URI validation): Lax matching sends the code or token to a host you control. Only the registered-host prefix or suffix logic matters: judge by what the browser will parse. Shapes: host with userinfo `https://app.test@marker.example/`; a path-traversal past a registered prefix; duplicate redirect_uri parameters; an encoded delimiter or a port or case variant. Read: a code or token sent to a changed but accepted redirect is a hit; a strict match refusal is a miss; an accepted change that stays on the registered host is ambiguous.
- `state_binding` (State and CSRF binding): Missing, fixed or unbound state allows a login or account-link CSRF. Shapes: no state; a fixed state across two sessions; a callback replayed under another session. Read: a callback accepted with a missing, fixed or foreign state is a hit; a state error is a miss.
- `pkce_nonce` (PKCE and nonce): Whether PKCE is enforced for each client type and whether nonce is checked after exchange. Shapes: omit the code challenge; method `plain`; omit the verifier at exchange; replay of a nonce from an earlier token. Read: an exchange that succeeds without the verifier, or a nonce that is not checked, is a hit; an enforced check is a miss.
- `response_type_swap` (Response type and mode): A different response type or mode than the client normally uses leaks the token in a URL. Shapes: `response_type=token` where `code` is normal; `response_mode=fragment` or `web_message`; check postMessage receiver origin. Read: another response type or mode that returns the token in a URL is a hit; a refusal is a miss.
- `token_leakage` (Token leakage to third parties): The callback page loads outside resources or fires requests that carry the full URL with the code or token. Shapes: inspect the callback page's outbound requests; a referrer policy check on the callback. Read: the code or token in an outbound request or referrer is a hit; none is a miss.
- `code_exchange_binding` (Code and client binding): A code or token is accepted by the wrong client, twice, or for an account with unfinished verification. Shapes: the same code exchanged twice; a code from client A at client B's token endpoint; the token endpoint called for an unverified account. Read: a code accepted twice or by the wrong client is a hit; single use and client binding are a miss.
- `identity_claim_trust` (Identity claim trust): The relying party keys accounts on a mutable or unverified claim (email) or never checks audience or issuer. Shapes: an unverified email claim on a second IdP account; a token minted for another audience. Read: an account keyed on an unverified or mutable claim is a hit; a stable subject check is a miss.
- `device_code_flow` (Device authorization): The device flow issues tokens without the MFA the web flow enforces. Shapes: the device grant on your own test account; compare the MFA requirement with the web flow. Read: tokens issued without the second factor the web flow enforces are a hit; the same challenge is a miss.

## Proof
- Complete the chain to an authenticated session as a different account you control: the code exchange must succeed, a token alone is not the chain. For referrer leaks, the token in an outbound request you captured; for state CSRF, the link completing with the attacker's code under the victim session (two own accounts).
- Control: the exact registered redirect_uri works and a clearly foreign host is rejected.
- Tags: CWE-287, CWE-346, OWASP A07:2021.

## Traps
- An open redirect without code or token delivery is low. A redirect_uri accepted by a server prefix check while the browser stays on the real host is not a leak (userinfo markers count only before the first path slash).
- Implicit or fragment "leaks" with no working exfil path. PKCE absence on confidential clients. Client secrets that are public by design for the client type.
- A 200 from the token endpoint for an unverified account can be a normal flow. Parse OAuth error bodies as JSON: a token-like substring in a claims challenge is not a token.

## Chain ideas
- `open_redirect` or a dangling subdomain on the allowlist to code theft and `account_takeover`. State gap to account linking.
- `saml` assertion manipulation feeding OAuth tokens. Email-claim trust to cross-IdP takeover. `clickjacking` on the consent screen. `host_header` poisoning of the issuer or redirect URLs.

## Safe limits
- Accounts you own on both sides only; never exchange codes captured from real users. Mobile tests on your own build and device.
- Do not register attacker apps or change directory attributes on identity systems you do not own. No phishing lures; do not keep access to any account beyond the proof.
