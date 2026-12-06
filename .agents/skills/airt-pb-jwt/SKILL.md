---
name: airt-pb-jwt
description: Test playbook for JWT flaws in AIRT runs. Use for bearer tokens that start with eyJ, Authorization headers and cookies carrying three base64url segments, alg RS256 or HS256, kid, jku, x5u or jwk headers, JWKS endpoints and claims such as role, sub or tenant.
---

# JSON Web Token forgery and validation

Closes: `jwt`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Tokens of three base64url segments (header begins `eyJ`) in `Authorization`, cookies or login responses. For a token AIRT holds (`capture_token`, jar `token:<name>`), call `token_facts` to see its algorithm, claim names and types, and its expiry; you never see the value. Send variants with `send_request(session="token:<name>", token_variant={"variant": "<id>"})`: AIRT builds the changed token and sends it. Always send `signature_changed` first, as the control: a correct server refuses it. A variant the endpoint answers exactly like the valid token, while `signature_changed` is refused, is the finding. Variants by family: `signature_changed`, `signature_removed`, `claim_set` (`claim`, `value`) are `claim_swap`; `alg_none` (`case` lower, capital or upper) and `claim_set_unsigned` are `alg_none`; `expiry_removed` and `expiry_extended` are `expiry_claims`. Tokens you only see in a response: decode them offline with the toolbelt `jwt_tool` modes.
- Header `alg` RS256, ES256 or HS256; `kid`, `jku`, `x5u`, `jwk` members; a published JWKS or OIDC metadata; claims like `sub`, `role`, `admin`, `org_id`, `tenant`.
- First decide whether the token is the trust boundary: some apps ignore the forged subject and use a session cookie.

## Families
- `alg_none` (No-signature algorithm): Header set to the none algorithm and the signature dropped; watch case variants. Shapes: `alg: none` with an empty signature; `alg: None` and `NONE`. Read: a token with no signature accepted is a hit; a signature error is a miss; a 200 that treats you as anonymous is ambiguous.
- `key_confusion` (Asymmetric to symmetric): With the public key in hand, sign as HMAC using the public key bytes as secret. Shapes: HS256 token signed with the JWKS public key. Read: a token signed with the public key as secret and accepted is a hit; a rejection is a miss; a refusal for another claim is ambiguous.
- `kid_manipulation` (Key id sinks): The key id reaches a file path, a database lookup or an empty-key fallback. Shapes: `kid` pointing at a path that is known and empty; a quote in `kid` (error check); a very long `kid`. Read: a key id that changes the verification key, shown by a different outcome, is a hit; a fixed lookup is a miss; a generic error is ambiguous.
- `jku_x5u_fetch` (Remote key URL): The verifier fetches keys from a URL in the header. Needs a host in scope that serves your key set. Shapes: `jku` at an in-scope URL you control; an allowlisted host with an open redirect. Read: a fetch of your key URL, seen on your in-scope host, is a hit; none is a miss; a fetch by a different service is ambiguous.
- `jwk_embed` (Embedded key): The verifier trusts a key inside the header. Shapes: a self-signed token with your own JWK embedded. Read: a token verified with your embedded key is a hit; a refusal is a miss; accepted but not used for authorization is ambiguous.
- `expiry_claims` (Time claims): Expiry or not-before only checked when present. Shapes: `exp` removed; `exp` moved far forward; `nbf` in the future. Read: an expired or not-yet-valid token accepted is a hit; refused is a miss; a token accepted on one route only is ambiguous.
- `claim_swap` (Claim tampering): A tenant, role or subject changed while the signature is valid only if the server re-checks nothing. Shapes: `sub` of a second test account; `role` raised on a token you re-sign with a cracked secret. Read: a changed role, tenant or subject honoured with a valid signature is a hit only if the server re-checks nothing; a re-check or rejection is a miss.
- `weak_hmac_secret` (Weak HMAC secret): Offline dictionary check on a token you hold; never against the live server. Shapes: a small common-secret list in jwt_tool offline mode. Read: an offline dictionary hit on your own token is a hit; none within the list is a miss; never test it against the live server.

## Proof
- A forged token accepted by an endpoint that returns another identity's data or admin-only data, shown in the response. A 200 returning only your own data is not proof.
- Control: an unmodified valid token returns its normal data; a token with a corrupted signature returns 401 or 403.
- Tags: CWE-347, OWASP A02:2021. Forged identity reaching other users' or admin data is critical; token accepted only for your own identity is informational; expiry not enforced is low to medium.

## Traps
- `alg: none` rejected means that flaw is patched: try the other modes. Test on the real token issuer, not a test host.
- A weak secret found offline is a finding only if the token is accepted with it. Expired-token acceptance is a separate, lower issue.
- Decoded token contents are not proof: the server must accept the forged token.

## Chain ideas
- Forged admin identity to privileged data (`access_control_matrix`, `account_takeover`). Tenant claim swap to cross-tenant `idor`.
- `kid` traversal to `path_traversal` or `sqli`. `jku` host allowlist bypass via `open_redirect` or `ssrf` on the target's own domain.

## Safe limits
- Forge for your own accounts, then one cross-identity read on a test account pair. No destructive admin actions with forged tokens; no replay at scale.
- Crack secrets offline only, on tokens you hold. Host key sets only on infrastructure you control.
