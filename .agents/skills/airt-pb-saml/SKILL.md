---
name: airt-pb-saml
description: Test playbook for SAML flaws in AIRT runs. Use for assertion consumer service paths, SAMLResponse and RelayState parameters, SSO callbacks, SP metadata, Shibboleth or SimpleSAMLphp style endpoints and federated logins with several identity providers.
---

# SAML and SSO assertion handling

Closes: `saml`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- `SAMLResponse` or `SAMLRequest` form parameters, `RelayState`, paths like `/saml/acs`, `/Shibboleth.sso/`, `/sso/callback`, SP metadata endpoints.
- Enterprise SSO with role or group attributes; several trusted identity providers; XML inside login responses.
- Use only your own IdP tenant and test users. Without one, record `blocked` with the reason and stop.

## Families
- `signature_removal` (Signature removed): Whether the service requires a signature at all. Shapes: the Signature element deleted from response and assertion; the signed Reference blanked. Read: an assertion accepted with no signature is a hit; a signature error is a miss.
- `signature_wrapping` (Signature wrapping): Relocate the signed assertion and let an unsigned one be read. Shapes: an unsigned assertion placed before the signed one; the signed assertion moved into an Extensions or Object element; duplicate assertion IDs. Read: an unsigned assertion read while a signed one is elsewhere is a hit; a rejection is a miss.
- `comment_text_differential` (Comment and text-node parsing): A comment inside the identity value is read differently by signer and verifier. Shapes: `user<!-- -->@corp.test` in NameID; CDATA wrapping; namespace redeclaration. Read: a comment inside the identity read differently by signer and verifier is a hit; the same reading is a miss.
- `signature_copy` (Signature copy): A valid signature from another assertion attached to yours. Shapes: your own IdP-signed assertion with the signature of a different assertion. Read: a signature from another assertion accepted is a hit; a digest error is a miss.
- `audience_issuer_confusion` (Audience and issuer): An assertion signed by an IdP you control is accepted by a service that trusts several, or one minted for another audience. Shapes: issuer swapped to a second configured IdP; an assertion for another SP. Read: an assertion for another audience or from another trusted issuer accepted is a hit; a refusal is a miss.
- `nameid_substitution` (NameID substitution): The identity changed to a privileged or look-alike account. Shapes: the NameID set to a test admin you own; a domain-suffix variant. Read: a changed identity accepted is a hit; a signature error is a miss.
- `replay_expiry` (Replay and freshness): An assertion used again, or after NotOnOrAfter. Shapes: the same assertion posted twice; an expired assertion. Read: an assertion used again or after its expiry accepted is a hit; a freshness error is a miss.
- `xxe_in_assertion` (XML entities): Entities processed before validation (see `airt-pb-xxe`). Shapes: a harmless internal entity in an unused attribute. Read: entities processed before validation, shown by a marker, are a hit; a refused DOCTYPE is a miss.

## Proof
- The modified assertion yields an authenticated session for a different test account you own (or a documented admin of your own tenant), confirmed by who the session says you are; control: the unmodified assertion works and the same assertion with the change but no signature is rejected (or accepted: that is the finding).
- Tags: CWE-347, CWE-290, OWASP A07:2021.

## Traps
- A redirect to a logged-in page proves nothing until you read the identity inside. The service may read the first or the last assertion: check which.
- Public SP metadata is informational; changing a display name or locale crosses no boundary. Replay rejected by expiry is correct.
- A rejected signature with a different error page can still be partial acceptance: check the session.

## Chain ideas
- Wrapping or stripping to admin takeover of an SSO-protected app. SAML identity turned into OAuth tokens (`oauth_oidc`).
- XXE to file read on the SP (`xxe`). `auth_session` alternate entry that skips SSO. NameID injected into a rendered page (`ssti`).

## Safe limits
- Never forge assertions for real customer domains or users; no registering as a provider on third-party federations.
- Keep captured real assertions out of reports and do not replay them. XXE reads limited to one non-secret file. Stop once the boundary crossing is proven.
