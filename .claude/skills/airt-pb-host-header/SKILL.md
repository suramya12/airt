---
name: airt-pb-host-header
description: Test playbook for Host header attacks in AIRT runs. Use for password reset or invite links built from the Host header, X-Forwarded-Host reflected into absolute URLs, routing by Host to internal upstreams, path override headers behind a proxy, and OAuth issuer or redirect URLs derived from the request.
---

# Host header and forwarded-host trust

Closes: `host_header`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Forgot-password, reset, verification, invite and share-link flows that send email links; absolute URLs, canonical tags, script sources or redirects in responses; a cache or CDN in front.
- A reverse proxy or ingress routing by Host; cloud-hosted apps; IIS, ASP.NET or Spring gateways that honour path-override headers; OAuth and OIDC endpoints with absolute URLs.
- AIRT blocks a custom `Host` header: use the forwarding-host family of headers where the app trusts them, and note when the Host header itself cannot be changed.

## Families
- `reset_link_poisoning` (Reset link host): The link host comes from request headers. Own test account; read the real email. Shapes: a forwarding-host header set to a marker host on your reset request. Read: your host inside the emailed link is a hit; a configured host is a miss; a reflected host only on the page is ambiguous until you read the email.
- `reflection_canary` (Reflection canary): A unique canary host appears in the body: absolute URL, script source, canonical or Location. Shapes: the canary in forwarding-host and forwarding-port headers. Read: your canary host in an absolute URL, script source or Location is a hit; a canary that is dropped or escaped is a miss; a canary in a comment is ambiguous.
- `host_variants` (Header variants): Duplicate headers and port or userinfo tricks: which one the link builder uses. Shapes: a forwarded-host plus a port suffix; two forwarded-host values; a userinfo prefix. Read: a variant that the link builder or router honours is a hit; all variants ignored is a miss; a 400 for a malformed header is a miss.
- `cache_keyedness` (Cache keying): Whether the injected header is part of the cache key, tested on a private key only (see `airt-pb-cache-poisoning`). Shapes: the canary with a cache-buster, then a clean fetch. Read: a header value stored and served to a clean request on your private key is a hit; a keyed or uncached response is a miss.
- `routing_ssrf` (Routing by Host): Whether Host or a forwarded host changes which upstream answers; one probe per address class, in scope only. Shapes: an in-scope internal name; a known-dead name as the control. Read: a different upstream answering for a changed host is a hit; the same answer for all is a miss; a status change alone is ambiguous.
- `path_override_headers` (Path override): Headers that change the routed path and skip an edge ACL. Shapes: an override-URL header naming a protected path; the blocked direct request as the control. Read: an override header that reaches a route the edge denies is a hit; ignored headers are a miss; a changed error is ambiguous.
- `oauth_host_dependence` (Issuer and redirect URLs): Authorization and discovery responses that change with the host. Shapes: the discovery document under a forwarded host. Read: an issuer or redirect URL built from your host is a hit; fixed URLs are a miss; a host used only in a log is ambiguous.

## Proof
- Reset: the link in your own test mailbox uses the injected host (the token arriving at a listener needs one in scope). Cache: the payload served to a clean client with cache-hit headers. Routing: content from the internal target, which differs from the dead-name control. Path override: a status or body difference matching the override path.
- Tags: CWE-644, CWE-20, OWASP A03:2021. Reset poisoning that enables takeover is critical; reflection alone is low.

## Traps
- A reflected host in a page is no finding without email, cache or routing impact. A reset email may rewrite the link to a fixed site URL: read it.
- Vary or per-edge caches limit scope. A 200 echoing the host is not SSRF unless content comes from the target. The metadata path and the path-override header operate on different layers: test separately.

## Chain ideas
- Reset poisoning to `account_takeover`. Unkeyed forwarded host to `cache_poisoning`. Routing to `ssrf`. Path override to `access_control_matrix`. Issuer poisoning to `oauth_oidc` code theft.

## Safe limits
- Reset tests on your own test account only. Unique cache key per test; never leave poisoned entries on shared keys. One routing probe per address class; no scanning. Redact any credentials a probe returns.
