---
name: airt-pb-cache-poisoning
description: Test playbook for cache poisoning and cache deception in AIRT runs. Use when responses carry X-Cache, CF-Cache-Status, Age, Via or Surrogate-Control headers, static-looking paths, unkeyed headers reflected into pages, authenticated pages served under a css, js or image suffix, and CDN or reverse proxy fronted apps.
---

# Web cache poisoning and web cache deception

Closes: `cache_poisoning`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- A cache layer: `X-Cache`, `CF-Cache-Status`, `Age`, `Via`, `Surrogate-Control`, `X-Served-By`, `Cache-Control` with a public max-age.
- Responses that reflect `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Original-URL` or similar into redirects, canonical tags, script sources or CSP.
- Dynamic authenticated pages that answer the same content under a `.css`, `.js` or `.jpg` suffix or a trailing path segment; affiliate or referral pages that embed destination URLs.
- Every probe uses a unique cache-buster value (a random query value or path segment) so it lands on a key only you use.

## Families
- `unkeyed_header` (Unkeyed header reflection): A header the cache key ignores but the app uses in output. Shapes: a forwarding-host header set to a marker; a forwarded-proto header; an override-URL header, each with a cache-buster. Read: your header value in a response that a clean request later receives is a hit; a response only to your request is a miss; a reflected value with no cache signs is ambiguous.
- `unkeyed_parameter` (Unkeyed query parameter): A parameter outside the cache key that is reflected. Shapes: a tracking-style parameter holding a marker; a utm-style parameter; a cache-buster plus the marker. Read: a reflected parameter that a later clean request also receives is a hit; a keyed or uncached response is a miss; a reflection with no cache headers is ambiguous.
- `deception_suffix` (Path suffix deception): An authenticated dynamic route stored under a static-looking key. Shapes: the account page plus `/airt.css`; the profile route plus `;airt.js`; a trailing `/x.jpg`. Read: a private page stored and served to a no-session request is a hit; a cache miss or a private cache control is a miss; a static-looking answer with different content is ambiguous.
- `delimiter_mismatch` (Normalization mismatch): The cache and the origin parse delimiters or dot segments differently. Shapes: an encoded slash or `%2e%2e` segment; a semicolon or encoded question mark delimiter. Read: the cache and origin disagreeing on one URL, shown by a stored response for the other form, is a hit; consistent behaviour is a miss; a 404 from one side alone is ambiguous.
- `fat_get` (Fat GET): Body parameters the origin reads but the cache ignores. Shapes: a GET with a body holding a marker parameter. Read: a body parameter that changes the response and is stored under the bodiless key is a hit; ignored bodies are a miss; a changed response that is never reused is ambiguous.
- `method_override` (Method override): An override header that makes a HEAD or other response land in a GET key. Shapes: `X-HTTP-Method-Override: HEAD` once, with a cache-buster. Read: an override header that moves the response into a GET key and is served to others is a hit; no effect is a miss; an accepted header with no cached reuse is ambiguous.
- `error_cache_review` (Cached errors (review only)): Whether an error produced through a reflected header could be cached for clean requests: reason from headers, do not poison. Shapes: the cache-control headers on an error you can produce under a private key. Read: headers that allow an error to be stored for clean requests make this a lead; no-store or non-cacheable errors are a miss; reason from headers only and say it was not tested.

## Proof
- Poisoning: a second, clean client (no poison header, a different session) receives the marker content on the same unique key, with cache-hit headers (`Age`, `HIT`). Deception: an unauthenticated fetch of the suffixed URL returns your own test account's private data. Control: the same request without the header, and a different cache-buster, shows nothing.
- State blast radius: global edge, regional, per-user, and the `Vary` header values. Do not mix poisoning and deception in one finding.
- Tags: CWE-524, CWE-444, OWASP A05:2021. A private-data deception or an authentication-page poisoning is high; asset denial of service is medium and usually out of scope.

## Traps
- Reflection without a cache hit is not poisoning. One probe with a HIT header is not enough: use several clients.
- `Vary` on User-Agent or Accept-Encoding limits the effect; per-user caches make the effect self-only (not applicable). A cached redirect to a bad port is a page outage, not code execution.

## Chain ideas
- Unkeyed reflection into a script source gives stored-style `xss_reflected` for every visitor. `request_smuggling` delivering the unkeyed header past the front end. `host_header` reflection. Deception on an account page gives data leak and `account_takeover`.

## Safe limits
- Never poison a live shared cache key for real users: always a unique cache-buster, document that the key is yours, and stop and report if a shared asset is affected; do not keep re-poisoning.
- Deception tests use your own account and your own URL; no load against edges; a handful of probes.
