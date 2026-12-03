---
name: airt-pb-cors
description: Test playbook for CORS flaws in AIRT runs. Use for Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers on authenticated API routes, origin reflection, null origin trust, subdomain regex allowlists, preflight answers and postMessage origin checks.
---

# CORS misconfiguration

Closes: `cors`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Responses with `Access-Control-Allow-Origin`, especially on authenticated API routes (profile, tokens, CSRF token, balance, admin); `Access-Control-Allow-Credentials: true` next to an origin echo.
- OPTIONS answers whose allowed methods and headers mirror the request; a trusted-origin list expressed as a regex over subdomains; postMessage listeners in client JS.
- Test the authenticated routes the app actually uses, with the session jar and without, both on GET and OPTIONS.

## Families
- `origin_reflection` (Origin echo): An attacker-chosen origin is echoed with credentials. Shapes: `Origin: https://marker.example`; the same with a port suffix; the same on several authenticated routes. Read: your origin echoed with credentials allowed is a hit; a fixed or absent header is a miss; an echo without the credentials flag is ambiguous and lower impact.
- `null_origin` (Null origin): The null origin is trusted (a sandboxed frame can emit it). Shapes: `Origin: null`. Read: the null origin allowed with credentials is a hit; refused is a miss; an allowance without credentials is ambiguous.
- `regex_variants` (Allowlist regex flaws): Match the payload to the suspected flaw: unescaped dot, no leading boundary, no end anchor, prefix only. Shapes: `https://appXtest.marker.example`; `https://evilapp.test`; `https://app.test.marker.example`. Read: a look-alike origin accepted by the suspected flaw is a hit; all variants refused is a miss; accepted only on a public route is ambiguous.
- `credentials_matrix` (Credentials flag matrix): Record ACAO and ACAC per route and per method; a wildcard origin with credentials is blocked by browsers. Shapes: ACAO and ACAC for 5 routes, GET and OPTIONS. Read: a route that allows credentials for an untrusted origin is a hit; a wildcard without credentials is a miss; differences across methods deserve a second look.
- `preflight_overauthorization` (Preflight scope): A preflight that allows write methods or custom headers with credentials; then test the real request too. Shapes: OPTIONS asking for PUT and DELETE; a custom header in the request headers list. Read: a preflight allowing write methods or custom headers with credentials, then the real request succeeding, is a hit; a refused preflight is a miss; a preflight that allows but a real request that fails is ambiguous.
- `trusted_subdomain_review` (Trusted subdomain): A dangling or takeover-able subdomain on the allowlist lets a test page run from a trusted origin (review; see the subdomain notes in `airt-pb-triage-and-chaining`). Shapes: list the trusted origins from responses. Read: an allowlisted host that is dangling or controllable is a lead; fully owned hosts are a miss; say it was reviewed, not exploited.
- `postmessage_origin_check` (postMessage origin checks): Listeners that skip `event.origin` or test it with contains, startsWith or endsWith on a bare name. Shapes: a message from a test page to a listener in the bundle. Read: a listener that acts on a message from a look-alike origin is a hit; a strict equality check is a miss; a listener with no sensitive action is ambiguous.

## Proof
- A credentialed cross-origin read of sensitive fields (PII, tokens, CSRF token) from a test origin you host, run in a real browser; header differences seen with raw requests are leads only. Control: a non-credentialed request and a wildcard-only response show a blocked read.
- Tags: CWE-942, CWE-346, OWASP A05:2021.

## Traps
- ACAO `*` without credentials is not exploitable (low or informational unless the data is public). ACAC true alone proves nothing without a reflected origin and a readable body.
- Reflection of an in-scope sibling host is by design unless you can host content there. Health and public endpoints are not sensitive. 401 and 403 responses can still carry CORS headers. Some servers emit CORS only on OPTIONS or only on GET.

## Chain ideas
- Readable CSRF tokens then a forged action (`csrf`). XSS on a trusted subdomain. A dangling trusted subdomain. Preflight allowing writes. A weak postMessage check to token theft (`xss_reflected` dom_sink). Source maps naming routes with a different policy.

## Safe limits
- Read only your own test account's data for the proof; no pages aimed at real users; no exfiltration of other people's data.
- Takeover-based tests only on authorized subdomains, released afterwards. Keep to a matrix of tens of requests, not a crawl.
