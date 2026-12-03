---
name: airt-pb-request-smuggling
description: Test playbook for request smuggling in AIRT runs. Use when a reverse proxy, CDN, load balancer or ingress fronts an origin, with Content-Length and Transfer-Encoding disagreements, HTTP/2 downgrade, CL.0 desync and timing differences between front end and back end. Detection variants only.
---

# HTTP request smuggling and desync (detection)

Closes: `request_smuggling`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Two tiers: a reverse proxy, CDN, load balancer or ingress in front of an origin; `Server`, `Via` or edge banners (nginx, HAProxy, Envoy, ALB, Cloudflare, Akamai, Fastly, Apache, Tomcat); HTTP/2 at the edge with HTTP/1.1 to the origin; older appliance firmware.
- Keep-alive connections and responses that differ across repeated requests on one connection.
- AIRT's client may normalize or refuse malformed framing. When a probe cannot be sent as written, record the cell `blocked` or `inconclusive` with that reason and ask the analyst to run the probe in a raw-request tool; never work around the proxy.

## Families
- `front_end_fingerprint` (Front-end fingerprint): Decide which classes are plausible: many modern edges reject ambiguous CL and TE, leaving HTTP/2 downgrade and CL.0. Shapes: banner and `Via` headers; whether HTTP/2 is offered; a duplicate Content-Length request, expecting a 400. Read: an edge that accepts ambiguous framing makes a class plausible; one that rejects it narrows the choice; the fingerprint alone is not a finding.
- `cl_te_timing` (CL.TE and TE.CL timing): A delayed response to a short body indicates the back end waits for more. Single detection probe, then stop. Shapes: a Content-Length longer than the chunked body; the reverse. Read: a delayed response to a short body is a lead; a prompt answer is a miss; one probe, then stop.
- `cl0_probe` (CL.0): The back end ignores Content-Length on an endpoint that does not expect a body. Shapes: a POST to a static path whose body starts with a harmless request-line prefix, to your own key. Read: a back end that ignores Content-Length and answers the next request wrongly is a hit; a normal answer is a miss.
- `h2_downgrade` (HTTP/2 downgrade): A length or transfer-encoding header that survives the downgrade (needs an HTTP/2-capable client). Shapes: an HTTP/2 request carrying a content-length that disagrees with the body. Read: a length or encoding header that survives the downgrade and changes parsing is a hit; a stripped header is a miss.
- `te_obfuscation` (Transfer-Encoding variants): Spacing, case, duplicates or folding where one parser accepts and the other ignores. Shapes: a tab before the value; a duplicate header with a second value. Read: a variant accepted by one parser and ignored by the other is a hit; both parsing alike is a miss.
- `response_queue_check` (Follow-up confirmation): After the probe, a clean follow-up on the same connection returns the smuggled response; use your own two sessions. Shapes: a harmless GET to a unique path as the follow-up. Read: a clean follow-up that returns the smuggled response is a hit; a normal response is a miss; use your own two sessions.
- `client_side_desync_review` (Browser-side desync (review)): Review only whether an endpoint ignores body length for a browser's connection; no victim browser. Shapes: the same CL.0 probe as the only test. Read: an endpoint that ignores body length for a browser connection is a lead; none is a miss; review only.

## Proof
- A smuggled-request side effect that lands on a request from a different client, with timing or response evidence on a control that has consistent lengths: your own second session counts as the other client. A timing delta in one session alone is parser disagreement, not exploitable smuggling.
- Tags: CWE-444. Cross-user response capture or cache poisoning is critical; an access-control bypass to a sensitive route is high; disagreement without impact is informational.

## Traps
- A 400 on ambiguous headers means a strict edge: move on. A single-tier app cannot be smuggled. HTTP/1.1 clients cannot send correct HTTP/2 frames.
- A smuggled request no other client can see is no impact. Do not mistake a slow endpoint for a timing signal: repeat three times.

## Chain ideas
- Smuggling plus caching to `cache_poisoning`; to an internal route past an edge ACL (`access_control_matrix`); to a reflected payload for the next visitor (`xss_reflected`).
- A routing differential at a 401 or 403 may be the precondition.

## Safe limits
- A smuggled request can hit other users' connections: detection variants only, on owned or authorized hosts, with explicit scope; never poison shared cache entries or capture other users' requests; use your own two sessions as attacker and victim.
- A few requests, no long delays that tie up connection pools, no HTTP/2 reset flood or any denial-of-service test. Report immediately any effect on shared keys.
