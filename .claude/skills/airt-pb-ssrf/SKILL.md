---
name: airt-pb-ssrf
description: Test playbook for SSRF in AIRT runs. Use for parameters named url, uri, src, callback, webhook, feed, image, host or fetch, link previews, image proxies, file-by-URL imports, PDF or screenshot generators, redirect followers and cloud metadata exposure.
---

# Server-side request forgery

Closes: `ssrf`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Parameters or JSON members named url, uri, src, source, endpoint, callback, webhook, feed, host, image, fetch, load.
- Features that fetch for the user: link preview, unfurl, image proxy, import by URL, webhook registration, HTML to PDF or screenshot, XML or CSV with remote references, server-side redirect following.
- Cloud-hosted apps (instance metadata may be reachable); Kubernetes or CI platforms; self-hosted enterprise products.
- AIRT only reaches in-scope hosts. An out-of-band callback works only when the analyst has put a listener host in scope; otherwise prove with in-band content or mark the cell `blocked` with the refusal code.

## Families
- `reflection_vs_fetch` (Echo versus real fetch): Point the sink at an in-scope page that you can tell apart; content that only a server-side fetch could return proves a fetch, an echoed URL in an error does not. Shapes: an in-scope known page URL; the same host with a unique path or query marker. Read: content only a server-side fetch could return is a hit; your own text echoed is a miss; an unchanged response is ambiguous.
- `loopback_internal` (Loopback and internal ports): Only where the manifest scope allows it. Compare against a known-dead address for status, size and timing. Shapes: `http://127.0.0.1:<port>/`; `http://localhost/`; a private-range name already listed in scope. Read: a response that differs from a known-dead address in status, size or timing is a hit; the same as dead is a miss; only where scope allows it.
- `redirect_follow` (Redirect chain): Validation runs on the first URL only: an allowed host that redirects. Shapes: an in-scope open redirect that points to an internal address; a 30x from an in-scope endpoint to another in-scope path. Read: a fetch that follows an allowed host's redirect to your target is a hit; a refusal is a miss.
- `url_parser_variants` (Address and parser variants): Different notations of the same address, and URL parser differences against naive validators. Shapes: decimal or hex or octal forms of loopback; `http://allowed@internal/` userinfo; backslash or fragment confusion. Read: a notation that passes validation and reaches the same address is a hit; all refused alike is a miss.
- `scheme_variants` (Other schemes): Check whether the fetcher accepts more than http. Each accepted scheme is its own finding. Shapes: `file:///etc/hostname` style read of a benign file; `dict://` or `gopher://` only to learn acceptance, never to send commands. Read: an accepted scheme beyond http is a hit, and each is its own finding; a refusal is a miss.
- `metadata_identity` (Cloud metadata reach): Prove reach with one non-secret identity field, not credentials. Only when the metadata address is in scope. Shapes: the link-local metadata address for the provider, reading the instance id; the provider header requirement noted from the response. Read: one non-secret identity field from the metadata service is a hit; no reach is a miss; do not read credentials.
- `renderer_fetch` (Server-side renderer): A PDF or screenshot engine that loads resources or runs script can fetch for you. Shapes: an image or iframe tag pointing at an in-scope page; a stylesheet link to an in-scope URL. Read: a renderer that loads your in-scope marker resource is a hit; no fetch is a miss.
- `blind_timing` (Blind timing): Medians over repeated trials separate existing from non-existing internal targets. Shapes: five requests each to a live and a dead in-scope target. Read: medians that separate existing from non-existing internal targets are a hit; overlapping medians are a miss.

## Proof
- Content that only the server-side fetch could have produced (`expect_regex` on text from the fetched page) that the control lacks; for metadata, an identity field that proves reach. A callback from the server IP with a unique marker counts only if a listener is in scope.
- Control: a harmless expected value, and a non-existent target that behaves differently.
- Tags: CWE-918, OWASP A10:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` (5.8); cloud credentials reachable raises it sharply.

## Traps
- A URL echoed in an error is not a fetch. A DNS-only hit is weak evidence: show what can be reached.
- An optimizer or preview 200 may be an image rather than the upstream body. Allowlist rejections are working defences.
- Different errors for allowed and denied hosts may come from the validator. A single timing sample is noise.
- The target's own redirect is not SSRF unless the server follows it.

## Chain ideas
- Metadata identity to cloud credentials (report the primitive, do not harvest). Internal admin API reach to data exposure.
- `open_redirect` as the first hop; file imports to `xxe`; renderer script to internal requests; a GraphQL URL argument (`graphql`).

## Safe limits
- Point a fetch sink at something that answers at once (the target's own start page), one request at a time. An address that never answers can hold a small server's only worker until the analyst restarts it.
- Send a request that makes the server fetch something on its own: alone, never in a batch with others (a batch holding one goes one at a time, and stops at the first request that gets no answer). After a request that gets no answer call `target_health` before anything else, record the outage once as an availability observation with the evidence id, and never send that request again: AIRT refuses it with `preceded_outage`, and so it refuses any later SSRF request of the same family to the same method and path, with another body or query: that family is closed on that surface for the rest of the run, so record the cell `blocked` with the code `preceded_outage`. A fetch of the application's own origin is tried once.
- Never read or use credential material from metadata services. No port scanning of internal ranges: one proof target per address class.
- No protocol-smuggled writes, flush or config commands to internal stores. Redirect and rebinding servers only on infrastructure you control.
- Traffic to out-of-scope hosts is refused by AIRT; that refusal is final.
