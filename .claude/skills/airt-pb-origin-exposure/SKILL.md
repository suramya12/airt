---
name: airt-pb-origin-exposure
description: Test playbook for origin servers reachable around their CDN or WAF in AIRT runs. Use when an in-scope hostname resolves to a CDN and the manifest also lists the origin's own address or host.
---

# Origin exposure behind a CDN

Closes: `origin_exposure` on HOST surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- The hostname resolves to a CDN (the third-party guard names the provider) and the manifest lists an address or host that may be the origin.
- Run `probe_web` on the origin address with `vhosts` set to the public hostname.
- With no candidate origin in scope the class does not apply: record `not_applicable` and say so.

## Families
- `direct_origin_request` (Direct origin request): probe_web asks the origin address for the public hostname. Read: the same application answering directly is a hit; a refusal or the default page is a miss.
- `certificate_name_match` (Certificate name match): audit_tls on the origin address shows whose certificate it serves. Read: the public hostname on the origin's certificate supports the finding.
- `dns_history_review` (DNS history review): Older records and sibling names (mail, direct, origin) from resolve_dns and discover_hosts. Read: a sibling that resolves to a non-CDN address in scope is a candidate origin.

## Proof
- validate_finding with the probe_web evidence ID and `expect_regex` for the virtual-host line, for example `web vhost www.example.com status 200`. AIRT probes again.
- Tags: CWE-668, OWASP A05:2021. Severity is that of the protections bypassed (WAF rules, rate limits, address allowlists).

## Traps
- An address that answers for the hostname is only in play when the manifest lists it. A CDN address is never scanned.
- The default virtual host answering 200 is not the application: compare titles and sizes.

## Chain ideas
- With the WAF out of the way, rerun the blocked application classes against the origin (it must be an origin in the manifest).
- `rate_limit_bypass` and `host_header` behave differently at the origin.

## Safe limits
- Never search the internet for origin addresses outside the scope, and never scan provider ranges.
- Direct requests are ordinary GETs: no flood to prove a rate-limit bypass.
