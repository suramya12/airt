---
name: airt-pb-dns-misconfiguration
description: Test playbook for DNS weaknesses of in-scope names in AIRT runs. Use with resolve_dns; zone transfers from in-scope name servers, missing or permissive SPF and DMARC records, and stale records.
---

# DNS misconfiguration

Closes: `dns_misconfiguration` on HOST surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every in-scope host has this cell. It matters most on the registered domain itself, where mail and name-server records live.
- Run `resolve_dns` on the host. It needs the dns power from the approval popup.
- A zone transfer is tried only against name servers that are themselves in scope.

## Families
- `record_review` (Record review): A, AAAA, CNAME, MX, NS, TXT, SOA and CAA records. Read: private addresses in public DNS, records for retired services and missing CAA are notes; secrets in TXT records are a hit.
- `mail_spoofing_records` (Mail spoofing records): SPF and DMARC. Read: no SPF, an SPF that ends in a permissive all, no DMARC or a policy of none is a hit on a domain that sends mail.
- `zone_transfer` (Zone transfer): AXFR against each in-scope name server. Read: a server that returns the zone is a hit; a refusal is a miss; a name server out of scope is recorded as not attempted.
- `wildcard_and_dnssec` (Wildcard and DNSSEC): Whether a random label resolves and whether the zone is signed, from the record list. Read: a wildcard explains why every guessed subdomain answers; an unsigned zone is a note.

## Proof
- validate_finding with the resolve_dns evidence ID and `expect_regex` for the issue line, for example `dns issue dmarc_missing` or `dns issue zone_transfer`. AIRT resolves the name again.
- Tags: CWE-200 (zone transfer), CWE-290 (mail spoofing), OWASP A05:2021. Mail spoofing gaps are usually low to medium.

## Traps
- A domain that never sends mail still needs a restrictive SPF and DMARC, but the severity is low.
- SPF and DMARC are read on the name you asked for. A subdomain inherits DMARC from its organisational domain: resolve that too.

## Chain ideas
- Names from a zone transfer land in the inventory: in-scope ones become hosts to scan, others wait for approval.
- A dangling CNAME among the records: `subdomain_takeover`.

## Safe limits
- Never send a test mail to prove spoofing. The records are the proof.
- No brute-force of subdomain names: discovery is passive (discover_hosts) or from records.
