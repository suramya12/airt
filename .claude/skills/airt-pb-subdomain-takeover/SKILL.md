---
name: airt-pb-subdomain-takeover
description: Test playbook for subdomain takeover in AIRT runs. Use for in-scope hostnames whose DNS points at a cloud or SaaS provider; dangling CNAME records and the provider's unclaimed-site page.
---

# Subdomain takeover

Closes: `subdomain_takeover` on HOST surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- resolve_dns shows a CNAME to a provider domain (object storage, app hosting, pages, a help desk).
- The CNAME target has no address, or the page shows the provider's text for a site nobody has claimed.
- Only hosts in scope are checked. A discovered_unapproved host needs the analyst's approval first.

## Families
- `dangling_record_check` (Dangling record check): resolve_dns lists CNAME records whose target does not resolve. Read: a dangling CNAME to a provider that lets anyone register names is a hit; to the client's own zone it is a hygiene note.
- `provider_fingerprint` (Provider fingerprint): probe_web compares the page with the catalog's unclaimed-site texts. Read: the provider's exact text is a hit; a generic 404 is a miss.
- `claim_feasibility` (Claim feasibility): Whether the provider still allows that name to be registered, from the provider's documentation. Read: a provider that verifies domain ownership is a miss.

## Proof
- validate_finding with the resolve_dns or probe_web evidence ID and `expect_regex` for the issue line, for example `dns issue dangling_cname`. AIRT resolves or probes again.
- Tags: CWE-284, OWASP A05:2021. Severity is high when the host is trusted by cookies, OAuth redirects or CSP of the main site.

## Traps
- The fingerprint alone is not proof: many providers now verify ownership.
- A CNAME that resolves today and not tomorrow may be a deployment in progress: re-check before reporting.

## Chain ideas
- A takeable host under the main domain: `cors`, `oauth_oidc` redirect lists, cookie scope and CSP sources may trust it.
- Mail records pointing at a lapsed provider: `dns_misconfiguration`.

## Safe limits
- Never claim the resource at the provider. Registering the name is an attack on a third party's platform and needs written permission the manifest cannot give.
- Report the dangling record and stop.
