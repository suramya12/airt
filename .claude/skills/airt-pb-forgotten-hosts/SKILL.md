---
name: airt-pb-forgotten-hosts
description: Test playbook for forgotten hosts, staging copies and extra virtual hosts in AIRT runs. Use with discover_hosts and probe_web to find development, test, backup and legacy sites under in-scope names.
---

# Forgotten hosts and environments

Closes: `forgotten_hosts` on HOST surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every in-scope host has this cell. Wildcard scopes and whole domains produce the most.
- Names with dev, test, stage, uat, old, backup, beta or internal; certificate logs with hosts nobody listed.
- A host outside the scope shows as discovered_unapproved: list it for the analyst, send it nothing.
- A site that answers only as a virtual host has no DNS record. Its origin is not in the manifest: ask with `request_scope_amendment`, and after the analyst approves, run `discover_content` on its URL with `address` set to the server that answered.

## Families
- `certificate_log_review` (Certificate log review): discover_hosts lists the names certificates were issued for and the names passive DNS services have seen; guess_hosts (when the manifest sets dns.guess_names) asks the resolver for common names under an in-scope wildcard. Read: an in-scope name that still resolves and serves a site is a lead.
- `web_service_inventory` (Web service inventory): probe_web lists every web service on the host with its title and software. Read: a default page, a framework debug page or an old version is a hit.
- `virtual_host_probe` (Virtual host probe): probe_web with `vhosts` asks the same address for other in-scope names. Read: a different site for another name is a hit; the same default page is a miss.
- `environment_markers` (Environment markers): Debug banners, test data and staging labels in titles and headers. Read: a staging copy with production data is a hit and high severity.

## Proof
- validate_finding with the probe_web evidence ID and `expect_regex` for the service line, for example `web service https://dev.example.com:443 status 200`. AIRT probes again.
- Tags: CWE-16 or CWE-200, OWASP A05:2021. The finding is the exposure; what the forgotten site allows is tested with the application classes.

## Traps
- A parked or redirect-only host is not a forgotten environment.
- A web service found on a new port is not an origin of the manifest until a scope amendment adds it.

## Chain ideas
- A forgotten site usually runs older code: `known_vulnerable_version`, `exposed_files`, `exposed_admin`.
- Staging sign-in with production single sign-on: `oauth_oidc` redirect lists.

## Safe limits
- No guessing of host names against DNS. Discovery is passive.
- discovered_unapproved hosts get no traffic until the analyst approves a scope amendment.
