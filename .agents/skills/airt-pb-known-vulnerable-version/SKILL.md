---
name: airt-pb-known-vulnerable-version
description: Test playbook for services running a version with published vulnerabilities in AIRT runs. Use after identify_service or probe_web recorded product versions; match_known_vulns compares them offline.
---

# Known vulnerable version

Closes: `known_vulnerable_version` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every open service has this cell. identify_service gives product and version; probe_web gives the Server header.
- Run `match_known_vulns` once the inventory has versions. It sends nothing.
- A service with no version shown: record `tested_clean` only after both families ran, and say the version was hidden.

## Families
- `version_detection` (Version detection): identify_service or the Server header. Read: an exact version is usable; a major version only is too coarse to match.
- `known_cve_lookup` (Known CVE lookup): match_known_vulns compares with AIRT's seed list. Read: a match is a lead with the CVE and the benign way to confirm; no match does not mean safe, the list is small.
- `benign_confirmation` (Benign confirmation): The safe check the lead names (a configuration page, a response header, a version endpoint). Read: confirmed behaviour is a hit; a backported fix is a miss.

## Proof
- validate_finding with the match_known_vulns evidence ID and `expect_regex` naming the CVE line, for example `known_vuln CVE-2021-41773`. AIRT matches again against the current inventory.
- Tags: CWE-1104, OWASP A06:2021. Use the CVE's own CVSS vector and say that the match is by version.

## Traps
- Distribution packages backport fixes without changing the version: a version match is a lead until confirmed.
- A CDN or proxy banner is not the origin's software.

## Chain ideas
- A confirmed web-server flaw may be `path_traversal` or `request_smuggling` on the application: test it there with send_request.
- An old TLS library version: `tls_weakness`.

## Safe limits
- AIRT never runs an exploit. Confirm only with the benign check the lead names.
- No denial-of-service checks, even when the CVE is one.
