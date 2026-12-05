---
name: airt-pb-known-vulnerable-version
description: Test playbook for services running a version with published vulnerabilities in AIRT runs. Use after identify_service or probe_web recorded product versions; match_known_vulns compares them offline.
---

# Known vulnerable version

Closes: `known_vulnerable_version` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every open service has this cell. identify_service gives product and version; probe_web gives the Server header.
- Run `match_known_vulns` once the inventory has versions. It sends nothing.
- On each web service run `scan_templates` (url, and address for a virtual host). It reads versions from fixed pages (a plugin readme, a manifest, a stylesheet) that no banner shows. It needs the template_scan power.
- A service with no version shown: record `tested_clean` only after both families ran, and say the version was hidden.
- Libraries and products the web application itself shows (script files, banners, generator tags, headers, exposed manifests): after the crawl call `list_components`. It sends nothing. Each entry in `leads` is a version that falls in a known-vulnerable range: treat it as a lead, confirm it with the harmless step it names (`confirm`), then test the classes it lists in `opens`. Each lead also arrives as a hint: answer it with `ack_hint`. A component with no version read is present, not matched. When the client hands over a dependency list (CycloneDX or SPDX JSON), call `import_sbom` with its path; its components join the same inventory.

## Families
- `version_detection` (Version detection): identify_service or the Server header. Read: an exact version is usable; a major version only is too coarse to match.
- `known_cve_lookup` (Known CVE lookup): scan_templates compares the versions it reads with the range of each CVE on AIRT's template allow list; match_known_vulns compares banner versions with AIRT's seed list. Read: a match is a lead with the CVE; no match does not mean safe, both lists are small.
- `benign_confirmation` (Benign confirmation): The safe check the lead names (a configuration page, a response header, a version endpoint). Read: confirmed behaviour is a hit; a backported fix is a miss.

## Proof
- validate_finding with the match_known_vulns evidence ID and `expect_regex` naming the CVE line, for example `known_vuln CVE-2021-41773`. AIRT matches again against the current inventory.
- For a scan_templates hit: validate_finding with that evidence ID and `expect_regex` naming the hit, for example `template hit CVE-2019-14793 .* version 4.16.1`. AIRT runs the scan again, then the matched template under a made-up folder, which must not match.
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
