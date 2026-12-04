---
name: airt-pb-unnecessary-service
description: Test playbook for services that have no reason to be reachable in AIRT runs. Use for legacy and cleartext protocols found by recon; Telnet, FTP, rlogin, TFTP, finger, NetBIOS and similar.
---

# Unnecessary service

Closes: `unnecessary_service` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- identify_service names a legacy or cleartext service from the catalog list (recon.yaml `service_classes`).
- Ports 21, 23, 69, 79, 111, 137-139, 512-514 open on a server that also serves the application.
- The question for the report: what is this for, and who needs to reach it from here?

## Families
- `port_state` (Port state): scan_ports found the port open. Read: open from the test position is a lead.
- `service_identification` (Service identification): identify_service confirms the protocol. Read: the real legacy service is a hit; an unrelated service on an unusual port is a miss for this class.
- `version_detection` (Version detection): Product and version from the banner. Read: feeds `known_vulnerable_version`.
- `exposure_review` (Exposure review): Whether the service has a documented need, from the analyst. Read: no owner or no need is a hit.

## Proof
- validate_finding with the identify_service evidence ID and `expect_regex` for the fact line, for example `port 23/tcp open telnet`. AIRT identifies the port again and checks a closed port as the control.
- Tags: CWE-16 or CWE-668, OWASP A05:2021. Cleartext sign-in protocols are medium or higher.

## Traps
- A service on an internal-only address tested from inside the network is less surprising than the same port on the internet.
- Do not call a service unnecessary without the analyst: record it as a lead with the question.

## Chain ideas
- Cleartext protocols carry credentials: note it under `auth_session` when the app shares accounts with them.
- Old daemons: `known_vulnerable_version`. Sign-in prompts: never guess, see `default_credentials`.

## Safe limits
- Identify only. No sign-in, no anonymous FTP listing, no commands.
- One identification per port.
