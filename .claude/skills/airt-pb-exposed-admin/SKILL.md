---
name: airt-pb-exposed-admin
description: Test playbook for management and remote-admin interfaces reachable from the test position in AIRT runs. Use for SSH, RDP, VNC, WinRM, SNMP, database consoles, and web admin panels found by recon.
---

# Exposed management interface

Closes: `exposed_admin` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- identify_service names a remote-admin service (the catalog list in recon.yaml `service_classes`), or probe_web finds a web service.
- discover_content hits a management path (server status, actuator, console, phpinfo).
- The question is reach, not weakness: should this interface answer from where the test runs?

## Families
- `port_state` (Port state): scan_ports found the port open. Read: open from the internet-facing test position is a lead; filtered or closed is a miss.
- `service_identification` (Service identification): identify_service confirms what answers. Read: a real admin protocol or panel is a hit; a tarpit or a load balancer that accepts every port is a miss.
- `interface_reachability` (Interface reachability): probe_web returns the status, title and any sign-in challenge. Read: a login page or a 401 for an admin panel is a hit for exposure; a 403 from an allowlist is a working defence.
- `management_paths` (Management paths): discover_content checks the fixed list of management paths. Read: a path that answers with its own signature is a hit; a soft 404 is a miss.

## Proof
- validate_finding with the identify_service or discover_content evidence ID and `expect_regex` for the fact line, for example `port 3389/tcp open ms-wbt-server`. AIRT checks the port again and checks a closed port as the control.
- Tags: CWE-284 or CWE-306, OWASP A01:2021 or A05:2021. Severity follows what the interface controls and whether it asks for a sign-in.

## Traps
- A VPN or bastion address in scope is supposed to expose SSH: ask the analyst what the intended exposure is.
- Reachable is not the same as accessible. Without a sign-in bypass this is an exposure finding, not a compromise.

## Chain ideas
- A panel with HTTP Basic sign-in: `default_credentials`. A version banner: `known_vulnerable_version`.
- An admin panel on a forgotten host: `forgotten_hosts`. A web panel in the manifest's origins gets the application classes too.

## Safe limits
- Never guess passwords here; that is `default_credentials` with its own approval and hard cap.
- Do not log in to a panel that lets you in without a password beyond the first page: screenshot it and stop.
