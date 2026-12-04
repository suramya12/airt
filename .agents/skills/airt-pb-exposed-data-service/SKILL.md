---
name: airt-pb-exposed-data-service
description: Test playbook for databases, caches, queues and file shares reachable from the test position in AIRT runs. Use when recon finds MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch, Memcached, SMB or NFS ports.
---

# Exposed data service

Closes: `exposed_data_service` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- identify_service names a data service from the catalog list (recon.yaml `service_classes`).
- Typical ports: 1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 445, 2049.
- A data service should almost never answer on a public address: the open port is the finding.

## Families
- `port_state` (Port state): scan_ports found the port open. Read: open from outside the service's own network is a hit.
- `service_identification` (Service identification): identify_service confirms the product. Read: the real product answering is a hit; a generic TCP accept with no banner is ambiguous.
- `version_detection` (Version detection): The version from the banner or handshake. Read: a version at all means the service talks to strangers before any sign-in.
- `anonymous_access` (Anonymous access): Whether the service answers without credentials. AIRT has no operation that signs in to a data service. Read: a banner that reports no authentication is a lead for a specialist check; never sign in to find out.

## Proof
- validate_finding with the identify_service evidence ID and `expect_regex` for the fact line, for example `port 6379/tcp open redis`. AIRT identifies the port again and checks a closed port as the control.
- Tags: CWE-306 or CWE-668, OWASP A05:2021 or A01:2021. Severity is high when the data is production and no sign-in is asked.

## Traps
- Do not claim data was readable unless evidence shows it. An open port proves reach, not access.
- A managed cloud database with an address allowlist can still show the port open from an allowed test address.

## Chain ideas
- A version banner: `known_vulnerable_version`. The same host's other ports: `unnecessary_service`.
- A data service next to a web app often backs it: `ssrf` on the app may reach it from inside.

## Safe limits
- Never read, write or list data in a data service. No queries, no key dumps.
- No sign-in attempts against data services: AIRT has no operation for it by design.
