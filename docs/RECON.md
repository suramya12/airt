# Recon operations

Recon finds what is there before anything is tested: hosts, addresses, open ports, services, versions and web
services. Each step is a typed operation. The model never gets a shell or a raw scanner for this; AIRT builds
the command, checks the scope, runs the tool in a gated container, stores the raw output as evidence and files
the result in the inventory.

Recon needs a `network` block in the manifest and the powers the analyst ticked in the approval popup
([SCOPE.md](SCOPE.md)).

## The operations

| Operation | What it does | Tool | Power |
|---|---|---|---|
| `discover_hosts` | Host names under an in-scope domain, from certificate logs | crt.sh | `passive_discovery` |
| `resolve_dns` | Records of a name, a zone-transfer check, mail-spoofing gaps, dangling names | dig | `dns` |
| `scan_ports` | TCP connect scan of a host, address or range (at most 256 addresses per call) | nmap | `port_scan` |
| `identify_service` | Service, product and version on the open ports | nmap | `port_scan` |
| `audit_tls` | Protocol versions, ciphers, certificate and known TLS flaws of one port | sslscan | none |
| `probe_web` | Which ports speak HTTP, with status, title, server and hardening headers; other host names on the same address (`vhosts`) | AIRT's HTTP client | none |
| `discover_content` | A fixed list of files and pages that should not be served | AIRT's HTTP client | `content_discovery` |
| `match_known_vulns` | Compares the versions in the inventory with a list of known vulnerable versions. Sends nothing | none | none |
| `check_cloud_exposure` | Public cloud storage named after the in-scope hosts | AIRT's HTTP client | `cloud_checks` |
| `check_default_credentials` | At most five default sign-ins on one HTTP Basic page | AIRT's HTTP client | `default_credentials` |
| `inventory` | The assets found so far, with scope state and what recon still owes. Reads only | none | none |

Arguments and return values are in [OPERATIONS.md](OPERATIONS.md).

## The order

```mermaid
flowchart LR
    A[discover_hosts<br/>resolve_dns] --> B[scan_ports]
    B --> C[identify_service]
    C --> D[audit_tls<br/>probe_web]
    D --> E[discover_content<br/>check_default_credentials<br/>match_known_vulns]
    E --> F[inventory:<br/>recon complete]
    F --> G[test, prove, report]
```

AIRT holds the model to it. A host counts as recon complete when its ports are scanned, every open port has an
identified service and every TLS port is audited. Until then:

- closing a coverage cell on that host answers `recon_incomplete` and names the missing step,
- `coverage_status` lists the host under `recon.open`,
- `complete_run` refuses.

## What recon turns into

- **Inventory.** Each host, address and open port is a row with the evidence that found it.
- **Coverage cells.** Each host and each service becomes a surface with the infrastructure classes that apply
  ([INFRASTRUCTURE.md](INFRASTRUCTURE.md)). An operation credits the check families it ran.
- **Leads, not findings.** An operation reports facts. A finding is the model's claim (`propose_finding`), and
  `validate_finding` runs the operation again and checks that the claimed fact line shows up a second time and
  that a control does not show it.
- **New web services.** A web service that is not an origin of the manifest is listed under `needs_approval`.
  The application classes are tested there only after a scope amendment.

## A site with no DNS record

`probe_web` with `vhosts` asks an address for other in-scope names. A name that answers with its own site, and
that no DNS record lists, is a forgotten host. To look at it, ask for its origin with `request_scope_amendment`;
after the analyst approves, run `discover_content` on its URL with `address` set to the server that answered.

## Limits

- Scans are TCP connect scans. No UDP, no SYN scans, no operating-system detection.
- `match_known_vulns` matches versions against a short list. It runs no exploit and is no vulnerability scanner.
- `check_default_credentials` knows HTTP Basic only.
- `check_cloud_exposure` asks the real cloud providers; it cannot be pointed at a local stand-in.
- Network tools run only in the gated container. Without Docker they do not run at all.
