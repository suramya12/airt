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
| `audit_tls` | Protocol versions, ciphers, certificate and known TLS flaws of one port | sslscan | `tls_audit` |
| `probe_web` | Which ports speak HTTP, with status, title, server and hardening headers; other host names on the same address (`vhosts`) | HTTP client in the gated container | `web_probe` |
| `discover_content` | A fixed list of files and pages that should not be served | HTTP client in the gated container | `content_discovery` |
| `match_known_vulns` | Compares the versions in the inventory with a list of known vulnerable versions. Sends nothing | none | none |
| `check_cloud_exposure` | Public cloud storage named after the in-scope hosts | Lookup at the cloud provider (fixed list) | `cloud_checks` |
| `check_default_credentials` | At most five default sign-ins on one HTTP Basic page | HTTP client in the gated container | `default_credentials` |
| `inventory` | The assets found so far, with scope state and what recon still owes. Reads only | none | none |

Every packet to a target leaves from the gated container, whose firewall passes only the address and port pairs
the operation checked. That holds for nmap, sslscan and dig, and for the HTTP requests of `probe_web`,
`discover_content` and `check_default_credentials` (a small client, `runner/httpprobe.py`, in the same image).
AIRT's own process sends nothing to a target. The two lookups that go elsewhere (`discover_hosts` to crt.sh,
`check_cloud_exposure` to Amazon S3, Azure Blob and Google Cloud Storage) run in AIRT's process and may reach
only those four services: the list is fixed in the code, a redirect is recorded and not followed.

Every evidence record names the raw output it was read from by hash: the tool's output, or the requests and the
heads of the answers. A request's credentials and a response's cookies are named and not shown, and a response
body is described by its size and hash.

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
- every operation that sends attack traffic to that host answers `recon_incomplete` (the table below),
- `coverage_status` lists the host under `recon.open`,
- `complete_run` refuses.

### The recon gate

Every operation that sends traffic is in one of two tables in `airt/assets.py`. An operation in neither is
refused, and `tests/test_recon_gate.py` checks both tables against the registry.

| Waits for recon (`RECON_GATED`) | Which hosts must be mapped |
|---|---|
| `send_request`, with or without a `test_class` | the host of its URL |
| `send_requests` | each item, as a `send_request` of its own |
| `validate_finding` on request evidence, `recheck_scanner_findings`, `retest_replay` | the hosts of the manifest's origins |
| `zap_active_scan`, `burp_scan`, `newman_run`, `browser_interact`, `session_from_account`, `run_shell` | the hosts of the manifest's origins |

| Exempt (`RECON_EXEMPT`) | Why |
|---|---|
| `resolve_dns`, `scan_ports`, `identify_service`, `audit_tls`, `probe_web` | They are the recon the gate waits for |
| `discover_content`, `check_default_credentials` | They map a service with a fixed list from the catalog; each has a power of its own, the noise limit and the budget |
| `check_cloud_exposure` | Its requests go to the cloud providers, never to a target |
| `runner_selftest` | It sends nothing to a target |

`validate_finding` on recon evidence is recon work (the re-check and the control are recon operations), so it is
not held. The gate applies when the manifest asks for port scanning. When it does not, nothing on a host counts
as tested: see [INFRASTRUCTURE.md](INFRASTRUCTURE.md#working-a-cell).

## What recon turns into

- **Inventory.** Each host, address and open port is a row with the evidence that found it. An address names
  who found it first and every evidence id that looked at it since.
- **Web applications.** Each origin of the manifest and each web service recon finds is an asset of its own
  (`inventory` lists them under `web_applications`): its state (`in_scope` or `needs_approval`), the evidence
  that found it, the service it runs on, and the count of its application-layer cells.
- **Coverage cells.** Each host and each service becomes a surface with the infrastructure classes that apply
  ([INFRASTRUCTURE.md](INFRASTRUCTURE.md)). An operation credits the check families it ran.
- **Leads, not findings.** An operation reports facts. A finding is the model's claim (`propose_finding`), and
  `validate_finding` runs the operation again and checks that the claimed fact line shows up a second time. Then
  it sends a control of its own: the same question where the answer must be "no" (a closed port, a made-up name,
  a random password). A control that says "yes" rejects the finding, and so does a missing control. Each control
  leaves an evidence record with adapter `control` and the `recon.control` event
  ([INFRASTRUCTURE.md](INFRASTRUCTURE.md#proving-a-finding)).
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
