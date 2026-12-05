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
| `discover_hosts` | Host names under an in-scope domain, from certificate logs and passive DNS records | crt.sh, Cert Spotter, HackerTarget, AlienVault OTX | `passive_discovery` |
| `guess_hosts` | Asks the resolver for common host names under an in-scope wildcard domain, up to the manifest's budget | dig | `dns` with `guess_names` |
| `resolve_dns` | Records of a name, a zone-transfer check, mail-spoofing gaps, dangling names | dig | `dns` |
| `scan_ports` | TCP connect scan of a host, address or range (at most 256 addresses per call) | nmap | `port_scan` |
| `identify_service` | Service, product and version on the open ports | nmap | `port_scan` |
| `audit_tls` | Protocol versions, ciphers, certificate and known TLS flaws of one port | sslscan | `tls_audit` |
| `probe_web` | Which ports speak HTTP, with status, title, server and hardening headers; other host names on the same address (`vhosts`) | HTTP client in the gated container | `web_probe` |
| `discover_content` | A fixed list of files and pages that should not be served | HTTP client in the gated container | `content_discovery` |
| `scan_templates` | Reads the versions of web software from fixed pages and compares each with the range of a CVE | nuclei with AIRT's allow list of templates | `template_scan` |
| `match_known_vulns` | Compares the versions in the inventory with a list of known vulnerable versions. Sends nothing | none | none |
| `check_cloud_exposure` | Public cloud storage named after the in-scope hosts | Lookup at the cloud provider (fixed list) | `cloud_checks` |
| `check_default_credentials` | At most five default sign-ins on one HTTP Basic page | HTTP client in the gated container | `default_credentials` |
| `inventory` | The assets found so far, with scope state and what recon still owes. Reads only | none | none |

Every packet to a target leaves from the gated container, whose firewall passes only the address and port pairs
the operation checked. That holds for nmap, sslscan, dig and the template scanner, and for the HTTP requests of
`probe_web`, `discover_content` and `check_default_credentials` (a small client, `runner/httpprobe.py`, in the same
image). AIRT's own process sends nothing to a target. The two lookups that go elsewhere (`discover_hosts` to its
four passive sources, `check_cloud_exposure` to Amazon S3, Azure Blob and Google Cloud Storage) run in AIRT's
process and may reach only those seven services: the list is fixed in the code, a redirect is recorded and not
followed.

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
    D --> E[discover_content<br/>scan_templates<br/>check_default_credentials<br/>match_known_vulns]
    E --> F[inventory:<br/>recon complete]
    F --> G[test, prove, report]
```

AIRT holds the model to it. A host counts as recon complete when its ports are scanned, every open port has an
identified service and every TLS port is audited. Until then:

- recording `tested_clean` or `not_applicable` on a coverage cell of that host answers `recon_incomplete` and names
  the missing step (record `blocked` work with its reason),
- every operation that sends attack traffic to that host answers `recon_incomplete` (the table below),
- `coverage_status` lists the host under `recon.open`,
- `complete_run` refuses.

The recon tools run only in the sealed runner. On a workstation without it (`runner.mode` is not `docker`, or the
image is not built) a manifest that asks for a port scan cannot finish its recon: `start_engagement` returns a
`recon_unavailable` warning, and `coverage_status` reports a hard stop that names the missing set-up. Build the
runner (`setup.ps1 -Runner` or `setup.sh --runner`) and set `runner.mode: docker`, or start from a manifest
without the `network.recon` block for a web-only test.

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
- **Content discovery paths.** `discover_content` checks the baseline URL against web scope before sending it.
  If the usual baseline falls outside scope, AIRT tries a path under the approved URL. Validation keeps the
  finding proposed if the sibling control falls outside scope.
- **New web services.** A web service that is not an origin of the manifest is listed under `needs_approval`.
  The application classes are tested there only after a scope amendment.

## A site with no DNS record

`probe_web` with `vhosts` asks an address for other in-scope names. A name that answers with its own site, and
that no DNS record lists, is a forgotten host. To look at it, ask for its origin with `request_scope_amendment`;
after the analyst approves, run `discover_content` on its URL with `address` set to the server that answered.

## Finding host names

`discover_hosts` asks four public services about an in-scope domain: two read certificate logs (crt.sh, Cert
Spotter) and two keep passive DNS records (HackerTarget, AlienVault OTX). The approval popup names them, because
the domain name goes to each. A service that does not answer is skipped and named in the record; the operation
fails only when none answers. Each name keeps the kind of source that listed it first.

`guess_hosts` is off until the manifest sets a budget: `dns: {guess_names: 200}` allows 200 names for the whole
run (the most a manifest may set is 1000). It works only under an in-scope wildcard (`*.example.com`). It first
asks for two made-up names; if they resolve, the zone answers every name and AIRT guesses nothing. Then it asks the
resolver for names from a fixed list of 161 common ones (`dns_guess` in `airt/catalog/recon.yaml`), in order. A
second call goes on where the first stopped, and the run answers `budget_exhausted` at the limit. Only DNS queries
to the manifest's resolver leave the machine. A name it finds is a host to map, not a finding.

## Known-version templates

`scan_templates` runs the template scanner of the toolbelt (nuclei, pinned by SHA-256) in the gated container
against one in-scope web service. It needs the runner image built with the toolbelt (`setup -Runner -Toolbelt`).

The scanner gets the templates in `airt/catalog/templates/` and no others. That folder is the allow list: 41
templates copied unchanged from the public collection (`projectdiscovery/nuclei-templates`, MIT; the tag and
commit are in `index.yaml`, the licence in `LICENSE.md`), each listed with its SHA-256. A template is on the list
only when it is a plain version check:

- one GET block with one to three fixed paths under the base URL;
- no header, body, payload, variable, second request or second protocol, and no callback to another server;
- a version comparison and a CVE id; no tag that marks an intrusive check.

Such a template fetches a page anyone may fetch (a readme, a manifest, a stylesheet), reads a version and compares
it with the range of a CVE. `python scripts/refresh_templates.py --check` applies the rules to the committed folder
locally, and CI checks the same allow list through `scripts/check_release.py`. Before each run AIRT checks the folder again and copies the files into the run's work folder; a file that
is not in the index, whose hash differs or that breaks a rule stops the run with `bad_config`, and nothing is sent.
The scanner runs with redirects, retries, its update check and its callback service off, and refuses a template
whose upstream signature does not verify.

A hit names the template, the CVE, the URL and the version read. It is a lead. `validate_finding` runs the scan
again and then runs the matched templates under a made-up folder of the same service; a server that answers every
path with the same page fails that control.

To move to a newer release of the collection:

```
git clone --depth 1 --branch <tag> https://github.com/projectdiscovery/nuclei-templates <folder>
python scripts/refresh_templates.py <folder> --tag <tag>
```

## Limits

- Scans are TCP connect scans. No UDP, no SYN scans, no operating-system detection.
- `scan_templates` reads versions from pages. It runs no exploit: software whose version no page shows, and a
  flaw that only an exploit shows, stay unseen. The allow list holds 41 templates, mostly for WordPress plugins and
  themes; it is no full vulnerability scan.
- `match_known_vulns` matches the versions in service banners against a short list (14 rows), as a second
  opinion beside the templates.
- `guess_hosts` asks for A records of a fixed list. A host with another name, or with an AAAA record only, is
  not found.
- `check_default_credentials` knows HTTP Basic only.
- `check_cloud_exposure` asks the real cloud providers; it cannot be pointed at a local stand-in.
- Network tools run only in the gated container. Without Docker they do not run at all.
