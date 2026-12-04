# Infrastructure classes

AIRT tests infrastructure the way it tests an application: a coverage matrix of places and classes, a minimum
depth per cell, a playbook per class, and proof for every finding. The places are different. Recon
([RECON.md](RECON.md)) turns each host into a host surface (`host:<name>`) and each open port into a service
surface (`svc:<address>:<port>`).

## The classes

| Class | Looks for | Cell on | Floor | Filled by |
|---|---|---|---|---|
| `dns_misconfiguration` | Zone transfer, missing SPF or DMARC, weak records | every host | 2 of 4 | `resolve_dns` |
| `subdomain_takeover` | A name that points at an unclaimed third-party resource | every host | 2 of 3 | `resolve_dns`, `probe_web` |
| `forgotten_hosts` | Staging copies, old sites, extra virtual hosts | every host | 2 of 4 | `discover_hosts`, `probe_web` |
| `origin_exposure` | An origin server reachable past its CDN or proxy | every host | 1 of 3 | `probe_web` with `vhosts` |
| `cloud_storage_exposure` | Public storage named after the hosts | every host | 2 of 3 | `check_cloud_exposure` |
| `known_vulnerable_version` | A product version in a known vulnerable range | every service | 2 of 3 | `identify_service`, `match_known_vulns` |
| `tls_weakness` | Old protocols, weak ciphers, certificate faults | every TLS service | 4 of 5 | `audit_tls` |
| `hardening` | Missing redirect to HTTPS, HSTS and security headers, version banners | every web service | 3 of 4 | `probe_web` |
| `exposed_files` | Source-control metadata, backups, configuration files, listings | every web service | 3 of 4 | `discover_content` |
| `exposed_admin` | A management interface reachable from the test position | every web service, and SSH, RDP, VNC and similar | 2 of 4 | `identify_service`, `probe_web`, `discover_content` |
| `default_credentials` | A vendor's default sign-in still works | services with an HTTP Basic sign-in | 2 of 3 | `check_default_credentials` |
| `exposed_data_service` | A database, cache or queue reachable without need | databases, caches, queues, directories | 2 of 4 | `scan_ports`, `identify_service` |
| `unnecessary_service` | A service with no reason to be reachable | FTP, SMB, mail and other legacy services | 2 of 4 | `scan_ports`, `identify_service` |

"Floor" is the number of check families that must have run on a cell before it can be closed as clean. The
families of each class are in `airt/catalog/coverage-rules.yaml` and in its playbook; the service names behind
the last three rows are in `airt/catalog/recon.yaml`.

## Working a cell

1. Read the playbook: `read_skill` with the name `airt-pb-<class>` (for example `airt-pb-tls-weakness`). Each has
   the fingerprint, the families, what counts as proof and what does not.
2. Run the operations that fill the families. Each one credits the families it ran on the surfaces its evidence
   covers.
3. Close the cell with `record_coverage`:
   - `tested_clean` needs the floor; one family short answers `depth_not_met` and names the missing ones.
   - `vulnerable` needs a finding of this run and its evidence.
   - `not_applicable` and `blocked` need a reason. The report lists them as closed and untested.
4. A cell on a host whose recon is not complete cannot be closed (`recon_incomplete`).

## Proving a finding

`propose_finding` with the recon evidence, then `validate_finding` with that evidence id and `expect_regex`. AIRT
runs the operation again, narrowed to the asset, and writes one line per fact. The finding is validated only when
the expression matches a fact line of the second run and does not match the control.

| Evidence of | Fact lines look like | Control |
|---|---|---|
| `scan_ports`, `identify_service` | `port 203.0.113.10 6379/tcp open redis Redis key-value store 7.2.4` | A closed port on the same address |
| `audit_tls` | `tls 203.0.113.10:443 protocol TLS 1.0 enabled`, `tls issue weak_key 203.0.113.10:443 RSA key of 1024 bits` | The bare result line |
| `resolve_dns` | `dns record status.example.com CNAME old.github.io`, `dns issue zone_transfer ...` | The bare result line |
| `probe_web` | `web issue hsts_missing https://203.0.113.10:443 ...`, `web vhost staging.example.com status 200 at 203.0.113.10:80 differs from the default site` | The bare result line |
| `discover_content` | `content hit /.git/HEAD exposed_files status 200 signature ref: refs/` | The answer to a random path |
| `match_known_vulns` | `known_vuln CVE-2021-23017 nginx 1.18.0 at 203.0.113.10:443` | The bare result line |
| `check_default_credentials` | `default_credentials accepted user admin at http://203.0.113.20:8080/ status 200` | A random password |

A vague expression fails on purpose: `port 203.0.113.10 \d+/tcp` matches the control too.

A finding supported by recon evidence is an infrastructure finding. The report lists it beside the application
findings, with the assets its evidence covers. Its class is the class of the cell closed as `vulnerable` with
it, not the application class its CWE would suggest: an open Redis is `exposed_data_service`, never an IDOR.

Its figure comes from `capture_evidence_screenshot` on the recon evidence: the operation, the tool command and
the fact lines, with `highlight` marking the line the finding rests on. The escalation pass
(`plan_escalation`) reads the chain ideas of the class's own playbook.

## What these classes do not do

- No exploit runs. A version match is a lead with a benign way to confirm it.
- No password guessing beyond the five default sign-ins, and none after a lockout signal.
- No denial-of-service checks, no UDP services, no authenticated configuration review.
- Every class is tested in the lab ([BENCHMARK.md](BENCHMARK.md)) except `cloud_storage_exposure`, which has
  no offline target.
