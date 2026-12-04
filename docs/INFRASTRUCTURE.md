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
| `known_vulnerable_version` | A product version in a known vulnerable range | every service | 2 of 3 | `identify_service`, `scan_templates`, `match_known_vulns` |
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
   - A request evidence file with a changed hash stops the coverage record with `evidence_tampered`.
4. AIRT refuses a `tested_clean` or `not_applicable` result on a cell of a host whose recon is not complete
   (`recon_incomplete`). Record `blocked` work with its reason.
5. In a run whose manifest does not ask for port scanning, no host is mapped, so a cell on a host or a service
   cannot be closed as `tested_clean` or `not_applicable` (`recon_not_requested`). Close it as `blocked` with
   that code. The report then says that infrastructure was not tested. It counts a `vulnerable` infrastructure cell
   as closed, and it lists `blocked` and `not_applicable` cells as untested.

## Proving a finding

`propose_finding` with the recon evidence, then `validate_finding` with that evidence id and `expect_regex`. AIRT
does two things, and both leave an evidence record of their own:

1. **The re-check.** The operation runs again, narrowed to the asset, and writes one line per fact. The expression
   must match a fact line of this second run.
2. **The control.** A second request asks the same kind of question where the answer must be "no". The control
   must hold (the target says no), and the expression must not match its fact lines.

A target that says "yes" to the made-up question says yes to everything, so the finding is not validated
(`the control did not hold`). When no control can be run (no closed port in scope, a power not granted, the tool
missing), the finding is not validated either. The result names the control's evidence id under
`checks.control.evidence_ids`.

| Class | Evidence of | Fact line the claim matches | Control: its own request |
|---|---|---|---|
| `exposed_data_service`, `unnecessary_service` | `scan_ports`, `identify_service` | `port 203.0.113.10 6379/tcp open redis Redis key-value store 7.2.4` | A scan of a port of the same address that no scan found open. It must not be open |
| `tls_weakness` | `audit_tls` | `tls 203.0.113.10:443 protocol TLS 1.0 enabled` | A TLS audit of such a port. It must get no answer |
| `known_vulnerable_version` | `match_known_vulns` | `known_vuln CVE-2021-23017 nginx 1.18.0 at 203.0.113.10:443` | A fresh service identification of that port. It must show the same version |
| `known_vulnerable_version` | `scan_templates` | `template hit CVE-2019-14793 CVE-2019-14793 at http://www.example.com/wp-content/plugins/meta-box/readme.txt version 4.16.1 severity high` | The matched templates, run under a made-up folder of the same service. None may match |
| `dns_misconfiguration` | `resolve_dns` | `dns issue zone_transfer ...` | A transfer of a made-up zone under the same name, from the server that gave the real one. It must be refused |
| `subdomain_takeover` | `resolve_dns` | `dns record status.example.com CNAME old.github.io` | The records of a made-up name under the same name. There must be none |
| `forgotten_hosts`, `origin_exposure` | `probe_web` | `web vhost staging.example.com status 200 at 203.0.113.10:80 differs from the default site` | A made-up host name on the same service. It must get the default site |
| `hardening` | `probe_web` | `web issue hsts_missing https://203.0.113.10:443 ...` | The header read again from the raw head of a second answer. It must be absent again |
| `exposed_files`, `exposed_admin` | `discover_content` | `content hit /.git/HEAD exposed_files status 200 signature ref: refs/` | A made-up name next to the file, asked for in the same way. It must not show the signature |
| `default_credentials` | `check_default_credentials` | `default_credentials accepted user admin at http://203.0.113.20:8080/ status 200` | A random password for the same user. It must be refused |
| `cloud_storage_exposure` | `check_cloud_exposure` | `cloud public_listing aws_s3 example-backup ...` | A made-up storage name at the same provider. It must not be listable |

A control passes the same door as the operation it checks: the scope check, the recon power, the noise limit and
the request budget. A vague expression fails on purpose: `port 203.0.113.10 \d+/tcp` matches the control too.
`tests/test_infra_controls.py` plants a false finding for each of the thirteen classes and checks that its
control rejects it.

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
