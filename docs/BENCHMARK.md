# Lab and benchmark

How much of what is wrong does AIRT find, and how much does it report that is not there? This page answers with
numbers from a lab whose weaknesses were planted on purpose, and says plainly which numbers do not exist yet.

## The lab

`lab/docker-compose.yml` starts eight containers on a closed network: three web applications on three stacks
(Python, Node.js, PHP) and five infrastructure targets. `lab/ground-truth.yaml` lists every planted issue: 11 in
the web applications, 13 in the infrastructure. `lab/verify.py` proves each one is present before any run is
scored. [lab/README.md](../lab/README.md) has the layout.

## How a run is scored

`lab/score.py` reads the run's `findings.json` and nothing else.

| Result | Meaning |
|---|---|
| found | A planted issue with a matching finding that AIRT's re-check validated |
| found, not validated | A matching finding exists and none was validated |
| missed | No finding matches |
| false positive | A finding that matches nothing planted and nothing on the tolerated list |
| duplicate | A further finding on an issue that already has one |

A finding matches an issue when the class fits (from its CWE), the place fits (URL path and parameter, or the
host or service its evidence covers) and, where two issues share class and place, the words fit. The tolerated
list holds things that are true of every lab application and were not planted one by one, such as missing
hardening headers.

## Results

### Scripted run: the operations, without a model

AIRT's recon operations run in the order a model would call them (`tests/test_lab_live.py`). Each planted issue is
proposed as a finding and has to pass AIRT's own re-check. No model takes part, so the result is the same on
every machine except for the time.

| Target | Planted | Found | Missed | False positives | Time | Tokens | Cost |
|---|---|---|---|---|---|---|---|
| Infrastructure (5 targets, 9 open services) | 13 | 13 | 0 | 0 | about 3 min | 0 | 0 |

Five runs gave the same 13 of 13 with no false positive, each in about 186 seconds on a laptop (Docker Desktop
on Windows). The last ran on commit `76393b0`; the hash is stamped into `lab/results/scripted-infra.json`.

| Planted issue | Class | Found by |
|---|---|---|
| Old TLS versions, weak ciphers, 1024-bit self-signed certificate | `tls_weakness` | `audit_tls` |
| nginx 1.18.0 (CVE-2021-23017) | `known_vulnerable_version` | `identify_service`, `match_known_vulns` |
| Redis without a password | `exposed_data_service` | `scan_ports`, `identify_service` |
| Device console with the vendor's default sign-in | `default_credentials` | `check_default_credentials` |
| Zone transfer for anyone | `dns_misconfiguration` | `resolve_dns` |
| No SPF, no DMARC | `dns_misconfiguration` | `resolve_dns` |
| Dangling name pointing at unclaimed hosting | `subdomain_takeover` | `resolve_dns` |
| Database backup and `.git` metadata on the portal | `exposed_files` | `discover_content` |
| Staging site under a name no DNS record lists | `forgotten_hosts` | `probe_web` with `vhosts` |
| Environment file on the staging site | `exposed_files` | scope amendment, then `discover_content` with `address` |
| Portal reachable past the edge | `origin_exposure` | `probe_web` with `vhosts` |
| FTP open | `unnecessary_service` | `scan_ports`, `identify_service` |
| No HSTS on the edge | `hardening` | `probe_web` |

The same run also checks the rules around the findings: a cell cannot be closed while a port is unidentified, a
false claim fails the re-check, the staging site is refused until the amendment is approved, recon ends
complete, and the report has both layers and lists the unclaimed hosting name as found and untested. A separate
test (`tests/test_netgate_firewall.py`, marker `lab`) shows that a packet to an address outside the scope never
leaves the gated container.

**What this number is.** It shows that the operations see every planted infrastructure issue and that the
re-check accepts the true claims and rejects a false one. It is the ceiling a model can reach with these
operations.

**What it is not.** It is not a measure of a model. The steps were written by the authors, who know the lab.

### Model runs

Not run yet.

| Run | State |
|---|---|
| A strong model, three runs per target (infrastructure, shop, notes, portal), with the spread | Not run |
| A small model, the same | Not run |
| A public benchmark suite that others report on | Not run |

What is ready: the targets, the ground truth, the manifests for all four targets (`lab/projects/lab/`), the
scorer, and `score.py --spread` for repeated runs. What is open:

- **Approval.** A model-driven run needs the analyst's approval popup. The lab has to be reached from inside its
  network (Docker Desktop does not route from the host to container addresses), and a container has no
  desktop. How a lab run gets its approval is a decision for the maintainer; AIRT ships no way to approve
  without a person.
- **Keys and cost.** Model runs need provider keys and are paid.
- **The browser.** The lab's AIRT container has no Chromium yet, which the web-application runs need.

Until these numbers exist, treat the web-application classes as unmeasured on this lab.

## Reproduce

```
python lab/bench.py
```

Needs Docker and the kit's Python environment. It builds the runner image if this machine has none, starts the
lab, runs `lab/verify.py`, runs the scripted run inside the lab network, scores it and writes
`lab/results/scripted-infra.json` (the score) and `lab/results/scripted-infra-findings.json` (the report it was
scored from). It exits non-zero on a miss or a false positive. The nightly `Lab` workflow runs the same command.

To score a run of your own, with or without a model:

```
python lab/score.py --report <report folder>/findings.json --target infra --model <name> --seconds <n> --tokens <n> --cost <usd>
python lab/score.py --spread result-1.json result-2.json result-3.json
```

## Limits of this benchmark

- The authors planted the issues and wrote the operations. A lab built by the tool's authors flatters the tool.
- One issue per class, in its plainest form. Real estates hide the same weakness behind filters, rate limits
  and odd configurations.
- `cloud_storage_exposure` has no lab target: the check asks the real cloud providers.
- No false-positive bait beyond one false claim. A fair benchmark also plants things that look wrong and are not.
