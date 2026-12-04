# Scope model

Scope is what AIRT may touch. It comes from the engagement manifest, the analyst approves it once per run, and
AIRT checks it again on every request and every packet that it sends or gates. ZAP and Burp send their own
traffic (see Where it is enforced). The model cannot widen it.

## Two layers in one manifest

| Layer | Manifest keys | What it allows |
|---|---|---|
| Web | `origins`, `path_allow`, `path_deny` | HTTP requests to those origins and paths: the browser, `send_request`, scanners, tools behind the scope proxy |
| Network | `network` | Recon: DNS, port scans, service identification, TLS audits, web probes of hosts, addresses and ports |

A manifest without a `network` block is a web-only engagement. The recon operations that send traffic refuse, and
the report says the infrastructure was not assessed. `inventory` and `match_known_vulns` send nothing: they read the
run's stored records.

## The network block

```yaml
network:
  hosts: [app.example.com, "*.example.com"]    # exact names, or *.suffix for every name below it
  addresses: [203.0.113.0/28, 198.51.100.7]    # single addresses and CIDR ranges
  ports: [80, 443, "8000-8100"]
  protocols: [http, tls, dns, tcp]
  exclude: {hosts: [mail.example.com], addresses: [203.0.113.7], ports: [25]}
  shared_addresses: [198.51.100.7]             # CDN or shared hosting that may be scanned by address
  resolver: 203.0.113.2                        # the DNS server resolve_dns asks
  recon:
    passive_discovery: true
    dns: true                                  # or {guess_names: 200} to also guess common host names
    port_scan: {profile: top100, rate: 50}
    tls_audit: true
    web_probe: true
    content_discovery: true
    template_scan: true
    default_credentials: false
    cloud_checks: false
  noise: {per_host_rate: 50, per_host_requests: 20000}
```

## Three states

Every host and address AIRT meets has one state, computed from the manifest on each check:

| State | Meaning | Traffic |
|---|---|---|
| `in_scope` | Listed, and not excluded | Allowed, within the granted powers |
| `discovered_unapproved` | Found during the run, listed by nobody | None, until the analyst approves an amendment |
| `out_of_scope` | Excluded, or outside every listed name and range | None |

`inventory` shows the state of every asset. The report lists the `discovered_unapproved` ones as found and
untested.

## Rules that always hold

- An exclusion wins over an inclusion.
- A trailing slash on a path rule changes nothing: `/settings` and `/settings/` are the same rule. `path_allow`
  matches whole path segments (the settings page and its children, not `/settingsfoo`). `path_deny` matches by
  plain prefix, so it also blocks `/settingsfoo`: a deny errs wide, an allow errs narrow.
- `send_request` and the shell proxy count `max_minutes` from run creation. The deadline applies to each
  request and each new proxy connection.
- A range holds at most 65,536 addresses per entry, and a scan takes at most 256 addresses per call.
- Loopback, link-local, multicast, cloud metadata, private (10/8, 172.16/12, 192.168/16, carrier NAT, unique
  local IPv6) and reserved addresses are refused unless the manifest lists the address or its range. A host name
  that resolves to one is refused the same way, so a target's DNS cannot point AIRT at your own network. To test
  an internal host, list its address in `network.addresses`.
- AIRT converts IPv4-mapped IPv6 addresses and CIDR ranges to IPv4 in scope rules and target checks.
- An address that belongs to a CDN, a cloud load balancer or shared hosting is not port-scanned unless it is in
  `shared_addresses`. Web requests to the approved host name stay allowed.
- An address in a public cloud (AWS, Google) can be the client's own machine or a shared front end. When only a
  host name led there, it is not port-scanned; list the address in `network.addresses` and it is.
- The providers are in `airt/catalog/third-party.yaml`: about 4,900 ranges from the lists that Cloudflare, Fastly,
  Amazon, Google, Azure Front Door and Imperva publish, curated ranges for providers that publish none (Akamai,
  Sucuri, Vercel, Shopify), and the names every provider's hosts carry. AIRT also looks up the reverse name of
  each public address a host name resolves to and matches it against those names.
  `python scripts/refresh_third_party.py` refetches the lists and asks the address registries who each curated
  range is registered to. CI fails when the catalog's `snapshot` date is more than 30 days old.
- A host name is resolved once and pinned. Later DNS changes do not move the target. A name this workstation's
  own DNS does not know (an internal zone, a lab) is asked from `network.resolver`, through the gated container;
  that needs the `dns` power.
- A refusal is final. The operation answers `out_of_scope` and logs `scope.blocked`.

## Recon powers

The `recon` block asks for powers. The approval popup lists each one with a tick box, and the analyst can leave
any unticked. An operation whose power was not granted answers `power_not_granted`.

| Power | Operations | What leaves the machine |
|---|---|---|
| `passive_discovery` | `discover_hosts` | The domain name, to four public services (crt.sh, Cert Spotter, HackerTarget, AlienVault OTX). Nothing to the target |
| `dns` | `resolve_dns`, `guess_hosts` | DNS queries and a zone-transfer attempt to in-scope name servers. With `guess_names`, up to that many queries for common host names under in-scope wildcard domains |
| `port_scan` | `scan_ports`, `identify_service` | TCP connects at the granted profile and rate |
| `tls_audit` | `audit_tls` | About 150 TLS handshakes per address |
| `web_probe` | `probe_web` | One GET for the front page over HTTPS and HTTP per open port, and one per virtual host name asked for |
| `content_discovery` | `discover_content` | A fixed list of paths per web service |
| `template_scan` | `scan_templates` | At most 45 GET requests for fixed paths per web service, sent by the pinned scanner with AIRT's 41 known-version templates. No payload |
| `default_credentials` | `check_default_credentials` | At most five default sign-ins per HTTP Basic page |
| `cloud_checks` | `check_cloud_exposure` | Anonymous listing requests to cloud providers, never to the target |

`noise` caps packets per second and requests per host. AIRT counts them and answers `budget_exhausted` at the cap.

## Changing scope during a run

The model asks with `request_scope_amendment` (origins, paths, hosts, addresses, ports, and a reason). That only
records a waiting item. The analyst runs `amend_scope` in their own terminal and answers a popup that names the
additions and the authorization reference. Approval writes a new manifest version, points the run at it and
re-binds the run's approval to the new digest. Until then the new targets stay out of scope.

## Where it is enforced

| Traffic | Check |
|---|---|
| Every operation | The scope check in the operation, before anything is sent |
| ZAP and Burp scans | ZAP and Burp send their own traffic, which does not pass AIRT's scope proxy or request budget. AIRT keeps ZAP in a scope context and scope-checks every URL it imports from them. The report says so |
| HTTP from tools, the shell and newman | The scope proxy: a request outside scope gets `403` with `X-AIRT-Blocked` |
| A host name behind an excluded address | `send_request`, the browser and the scope proxy resolve the name and refuse it when an answer is an address in `exclude.addresses`. Names are looked up only when the manifest excludes addresses |
| Everything else (DNS, port scans, TLS audits) | A gated container with a default-deny firewall: one accept rule per approved address and port, a default route that leads nowhere, and a counter of dropped packets that AIRT logs as `scope.blocked` |

Network tools never run on the host. Recon operations that run a tool in the gated container answer
`isolation_unavailable` without Docker. `inventory` and `match_known_vulns` read stored records, and the
third-party lookups use AIRT's own client with a fixed list of services.

See also [RECON.md](RECON.md), [INFRASTRUCTURE.md](INFRASTRUCTURE.md) and [GUARD.md](GUARD.md).
