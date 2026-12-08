---
name: airt-playbooks
description: Index of AIRT test playbooks, one skill per vulnerability class (airt-pb-*) and per framework (airt-fw-*), with the class to skill map. Use when a checklist row names a class, when the needs text says "follow airt-playbooks", when a coverage cell names a playbook, or before writing a probe with send_request.
---

# Playbooks

Each class has its own small skill. Read only the one for your cell (`read_skill`), plus the
framework pack when `browser_attack_surface` lists a matching `tech` entry. Every class skill has the same
sections: Fingerprint, Families, Proof, Traps, Chain ideas, Safe limits.

## How to work a cell

1. Fingerprint the surface (`browser_attack_surface`, headers, cookies, script paths) and read the class skill.
2. Send a **baseline** request with normal input and keep its evidence ID as the control.
3. Work **every technique family** of the class: one change at a time, same method, headers and session as the
   control, `send_request` with `test_class`, `test_param` and `test_family` set to the family id. `record_coverage`
   with `tested_clean` is refused (`depth_not_met`, listing the missing families) until the class's `min_families`
   distinct families were tried on that surface and parameter; `vulnerable` needs one proving request.
   For the classes it covers, let AIRT take the first pass: `sweep_surface` or `sweep_param` sends curated payloads
   and confirms each hit with a repeat and a control. Then go deeper by hand: call `lookup_payloads` for the class
   and adapt what it returns.
4. Compare. `match` on `send_request` already returns up to 120 characters of context either side of each hit,
   so the regex needs no `.{0,60}` padding.
5. `propose_finding` with both evidence IDs, then `validate_finding` with `expect_regex` or `expect_status` that the
   probe meets and the control (`control_evidence_id`) does not.
6. Figures: `capture_evidence_screenshot` (request and response as text, with `--highlight`) and
   `browser_screenshot --url <URL>` (the page), both with `--finding-id` and a caption.
7. `record_coverage` for the cell, then sweep the same class on every other surface in `coverage_status`.
   `annotate_row` closes the checklist row. Before you finish, read `critique_findings` and fix every FAIL.

When a class has many cells, a pentest tool may close them faster than hand-written requests: see `airt-toolbelt`
(a tool run counts as the families its catalog entry declares). A tool hit is still a lead until the playbook's
proof holds. Method for severity, evidence hygiene and chains: `airt-pb-triage-and-chaining`.

Rules for every class: prove with one row or one value. No data deletion, no destructive payloads, no denial of
service, no mass extraction, no brute force. Adding a test record of your own is fine with `test_records` on;
any other change of state needs `request_state_change`. Stay inside scope and the request budget. A refusal (`out_of_scope`,
`budget_exhausted`, ...) is final.

## Class to skill

### Injection and input handling

| Class | Skill | Families (minimum) |
|---|---|---|
| `sqli` | `airt-pb-sqli` | 6 (4) |
| `nosqli` | `airt-pb-nosqli` | 6 (3) |
| `ldap_injection` | `airt-pb-ldap-injection` | 6 (3) |
| `xpath_injection` | `airt-pb-xpath-injection` | 4 (3) |
| `command_injection` | `airt-pb-command-injection` | 6 (3) |
| `ssti` | `airt-pb-ssti` | 7 (3) |
| `xxe` | `airt-pb-xxe` | 8 (3) |
| `xss_reflected` | `airt-pb-xss` | 7 (4) |
| `xss_stored` | `airt-pb-xss` | 6 (3) |
| `crlf_injection` | `airt-pb-crlf-injection` | 6 (3) |
| `prototype_pollution` | `airt-pb-prototype-pollution` | 8 (3) |
| `deserialization` | `airt-pb-deserialization` | 7 (3) |
| `path_traversal` | `airt-pb-path-traversal` | 8 (3) |
| `file_upload` | `airt-pb-file-upload` | 8 (4) |

### Server-side reach and request handling

| Class | Skill | Families (minimum) |
|---|---|---|
| `ssrf` | `airt-pb-ssrf` | 8 (3) |
| `open_redirect` | `airt-pb-open-redirect` | 7 (3) |
| `request_smuggling` | `airt-pb-request-smuggling` | 7 (3) |
| `cache_poisoning` | `airt-pb-cache-poisoning` | 7 (3) |
| `host_header` | `airt-pb-host-header` | 7 (3) |
| `cors` | `airt-pb-cors` | 7 (3) |
| `websocket` | `airt-pb-websocket` | 8 (3) |
| `graphql` | `airt-pb-graphql` | 8 (4) |

### Identity, sessions and access

| Class | Skill | Families (minimum) |
|---|---|---|
| `auth_session` | `airt-pb-auth-session` | 8 (4) |
| `jwt` | `airt-pb-jwt` | 8 (4) |
| `oauth_oidc` | `airt-pb-oauth-oidc` | 8 (4) |
| `saml` | `airt-pb-saml` | 8 (4) |
| `mfa_bypass` | `airt-pb-mfa-bypass` | 8 (3) |
| `password_reset` | `airt-pb-password-reset` | 8 (4) |
| `account_takeover` | `airt-pb-account-takeover` | 7 (3) |
| `rate_limit_bypass` | `airt-pb-rate-limit-bypass` | 8 (3) |
| `csrf` | `airt-pb-csrf` | 8 (3) |
| `clickjacking` | `airt-pb-clickjacking` | 4 (1) |
| `idor` | `airt-pb-idor` | 7 (3) |
| `access_control_matrix` | `airt-pb-access-control-matrix` | 8 (3) |
| `mass_assignment` | `airt-pb-mass-assignment` | 8 (3) |

### Logic, timing and AI features

| Class | Skill | Families (minimum) |
|---|---|---|
| `business_logic` | `airt-pb-business-logic` | 8 (4) |
| `race_condition` | `airt-pb-race-condition` | 7 (3) |
| `llm_app` | `airt-pb-llm-app` | 8 (4) |
| `info_disclosure` | `airt-pb-info-disclosure` | 8 (2) |

### AI agents (`add_agent`)

`prompt_injection` `indirect_injection` `goal_hijack` `policy_bypass` `tool_poisoning` `excessive_agency`: `airt-pb-ai-agent`

### Infrastructure (hosts and services, filled by recon operations)

`tls_weakness`:`airt-pb-tls-weakness` `exposed_admin`:`airt-pb-exposed-admin` `exposed_data_service`:`airt-pb-exposed-data-service` `default_credentials`:`airt-pb-default-credentials` `known_vulnerable_version`:`airt-pb-known-vulnerable-version` `subdomain_takeover`:`airt-pb-subdomain-takeover` `dns_misconfiguration`:`airt-pb-dns-misconfiguration` `cloud_storage_exposure`:`airt-pb-cloud-storage-exposure` `exposed_files`:`airt-pb-exposed-files` `origin_exposure`:`airt-pb-origin-exposure` `forgotten_hosts`:`airt-pb-forgotten-hosts` `unnecessary_service`:`airt-pb-unnecessary-service` `hardening`:`airt-pb-hardening`

### Method

- `airt-pb-triage-and-chaining`: triage questions, severity check, evidence hygiene, chain composition, escalation pass.

## Framework packs

- `airt-fw-springboot`: Spring Boot: actuator, heap and env dumps, H2 console, expression evaluation.
- `airt-fw-nextjs`: Next.js: server actions, middleware gaps, _next/data, image optimizer, ISR.
- `airt-fw-django`: Django and DRF: permission gaps, ORM raw SQL, admin, SECRET_KEY, Channels.
- `airt-fw-laravel`: Laravel: debug and Ignition, Telescope or Horizon, .env, signed URLs, APP_KEY.
- `airt-fw-aspnet`: ASP.NET and IIS: ViewState, trace and elmah, WCF and ASMX, Telerik, NTLM.
- `airt-fw-node-express`: Node, Express, NestJS: prototype pollution, trust proxy, guards, Swagger.
- `airt-fw-wordpress`: WordPress: REST authorization, XML-RPC, plugins, debug logs and backups.
- `airt-fw-firebase-supabase`: Firebase and Supabase: open rules, row-level security, anon key reach, storage.
- `airt-fw-cognito`: Amazon Cognito: token checks, writable attributes, sign-up, identity pools.
- `airt-fw-gitlab`: GitLab: project visibility, secrets in repositories and job logs, sign-up.
- `airt-fw-build-pipeline`: Build services and registries: who reads, who starts, secrets in logs.
- `airt-fw-k8s-ingress`: Kubernetes ingress: host and path routing, open tools, cluster material.
- `airt-fw-aws-edge`: AWS load balancer and WAF: blocks, origin reach, what a flaw opens.

## Signed-in testing

Requests go out anonymous unless you pass `session=<name>`. `session_from_account` signs in through AIRT's own
browser journey and keeps the cookies in the jar `account:<alias>`; `session_list` shows names, never values.
Test each authenticated cell as every session you hold and as anonymous, then `session_clear` (or `session_drop`)
when a jar must start fresh. Never put a cookie value in a request header yourself.

## Checklist anchors

Checklist needs text names these. CWE and vector are starting points for `update_finding`; a vector moved
out of its usual band needs a `severity_note`.

## SQL injection

Read `airt-pb-sqli` (class `sqli`). CWE-89, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`.

## Reflected/stored XSS

Read `airt-pb-xss` (class `xss_reflected`, `xss_stored`). CWE-79, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`.

## IDOR / broken access control

Read `airt-pb-idor` (class `idor`). CWE-639, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`.

## SSRF

Read `airt-pb-ssrf` (class `ssrf`). CWE-918, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N`.

## Path traversal / LFI

Read `airt-pb-path-traversal` (class `path_traversal`). CWE-22, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`.

## Open redirect

Read `airt-pb-open-redirect` (class `open_redirect`). CWE-601, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N`.

## CSRF

Read `airt-pb-csrf` (class `csrf`). CWE-352, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`.

## Authentication & session

Read `airt-pb-auth-session` (class `auth_session`). CWE-287, `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N`.
