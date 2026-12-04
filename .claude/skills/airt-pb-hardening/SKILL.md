---
name: airt-pb-hardening
description: Test playbook for baseline web hardening of every in-scope web service in AIRT runs. Use with probe_web; HTTPS redirect, HSTS, security headers and software banners, on ports the application tests never visit.
---

# Baseline hardening

Closes: `hardening` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every web service in the inventory has this cell, including ones on unusual ports and ones not yet in the manifest's origins.
- Run `probe_web` on the host. One GET per port and scheme.
- For origins in the manifest, the application checklist covers headers in more depth: this class is the floor for everything else.

## Families
- `transport_redirect` (Transport redirect): A plain HTTP service should redirect to HTTPS. Read: content served over HTTP with no redirect is a hit.
- `hsts` (HSTS): Strict-Transport-Security on HTTPS answers. Read: missing is a hit on a site with sign-in; present with a short max-age is a note.
- `security_headers` (Security headers): Content-Security-Policy, X-Content-Type-Options and X-Frame-Options. Read: missing on HTML pages is a low finding; on an API it rarely matters.
- `banner_exposure` (Banner exposure): Server and X-Powered-By with versions. Read: an exact version is a note here and a lead for `known_vulnerable_version`.

## Proof
- validate_finding with the probe_web evidence ID and `expect_regex` for the issue line, for example `web issue hsts_missing`. AIRT probes again.
- Tags: CWE-16, CWE-319 or CWE-523, OWASP A05:2021 or A02:2021. Group the same gap across hosts into one finding with every affected service.

## Traps
- Headers set by a CDN on the public name may be missing at the origin and the other way round: name which one you probed.
- A redirect-only service needs no CSP.

## Chain ideas
- No HTTPS redirect plus a session cookie without Secure: `auth_session`.
- Version banners: `known_vulnerable_version`. Missing frame protection on a sensitive action: `clickjacking`.

## Safe limits
- One probe per service is the whole test. No header fuzzing here.
- Do not report missing headers on error pages or redirects as separate findings.
