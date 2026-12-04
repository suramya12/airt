---
name: airt-pb-tls-weakness
description: Test playbook for weak TLS on any in-scope port in AIRT runs. Use after scan_ports and identify_service find a TLS service; protocol versions, cipher strength, certificate validity and names, known TLS flaws.
---

# Weak TLS configuration

Closes: `tls_weakness` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every open port that identify_service marks as TLS, and every https web service from probe_web: 443, 8443, mail and directory ports with TLS.
- Run `audit_tls` with the hostname as target (so the right certificate is served), once per TLS port.
- A port that speaks TLS only after STARTTLS is not audited by this version: record the cell `blocked` with that reason.

## Families
- `protocol_versions` (Protocol versions): audit_tls lists each SSL and TLS version as enabled or not. Read: SSLv2, SSLv3, TLS 1.0 or TLS 1.1 enabled is a hit; only TLS 1.2 and 1.3 is a miss.
- `cipher_strength` (Cipher strength): Accepted ciphers with their key size. Read: NULL, EXPORT, RC4, DES, anonymous or under 128 bits is a hit; a cipher that is only offered on a weak protocol counts under that protocol.
- `certificate_validity` (Certificate validity): Dates, self-signed flag, key size and signature algorithm. Read: expired, self-signed on a public service, RSA under 2048 bits or an MD5 or SHA-1 signature is a hit.
- `certificate_names` (Certificate names): The certificate against the hostname you gave. Read: a name mismatch is a hit only when you audited by the public hostname; by address it means nothing.
- `known_tls_flaws` (Known TLS flaws): Heartbleed, TLS compression and insecure renegotiation as sslscan reports them. Read: any reported as vulnerable is a hit and usually high severity.

## Proof
- validate_finding with the audit_tls evidence ID and `expect_regex` naming the issue line, for example `tls issue weak_protocol`. AIRT audits the port again and the fresh result must still show it.
- Tags: CWE-326 or CWE-327 (protocol, cipher), CWE-295 (certificate), OWASP A02:2021. Weak protocol alone is usually low to medium.

## Traps
- An internal service with a private CA looks self-signed from outside: ask the analyst before reporting.
- A CDN terminates TLS for a public hostname. The finding then describes the CDN's configuration, which the client may not control: say so.

## Chain ideas
- A weak protocol plus a session cookie without Secure: `auth_session`. An expired certificate on an admin port: `exposed_admin`.
- Certificate alternative names often list hosts nobody mentioned: they land in the inventory as discovered_unapproved.

## Safe limits
- One audit per port is enough; it opens about 150 connections. Do not loop it.
- Never attempt to exploit a TLS flaw (no memory read for Heartbleed): the scanner's own safe probe is the proof.
