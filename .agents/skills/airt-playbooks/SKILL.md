---
name: airt-playbooks
description: Step-by-step test playbooks per vulnerability class for AIRT (SQL injection, reflected and stored XSS, IDOR and broken access control, SSRF, path traversal and LFI, open redirect, CSRF, authentication and session handling). Use when a checklist row names one of these, when the needs text says "follow airt-playbooks", or before writing a probe with send_request.
---

# Playbooks

Use with `send_request` (your own requests; add `session` to test signed in), `validate_finding`,
`propose_finding`, and `annotate_row`. Every playbook follows the same shape:

1. Send a **baseline** request with normal input. Keep its evidence ID as the control.
2. Send the **minimal probe**. One change at a time. Same method, headers, and session as the control.
3. Compare. Use `match` on `send_request` to pull the interesting part of the full stored body.
4. `propose_finding` with both evidence IDs, then `validate_finding` with `expect_regex` or
   `expect_status` that the probe meets and the control (`control_evidence_id`) does not.
5. `annotate_row` for the checklist row.

Rules for every class: prove with one row or one value. No data deletion, no destructive or
state-changing payloads unless the row is about that and the manifest allows the method, no
denial of service, no mass extraction, no brute force. Stay inside scope and the request budget.
A refusal (`out_of_scope`, `budget_exhausted`, ...) is final.

## SQL injection

- **Where**: query and form parameters, path IDs, search, sort and filter fields, JSON fields, headers the app reads.
- **Probes**: a single quote, then a balanced pair (`'`, `''`); a boolean pair (`' AND '1'='1` vs `' AND '1'='2`);
  a time probe of at most 3 seconds only if errors and booleans show nothing. Never `UNION` a table dump.
- **Control**: the same request with the normal value (and with the balanced pair).
- **Proof**: a database error text (`expect_regex` such as `SQL syntax|ORA-\d+|SQLSTATE|unterminated quoted`) that the control lacks, or
  a stable difference between the true and false pair (status or body length). For data, prove with one value, such as the version string.
- **Tags**: CWE-89, OWASP A03:2021 Injection. Typical vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8);
  `PR:L` when signed in.
- **Do not**: `DROP`, `UPDATE`, `INSERT`, stacked queries, reading other users' rows beyond one value.

## Reflected/stored XSS

- **Where**: parameters echoed in the page, search boxes, error pages, profile and comment fields, headers echoed back.
- **Probes**: a harmless marker first (`airt7x1`), find where it lands (HTML body, attribute, script, URL), then one context-fitting
  payload that cannot hurt, such as `"><svg onload=alert(1)>` or `'-alert(1)-'`. Use `match` to see the marker in context.
- **Control**: the marker alone, and the response with the payload HTML-encoded by the app (if so, it is not vulnerable).
- **Proof**: `expect_regex` matching the unencoded payload in an executable context. Stored: send the payload once, then fetch the
  page that renders it with a fresh `send_request`. Use `browser_screenshot` only when you need to see execution.
- **Tags**: CWE-79, OWASP A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1); stored with login `PR:L`.
- **Do not**: payloads that steal cookies, call out to other hosts, or persist for other users longer than needed; remove nothing you did not add.

## IDOR / broken access control

- **Where**: IDs in paths and parameters (`/orders/123`, `?user=`), admin or other-role routes, download links, API objects.
- **Probes**: needs two sessions. With the owner's jar (`session_from_account`) fetch the object; then request it with the other
  account's jar, with no session, and with a neighbouring ID. Change only the identity or the ID.
- **Control**: the owner's own request to their own object.
- **Proof**: the non-owner or anonymous request returns 200 and the same private data (`expect_regex` on one field such as the owner's
  username); the control for a denied object should be 401/403/404. Prove with one object, one field.
- **Tags**: CWE-639 and CWE-284, OWASP A01:2021 Broken Access Control. Typical `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (6.5).
- **Do not**: enumerate IDs in bulk, change or delete another user's data, use accounts you were not given.

## SSRF

- **Where**: parameters that take a URL, host, or file location; webhooks, image and import fetchers, PDF generators.
- **Probes**: point the parameter at an in-scope URL you can tell apart (a known page of the target), then at `http://127.0.0.1:<port>/`
  style loopback addresses only when the manifest scope allows it. Never target cloud metadata, other hosts, or internal ranges.
- **Control**: the parameter with a harmless, expected value.
- **Proof**: the response contains content that only the server-side fetch could have produced (`expect_regex` on text from the
  fetched page), absent from the control.
- **Tags**: CWE-918, OWASP A10:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` (5.8).
- **Do not**: scan internal networks, read metadata services or credentials, or send traffic to hosts outside scope (AIRT blocks it anyway).

## Path traversal / LFI

- **Where**: parameters holding file names or page names (`?file=`, `?page=`, `/download/<name>`).
- **Probes**: one `../` step to a known harmless sibling file first, then `../../` toward a world-readable marker file that is
  always present (for example `/etc/hostname` or `C:\Windows\win.ini`'s `[fonts]` line). Try one encoding variant (`..%2f`) if the plain form is filtered.
- **Control**: the parameter with the normal file name.
- **Proof**: `expect_regex` on the known marker content (`root:x:0:0` for `/etc/passwd`, `\[fonts\]` for `win.ini`) that the control lacks.
  Read the smallest world-readable file there is, nothing else.
- **Tags**: CWE-22 (LFI also CWE-98 for includes), OWASP A01:2021 or A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5).
- **Do not**: read credentials, keys, source or config files, or logs; do not use remote file inclusion against hosts you do not own.

## Open redirect

- **Where**: `next`, `url`, `redirect`, `return`, `continue` parameters on login, logout and link pages.
- **Probes**: set the parameter to an absolute URL on an out-of-scope host and to `//host` and `/\host` forms. Do not set `follow_redirects`:
  you only need the `Location` header, and AIRT would stop at the first out-of-scope hop anyway.
- **Control**: the parameter with an in-app path.
- **Proof**: `expect_status` 301/302/303/307/308 and `expect_regex` `(?i)location: *https?://(example\.invalid|//)` in the headers, absent from the control.
- **Tags**: CWE-601, OWASP A01:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1).
- **Do not**: chain it into phishing pages or send anyone a link.

## CSRF

- **Where**: state-changing requests (POST/PUT/PATCH/DELETE or GET with side effects): profile, password, e-mail, settings, transfers.
- **Probes**: with a signed-in `session`, repeat the request without the anti-CSRF token field, with an empty token, and with
  no `Origin`/`Referer` (you cannot set Cookie yourself; the jar does that). Pick a harmless, reversible action such as a profile display name,
  and set it back afterwards.
- **Control**: the request as the app's form sends it, with a valid token.
- **Proof**: the tokenless request succeeds (same status and the changed value visible on a later GET). Also check `SameSite` of the
  session cookie from `browser_attack_surface`: `Lax` or `Strict` lowers the severity; say so.
- **Tags**: CWE-352, OWASP A01:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` (4.3).
- **Do not**: change passwords or e-mail addresses, transfer anything, delete anything, or leave the changed value in place.

## Authentication & session

- **Where**: sign-in, sign-out, session cookie flags, idle and absolute timeouts, session after logout and after sign-in.
- **Probes**:
  - *Fixation*: AIRT hides cookie values from you, so you cannot compare identifiers before and after sign-in. Record the
    cookie name and flags before (`browser_attack_surface`) and after (`session_from_account`, `session_list`), mark the row
    `inconclusive`, and ask the analyst to compare the identifiers in their own browser. Do not put cookie values on screen.
  - *Logout*: with a jar, call the sign-out route, then request an authenticated page with the same jar. 200 with private data means the
    session survived logout (`session_clear` and a new `session_from_account` afterwards).
  - *Timeout*: the AIRT session-timeout check measures idle expiry; cite its row and evidence instead of sleeping yourself.
  - *Cookie flags*: `Secure`, `HttpOnly`, `SameSite` from `browser_attack_surface` (values are withheld).
- **Control**: the same request before logout, or with a fresh sign-in.
- **Proof**: `expect_regex` for an authenticated-only page text (`Signed in as`) on the post-logout replay; flags from the `cookies` list.
- **Tags**: CWE-384 (fixation), CWE-613 (insufficient expiry), CWE-614/1004 (cookie flags), OWASP A07:2021. Typical `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N` (5.3 to 6.5).
- **Do not**: brute-force or guess passwords or tokens, test lockout by hammering sign-in, or attack accounts you were not given.
