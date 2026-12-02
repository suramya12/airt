---
name: airt-playbooks
description: Step-by-step test playbooks per vulnerability class for AIRT (SQL injection, reflected and stored XSS, IDOR and broken access control, SSRF, path traversal and LFI, open redirect, CSRF, authentication and session handling, file upload, information disclosure). Use when a checklist row names one of these, when the needs text says "follow airt-playbooks", or before writing a probe with send_request.
---

# Playbooks

Use with `send_request` (your own requests; add `session` to test signed in), `validate_finding`,
`propose_finding`, and `annotate_row`. Every playbook follows the same shape:

1. Send a **baseline** request with normal input. Keep its evidence ID as the control.
2. Send the **minimal probe**. One change at a time. Same method, headers, and session as the control.
   Pass `--test-class <vuln_class> --test-param <name>` (the class named under **Closes** below) so
   AIRT ties the request to its coverage cell.
3. Compare. `match` on `send_request` already returns up to 120 characters of context either side of
   each hit in the full stored body, so the regex needs no `.{0,60}` padding.
4. `propose_finding` with both evidence IDs, then `validate_finding` with `expect_regex` or
   `expect_status` that the probe meets and the control (`control_evidence_id`) does not.
5. Figures for the report: `capture_evidence_screenshot` (request and response as text, with
   `--highlight`) and `browser_screenshot --url <URL>` (the page), both with `--finding-id` and a caption.
6. `record_coverage` for the cell (`tested_clean`, `vulnerable`, `not_applicable`, `blocked`), then sweep
   the same class on every other surface in `coverage_status`. `annotate_row` closes the checklist row.

When a class has many cells, a pentest tool may close them faster than hand-written requests (sqlmap for
sqli, dalfox for XSS, nuclei and ffuf for exposure): see `airt-toolbelt`, which says how to run it through
`run_shell` and how to record the result. A tool hit is still a lead until the playbook's proof holds.

Rules for every class: prove with one row or one value. No data deletion, no destructive or
state-changing payloads unless the row is about that and the manifest allows the method, no
denial of service, no mass extraction, no brute force. Stay inside scope and the request budget.
A refusal (`out_of_scope`, `budget_exhausted`, ...) is final.

## SQL injection

- **Closes**: `sqli`. **Screenshot**: the request and the response text that holds the database error (highlight the error), and the page showing it.
- **Where**: query and form parameters, path IDs, search, sort and filter fields, JSON fields, headers the app reads.
- **Probes**: a single quote, then a balanced pair (`'`, `''`); a boolean pair (`' AND '1'='1` vs `' AND '1'='2`);
  a time probe of at most 3 seconds only if errors and booleans show nothing. Never `UNION` a table dump.
- **Control**: the same request with the normal value (and with the balanced pair).
- **Proof**: a database error text (`expect_regex` such as `SQL syntax|ORA-\d+|SQLSTATE|unterminated quoted`) that the control lacks, or
  a stable difference between the true and false pair (status or body length). For data, prove with one value, such as the version string.
- **Tags**: CWE-89, OWASP A03:2021 Injection. Typical vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8);
  `PR:L` when signed in.
- **After a login bypass** (for example `' OR 1=1--` in a sign-in form): to show the impact, send the bypass
  request with `session=bypass`, then take `browser_screenshot --run-id <RUN> --path /account --session bypass`
  of the page it opens, as the report's figure. Without `session` nothing is kept, so there is no figure.
- **Do not**: `DROP`, `UPDATE`, `INSERT`, stacked queries, reading other users' rows beyond one value.

## Reflected/stored XSS

- **Closes**: `xss_reflected` (parameters) and `xss_stored` (form fields that are saved). **Screenshot**: `browser_screenshot --url <URL with the payload> --finding-id <F>`; a JavaScript alert is dismissed, recorded and drawn on the PNG as a banner. Add `capture_evidence_screenshot` for the unencoded echo.
- **Where**: parameters echoed in the page, search boxes, error pages, profile and comment fields, headers echoed back.
- **Probes**: a harmless marker first (`airt7x1`), find where it lands (HTML body, attribute, script, URL), then one context-fitting
  payload that cannot hurt, such as `"><svg onload=alert(1)>` or `'-alert(1)-'`. Use `match` to see the marker in context.
- **Control**: the marker alone, and the response with the payload HTML-encoded by the app (if so, it is not vulnerable).
- **Proof**: `expect_regex` matching the unencoded payload in an executable context. Stored: send the payload once, then fetch the
  page that renders it with a fresh `send_request`. Use `browser_screenshot` only when you need to see execution.
- **Tags**: CWE-79, OWASP A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1); stored with login `PR:L`.
- **Do not**: payloads that steal cookies, call out to other hosts, or persist for other users longer than needed; remove nothing you did not add.

## IDOR / broken access control

- **Closes**: `idor`. **Screenshot**: the non-owner response showing the one private field (`capture_evidence_screenshot`), and `browser_screenshot --session <jar>` of the object page.
- **Where**: IDs in paths and parameters (`/orders/123`, `?user=`), admin or other-role routes, download links, API objects.
- **Probes**: needs two sessions. With the owner's jar (`session_from_account`) fetch the object; then request it with the other
  account's jar, with no session, and with a neighbouring ID. Change only the identity or the ID.
- **Control**: the owner's own request to their own object.
- **Proof**: the non-owner or anonymous request returns 200 and the same private data (`expect_regex` on one field such as the owner's
  username); the control for a denied object should be 401/403/404. Prove with one object, one field.
- **Tags**: CWE-639 and CWE-284, OWASP A01:2021 Broken Access Control. Typical `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (6.5).
- **Do not**: enumerate IDs in bulk, change or delete another user's data, use accounts you were not given.

## SSRF

- **Closes**: `ssrf` (url-like parameters). **Screenshot**: the response text that only the server-side fetch could have produced.
- **Where**: parameters that take a URL, host, or file location; webhooks, image and import fetchers, PDF generators.
- **Probes**: point the parameter at an in-scope URL you can tell apart (a known page of the target), then at `http://127.0.0.1:<port>/`
  style loopback addresses only when the manifest scope allows it. Never target cloud metadata, other hosts, or internal ranges.
- **Control**: the parameter with a harmless, expected value.
- **Proof**: the response contains content that only the server-side fetch could have produced (`expect_regex` on text from the
  fetched page), absent from the control.
- **Tags**: CWE-918, OWASP A10:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` (5.8).
- **Do not**: scan internal networks, read metadata services or credentials, or send traffic to hosts outside scope (AIRT blocks it anyway).

## Path traversal / LFI

- **Closes**: `path_traversal` (file-like parameters). **Screenshot**: the response showing the marker line, highlighted.
- **Where**: parameters holding file names or page names (`?file=`, `?page=`, `/download/<name>`).
- **Probes**: one `../` step to a known harmless sibling file first, then `../../` toward a world-readable marker file that is
  always present (for example `/etc/hostname` or `C:\Windows\win.ini`'s `[fonts]` line). Try one encoding variant (`..%2f`) if the plain form is filtered.
- **Control**: the parameter with the normal file name.
- **Proof**: `expect_regex` on the known marker content (`root:x:0:0` for `/etc/passwd`, `\[fonts\]` for `win.ini`) that the control lacks.
  Read the smallest world-readable file there is, nothing else.
- **Tags**: CWE-22 (LFI also CWE-98 for includes), OWASP A01:2021 or A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5).
- **Do not**: read credentials, keys, source or config files, or logs; do not use remote file inclusion against hosts you do not own.

## Open redirect

- **Closes**: `open_redirect` (url-like parameters). **Screenshot**: the response headers with the `Location` line highlighted.
- **Where**: `next`, `url`, `redirect`, `return`, `continue` parameters on login, logout and link pages.
- **Probes**: set the parameter to an absolute URL on an out-of-scope host and to `//host` and `/\host` forms. Do not set `follow_redirects`:
  you only need the `Location` header, and AIRT would stop at the first out-of-scope hop anyway.
- **Control**: the parameter with an in-app path.
- **Proof**: `expect_status` 301/302/303/307/308 and `expect_regex` `(?i)location: *https?://(example\.invalid|//)` in the headers, absent from the control.
- **Tags**: CWE-601, OWASP A01:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1).
- **Do not**: chain it into phishing pages or send anyone a link.

## CSRF

- **Closes**: `csrf` (state-changing endpoints, parameter `*`). **Screenshot**: the tokenless request and its success response, and the later GET showing the changed value.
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

- **Closes**: `auth_session` (sign-in, session and account endpoints, parameter `*`). **Screenshot**: for a bypass, `browser_screenshot --session bypass` of the page it opens; for logout, the post-logout replay with the private text highlighted.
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
- **Authentication bypass proof**: when a request signs you in without valid credentials (an injection in the sign-in form,
  a default password the analyst gave you), send that request with `session=bypass` so the jar keeps the resulting
  session, then `browser_screenshot --run-id <RUN> --path /account --session bypass` shows the signed-in page as the figure
  (cookie values are never printed). Use `session_clear --session bypass` afterwards. Without `session`, nothing is kept.
- **Do not**: brute-force or guess passwords or tokens, test lockout by hammering sign-in, or attack accounts you were not given.

## File upload

- **Closes**: `file_upload` (file inputs and upload endpoints). **Screenshot**: the response to the harmless test upload, and the page
  or URL that serves the stored file back, highlighted where the stored name or type shows.
- **Where**: `<input type=file>` forms, upload and import endpoints, avatar and attachment fields.
- **Probes**: only with an upload the manifest and the analyst allow (this is a state-changing request). Upload one tiny text file
  named `airt-probe.txt` first; then check whether the app accepts a disallowed extension or type (`airt-probe.html` with harmless text
  content, a mismatched `Content-Type`), whether the stored name is kept, and whether the file is served back with an executable type.
  Never upload a shell, a script that runs, an oversized file, or anything that attacks the server or other users.
- **Control**: the allowed test file, and the same upload with no file.
- **Proof**: the disallowed type is accepted (`expect_status` 200/201 and the stored name in the body) while the control rejects it, or
  the served file carries `Content-Type: text/html` from a user-controlled upload (`expect_regex` on the header).
- **Tags**: CWE-434, OWASP A04:2021 Insecure Design / A05:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` (5.4).
- **Do not**: upload executables or web shells, large files, other users' data; delete or overwrite anything you did not add.

## Information disclosure

- **Closes**: `info_disclosure` (every surface, parameter `*`). **Screenshot**: the response text showing the stack trace, version string,
  directory listing, internal path or secret-looking value (highlight it; do not copy secrets into notes).
- **Where**: error pages, debug routes, verbose headers (`Server`, `X-Powered-By`), directory listings, backup and config files named in
  the surface, comments in HTML and JS, API responses that carry more fields than the page shows.
- **Probes**: read what the passive checks and the crawl already collected; trigger one error (an unknown path or a malformed value) to
  see the error page; request only files and routes the surface or a referenced script names. No wordlist brute force.
- **Control**: the normal response for the same route.
- **Proof**: `expect_regex` for the leaked item (`at [\w.$]+\(.*:\d+\)`, `Index of /`, a version banner) that the control lacks.
- **Tags**: CWE-200, CWE-209 (error messages), CWE-538 (files), OWASP A05:2021 Security Misconfiguration. Typical
  `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` (5.3).
- **Do not**: dump the leaked data, follow leaked credentials into other systems, or request backup files in bulk.
