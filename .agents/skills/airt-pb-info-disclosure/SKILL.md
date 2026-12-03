---
name: airt-pb-info-disclosure
description: Test playbook for information disclosure in AIRT runs. Use for stack traces, verbose errors, debug pages, directory listings, source maps, version control and backup files, env and config files, version banners, API documentation exposure and existence oracles.
---

# Information disclosure

Closes: `info_disclosure`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Error pages and stack traces on bad input; `Server` and `X-Powered-By` banners; debug toolbars; health, metrics or management paths; directory listings.
- Source map comments in bundles, `.js.map` files, lock files, `.git` or `.DS_Store`, env, backup or config file names referenced by the surface.
- Responses that differ by object existence (status, size, timing, ETag).
- Read the passive checks and the crawl output first; request only routes the surface or a referenced script names.

## Families
- `error_trigger` (Error triggering): A handful of malformed inputs, one assumption broken per request. Shapes: an array where a scalar is expected; truncated JSON; an overlong or negative number; a control character in a path segment. Read: a stack trace, query text, path or version in an error body is a hit; a generic page is a miss; a detailed error only in a log is not visible to you, so do not claim it.
- `debug_paths` (Debug and management paths): A short list of known debug, status and metrics paths; judge content, not status. Shapes: `/debug`, `/status`, `/metrics` style paths; a framework error page on a nonexistent path. Read: real debug or metrics content is a hit; a catch-all page with a 200 is a miss, so judge content, not status.
- `config_file_sweep` (Config and backup files): A short list of env and config names the stack uses; check for secrets or connection strings. Shapes: `/.env`; `/config.json`; `web.config.bak` style backups named in the surface. Read: secrets or connection strings in a served file are a hit; a 404 or a login page is a miss; an empty or template file is ambiguous.
- `source_maps` (Source maps and bundles): Fetch the map named in the bundle and confirm it is real JSON with sources; otherwise grep the bundle. Shapes: the `sourceMappingURL` target; key-shaped strings and internal hosts in the raw bundle. Read: a real map with sources is a hit; an HTML fallback is a miss; a bundle with secrets in plain text is a hit without the map.
- `vcs_exposure` (Version-control metadata): Confirm the repository metadata serves object data, not a catch-all page. Shapes: `/.git/HEAD` content check; `/.git/config`; `/.svn/entries`. Read: repository objects that download are a hit; a catch-all page is a miss; a listing without objects is ambiguous.
- `version_banners` (Versions and lock files): Banners, asset paths and lock files mapped to known-vulnerable versions: a lead only. Shapes: the `Server` and `X-Powered-By` headers; `package-lock.json` or `composer.lock` if referenced. Read: a banner or lock file naming a known-vulnerable version is a lead only; a patched or hidden version is a miss; never call it a vulnerability without a reproduction.
- `api_doc_exposure` (API documentation): Public spec or UI files that list hidden routes and fields. Shapes: `/openapi.json`, `/swagger.json`; `/api-docs`; `/docs`. Read: a public specification listing hidden routes or fields is a hit for exposure; a gated page is a miss; docs for public routes only are ambiguous.
- `existence_oracle` (Existence differences): Existing versus nonexisting objects differ in status, size, timing or ETag; repeat for confidence. Shapes: three samples each for a valid and an invalid id; `If-None-Match` behaviour. Read: existing and missing objects that differ across repeats are a hit; identical responses within noise are a miss; one differing sample is ambiguous.

## Proof
- The leaked artifact itself, redacted, plus what it enables: `expect_regex` for the leak (`at [\w.$]+\(.*:\d+\)`, `Index of /`, a version banner, a key format) that the control lacks. A credential counts when one read-only call shows it is live. An oracle needs a reproducible difference over at least three samples.
- Control: the normal response for the same route. Screenshot the leaking response with the item highlighted; never copy secret values into notes.
- Tags: CWE-200, CWE-209 (error messages), CWE-538 (files), OWASP A05:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` (5.3).

## Traps
- A 500 alone, a generic error without internals, or a clean structured error is not disclosure.
- A SPA catch-all returning 200 for repository or map paths is not exposure; an empty or fake map is not a leak. Public config values are not secrets.
- Version disclosure alone is low: chain it. Single timing samples are noise. Staging-only leaks are lower unless in scope.

## Chain ideas
- SQL error text to `sqli`; path to `path_traversal`; internal host to `ssrf`; route list to a hidden endpoint (`access_control_matrix`).
- Public env variables in a bundle to a cloud or backend key (`airt-fw-firebase-supabase`). Debug mode on to config and source.

## Safe limits
- Read-only fetches and a few malformed requests per endpoint; no fuzzing floods, no wordlist brute force, no bulk backup downloads.
- Verify any found secret with one read-only call, redact it, report, and stop. Describe dumps by type only.
