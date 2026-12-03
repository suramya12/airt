---
name: airt-fw-wordpress
description: Framework pack for WordPress sites in AIRT runs. Use when you see wp-content or wp-includes paths, a wp-json REST index, xmlrpc.php, wp-login, a generator meta tag, plugin or theme asset paths, staging or subdirectory installs, or exposed debug logs and backups.
---

# WordPress pack

## Fingerprint
- Several signals together, compared with a random nonexistent path to rule out catch-all routing: `wp-content` and `wp-includes` asset paths, `/wp-json/` REST namespaces, the `generator` meta tag, `/wp-login.php`, `/xmlrpc.php`, readme files, author and sitemap pages.
- Plugins and themes from asset references; confirm a version with at least two signals before matching any advisory.

## Exposed endpoints
- `/wp-json/` and `/wp-json/wp/v2/users`, `posts`, `comments`, `settings` (classify each collection by data class: public, usernames, emails, roles, drafts, settings, form entries); `/xmlrpc.php` method listing; `/wp-content/debug.log`; backup, `.env`, `.git` and directory-index candidates (validate by content, not status).
- Staging and secondary installs: compare version, authentication, debug configuration and shared cookies.

## Misconfig classes
- REST routes returning non-public data to anonymous or low-privilege users; credentialed CORS on REST with private fields; XML-RPC methods that allow brute-force amplification (do not test); exposed backups, logs and environment files holding credentials; staging with weaker controls sharing cookies with production; plugin or theme versions with a matching advisory and prerequisite evidence.
- WordPress presence is no finding; public posts and author names are normally public; a plugin namespace can exist with every operation protected; hidden or backported plugin versions.

## Priority classes
- `access_control_matrix`: REST collection by data class under anonymous, subscriber and editor test users.
- `info_disclosure`: logs, backups, env, directory listings.
- `cors` on REST, `mass_assignment` on user and profile routes, `file_upload` only with prior approval.
- `auth_session` and `rate_limit_bypass` as reviews of login and XML-RPC, without any brute force.

## Safe limits
- Every state-changing test (registration, upload, password, plugin action) needs explicit approval right before it, synthetic records, and cleanup evidence. No default-credential attempts, spraying or lockout-prone login loops.
- XML-RPC multicall amplification and brute-force methods are out of bounds. Sample a few records, not whole collections; do not download full backups or logs when a sample proves the exposure.
