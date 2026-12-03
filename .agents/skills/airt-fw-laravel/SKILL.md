---
name: airt-fw-laravel
description: Framework pack for Laravel apps in AIRT runs. Use when you see a laravel_session or XSRF-TOKEN cookie, an Ignition or Whoops debug page, Telescope or Horizon dashboards, exposed .env files, signed URLs with a signature parameter, or Eloquent mass assignment on JSON endpoints.
---

# Laravel pack

## Fingerprint
- `laravel_session` and `XSRF-TOKEN` cookies; a CSRF `_token` field or meta tag; the Ignition debug page on a forced 404; JSON validation errors in the `message` and `errors` shape.
- Signed route URLs carrying `signature` and `expires` parameters.

## Exposed endpoints
- `/telescope`, `/horizon`, `/_debugbar`, `/_ignition/health-check` and `/_ignition/execute-solution` (version-gated); `/.env` and its backups; `/storage/logs/laravel.log`; `/nova` and admin panels.
- Telescope and Horizon content (requests, queries, failed-job payloads, environment) is the finding, not the login page returned with 200.

## Misconfig classes
- `APP_DEBUG=true` in production; `.env` reachable (app key, database and API credentials); dashboards open to anonymous users; signed URL validation that covers only some parameters; models with open `$fillable` or `$guarded = []`; a leaked `APP_KEY` allowing cookie decryption and forgery; the Ignition execute-solution remote code issue below the patched version when debug is on.
- A debug page with no sensitive output is low; an `.env` with only public settings is not a finding; an app key alone is a lead.

## Priority classes
- `info_disclosure`: debug mode, env file, logs, dashboards.
- `mass_assignment`: profile and registration JSON, read back by GET.
- `access_control_matrix`: signed-URL actions with the user id altered; admin and Nova routes.
- `idor` on object routes; `deserialization` only with a leaked app key on your own test pair.
- `command_injection` through version-gated Ignition, one harmless identity command at most and only when authorized.

## Safe limits
- Forge a cookie only for your own test pair. Execution proof: one harmless read command, then stop. No file writes or persistence.
- Redact env values and tokens; sample a few failed jobs or requests only; no full log pulls.
