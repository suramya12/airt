---
name: airt-fw-django
description: Framework pack for Django and Django REST Framework apps in AIRT runs. Use when you see csrftoken or sessionid cookies, the Django admin login at admin, the DRF browsable API, debug toolbar markers, viewsets with custom actions, or Channels WebSocket routes.
---

# Django and DRF pack

## Fingerprint
- `csrftoken` and `sessionid` cookies; `/admin/` login with the Django look; browsable API pages (`Allow:` header, `format` switches); debug toolbar markers; a yellow debug error page when `DEBUG` is on.
- JSON routes with DRF-style errors (`detail`), pagination (`count`, `next`, `results`), `/api/schema` or `/swagger` documents.

## Exposed endpoints
- `/admin/` and renamed admin paths; DRF list, detail and custom `@action` routes (export, import, bulk, stats, reset-password, invite); `/api/schema/`, `/docs/`; debug pages that print settings; Channels routes next to REST.

## Misconfig classes
- DRF default permission classes left open or `AllowAny` on routes that return private data; object-level permission missing on detail routes; ORM `raw()`, `extra()` or `RawSQL` built with string formatting; template names or safe-marked text taken from users; a leaked `SECRET_KEY` allowing forged signed values; Channels consumers without the REST permission checks.
- `AllowAny` may be intentional: confirm the route should be restricted.

## Priority classes
- `access_control_matrix`: list, retrieve, "me" and custom action routes with no session, low and high privilege.
- `idor`: DRF detail routes.
- `sqli`: search, filter and ordering parameters that feed raw fragments.
- `mass_assignment`: serializers that expose or accept role-like fields.
- `info_disclosure`: debug pages and leaked settings.
- `websocket`: Channels auth parity.
- `ssti` only where a template name or a safe-marked value comes from input.

## Safe limits
- Boolean or read-only SQL probes only, no destructive SQL. Admin default-credential checks: a handful of attempts in scope, stop at any lockout signal.
- Race and websocket tests on your own objects with small parallel counts. A leaked `SECRET_KEY` is used only to prove one forged action on your own account.
