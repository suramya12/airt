---
name: airt-fw-nextjs
description: Framework pack for Next.js apps in AIRT runs. Use when you see X-Powered-By Next.js, _next/static or _next/data paths, __NEXT_DATA__ in the page, a build id, server actions, the image optimizer at _next/image, middleware-protected routes or Vercel hosting.
---

# Next.js pack

## Fingerprint
- `X-Powered-By: Next.js` or `x-nextjs-*` headers; `/_next/static/<buildId>/` asset paths; a `<script id="__NEXT_DATA__">` JSON block; `/_next/image?url=` requests.
- Client bundles that contain server-action ids (a hash passed in an action header or form field); API routes under `/api` beside pages.

## Exposed endpoints
- `/_next/data/<buildId>/<path>.json` for prerendered props; `/_next/image` (the optimizer); source maps next to static chunks; `/api/*` routes; revalidation endpoints; development-only routes that should 404 in production.
- Embedded server props that may carry secrets or other users' records; `NEXT_PUBLIC_` values inlined into bundles.

## Misconfig classes
- Middleware that guards page routes but not the matching data routes, encoded or prefixed path variants; server actions that do not check authentication inside the action; image optimizer remote patterns that are too wide; data-route IDOR on per-object JSON; ISR or page caches influenced by request values.
- Optimizer 400s are allowlist rejections; 404 on development routes is normal; public data in props is by design.

## Priority classes
- `access_control_matrix`: page versus data-route versus API parity under each session, and server actions called without a session.
- `idor`: prerendered JSON per object id and API routes.
- `ssrf`: the image optimizer, only with a listener or in-scope target.
- `info_disclosure`: props, source maps, public env prefixes, source of bundles.
- `cache_poisoning`: request-controlled values in cached pages (unique paths, fresh clients only).
- `xss_reflected` for the dom_sink family in client bundles.

## Safe limits
- Server actions that mutate data: only your own test objects. Never brute-force revalidation secrets: purges affect all users.
- Cache tests on unique paths with a fresh client, no junk in shared pages; one callback proof for the optimizer; no internal or metadata targets beyond that.
