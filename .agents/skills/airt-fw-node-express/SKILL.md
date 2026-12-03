---
name: airt-fw-node-express
description: Framework pack for Node.js, Express, NestJS and similar JavaScript back ends in AIRT runs. Use when you see X-Powered-By Express, connect.sid cookies, Node stack traces with JS file paths, package.json or lock files, JSON bodies that merge into objects, template rendering of input, or NestJS Swagger and guard patterns.
---

# Node.js and Express pack

## Fingerprint
- `X-Powered-By: Express`; `connect.sid` or `sid` cookies; error pages with JS file paths and `node_modules`; reachable `package.json` or lock files; NestJS signs (decorator-style errors, Swagger at `/api` or `/api-json`, `@nestjs/graphql`).
- JSON endpoints that merge, clone or extend request bodies; EJS, Pug or Handlebars rendering of user text; endpoints named convert, exec, ping or scan.

## Exposed endpoints
- `/package.json`, lock files, `/.env`; Swagger or OpenAPI documents; source maps; `/api-json`; debug routes; `/metrics`, `/health`.

## Misconfig classes
- Prototype pollution through deep merge; `trust proxy` configured so that forwarding headers change IP-based decisions; template or shell injection through input; path traversal in file-read endpoints (procfs entries expose environment and command line); NestJS guards applied per controller but missing on sibling routes, user id taken from a query or param decorator, validation pipes that strip or accept unknown fields, auto-generated CRUD routes without guards, serializers that return password hashes.
- Swagger listing is not a vulnerability; interceptor absence matters only if sensitive fields exist; microservice ports are usually internal only.

## Priority classes
- `prototype_pollution`: unique marker keys, then a benign gadget on your own instance.
- `mass_assignment`, `access_control_matrix`, `idor`: verb matrix on guarded routes, parameter-decorator trust.
- `ssti`, `command_injection`, `path_traversal`: arithmetic and marker proofs only.
- `nosqli` when a Mongo back end shows; `rate_limit_bypass` for trust-proxy keyed limits.
- `info_disclosure` for package files, docs and source maps.

## Safe limits
- Pollution is process-wide: unique key, own or staging instance, once, and remove it. One benign callback or identity command for any execution proof.
- Do not publish or send messages to shared brokers; use your own objects for PATCH and DELETE tests; no long-running or resource-heavy payloads.
