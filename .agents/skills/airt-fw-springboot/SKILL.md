---
name: airt-fw-springboot
description: Framework pack for Spring Boot and Java Spring apps in AIRT runs. Use when you see a Whitelabel error page, JSESSIONID cookies, Spring package names in stack traces, actuator or manage paths, an H2 console, Jolokia or JMX over HTTP, or the browser_attack_surface tech list names Spring.
---

# Spring Boot pack

## Fingerprint
- Whitelabel error page on a nonexistent path; `JSESSIONID` cookie; stack traces with `org.springframework` packages; `X-Application-Context` or Spring-style JSON error bodies (`timestamp`, `status`, `error`, `path`).
- A management base path (`/actuator`, `/manage`, `/management`) answering with a links index.

## Exposed endpoints
- `/actuator` index, then `env`, `configprops`, `mappings`, `beans`, `heapdump`, `threaddump`, `httptrace`, `loggers`, `metrics`, `jolokia`: accept only JSON or binary-typed answers, not an HTML shell.
- `/h2-console` login page; `/jolokia` and `/jolokia/list`; `/v3/api-docs`, `/swagger-ui.html`; `/error` with verbose trace.
- A heap dump is the highest-impact exposure: confirm it downloads with a size and header check, extract strings with a script, delete the local copy.

## Misconfig classes
- Management endpoints exposed without authentication; `env` and `configprops` values not sanitized; heap dump enabled; embedded database console reachable; expression evaluation in fields that get rendered or bound; Spring Cloud Function routing headers; version-specific framework bugs (check the version against the affected range before testing).
- Sanitized (`******`) values are not secrets; health and info endpoints are public by design.

## Priority classes
- `info_disclosure`: the actuator sweep, env and heap dump review, verbose errors.
- `access_control_matrix`: management and admin routes against each session.
- `ssti`: expression evaluation with a harmless arithmetic expression in rendered or bound fields.
- `deserialization`, `command_injection`: only where a version-gated lead is confirmed; prove with one benign callback or identity command.
- `ssrf` and `sqli` on parameters as usual; `idor` on object routes.

## Safe limits
- Never call shutdown, restart, refresh, logger-level changes, flyway or liquibase writes, or JMX exec operations on a live target. GET only on management paths.
- Do not download large heap dumps repeatedly from production; do not keep other users' secrets; default-credential checks on the H2 console are one attempt at most and only if in scope.
