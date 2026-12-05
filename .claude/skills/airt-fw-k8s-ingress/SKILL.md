---
name: airt-fw-k8s-ingress
description: Framework pack for applications published through a Kubernetes ingress controller in AIRT runs. Use when you see the ingress-nginx default backend page, the Kubernetes Ingress Controller Fake Certificate, an INGRESSCOOKIE cookie, a Strict-Transport-Security max-age of 15724800, several different applications behind path prefixes of one host, or service names ending in svc.cluster.local in errors.
---

# Kubernetes ingress pack

## Fingerprint
- ingress-nginx: the plain `default backend - 404` answer for an unknown host or path, the `Kubernetes Ingress Controller Fake Certificate` on the default TLS server, the `INGRESSCOOKIE` affinity cookie, `Strict-Transport-Security: max-age=15724800; includeSubDomains`.
- Several products behind one host: different error pages, server headers or cookies per path prefix. Fingerprint each prefix as its own application and note which namespace or service name it leaks.
- Cluster names in errors and redirects: `<service>.<namespace>.svc.cluster.local`, pod names, internal ports.

## Exposed endpoints
- Each path prefix and host name the ingress routes, with its backend's own surface.
- Controller and cluster routes that should not answer from outside: `/healthz`, `/metrics`, `/nginx_status`, and Kubernetes API paths (`/version`, `/api`, `/apis`, `/openapi/v2`).
- Operations tools published by habit: Kubernetes Dashboard, Argo CD, Grafana, Prometheus, Kibana, a registry. Each is `exposed_admin` when it answers without sign-in.

## Misconfig classes
- Routing by `Host`: a request to an in-scope address with another in-scope host name reaches a service meant for inside use. Follow `airt-pb-host-header`; in-scope names only.
- Path handling that differs between the ingress and the backend (rewrites, regular-expression paths, encoded separators), so a request reaches a path the rule meant to keep closed. Proof: the closed path answers through the variant and not directly.
- Sign-in set on one path and missing on its sibling: an annotation protects `/app` while `/app-api` or a second host for the same service answers anyone.
- A service flaw that reads files or fetches addresses also reaches cluster material: the mounted service-account token, the cluster API, other namespaces' services. Stop line: prove the primitive on one harmless target (a file's size and hash, one service's banner). Never read out or use the token; write what it opens as inferred, not performed.
- Operations tools and metrics open to anonymous users.
- A controller version with a published advisory. Advisories against the controller's admission webhook need a route to that webhook, which the outside rarely has: record the lead with tier inferred and say so.
- Not findings: the default backend page, the fake certificate on an unused default server.

## Priority classes
- `host_header`, `access_control_matrix`, `exposed_admin`: what answers whom, per prefix and host.
- `path_traversal`, `ssrf`: flaws in a service that reach cluster material.
- `request_smuggling`, `cache_poisoning`: detection only, own cache keys.
- `known_vulnerable_version`, `info_disclosure`.

## Safe limits
- No requests to the cluster API beyond an unauthenticated version read, and none with a token you found.
- No scans of cluster address ranges through a service flaw: one proof target per kind.
- Nothing that creates, changes or deletes a cluster object.
