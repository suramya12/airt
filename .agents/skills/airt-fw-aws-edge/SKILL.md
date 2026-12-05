---
name: airt-fw-aws-edge
description: Framework pack for applications hosted on AWS behind a load balancer, AWS WAF or CloudFront in AIRT runs. Use when you see Server awselb, AWSALB or AWSALBCORS cookies, X-Amzn or X-Amz response headers, a CloudFront Via header, a waf_block in a send_request result, amazonaws.com hosts in pages or policies, or path prefixes that lead to different applications behind one address.
---

# AWS edge pack

## Fingerprint
- Load balancer: `Server: awselb/2.0` on its own answers, the cookies `AWSALB`, `AWSALBCORS`, `AWSALBTG`, an `X-Amzn-Trace-Id` the application echoes. CloudFront: `Via` and `X-Amz-Cf-Id` headers. API Gateway: `X-Amzn-RequestId` and `x-amz-apigw-id`.
- AWS WAF: `send_request` marks a blocked request with `waf_block`. Note which prefixes and hosts sit behind it and which do not.
- Listener rules route by path and host: treat every prefix as its own application with its own stack pack.
- Names of other services in pages, policies and errors: storage buckets, queue and database endpoints, registry hosts, a Cognito pool (`airt-fw-cognito`).

## Exposed endpoints
- Every routed prefix and host; the load balancer's fixed answers; health-check paths.
- Ways around the edge: the same application on another DNS name, an instance address or an older host. Each is `origin_exposure` when it answers without the WAF.
- Buckets named in pages (`cloud_storage_exposure`, needs its power). Headers the load balancer adds after sign-in (`x-amzn-oidc-data`, `x-amzn-oidc-identity`).

## Misconfig classes
- The WAF is a control, and a block is a result. A blocked request is not a test: AIRT does not count it, and the cell closes as `blocked` with `waf_blocked` unless unblocked requests met the depth. Report what the WAF stopped and what it let through. Never reshape requests to get past it; an allowlisted source address is the analyst's decision.
- A route that answers without the WAF, or an origin reachable directly, where the rest sits behind it.
- An application that trusts `X-Forwarded-For` for limits or access rules, or trusts the load balancer's identity headers while it is reachable directly.
- Request parsing that differs between the load balancer and the backend (`request_smuggling`): detection only.
- What a flaw opens here, each written as the next step, inferred, not performed:
  - a server-side fetch on an instance: the instance's role through the metadata service (AIRT refuses that address; the proof is the fetch primitive on a harmless target, and whether the application can add request headers decides the tier);
  - a role: the secrets store, the database, the registry and the logs, as far as the role's policy goes, which the outside cannot see: tier assumed unless evidence shows a permission;
  - a key or token in a bundle, error page or log: record kind, place and masked form;
  - SQL injection: the application's database user. Prove with a version string or a count, never rows.
- Weak TLS policy on the listener; HTTP that does not redirect.

## Priority classes
- `origin_exposure`, `host_header`, `access_control_matrix`: what answers where, with and without the edge.
- `ssrf`, `info_disclosure`, `cloud_storage_exposure`: what leads inward.
- `request_smuggling`, `cache_poisoning`, `rate_limit_bypass`, `tls_weakness`.

## Safe limits
- Never read, print or use cloud credentials, and never call an AWS API with material found in the target.
- No WAF evasion and no load that could trip rate rules for other users.
- AWS-owned hosts are out of scope unless the manifest names them.
