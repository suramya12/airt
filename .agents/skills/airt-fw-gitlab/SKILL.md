---
name: airt-fw-gitlab
description: Framework pack for self-managed GitLab servers in AIRT runs. Use when you see a _gitlab_session cookie, an X-Gitlab-Meta response header, a /users/sign_in page, /assets/webpack script paths, routes containing /-/, an /api/v4 or /api/graphql interface, or GitLab served under a path prefix such as /gitlab.
---

# GitLab pack

## Fingerprint
- The `_gitlab_session` cookie, `X-Gitlab-Meta` and `X-Request-Id` headers, `/users/sign_in`, `/assets/webpack/` script paths, `/-/manifest.json`, routes with `/-/` in them. A path prefix (for example `/gitlab`) applies to every address below.
- Version: `/help` and `/api/v4/version` show it to signed-in users only. Anonymous version evidence is indirect; mark it inferred and confirm after sign-in before matching any advisory.

## Exposed endpoints
- Anonymous reading: `/explore` (projects, groups, snippets), `/api/v4/projects`, `/api/v4/groups`, `/api/v4/users?username=`, `/api/graphql`, `/-/snippets`, `/users/sign_up`.
- Per project: repository files and history, `/-/pipelines`, job logs (`/-/jobs/<id>/raw`), job artifacts, wiki, issues, releases, the package and container registries.
- Service routes: `/-/health`, `/-/readiness`, `/-/liveness`, `/-/metrics`, `/oauth/authorize`, `/.well-known/openid-configuration`, a container registry on `/v2/`.

## Misconfig classes
- Open sign-up without approval. A new account reads every project marked internal. Creating the account adds a test record: allowed with `test_records` on, otherwise ask first.
- Public or internal projects that hold secrets: keys in files or history, CI configuration that names protected systems, variables printed in job logs, artifacts with configuration files. Record the place, the kind of secret and a masked form. What it opens: write it as the next step, inferred, not performed. Never use a found token or key.
- Public pipelines, job logs and artifacts on a project whose code is private.
- User listing through the API or through numbered profile addresses.
- Service routes (health, readiness, metrics) answering outside the monitoring allowlist.
- GraphQL introspection and queries answering anonymous users beyond public data. Follow `airt-pb-graphql`.
- Features that fetch an address for a signed-in user (import by URL, webhooks, mirrors) are server-side request surfaces. Follow `airt-pb-ssrf`: one harmless proof target.
- A version with a published advisory: a lead until the version is confirmed and the precondition is seen.
- Not findings: a public sign-in page, public projects meant to be public, the presence of the API.

## Priority classes
- `access_control_matrix` and `idor`: project, group, snippet and job visibility as anonymous, a new user and a member.
- `info_disclosure` and `exposed_files`: secrets in repositories, job logs and artifacts.
- `known_vulnerable_version`, `graphql`, `ssrf`, `auth_session`, `rate_limit_bypass`.

## Safe limits
- Read only. No pushes, merge requests, pipeline runs, runner registration, project or token creation without a state-change approval for that one action.
- No password guessing on the sign-in page and no tries of the initial administrator account without the default-credentials power.
- Sample, do not clone: read the files that prove the exposure, not whole repositories or registries.
