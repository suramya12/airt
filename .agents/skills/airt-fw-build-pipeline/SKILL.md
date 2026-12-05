---
name: airt-fw-build-pipeline
description: Framework pack for build and delivery pipelines reachable over HTTP in AIRT runs - Jenkins, a custom build service, a container registry, or webhook receivers that start builds. Use when you see an X-Jenkins header, a Docker-Distribution-Api-Version header, a /v2/ registry interface, routes named build, jobs, pipelines, artifacts or logs, or a form that takes a repository address, branch or build argument.
---

# Build pipeline pack

## Fingerprint
- Jenkins: an `X-Jenkins` header and its sign-in page. A container registry: the `Docker-Distribution-Api-Version` header, `/v2/` answering 200 or 401 with a bearer challenge.
- A custom build service: routes such as `/build`, `/jobs`, `/status`, `/logs`, `/artifacts`, `/webhook`; JSON that names a repository, a commit, an image tag or a build state.
- Note who can reach it: anonymous, any signed-in user, or a named role. That answer decides most findings here.

## Exposed endpoints
- Lists of jobs and builds, console output and logs, artifacts, workspace files, build history, queue and agent status.
- Registry: `/v2/_catalog`, `/v2/<name>/tags/list`, image manifests and configuration (the configuration holds the build history and environment).
- Webhook receivers and build-start forms with their parameters: repository address, branch, file path, build arguments, image name.
- Administration pages and script consoles: record that they answer, never use them.

## Misconfig classes
- Anonymous or low-privilege reading of jobs, logs and artifacts. Logs and image configuration often hold tokens, registry sign-ins and internal host names: record the place, the kind and a masked form.
- A registry that lists or serves images without sign-in. Proof: the catalog and one manifest. Pulling whole images is not needed.
- A build that anyone can start. A build runs the code it is given, so an open start route is code execution by design. Report the missing sign-in or signature check from the route's answer to a harmless read; starting a build needs a state-change approval and a synthetic repository the analyst names.
- Build parameters that reach a fetch, a file path or a command line (`ssrf`, `path_traversal`, `command_injection`): harmless proofs only, by the class playbook, after approval for the build they start.
- Webhooks that accept a request without a signature or secret.
- What a foothold here opens (write each as inferred, not performed): the build host's cloud role, push rights to the image registry, and through an image the workloads that run it. This is the path a defender most needs to see; state the evidence for each link and its confidence tier.
- A product version with a published advisory: a lead until confirmed.

## Priority classes
- `exposed_admin` and `access_control_matrix`: who reads and who starts.
- `info_disclosure` and `exposed_files`: secrets in logs, artifacts and image history.
- `command_injection`, `ssrf`, `path_traversal` on build parameters; `default_credentials` and `known_vulnerable_version` on the product.

## Safe limits
- No build starts, pushes, deletes, agent changes or script-console use without a state-change approval for that one action.
- Never use a token, key or registry sign-in found in a log or image. Record, mask, stop.
- No pushes to a registry under any approval in this pack: a pushed image is a change to what production runs.
