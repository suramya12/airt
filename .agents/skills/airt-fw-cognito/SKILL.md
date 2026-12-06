---
name: airt-fw-cognito
description: Framework pack for applications that sign users in with Amazon Cognito. Use when you see a hosted sign-in page on an amazoncognito.com domain, calls to cognito-idp or cognito-identity hosts, the Amplify or amazon-cognito-identity library in a script bundle, CognitoIdentityServiceProvider keys in browser storage, or tokens whose issuer is a Cognito user pool.
---

# Amazon Cognito pack

## Fingerprint
- Hosted sign-in on `<prefix>.auth.<region>.amazoncognito.com` or a custom domain with `/login`, `/oauth2/authorize`, `/oauth2/token`, `/logout`; requests to `cognito-idp.<region>.amazonaws.com` carrying an `X-Amz-Target` header that names the action; requests to `cognito-identity.<region>.amazonaws.com` (an identity pool); tokens whose `iss` is `https://cognito-idp.<region>.amazonaws.com/<pool id>`.
- Read from the script bundle and record: region, user pool id, app client id, identity pool id, hosted domain, redirect addresses, scopes. These identifiers are public by design and are no finding alone.
- Scope: the Cognito hosts belong to AWS. They are outside the manifest unless the analyst listed them. Ask with `request_scope_amendment`, naming the pool and the authorization for it, before any request to them. How the application itself accepts tokens is in scope already.

## Exposed endpoints
- Under the issuer: `/.well-known/openid-configuration` and `/.well-known/jwks.json`. On the hosted domain: authorize, token, userInfo, logout. On the user pool API: the sign-up, sign-in, forgotten-password, get-user and update-attributes actions. On an identity pool: get-id and get-credentials.
- On the application: which token it accepts (ID or access), where (header or cookie), and its callback, refresh and sign-out routes.

## Misconfig classes
- Self sign-up open on an application meant for invited users. Asking creates an account: with `test_records` on use a synthetic address, otherwise get the approval first.
- Attributes the user can write and the application trusts: a role, tenant or plan attribute, or an email the application accepts before it is verified. Proof: your own test account's attribute changes and an application response changes with it.
- Token checks the backend skips: accepts an ID token where an access token belongs, or the reverse; ignores `token_use`, `aud` or `client_id`, `iss`, or expiry; accepts a token from another app client or another pool. Follow `airt-pb-jwt`.
- Authorization done in the page only: the page hides features by group while the API answers any signed-in user. Use the access matrix with two accounts.
- An identity pool that gives guests an identity. What it opens: temporary AWS credentials for the guest role. Stop line: the pool answers with an identity id. Do not ask for the credentials; write the next step as inferred, not performed.
- Hosted sign-in: loose redirect addresses, the implicit flow still enabled, a public client without PKCE, an open sign-out redirect. Follow `airt-pb-oauth-oidc`.
- Different answers for known and unknown users at sign-in, sign-up or password reset. A client secret inside a public bundle. Sessions that stay valid after sign-out.
- Password policy and optional MFA are reviews of what the pool states, never a guessing loop.

## Priority classes
- `oauth_oidc` and `jwt`: the hosted flow and what the backend verifies.
- `access_control_matrix` and `mass_assignment`: group and attribute trust, with two test accounts.
- `auth_session`, `password_reset`, `mfa_bypass`, `account_takeover`: session life, reset flow, email change.
- `rate_limit_bypass` and `info_disclosure`: answers that tell users apart, limits on sign-in and reset.

## Safe limits
- Your own test accounts only. No password guessing, no sign-up floods, no reset requests for accounts you do not own.
- Never request, print or reuse AWS credentials from an identity pool. Token values stay in AIRT's jars (`capture_token`).
- A request to an AWS host without scope is refused by AIRT; that refusal is final.
