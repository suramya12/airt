---
name: airt-pb-account-takeover
description: Test playbook for account takeover in AIRT runs. Use for email or password change without re-authentication, reset link poisoning, recovery questions, login oracles, account linking, session survival after credential change and chains that end in controlling another account.
---

# Account takeover chains

Closes: `account_takeover`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Profile settings that change email, phone or password; account-link and social-login screens; recovery questions; invites; any flow that sends a link or code to an address.
- Two test accounts are required (A attacker, B victim, both yours). Self-takeover proves nothing.
- Read the class playbooks that supply the primitives: `airt-pb-password-reset`, `airt-pb-host-header`, `airt-pb-jwt`, `airt-pb-oauth-oidc`, `airt-pb-idor`.

## Families
- `email_change_no_reauth` (Email change): Email or phone changed without the password or a code, and without notifying the old address. Shapes: the change request with no password field; the old address mailbox for a notice.
- `password_change_no_stepup` (Password change): No current password or second factor needed; confirm with a fresh login. Shapes: the change call with the current-password field removed; a fresh login with the new password.
- `reset_link_poisoning` (Reset link built from headers): The link host comes from Host or forwarding headers (read the actual email). Shapes: a forwarding-host header set to a marker host on your own reset request.
- `recovery_questions` (Recovery questions): Low-entropy or public answers, an unthrottled answer endpoint. Shapes: the answer format and the attempt limit on account B.
- `login_oracle` (Login differences): Valid and invalid usernames or credentials differ in size or timing; medians over many samples. Shapes: 20 samples each of valid and invalid user.
- `session_survival` (Sessions after change): Attacker session A stays valid after B changes credentials (two sessions on one account). Shapes: the old session after a password change.
- `account_link_binding` (Account linking): A social or SSO link flow accepted without binding to the initiating session. Shapes: a callback started by account A completed under account B's session.

## Proof
- Two-account rule: session A takes over test account B and performs an action as B, shown with before and after. Controls: the legitimate path is rejected for A.
- Severity gate: no victim action needed is critical; one click or existing session is high; phishing plus interaction is medium; self-account only is low.

## Traps
- Self-ATO, a reflected Host header with no poisoned link, a predictable token without a working takeover, and wildcard redirect_uri without a takeover host are primitives, not takeovers.
- Cookie theft must be shown as a real vector. Rate-limit-only reset findings are usually rejected.

## Chain ideas
- `idor` on the user update (email field) to a reset to the attacker mailbox: zero victim interaction. `host_header` reset poisoning to token capture.
- Password change without step-up plus `xss_stored` or a stolen cookie: persistent takeover. `jwt` forgery plus `idor`. `oauth_oidc` redirect and dangling subdomain.

## Safe limits
- Only your own test accounts A and B; never change real users' credentials or emails. Code or answer guessing only against account B with low counts and stop at the first lock signal.
- No mass username enumeration; small timing samples; no phishing or social engineering of real users.
