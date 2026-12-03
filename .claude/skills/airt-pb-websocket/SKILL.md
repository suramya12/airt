---
name: airt-pb-websocket
description: Test playbook for WebSocket flaws in AIRT runs. Use for ws and wss endpoints, socket.io and Engine.IO polling URLs, SignalR negotiate routes, Phoenix channels, real-time chat, notification and trading features, cross-site WebSocket hijacking and per-message authorization.
---

# WebSocket security

Closes: `websocket`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- `ws://` or `wss://` URLs in client code, socket.io or Engine.IO polling URLs, SignalR negotiate routes, Phoenix channel topics, Cable-style subscription paths; chat, notifications, trading, collaboration features.
- A handshake authenticated only by the ambient cookie, with no per-connection token and no origin check.
- If AIRT's HTTP client cannot speak WebSocket frames, test the HTTP parts (handshake, polling transport, negotiate routes) and record the frame-level cells as `blocked` with the reason.

## Families
- `handshake_auth_model` (Handshake authentication): Whether the handshake carries only a cookie or also a per-connection token (URL, subprotocol, first frame). Shapes: the handshake request with and without the token; a polling-transport session id behaviour. Read: a handshake that carries only a cookie is a lead for cross-site hijack; a per-connection token is a miss for that attack.
- `origin_enforcement` (Origin check): A foreign origin on the handshake; an upgrade alone is only a candidate. Shapes: `Origin: https://marker.example` on the upgrade request. Read: a foreign origin accepted on upgrade is a candidate only; one refused is a miss; pair it with the hijack check.
- `cross_site_hijack_poc` (Cross-site hijack): An attacker-origin page opens the socket while a victim test account is logged in and receives that account's data (two own accounts). Shapes: a page on a test origin you host. Read: an attacker-origin page receiving a victim account's data is a hit; a refused or empty connection is a miss.
- `per_message_authz` (Per-message authorization): Privileged actions sent over a low-privilege socket; confirm the effect through another channel. Shapes: an admin-only action message; the same action via REST as the control. Read: a privileged action accepted on a low-privilege socket and visible through another channel is a hit; a denial is a miss.
- `frame_tampering` (Frame tampering): Server-trusted values in frames (price, amount, ids) change what is stored. Shapes: an amount or id changed in an outgoing frame on a test object. Read: a changed value that is stored or acted on is a hit; a recomputed value is a miss.
- `namespace_room_authz` (Namespaces and rooms): A privileged namespace or another user's room. Shapes: connect to the admin namespace; subscribe to a second test account's room. Read: a privileged namespace or another user's room joined is a hit; a denial is a miss.
- `input_in_frames` (Injection through frames): Stored injection in values broadcast to other users (see `airt-pb-xss`); URL members may be an SSRF sink. Shapes: a harmless marker in a chat message read by the second account. Read: stored injection in a broadcast value that another user sees is a hit; escaped output is a miss.
- `upgrade_smuggling_review` (Upgrade parsing (review)): Malformed upgrade headers where proxy and origin disagree; detected at the HTTP layer; approval and out-of-band confirmation required. Shapes: none sent without explicit approval. Read: a proxy and origin that disagree on a malformed upgrade is a lead; consistent behaviour is a miss; review only.

## Proof
- Data frames carrying another account's marker delivered to an attacker-origin page, or a privileged effect seen through a second channel, or a tampered value persisted and read back through REST or a fresh socket. Control: the same message with legitimate rights, and the denied action over REST.
- Tags: CWE-1385, CWE-346, OWASP A01:2021.

## Traps
- A 101 from a foreign origin alone is not hijacking. Accepted-but-ignored frames. A UI echo of your own frame is no server proof. An empty namespace acknowledgement is not a room bypass. A message echoed to all subscribers is not a private leak.
- After the upgrade, frames are not parsed as HTTP, so a "smuggled request" inside a frame does nothing.

## Chain ideas
- Hijack with a token in the stream to `account_takeover`. Missing per-message authorization to privilege escalation (`access_control_matrix`). Tampered values to `business_logic` fraud. A URL member to `ssrf`. Stored frame content to `xss_stored`.

## Safe limits
- Two of your own accounts for hijack proofs; never read or store real users' messages. Financial tampering only on sandbox instruments; privileged actions only on test objects you create.
- No flooding or handshake stress beyond one bounded test; close sockets afterwards; desync probes need explicit approval.
