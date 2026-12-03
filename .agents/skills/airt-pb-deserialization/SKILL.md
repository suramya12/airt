---
name: airt-pb-deserialization
description: Test playbook for insecure deserialization in AIRT runs. Use for Java serialized streams, PHP serialized strings, Python pickle, .NET ViewState, Ruby Marshal, rememberMe cookies, base64 blobs in cookies or parameters, octet-stream bodies and JNDI-style lookups in logged input.
---

# Insecure deserialization

Closes: `deserialization`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Base64 or binary blobs in cookies, parameters or bodies that begin with Java stream magic (`rO0`, `ac ed`), PHP serialized text (`O:4:"User"`, `a:2:{`), pickle opcodes, .NET `__VIEWSTATE` and `__VIEWSTATEGENERATOR`, Ruby Marshal.
- `application/x-java-serialized-object` or octet-stream content types; Java admin consoles, JMX or remoting endpoints; the Apache Shiro `rememberMe` cookie; framework cookies that carry state.
- Java components that log user-controlled strings (interpolation-capable logging).

## Families
- `signal_detection` (Serialized-blob detection): Identify blobs and their language, and whether they flow back to the server. Shapes: decode a cookie or hidden field and name the format; note the `__VIEWSTATE` MAC and encryption flags. Read: a blob that decodes to a known serialization format and returns to the server is a lead; opaque random data is a miss; a blob that is only displayed is ambiguous.
- `benign_mutation` (Benign mutation): Change one harmless field value inside the blob and watch for a behaviour or error-class change; compare with garbage. Shapes: a flipped boolean in a PHP array; one byte changed in a Java stream, error class compared with random bytes. Read: a changed field value that alters behaviour or error class, unlike garbage, is a hit; the same generic error for both is a miss; a signature error means it is protected.
- `encoding_variants` (Encoding): The same mutation in base64, URL-safe base64 and raw forms; a content-type mismatch silently rejects. Shapes: the same blob raw and base64; the declared content type switched. Read: the same mutation accepted in another encoding is a hit; all rejected alike is a miss; a content-type error is ambiguous, so fix the type first.
- `gadget_presence_check` (Library presence): Classpath or library clues from errors, versions, headers, before any chain is considered. Shapes: error text naming classes; the framework and version banners. Read: named libraries or versions that carry known chains are a lead; no clues is a miss; a banner alone is ambiguous and proves no exploit.
- `php_object_injection` (PHP object injection): Magic-method classes in the app, shown first with a benign property change. Shapes: a serialized object of a known app class with a harmless property changed. Read: a benign property change visible in the response is a hit; an unserialize error with no effect is a miss; accepted but unused objects are ambiguous.
- `viewstate_mac_check` (ViewState protection): Signed-only or unprotected, and whether a benign forged value is accepted. Shapes: a forged but harmless state value on a lab target; error class with a tampered MAC. Read: a forged benign value accepted is a hit; a MAC failure is a miss; an unprotected state field is a lead only if the server reads it.
- `jndi_interpolation_probe` (Lookup interpolation): Only with an in-scope listener host and a unique marker: a lookup string in headers and fields shows a logging sink. Shapes: a lookup expression pointing at the in-scope listener; the same in User-Agent, X-Forwarded-For and a body field. Read: a callback with your unique marker is a hit; none in a fair wait is a miss; a callback from a scanner or proxy is ambiguous.

## Proof
- A callback with the unique token from the server host, or command output from an owned lab target; at minimum a changed value in the response after a benign mutation, against a garbage-input control that errors differently.
- Detection without confirmation is informational. A confirmed code execution is almost always critical.
- Tags: CWE-502, OWASP A08:2021.

## Traps
- A serialized-looking cookie does not prove the server deserializes it. A generated payload is not exploitation: the gadget library must exist on the target.
- A WAF block does not prove the bug is absent. Base64 versus raw: test both.

## Chain ideas
- Deserialization to execution (lab or authorized proof only). ViewState plus a leaked machine key (`airt-fw-aspnet`). Phar metadata through `file_upload` or `path_traversal`. `xxe` parsers with deserialization sinks. `jwt` or cookie trust.

## Safe limits
- No commands beyond a harmless marker or identity once, no file writes, no persistence, no CPU-heavy or sleeping gadgets. One target, one chain: no blasting gadget lists.
- Callbacks only to an in-scope listener you control; no web shells.
