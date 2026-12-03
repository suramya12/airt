---
name: airt-pb-crlf-injection
description: Test playbook for CRLF injection in AIRT runs. Use for values reflected into response headers, redirect Location values, Set-Cookie values, language or return parameters, HTTP response splitting and email header injection in contact or invite forms.
---

# CRLF and header injection

Closes: `crlf_injection`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Parameters whose value shows up in a response header (redirect `Location`, `Set-Cookie`, a custom header, language or locale) or in the first lines of an email (contact, invite, share forms).
- Redirect endpoints (`next`, `return`, `url`) are the usual place; headers copied from the request (`X-Forwarded-*`) are another.

## Families
- `reflected_header_value` (Reflected in a header): Whether line-break characters survive into the header block. Shapes: `%0d%0aX-Airt: 1`; `%0aX-Airt: 1`; `%0d%0a%20X-Airt: 1` folded form. Read: your injected line appearing as its own header is a hit; the break stripped or encoded is a miss; a changed value in one header line is ambiguous.
- `redirect_location_split` (Redirect value): The destination value of a redirect with a line break. Shapes: `/path%0d%0aX-Airt: 1`; `//example.invalid%0d%0aX-Airt: 1`. Read: a split Location value that adds a header or changes the target is a hit; a clean or encoded value is a miss; a redirect to the raw text is ambiguous.
- `set_cookie_injection` (Cookie header): A value that lands in `Set-Cookie`, tested with a harmless cookie name. Shapes: `x%0d%0aSet-Cookie: airt=1`; a cookie attribute appended after a break. Read: your harmless cookie set through the value is a hit; the value kept inside one cookie is a miss; a changed cookie string is ambiguous.
- `encoded_variants` (Encoding variants): Double-encoded and unicode line separators when a plain break is filtered. Shapes: `%250d%250a`; `%E5%98%8A%E5%98%8D` style multibyte forms; a raw LF only. Read: an encoded break that survives when the plain one is filtered is a hit; all refused is a miss; a different error is ambiguous.
- `mail_header_injection` (Email header injection): A form field copied into mail headers; only to your own address. Shapes: a name field with `%0aBcc: own@address.test`; a subject with a break. Read: an added header or recipient in your own message is a hit; a stripped field is a miss; a generic success with no mail seen is ambiguous.
- `body_split` (Response body split): Two line breaks end the header block so injected content becomes body. Shapes: `%0d%0a%0d%0aairt-body-marker`. Read: your content rendered in the body after the header end is a hit; the break escaped is a miss; a truncated response is ambiguous.

## Proof
- The harmless injected header or cookie appears as its own header line in the response headers (`expect_regex` `(?im)^x-airt: 1`) and is absent from the control; for mail, the extra header in the message source in your own inbox.
- Tags: CWE-113, CWE-93, OWASP A03:2021.

## Traps
- A reflected line break that the server re-encodes or strips is safe. A header seen only in the request echo of a tool is not a response header. Modern servers reject raw line breaks outright (that is a working defence).

## Chain ideas
- With a shared cache: stored-style XSS for all visitors (`cache_poisoning`, report the primitive only). Cookie injection to `auth_session` fixation. Redirect splitting to `open_redirect`.

## Safe limits
- Harmless header names and values only; never poison a cache that other users share; email tests go to your own mailbox only, never to real recipients.
