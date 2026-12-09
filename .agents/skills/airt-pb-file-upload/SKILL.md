---
name: airt-pb-file-upload
description: Test playbook for file upload in AIRT runs. Use for file inputs, avatar, attachment and import endpoints, extension and MIME validation, SVG or HTML served from the app origin, image and PDF processors, archive imports and stored file names.
---

# File upload and file processing

Closes: `file_upload`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- `<input type=file>` forms, upload and import endpoints, avatar, document, theme and attachment fields; CMS upload handlers.
- Uploaded files served back from the same host, with a predictable or returned path. Thumbnailing, conversion, HTML to PDF, archive extraction.
- An upload adds a record. With `test_records` on, upload a harmless file of your own, named so the client can
  find it, and remove it where the application lets its owner do that. With it off, ask first (`request_state_change`).

## Families
- `extension_matrix` (Extension and name matrix): Case, double extension, trailing dot or space, and uncommon executable extensions with a harmless text body. Shapes: `airt-probe.txt` first, then `airt-probe.HtMl`; `airt-probe.txt.html`; `airt-probe.html.` and `airt-probe.html%00.txt`. Read: a risky extension stored with its name kept is a hit; a rename or a refusal is a miss; a stored file that is not reachable is ambiguous.
- `mime_magic_mismatch` (MIME and magic bytes): Declared type, real bytes and extension disagree. Shapes: `Content-Type: image/png` on text content; a PNG header followed by text; the allowed type with a disallowed extension. Read: a file accepted although type, bytes and extension disagree is a hit; a refusal is a miss; accepted but renamed to a safe type is ambiguous.
- `served_content_type` (How it is served back): The stored file is served with a script-capable type on the app origin. Shapes: an SVG with a harmless onload marker; an HTML file with a marker; check `Content-Type` and `nosniff` on the response. Read: a stored file served with a script-capable type on the app origin is a hit; a download or a safe type is a miss; a type that depends on the extension needs one more check.
- `execution_check` (Server-side execution): Whether the stored file is interpreted, shown with a harmless marker output. Shapes: a template-style marker in a text file at an executable extension (only if authorized). Read: your harmless marker output from the stored file is a hit; the source text returned is a miss; a 500 is ambiguous.
- `processor_fetch` (Processor fetch and parse): Image, media, Office or PDF processors resolve remote references or XML. Shapes: an SVG referencing an in-scope image URL; a document with an XML entity, checked per `airt-pb-xxe`. Read: a remote reference resolved by the processor, shown by a callback or a marker, is a hit; no fetch is a miss; an error naming the fetch is ambiguous.
- `archive_entries` (Archive entries): Entry names with parent segments, or symlinks, in an import. Shapes: a zip entry named with `../` holding a marker; a symlink entry to a benign file, in a test instance. Read: an entry written outside the intended folder is a hit; sanitized names are a miss; an extraction error is ambiguous.
- `filename_handling` (Stored filename): The original name is kept and later used in a path or page. Shapes: a name with `../`; a name holding a tag or quote; a very long name. Read: the original name reused unescaped in a path or page is a hit; a generated name is a miss; a name displayed escaped is a miss for XSS.
- `cache_headers` (Cache and disposition): User content served with a long cache lifetime, a text/html type or no attachment disposition. Shapes: read `Cache-Control` and `Content-Disposition` on the served file. Read: user content served as text/html or with a long cache and no attachment is a hit; an attachment disposition or a private type is a miss.
- `parsed_formats` (Formats the server parses (XML, SVG, YAML, Office)): An upload the server reads rather than stores: an XML, SVG or Office file goes through an XML parser and a YAML or JSON file through a loader, whatever the page says it accepts. Shapes: a small XML file with an internal entity echoed in a field (`<!DOCTYPE a [<!ENTITY x "airt">]>`), then an external entity on a harmless in-scope file; a YAML file with an anchor or a tag; the same file under each extension the form allows. The xxe cell of the upload endpoint stays open until one is sent. Read: an entity value or a parser error naming the format in the answer shows the file was parsed; a plain 204 or a stored copy shows nothing about parsing.

## Proof
- The disallowed type is accepted (`expect_status` 200 or 201 plus the stored name in the body) while the control rejects it, or the served file carries an executable `Content-Type` (`expect_regex` on the header). Execution: a harmless marker output fetched by a second client.
- Control: the allowed test file, and the same upload with no file. Screenshot the response and the page that serves the file back.
- Tags: CWE-434, OWASP A04:2021 or A05:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N` (5.4).

## Traps
- A stored file that is never served or parsed is a write-only blob. A client-side extension check proves nothing.
- A spoofed Content-Type changes nothing unless the server acts on it. `../` in a name is a path bug, not code upload.
- SVG on a sandboxed separate domain may not run. A "shell" served as text or answered 403 is not execution.

## Chain ideas
- Executable upload to code execution (lab or authorized only). SVG same-origin to `xss_stored` and session access.
- Processor fetch to `ssrf` or `xxe`. Phar metadata to `deserialization`. Upload cache headers to `cache_poisoning`.

## Safe limits
- Tiny benign files and marker text only: no executables, web shells, scripts that run, oversized files or processing load. Delete what you upload.
- One harmless read command at most if execution is proven and authorized. Nothing that touches other users' files.
