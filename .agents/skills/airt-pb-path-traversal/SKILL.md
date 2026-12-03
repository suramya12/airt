---
name: airt-pb-path-traversal
description: Test playbook for path traversal and LFI in AIRT runs. Use for parameters named file, path, page, template, view, lang, include, doc or download, file-serving endpoints, PHP stream wrappers, remote include and log or session inclusion.
---

# Path traversal and local file inclusion

Closes: `path_traversal`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Parameters holding file or page names (`file`, `page`, `path`, `template`, `view`, `lang`, `include`, `doc`, `download`, `report`, `module`) and routes like `/download/<name>`.
- PHP, Java servlet, Flask or Django, Node file-serving, IIS or .NET stacks; banners tied to known traversal flaws (a lead only).
- A nonexistent file name returns a distinguishable error, so a real read is separable from reflection.

## Families
- `relative_traversal` (Relative traversal): One step to a known harmless sibling, then more steps toward a world-readable marker file. Shapes: `../` plus a sibling file; `../../` then a hostname or OS-release file; `..\` on Windows stacks. Read: the content of a known harmless file that your input could not otherwise reach is a hit; the same page or an error naming the path is a miss; a changed length with no file content is ambiguous.
- `encoded_traversal` (Encoded forms): Single, double and dot-encoded separators when the plain form is filtered. Shapes: `..%2f`; `%252e%252e%252f`; `..%c0%af` style overlong forms. Read: an encoded form that reaches the marker file when the plain one is filtered is a hit; all refused alike is a miss.
- `absolute_path` (Absolute path): The parameter accepts a full path with no prefix handling. Shapes: `/etc/hostname`; `C:\Windows\win.ini`; `file:///etc/hostname` where URLs are accepted. Read: a full path accepted with no prefix handling and returning file content is a hit; a refusal is a miss.
- `php_wrapper` (PHP stream wrapper): Read source as base64 to recover code, or test code-execution wrappers only as a flag check. Shapes: `php://filter/convert.base64-encode/resource=` plus a local page name; `php://filter/read=string.rot13/resource=...`; check `allow_url_include` behaviour with a harmless data URI. Read: decoded source or a flag-check result from a wrapper is a hit; wrapper text echoed back is a miss; a changed error is ambiguous.
- `filter_variants` (Input filter variants): Strips and appended extensions: sequences that survive a single pass and extension truncation on legacy PHP. Shapes: `....//`; `..././`; a trailing extension forced by the app, tested with a harmless suffix change. Read: a sequence that survives one pass and reaches the file is a hit; a stripped result is a miss.
- `windows_forms` (Windows path forms): Drive letters, UNC prefixes and mixed separators. Shapes: `..\..\Windows\win.ini`; `\\?\C:\Windows\win.ini` marker line only. Read: a drive, UNC or mixed-separator form returning file content is a hit; a refusal is a miss.
- `log_session_inclusion` (Log or session inclusion): After a read is proven, check whether a logged header or session file is includable; marker text only. Shapes: a unique marker in the User-Agent, then include the access log path; a session file path that holds the marker. Read: your marker text appearing through an included log or session file is a hit; none is a miss; marker text only.
- `remote_include` (Remote include): Only when allow_url_include is on. Test with an in-scope page you control before anything else. Shapes: `?page=http://in-scope-host/marker`; a callback only if a listener is in scope. Read: your in-scope page fetched and included is a hit; a refusal or no fetch is a miss.

## Proof
- Real file content: a known account line (`root:x:0:0`) or a `[fonts]` section, or base64-decoded source that is valid code. Compare with a nonexistent file to rule out reflection. Blind: a callback tagged per sink, or a triple-confirmed length or timing delta.
- Control: the parameter with the normal file name. Read the smallest world-readable file there is, nothing more.
- Tags: CWE-22 (inclusion CWE-98), OWASP A01:2021 or A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5).

## Traps
- An echoed path in an error is not a read. A status change alone is not LFI.
- A traversal that returns 200 with no file body is a separate, weaker issue. The system account file alone is informational: you need config or keys for more.
- Null-byte truncation works only on legacy PHP. Accepted payload text is not code execution.

## Chain ideas
- File read to env or config credentials (cloud access, `info_disclosure`). Source read to more sinks. Filter read upgraded to execution (lab proof only).
- Read plus `file_upload` to log, session or phar poisoning. A sink that fetches URLs is `ssrf`.

## Safe limits
- Read a few named files and redact secrets. No credential files, keys, logs or source dumps. No web shells, no persistence.
- Code execution: one harmless command (identity) and stop, only where the analyst authorized it. No remote include against hosts you do not own.
- No bulk downloads.
