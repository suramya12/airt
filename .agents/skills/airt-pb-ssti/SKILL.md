---
name: airt-pb-ssti
description: Test playbook for server-side template injection in AIRT runs. Use for user text reflected in emails, PDFs, invoices, reports, previews, profile fields, error pages, template editors and parameters named template, view, layout, theme, name, subject or message, with Jinja2, Twig, Freemarker, Velocity, ERB, Thymeleaf, Smarty, Handlebars, EJS or Pug.
---

# Server-side template injection

Closes: `ssti`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- User text that is rendered later: emails, PDFs, invoices, reports, CMS and page-builder previews, notification templates, greeting or subject fields, translations with interpolation, path segments echoed in a page, admin template editors.
- Server-rendered stacks: Flask or Django, Symfony, Java servlet stacks, Rails, Express. Errors that name a template engine or show a template file path.
- Email and PDF paths are blind: the output is read from your own mailbox or file.

## Families
- `arithmetic_probe` (Arithmetic probe): A small multiplication in several syntaxes: a computed result, not an echo, shows evaluation. Shapes: `{{7*7}}`; `${7*7}`; `<%= 7*7 %>`; `#{7*7}`; `{7*7}`. Read: a computed result rather than your echoed text is a hit; the expression returned as written is a miss; an error is ambiguous, so try the fingerprint.
- `engine_fingerprint` (Engine fingerprint): Probes that differ per engine (number versus repeated string, literal versus computed). Shapes: `{{7*'7'}}` giving 49 or 7777777; `${"z".repeat(3)}`; a comment syntax that disappears. Read: an answer that matches one engine's behaviour is a hit for the engine; the same answer for all is ambiguous.
- `syntax_error_probe` (Malformed syntax): An unclosed expression reveals the engine, framework and file paths in the error. Shapes: `{{`; `${`; `<%` alone. Read: an error naming the engine, framework or file path is a hit for exposure; a generic error is a miss.
- `context_analysis` (Output context): Whether the value lands in HTML, an attribute, script or a blind path, to read the result correctly. Shapes: a marker with the expression inside an HTML comment; the same in an attribute. Read: the context where the value lands, read from the response, tells how to read the result; no reflection means a blind path.
- `template_name_param` (Template name control): A parameter that selects the template or partial. Shapes: a traversal-style name to a known harmless template; a name pointing at a template that holds your marker. Read: a parameter that changes which template renders is a hit; a fixed template is a miss.
- `blind_confirmation` (Blind confirmation): For mail and PDF, use output you can read or a timing or in-scope callback with a unique marker. Shapes: the expression in a field echoed to your own address; a bounded time expression. Read: a readable output, a timing difference or an in-scope callback with your marker is a hit; none is a miss.
- `sandbox_check` (Sandbox limits): Whether object access or process access is blocked; a sandbox lowers severity. Shapes: read a harmless config object name; attempt to reach a class attribute, read-only. Read: object or process access that is blocked lowers severity; unblocked access raises it; state which you saw.

## Proof
- A computed marker in the rendered output (or a callback) plus the engine identity. For code execution, an identity command's output on a lab or authorized target; for sandboxed cases, state which functions are reachable and the limit.
- Control: the same field with a literal value and with the expression HTML-escaped.
- Tags: CWE-1336 and CWE-94, OWASP A03:2021. Code execution is critical; a sandboxed evaluation is medium.

## Traps
- A literal echo of the expression is not evaluation. Arithmetic shown inside an HTML-escaped page still proves evaluation (escaping happens after), but not code execution.
- Reflected HTML without evaluation is XSS or HTML injection. Client-side template evaluation (an Angular or Vue expression) is `xss_reflected` template_markup, not this class.

## Chain ideas
- Evaluation to command execution on the render worker (`command_injection`), to `ssrf` through template fetch helpers, to stored script for every viewer, and through re-rendered uploads (`file_upload`).
- An editor-role template field escalating to the server.

## Safe limits
- Arithmetic and one identity-command proof only; no file writes, persistence or reverse shells.
- For email and PDF paths use your own address; never render payloads into shared templates that other customers use; no reading of other users' documents.
