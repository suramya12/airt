---
name: airt-pb-xss
description: Test playbook for cross-site scripting in AIRT runs. Use for reflected input, saved comments, profile fields, markdown and rich text, SVG or HTML uploads, DOM sinks such as innerHTML and location, postMessage listeners, template injection in the browser and sanitizer checks.
---

# Cross-site scripting (reflected, stored and DOM)

Closes: `xss_reflected`, `xss_stored`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. Screenshot with browser_screenshot of the URL carrying the payload (a JavaScript alert is recorded and drawn as a banner), plus capture_evidence_screenshot for the unencoded echo.

## Fingerprint
- Input echoed in HTML, attributes, script blocks, URLs or error pages; saved text shown later (comments, profiles, tickets, filenames, audit viewers); client code reading the URL, hash, referrer or storage.
- Uploads served from the app origin (SVG, HTML); markdown or diagram renderers; admin or support screens that display user content.
- Frameworks that auto-escape (React, Vue, Angular, Django templates) make plain reflection low value: look for raw-HTML sinks (`dangerouslySetInnerHTML`, `v-html`, `innerHTML`, jQuery `.html()`) first.
- Method: send a random marker with no English words, find where it lands (body text, quoted attribute, event attribute, script string, URL, CSS), then pick the family that fits that context.

## Families

### `xss_reflected`
- `html_context` (HTML body): Marker lands as element content, so tags can be opened. Shapes: `<svg onload=alert(1)>`; `<img src=x onerror=alert(1)>`; `</title><svg onload=alert(1)>` when inside title or textarea. Read: your marker plus a harmless tag rendered as an element is a hit; escaped text is a miss; a reflection inside a comment or textarea is ambiguous.
- `attribute_context` (Attribute value): Marker lands inside a quoted attribute. Shapes: `"><svg onload=alert(1)>`; `" autofocus onfocus=alert(1) x="`; `' onmouseover='alert(1)`. Read: a quote that breaks out of the attribute is a hit; an encoded quote is a miss.
- `js_string_context` (Script string): Marker lands inside a JavaScript string or template literal. Shapes: `';alert(1)//`; `\';alert(1)//`; `</script><svg onload=alert(1)>`; `${alert(1)}` in a backtick string. Read: a break out of the string or template literal is a hit; escaped quotes are a miss.
- `url_context` (URL and scheme): Marker lands in href, src or a redirect target. Shapes: `javascript:alert(1)`; `data:text/html,<svg onload=alert(1)>`; `//host/path` style scheme-relative. Read: a scheme or destination accepted in href, src or a redirect is a hit; a refused scheme is a miss.
- `dom_sink` (DOM source to sink): Trace hash, search, referrer or storage values into write or eval-like sinks in the bundles, then drive that source. Shapes: `#<img src=x onerror=alert(1)>`; `?next=javascript:alert(1)`; a postMessage from a test page to a listener that has no origin check. Read: a source value reaching a write or eval-like sink, shown by driving that source, is a hit; a trace with no sink is a miss.
- `template_markup` (Template and markup-only injection): Client or server template expressions, or markup that clobbers globals when script is filtered. Shapes: `{{7*7}}` rendered as 49 in the live DOM; `<a id=config>` or `<form id=x>` named elements; `<base href=//host/>` where allowed. Read: an expression evaluated or markup that clobbers a global is a hit; inert text is a miss.
- `sanitizer_variants` (Filter and sanitizer variants): Shows a weak filter: case, nesting and encoding changes that survive a strip or an allowlist. Shapes: `<ScRiPt>` or `<scr<script>ipt>`; `&#x3c;svg onload=...` HTML-entity forms; an uncommon tag or event name outside the blocklist. Read: a variant that survives a strip or allowlist is a hit; every variant removed is a miss.

### `xss_stored`
- `stored_html` (Stored in HTML text): Save a marker plus a harmless tag, then fetch every page that shows the value. Shapes: `<b>airt7x1</b>` then `<svg onload=alert(1)>`; the same in each field of a form (name, bio, title, comment). Read: your marker rendered on another page that shows the value is a hit; escaped output everywhere is a miss; check every page that shows it.
- `stored_attribute` (Stored in an attribute): The saved value is rendered into a title, value or data attribute. Shapes: `" onfocus=alert(1) autofocus x="`; `"><svg onload=alert(1)>`. Read: a stored quote that breaks out of the attribute where it renders is a hit; an escaped quote is a miss.
- `rich_text_markdown` (Markdown and rich text): Link schemes and raw HTML pass-through in the renderer or in the sanitizer allowlist. Shapes: `[x](javascript:alert(1))`; `<img src=x onerror=alert(1)>` inside markdown; an allowed tag carrying an event attribute. Read: a link scheme or raw HTML that passes the renderer is a hit; a stripped result is a miss.
- `upload_content` (Uploaded SVG, HTML or filenames): Script-capable file served from the app origin, or a filename echoed unescaped. Shapes: an SVG with an onload handler and harmless text; an HTML file with a marker; a filename holding a tag. Read: a script-capable file served from the app origin, or an unescaped filename, is a hit; a download or an escaped name is a miss.
- `privileged_viewer` (Second viewer or staff view): Plant in a field that an admin, support or reviewer screen renders later; use a second test account as the viewer. Shapes: the harmless payload from the matching context family; a unique per-field marker so the firing field is identifiable. Read: your marker rendered unescaped on the staff or admin view, seen by a second test account, is a hit; escaped is a miss.
- `second_account_view` (Second account view): Same payload, viewed by another own test account, to prove it fires outside the author session. Shapes: any payload from the context families. Read: the payload firing in another own account's view is a hit; firing only in the author session is a miss for stored impact.

## Proof
- Execution in a current browser on the target origin, shown with browser_screenshot, and a statement of what the script can reach (a same-origin API result, a readable token). A bare alert with no stated access is weak.
- Control: the marker alone, and the same payload HTML-encoded by the app (then it is not vulnerable).
- Stored: send the payload once, then fetch the page that renders it with a fresh send_request or load it as a second account.
- Tags: CWE-79, OWASP A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1); stored with login `PR:L`.

### Browser proof
- After the sweep, call `browser_xss_sweep` (or `browser_xss_check` for one parameter; `route` names a `#/route` whose fragment carries the parameter). AIRT opens the page itself with an entry of its own library and reports `executed` with a `signal` (`dialog` or `call`) and evidence ids. You never write the value.
- Reflection in the HTTP answer alone is a lead; execution in the browser is the proof. `executed: false` proves nothing: keep the lead and test by hand. Cite `evidence_id` in `propose_finding`; `validate_finding` accepts it as the replay and loads the page again with a baseline of its own.
- For a stored value, call `browser_xss_watch` on the page that shows the record after `sweep_param` (or your own `send_request`) wrote it. It sends nothing and reports whether script ran while the page loaded.

## Traps
- Encoded output in the response is correct escaping. A payload inside an encoded attribute does not run.
- Self-XSS (only your own session) is low. HttpOnly cookies block cookie theft: state a different impact.
- A DOM source reaching a logging call is not a sink. A CSP bypass without a working injection is not a finding.
- An unmatched callback or a silent beacon means nothing: do not claim stored XSS from it. Do not blame an XSS auditor; current browsers have none.
- Reflection that is not unencoded in an executable context is `html_injection` only: say so.

## Chain ideas
- Reflected XSS made persistent through `cache_poisoning`; self-XSS plus `csrf` on the same field.
- Fragment-based DOM XSS on an `oauth_oidc` callback gives token theft. Same-origin SVG upload gives session access.
- A message handler without an origin check gives cross-origin reads (`cors`, `websocket`). Markdown XSS viewed by an admin gives privilege escalation.

## Safe limits
- Payloads cannot hurt: alert or a marker only. No cookie theft, no calls to other hosts, no phishing overlays or credential prompts.
- Stored payloads only in fields and accounts you own; remove what you add. Nothing on pages real customers see.
- Show a token is reachable without copying a real user's token value.
