---
name: airt-burp-community
description: Work with Burp Suite Community (proxy, Repeater, throttled Intruder, no scanner, no REST API) alongside AIRT. Use for "set up Burp", "see AIRT traffic in Burp", "import Burp history", "Save items", "Burp Community", or when burp_scan returns tool_unavailable.
---

# Burp Suite Community with AIRT

Burp Community has a proxy, history, site map, Repeater, and a rate-limited Intruder. It has no
scanner and no REST API, so `burp_scan` cannot run; it returns `tool_unavailable` with a
`handoff_hint`. Burp Professional keeps the REST adapter (`burp.addr`) and `burp_scan`.

## 1. Chain AIRT through Burp (the analyst does this once)

1. Start Burp. Proxy > Proxy settings: listener on `127.0.0.1:8080` (any free port).
2. Export the CA certificate: Proxy > Proxy settings > Import / export CA certificate > Certificate in
   DER format. Save it inside the kit folder, for example `burp-ca.der`.
3. In `config.yaml` (never in chat):
   ```yaml
   burp:
     proxy: "http://127.0.0.1:8080"
     chain: true
     ca_cert: "file:burp-ca.der"
   ```
4. `.\airt.ps1 doctor` reports Burp Community when only the proxy answers.

With `chain: true` and the proxy answering, AIRT checks scope first and then sends `send_request`,
`validate_finding` replays, `run_shell` traffic, and browser traffic through Burp, so everything shows
in Burp's HTTP history. Results say `via_burp: true`. If Burp is not answering, AIRT sends direct and
says so (`burp_chain_note`). With a `ca_cert` AIRT verifies Burp's certificates against it; without
one it follows the manifest's `tls.verify`, and the browser ignores certificate errors (the op result
says why). Out-of-scope requests never reach Burp.

## 2. See what Burp saw

Ask the analyst to browse the in-scope app through Burp, then in Proxy > HTTP history (or Target > Site
map) select the in-scope items, right-click, **Save items**, and save the XML (base64 or plain, both
work). Then `burp_import_items --run-id <RUN> --items-path <file>`. You get a compact list: evidence ID,
method, path, status, length, parameter names. Out-of-scope items are dropped and counted. Cookie and
Authorization values are withheld. Use the list to pick attack points, then build your own requests with
`send_request` (imported items are evidence, not replayable requests).

## 3. Repeater and Intruder (computer control, only if you have it)

AIRT cannot drive Burp. Use `request_handoff` (tool `burp`) and follow `airt-computer-use`:
- Repeater: one request, one screenshot of request and response, saved into the drop folder. Stay on in-scope hosts.
- Intruder (Community is throttled): a list of at most 20 payloads on one parameter, no brute force of
  logins or tokens. Save the results table as a screenshot or export it.
- Never type credentials or tokens into Burp, and never touch the window titled "AIRT approval".

Then `submit_handoff`; screenshots become evidence, a saved items XML goes through `burp_import_items`.

## 4. What Community cannot do

No active or passive scan (`burp_scan` fails with `tool_unavailable`), no scheduled crawl, no REST API,
no saved project files, no Collaborator. For scanning use ZAP (`zap_spider`, `zap_active_scan`) or the
playbooks in `airt-playbooks`. Say plainly in the report which checks Burp Community could not run.
