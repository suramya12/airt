---
name: airt-toolbelt
description: Run pentest tools (sqlmap, ffuf, nuclei, katana, dalfox, arjun, sslscan, jwt_tool, commix, wafw00f) on an autonomous AIRT run through run_shell, with AIRT adding the proxy, rate limit and required flags, and bring their output into findings and coverage. Use when a coverage cell is better closed by a tool than by hand-written send_request calls, when a tool is named, or after doctor lists tools as found.
---

# Toolbelt

Trigger: `authz_status` shows `autonomy: full` and `authorized: true`, and `doctor` lists the tool as
found (`toolbelt:<name>`). If it is missing, say so and use `send_request`; never install it yourself
(the analyst runs `setup.ps1 -Toolbelt`, or `AIRT_TOOLBELT=1 sh ./setup.sh`).

## Tool or send_request?

- `send_request` for one targeted probe and its control: a single parameter, a single payload, an
  IDOR pair, a header check. It returns evidence tied to the coverage cell.
- A tool when the work is many requests of one kind: content discovery (ffuf), template checks
  (nuclei), crawling (katana), parameter discovery (arjun), blind or time-based SQL injection
  (sqlmap), XSS payload families (dalfox), TLS configuration (sslscan), header and WAF detection
  (wafw00f), token analysis offline (jwt_tool), command injection (commix).
- Tool output is a lead. Confirm what matters with `send_request` and a control before `propose_finding`.

## How to run one

Known tools run only with `shell` none and an argv array. A PowerShell or cmd command that names one is
refused with `use_argv` and a `hint` holding the exact argv to send.

    .\airt.ps1 run_shell --run-id <RUN> --shell none --argv @argv.json --purpose "sqli sweep on /search q"
    mcp__airt__run_shell {"run_id": "<RUN>", "shell": "none", "argv": ["sqlmap", "-u", "https://host/search?q=1", "-p", "q"]}

`argv.json` is a JSON array, program first. Write tool output into the run's work folder (the
`work_dir` in every `run_shell` result; relative paths already start there).

Examples (URLs are placeholders for in-scope URLs):

- sqlmap: `["sqlmap","-u","https://host/search?q=1","-p","q","--technique=BEU","--level=2"]`
- ffuf: `["ffuf","-u","https://host/FUZZ","-w","words.txt","-of","json","-o","ffuf.json"]`
- nuclei: `["nuclei","-u","https://host","-jsonl","-o","nuclei.jsonl","-tags","exposure,misconfig"]`
- katana: `["katana","-u","https://host","-jsonl","-o","katana.jsonl","-d","3"]`
- dalfox: `["dalfox","scan","https://host/search?q=1"]`
- arjun: `["arjun","-u","https://host/api/items","-oJ","arjun.json"]`
- wafw00f: `["wafw00f","https://host"]`
- sslscan: `["sslscan","host:443"]` (a direct connection, see below)
- jwt_tool: offline analysis only; AIRT refuses its network flags (`-t`, `-r`, `-M`, `-ju`, ...). Rarely needed.
- commix: `["commix","-u","https://host/ping?host=1","--level=1"]`

Wordlists and target lists must be files inside the work folder (a list of URLs is scope-checked line by line).

## What AIRT does to the argv

- Refuses forbidden flags (`tool_flag_forbidden`): sqlmap `--os-shell --os-pwn --os-cmd --file-write
  --file-dest --priv-esc --reg-* --dump-all --sql-shell --dns-domain`; dalfox `-b`/`--blind` and any
  callback server; nuclei `-interactsh-url`, `-update-templates` and any update flag; every tool's own
  proxy override, replay proxy, or follow-any-redirect switch. Do not look for another spelling.
- Scope-checks every URL it can see (flag values, targets, every line of a target file): `out_of_scope`
  is final.
- Adds the scope-proxy flag (`--proxy`, `-proxy`, `-x`, `-p` by tool; arjun uses the proxy variables).
  A Burp chain, if on, still applies upstream.
- Adds required flags: nuclei `-no-interactsh` and `-disable-update-check`; sqlmap `--batch`
  `--disable-coloring` and an output folder in the work folder; ffuf `-noninteractive`.
- Adds a default rate limit unless you set one (10 requests per second; sqlmap `--delay 0.2`; commix
  `--delay 1`) and lowers any higher value to the manifest cap `autonomy.tool_rate_max` (default 20).
  Concurrency flags are capped too.
- Adds the tool's TLS-insecure flag only when the manifest has `tls: {verify: false}`.
- Records the final argv in the evidence and in a `toolbelt.injected` event listing the additions. The
  `run_shell` result shows `toolbelt.injected`; read it so you know what really ran.

Direct-connection tools (sslscan) connect on their own, so the proxy cannot see them. AIRT accepts only a
`host:port` that is an approved origin and the result carries `direct_connection: true`; say so in the
report.

A `403` with `X-AIRT-Blocked`, `out_of_scope`, `tool_flag_forbidden`, `budget_exhausted` are final. The
shell budget (`max_shell_commands`) counts each call: batch work into few, bounded runs, set a timeout, and
keep each run short.

## Which class a tool closes, and how to record it

| Tool | Classes (`--test-class`) |
|---|---|
| sqlmap | sqli |
| dalfox | xss_reflected, xss_stored |
| nuclei | info_disclosure, xss_reflected, sqli, path_traversal, open_redirect, ssrf (only the templates that ran) |
| ffuf, katana, arjun, wafw00f | info_disclosure (discovery) |
| sslscan, jwt_tool | info_disclosure, auth_session |
| commix | command injection leads only; confirm with `send_request` |

1. Run the tool; keep the `evidence_id` of the `run_shell` result.
2. A hit: confirm it with `send_request` (probe plus control, `--test-class`, `--test-param`), then
   `propose_finding`, `validate_finding`, the figures and `update_finding` as in `airt-autonomous`.
3. Clean result for a cell the tool really covered (right parameter, right class): `record_coverage` with
   `tested_clean` and the `run_shell` evidence ID in `evidence_id` (the evidence must show the request path
   of that surface in the tool's own command line or output). If the tool did not reach the cell, leave it open.
4. Files: `import_tool_output --run-id <RUN> --tool nuclei --path nuclei.jsonl` creates tool findings
   (proposed, normal dedupe and affected URLs). `--tool ffuf` (file from `-of json`) and `--tool katana`
   (from `-jsonl`) add the URLs to the coverage surface and the crawl frontier; run `browser_crawl` or
   `coverage_status` next. Out-of-scope URLs are dropped and counted. The file must be inside the work folder.
5. Then `recheck_scanner_findings` and `triage_finding` for the tool findings, as in `airt-autonomous`.

## Never

- Run a tool with your client's own shell, or point it at anything out of scope.
- Use a tool to exploit beyond proof: no shell, file read or write, data dump, or password cracking.
- Tell a tool where to send callbacks, or install or update tools or templates during a run.
- Echo credentials: pass none to a tool; sessions stay in AIRT.
