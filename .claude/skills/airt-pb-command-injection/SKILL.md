---
name: airt-pb-command-injection
description: Test playbook for command injection in AIRT runs. Use for parameters named cmd, exec, command, ping, host, ip, domain, filename or process, diagnostic and convert endpoints, shell-style errors, report and export generators, and commix tool results.
---

# OS command injection

Closes: `command_injection`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Parameters that look handed to a program: `cmd`, `exec`, `command`, `ping`, `host`, `ip`, `domain`, `address`, `filename`, `target`; features named ping, traceroute, convert, export, backup, nslookup, scan, thumbnail.
- Shell-style errors (`sh:`, `command not found`), a response that echoes program output, or timing that follows the input.
- Node stacks with child-process helpers, PHP `system` style endpoints, Java process builders, Windows `cmd` hosts.

## Families
- `separator_chaining` (Separator chaining): Append a second command with a harmless marker after a command separator. Shapes: `;echo airt7x1`; `&& echo airt7x1`; `| echo airt7x1`; `& echo airt7x1` on Windows. Read: your marker in the output after a separator is a hit; the marker only echoed back as input is a miss; a changed error with no marker is ambiguous.
- `substitution` (Command substitution): The value is placed inside a shell string where substitution expands. Shapes: `$(echo airt7x1)`; a backtick form of the same; `%0aecho airt7x1` newline form. Read: the evaluated result of a harmless substitution in the output is a hit; the literal text is a miss; a changed status alone is ambiguous.
- `time_differential` (Time differential): A short sleep, three trials against a zero-delay control; no long delays. Shapes: `;sleep 2`; `& ping -n 3 127.0.0.1` on Windows; `$(sleep 2)`. Read: delay trials that track the requested delay against a zero control are a hit; overlapping timings are a miss; one slow trial is ambiguous, so repeat three times.
- `argument_injection` (Argument injection): No shell, but input becomes an argument to a program: a leading dash adds an option. Shapes: a value starting with `-`; `--version` as the whole value; `--help` to confirm the program. Read: a changed option effect, such as extra output or an error naming the option, is a hit; the dash treated as plain data is a miss; a generic error is ambiguous.
- `oob_callback` (Out-of-band callback): Only when a listener host is in scope; the callback carries a unique marker. Shapes: `;nslookup marker.listener.test`; an in-scope HTTP fetch of a unique path. Read: a callback carrying your unique marker is a hit; no callback in a fair wait is a miss; a callback without the marker is ambiguous.
- `output_channel` (Output channel check): Where the output surfaces: the response, a file served elsewhere, an email or an error. Shapes: read the body, then the page that shows the result of the job. Read: the output found in the response, a served file, an email or an error ties the sink to the input; no channel found is a miss, not proof of safety.

## Proof
- Output that only execution produces: a unique marker echoed back, or an identity command's output, absent from the control; or three non-overlapping timing sets; or an in-scope callback. An accepted payload alone is not execution.
- Control: the normal value, then the same value plus a harmless suffix that has no meta characters.
- Tags: CWE-78, CWE-77, OWASP A03:2021. Typical `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8).

## Traps
- A reflected payload without execution. A time delay from a slow endpoint (use the control). A WAF block that looks like an error.
- `exec` or `eval` over a static string is not exploitable. A tool hit (commix) is a lead until a manual request reproduces it. DNS-only callbacks are weak.

## Chain ideas
- Code execution to local files and cloud credentials (prove with one identity command, nothing more). `file_upload` or `ssti` feeding the same sink. `prototype_pollution` into child-process options.

## Safe limits
- Identity command or marker echo only, once. No reverse shells, persistence, file writes, data reads, long sleeps, resource-heavy or destructive commands.
- The toolbelt's commix runs through run_shell with AIRT's flags, at low level; its output is imported as a command_injection lead.
