# AIRT tools setup

The sealed runner for shell commands, the pentest toolbelt, Burp, ZAP and newman. All of it is optional. [Back to the README](../README.md).

## Sealed runner (recommended for autonomous runs)

By default `run_shell` runs on your computer and only sets `HTTP_PROXY`/`HTTPS_PROXY`, so a program that ignores
proxy settings can still open a direct connection. The sealed runner runs each command in a Docker container whose
only network path is AIRT's scope proxy. It is optional and needs Docker (Docker Desktop with the WSL 2 backend on
Windows).

```powershell
.\setup.ps1 -Runner               # builds the image airt-runner:1 from runner\Dockerfile
.\setup.ps1 -Runner -Toolbelt     # the same, plus the Linux toolbelt binaries in the image
```

On macOS and Linux: `./setup.sh --runner` (with `AIRT_TOOLBELT=1` for the tools). Then turn it on in `config.yaml`:

```yaml
runner: {mode: docker, image: "airt-runner:1", memory: "2g", cpus: 2, pids: 512}
```

`mode: host` (the default) is the behaviour described everywhere else. AIRT finds `docker` from `runner.docker`
(or `AIRT_RUNNER_DOCKER`), then PATH, then `C:\Program Files\Docker\Docker\resources\bin\docker.exe`. It never pulls
an image when it runs a command; only the build pulls the base image. `runner/Dockerfile` pins the base by digest;
to use another base pass `--build-arg PYTHON_BASE=python:3.12-slim@sha256:<digest>`. Every pinned version is listed
under [Pinned versions](#pinned-versions).
To demand the runner for a run, add `isolation: required` to the manifest: `autonomy: {mode: full, isolation: required}`.

What AIRT does for each run:
- Creates the Docker network `airt-sealed-<hash>` with `--internal` (no route out) and refuses to use an existing one
  that is not internal.
- Per command, starts a relay container on that network and on the default bridge. The relay is a small Python
  script in the image (nothing is downloaded when it starts); it forwards one TCP port to the scope proxy on the host
  (`host.docker.internal:<port>`) and nothing else. The scope proxy listens on `127.0.0.1` (Docker Desktop reaches host
  loopback as `host.docker.internal`) or, on Linux, on the docker bridge gateway address. It never listens on `0.0.0.0`.
- Runs the command with `docker run --rm --pull never`, on the sealed network only, with `--cap-drop ALL`,
  `--security-opt no-new-privileges`, `--read-only` plus `--tmpfs /tmp`, user `1000:1000`, and the configured
  memory, CPU and process limits. The only mount is the run's work folder as `/work`; no ports, no docker socket,
  no kit, data or home folder. The environment is the proxy variables (pointing at the relay), an empty `NO_PROXY`,
  `HOME=/work` and `PYTHONIOENCODING`. A timeout runs `docker kill`.
- Runs commands with `/bin/sh -c` (or an argv array with `shell: none`). PowerShell and cmd are host-mode only.
  Toolbelt tools resolve to the image's `/opt/airt/tools/<name>`; the proxy flag, rate cap and forbidden-flag
  refusals are the same. The image carries `sslscan` as a recon dependency, which the recon operations run. The toolbelt
  catalog has no container path for it, so `sslscan` and the tools the image does not carry (jwt_tool, commix)
  answer `tool_unavailable` through `run_shell`.
- Removes the run's containers and network at `complete_run`, `stop` and `runner_cleanup`. `doctor` reports docker,
  the daemon, the image, leftovers and the last self-test.
- Records `isolation: docker` or `host` for every command in the evidence and events, and the report's "Scope and
  methodology" table says which mode the run used.

If docker mode is configured, or the manifest requires isolation, and docker, its daemon or the image is missing, nothing
runs: `run_shell` answers `isolation_unavailable`. AIRT never falls back to the host. A run with `isolation: required`
also needs a passing `runner_selftest` from the last 24 hours with the current image (`selftest_required` otherwise). The
self-test starts the same sealed container and checks that (1) a direct TCP connect to `1.1.1.1:443` fails, (2) a direct
connection to an out-of-scope host name fails, (3) a request through the proxy to an out-of-scope URL gets AIRT's 403,
and (4) the in-scope target answers through the proxy. It costs one GET to the target and none of the run's budget.

What it does not do: Docker's embedded resolver can still answer DNS queries from inside the container. Host-side
ops (the browser, ZAP, Burp, `send_request`) are not in the container; they have their own scope checks. HTTPS is
checked by origin, not by path. On Linux the work folder must be writable by uid 1000, and a host firewall may need to
allow the docker bridge to reach the scope proxy. Anything a tool writes to `/work` stays on your disk.

## Pentest toolbelt (optional)

`.\setup.ps1 -Toolbelt` installs sqlmap, arjun and wafw00f into the venv (`commix` is not installed: the installer
reports it as separately managed, and you install it yourself), and downloads
ffuf, nuclei, katana, and dalfox from their official GitHub releases into `tools\`, checking
each file against the SHA-256 committed with its pin. `doctor` shows which tools it finds. The
model runs them through `run_shell --shell none --argv ...`; AIRT adds the proxy flag, a rate
limit (20 requests a second by default, `autonomy.tool_rate_max`), and nuclei's
`-no-interactsh`, so nothing calls out to a third-party server. `import_tool_output` feeds
nuclei results into findings and ffuf or katana results into the coverage list. Network tools
(nmap, Wireshark) aren't supported: they get around the scope proxy. In the sealed runner the tools come from the
image (`setup.ps1 -Runner -Toolbelt`; nuclei's templates are not baked in, pass `-t` a folder inside the work folder).

## Burp Community and computer control

Set the proxy in `config.yaml`:

```yaml
burp:
  proxy: "http://127.0.0.1:8080"
  chain: true
  ca_cert: "file:burp-ca.der"   # Burp > Proxy > Options > Import / export CA certificate
```

With `chain: true`, AIRT checks scope first and then sends `send_request`, `run_shell`, and browser
traffic through Burp, so it all shows up in Burp's HTTP history. If Burp isn't answering,
AIRT sends direct and says so in the result (`via_burp: false`). To give the model Burp's view of
the site, select items in HTTP history or the site map, choose **Save items**, and ask the model to
import the file (`burp_import_items`).

**HAR import.** Browser DevTools (Network > Save all as HAR) and most proxies export HAR 1.2. Ask the
model to import the file (`import_har --run-id <RUN> --path <file.har>`). AIRT keeps only in-scope
entries, withholds Cookie, Authorization, Set-Cookie values and secret-looking query or form
values before anything is written, counts duplicates and malformed entries, and refuses files over
50 MB or 20000 entries. The exchanges are observations: replay them with `send_request`. The file
must sit outside the AIRT data directory.

Some steps only exist in a GUI: Repeater, Intruder in Community, ZAP's report export, or a page
that needs a human-like interaction. When AIRT can't do a step, it says so with a
`handoff_hint`. The model calls `request_handoff`, which returns exact instructions and a drop
folder. The orchestrator does the step with its computer-control tools, saves screenshots and
exports there, and calls `submit_handoff`. AIRT ingests them as evidence. The instructions always
forbid touching the window titled **AIRT approval** and typing any credentials.

## Scanner setup

**OWASP ZAP**
1. Start ZAP, either `zap.bat -daemon -port 8081` or the GUI. Burp often holds 8080, so pick
   another port.
2. Copy the API key from **Tools > Options > API**.
3. Put both in `config.yaml` (`zap: {addr: "http://127.0.0.1:8081", apikey: "env:ZAP_API_KEY"}`),
   or set `AIRT_ZAP_ADDR` and `AIRT_ZAP_APIKEY`.
4. `.\airt.ps1 doctor` should say ZAP answered on 8081. A wrong key shows up as `zap_auth_failed`.

**Burp Suite Professional:** enable the REST API (**Settings > Suite > REST API**, default port
1337) and set `burp.addr`. **Community:** set `burp.proxy` as above; `doctor` reports
"Burp Community detected (proxy only)".

**newman:** `npm i -g newman`, then give the model your collection file. Before a live run AIRT reads the
collection: every request URL must be in scope after the collection's own variables are filled in, and a script
that sends requests (`sendRequest`) is refused. Newman then runs behind the scope proxy, so a URL that a script
changes at run time meets the same check, and redirects are reported, not followed.

## Pinned versions

Every tool in the runner image has a version that is written down. `scripts/gen_docs.py` builds this table from
the files named in its last column, and CI fails when the table and the files differ. The versions actually
installed in a built image are in the bill of materials attached to each release (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

<!-- pins:start -->

| Tool | Version | Pinned in |
|---|---|---|
| Base image `python:3.12-slim` | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `runner/Dockerfile` |
| `sqlmap` | 1.10.11 (PyPI) | `airt/toolbelt.py` (`PIP_PINS`) |
| `arjun` | 2.2.7 (PyPI) | `airt/toolbelt.py` (`PIP_PINS`) |
| `wafw00f` | 2.4.2 (PyPI) | `airt/toolbelt.py` (`PIP_PINS`) |
| `ffuf` | v2.3.0 (GitHub release of ffuf/ffuf, checked against the SHA-256 committed with the pin) | `airt/toolbelt.py`, `runner/fetch_tools.py` (`RELEASES`) |
| `nuclei` | v3.11.1 (GitHub release of projectdiscovery/nuclei, checked against the SHA-256 committed with the pin) | `airt/toolbelt.py`, `runner/fetch_tools.py` (`RELEASES`) |
| `katana` | v1.9.0 (GitHub release of projectdiscovery/katana, checked against the SHA-256 committed with the pin) | `airt/toolbelt.py`, `runner/fetch_tools.py` (`RELEASES`) |
| `dalfox` | v3.3.0 (GitHub release of hahwul/dalfox, checked against the SHA-256 committed with the pin) | `airt/toolbelt.py`, `runner/fetch_tools.py` (`RELEASES`) |
| `nmap` | Debian package `nmap` 7.95+dfsg-3 (exact), from the Debian archive of 2026-12-03 | `airt/catalog/recon.yaml` |
| `sslscan` | Debian package `sslscan` 2.1.5-1 (exact), from the Debian archive of 2026-12-03 | `airt/catalog/recon.yaml` |
| `dig` | Debian package `bind9-dnsutils` 1:9.20.30-1~deb13u1 (exact), from the Debian archive of 2026-12-03 | `airt/catalog/recon.yaml` |
| `iptables` | Debian package `iptables` 1.8.11-2 (exact), from the Debian archive of 2026-12-03 | `airt/catalog/recon.yaml` |
| `ip` | Debian package `iproute2` 6.15.0-1 (exact), from the Debian archive of 2026-12-03 | `airt/catalog/recon.yaml` |
| `jwt_tool` | not installed by AIRT: the analyst installs it on the host | - |
| `commix` | not installed by AIRT: the analyst installs it on the host | - |
| Python packages of AIRT | 29 exact pins, every file with its SHA-256 | `requirements.lock` |

<!-- pins:end -->
