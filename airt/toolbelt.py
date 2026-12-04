"""Pentest toolbelt: real web-testing tools run through `run_shell` (shell none, argv) and kept inside AIRT's
scope proxy. The catalog is airt/catalog/toolbelt.yaml (every flag there was checked against the tool's own
documentation; the source is written next to each tool).

What AIRT does for a known tool:
  * refuses forbidden flags (`tool_flag_forbidden`), including abbreviations of them for tools whose parser
    accepts abbreviated long flags;
  * scope-checks every URL it can see (`out_of_scope`): flag values, positional targets, and every line of a
    target file that sits inside the run's work folder;
  * injects the scope-proxy flag (or relies on the HTTP(S)_PROXY variables run_shell sets for tools without
    one), the required flags (for example nuclei -no-interactsh) and a default rate limit, capped by the
    manifest's autonomy.tool_rate_max (default 20 requests per second);
  * records the final argv and the list of injections in the evidence and the event log (`toolbelt.injected`).
Direct-connection tools (sslscan) connect themselves: only an in-scope host:port is accepted and the result says
`direct_connection: true`, because the proxy cannot see that traffic.
A powershell or cmd command that invokes a known tool is refused (`use_argv`) with the exact argv to send instead.

Also here: `import_tool_output` (nuclei -jsonl, ffuf -of json, katana -jsonl into findings, surface and
frontier), the doctor entries, and the opt-in installer (`python -m airt.toolbelt install`).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import coverage, evidence, findings, redact
from .common import OpError, data_root, kit_root
from .ops import op
from .scope import load_manifest
from .store import Store

CATALOG_FILE = Path(__file__).resolve().parent / "catalog" / "toolbelt.yaml"
DEFAULT_RATE_MAX = 20
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
PYTHONS = ("python", "python3", "py", "pythonw")
EXTS = (".exe", ".cmd", ".bat", ".py", ".ps1", ".sh")
_CATALOG: dict | None = None


def catalog() -> dict:
    global _CATALOG
    if _CATALOG is None:
        _CATALOG = yaml.safe_load(CATALOG_FILE.read_text(encoding="utf-8"))["tools"]
    return _CATALOG


def tools_dir() -> Path:
    return kit_root() / "tools"


def path_dirs() -> list[str]:
    """Where run_shell looks for tools besides PATH: <kit>/tools/, its sub folders (git clones), and the folder
    of the running interpreter (console scripts of pip-installed tools in the venv)."""
    out = []
    t = tools_dir()
    if t.is_dir():
        out.append(str(t))
        out += [str(p) for p in sorted(t.iterdir()) if p.is_dir()]
    out.append(str(Path(sys.executable).resolve().parent))
    return out


def search_path() -> str:
    return os.pathsep.join(path_dirs() + [os.environ.get("PATH", "")])


def find(name: str) -> list[str] | None:
    """argv prefix that starts the tool, or None when it is not installed."""
    spec = catalog()[name]
    sp = search_path()
    for b in spec.get("binaries", []):
        p = shutil.which(b, path=sp)
        if p:
            return [p]
    for rel in spec.get("detect", []):
        p = tools_dir() / rel
        if p.is_file():
            return [sys.executable, str(p)] if p.suffix == ".py" else [str(p)]
    return None


def _base(arg0: str) -> str:
    b = Path(str(arg0).replace("\\", "/")).name.lower()
    for e in EXTS:
        if b.endswith(e):
            return b[: -len(e)]
    return b


def identify(argv: list[str]) -> tuple[str, int] | None:
    """(tool, number of leading argv items that name the program) for a known tool, else None."""
    if not argv:
        return None
    base = _base(argv[0])
    for name, spec in catalog().items():
        if base in spec.get("binaries", []):
            return name, 1
    if base in PYTHONS:
        rest = argv[1:]
        if len(rest) >= 2 and rest[0] == "-m":
            for name, spec in catalog().items():
                if spec.get("python_module") == rest[1]:
                    return name, 3
        for i, a in enumerate(rest[:4]):
            if a.startswith("-"):
                continue
            for name, spec in catalog().items():
                if _base(a) in [_base(s) for s in spec.get("scripts", [])] or _base(a) in spec.get("binaries", []):
                    return name, i + 2
            break
    return None


def invokes_known_tool(command: str) -> tuple[str, list[str] | None] | None:
    """A shell command string that starts a known tool: (tool, best-effort argv for the hint)."""
    for seg in re.split(r"[;|&\n]+", str(command)):
        seg = seg.strip().lstrip("&").strip()
        if not seg:
            continue
        try:
            parts = shlex.split(seg)
        except ValueError:
            parts = seg.split()
        if not parts:
            continue
        if parts[0].lower() in ("call", "start", "cmd", "powershell", "pwsh") and len(parts) > 1:
            parts = parts[1:]
        ident = identify(parts)
        if ident:
            return ident[0], parts
    return None


# ----------------------------------------------------------------------------- the plan for one call
@dataclass
class Plan:
    tool: str
    prefix: list[str]
    args: list[str]
    injected: list[str] = field(default_factory=list)
    clamped: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    add_proxy: list[str] = field(default_factory=list)
    direct: bool = False
    proxy_mode: str = "flag"

    def final_argv(self, proxy_url: str) -> list[str]:
        tail = [t.replace("{proxy}", proxy_url) for t in self.add_proxy]
        return self.prefix + self.args + tail

    def summary(self, proxy_url: str = "") -> dict:
        return {"tool": self.tool, "argv": self.final_argv(proxy_url or "{proxy}"),
                "injected": self.injected + self.clamped, "direct_connection": self.direct,
                "proxy": self.proxy_mode, "notes": self.notes}


def _flag(tok: str) -> tuple[str, str | None]:
    k, eq, v = tok.lstrip("-").partition("=")
    return k, (v if eq else None)


def _num(text, what: str) -> float:
    try:
        return float(str(text))
    except ValueError:
        raise OpError(f"{what} needs a number, got '{text}'", "bad_input")


def _fmt(x: float) -> str:
    return str(int(x)) if float(x).is_integer() else f"{x:.3g}"


def _host_like(t: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9._\[\]:-]+(/.*)?", t):
        return False
    if re.fullmatch(r"\d+(\.\d+)?", t):                       # a plain number, not a host
        return False
    return "." in t or ":" in t or t.lower() == "localhost"


def _check_target(scope, value: str, what: str, tool: str) -> None:
    v = value.strip()
    url = v if SCHEME.match(v) else "https://" + v
    ok, why = scope.check_url(url)
    if not ok:
        raise OpError(f"{tool}: {what} {coverage.blank_query(url)} is out of scope ({why}); pass a full in-scope URL",
                      "out_of_scope")


def _check_file(scope, work: Path, name: str, tool: str) -> int:
    p = Path(name)
    p = p if p.is_absolute() else work / p
    try:
        p = p.resolve()
        inside = p.is_relative_to(work.resolve())
    except OSError:
        inside = False
    if not inside:
        raise OpError(f"{tool}: the target file {name} must be inside the run's work folder ({work})",
                      "tool_file_outside_work")
    if not p.is_file() or p.stat().st_size > 1_000_000:
        raise OpError(f"{tool}: target file {name} is missing or larger than 1 MB", "bad_input")
    n = 0
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[:5000]:
        line = line.strip().split(",")[0].strip().strip('"')
        if not line or line.startswith("#") or not (SCHEME.match(line) or _host_like(line)):
            continue
        _check_target(scope, line, f"line {n + 1} of {Path(name).name}:", tool)
        n += 1
    return n


def screen(argv: list[str], scope, work: Path, container: bool = False) -> Plan | None:
    """Refuse or accept a known tool's argv. None means: not a known tool (run as given). With container=True
    (the sealed runner) the tool is the image's binary (`container_path` in the catalog) and {work} is /work."""
    ident = identify(argv)
    if not ident:
        return None
    tool, n_prefix = ident
    spec = catalog()[tool]
    if container:
        if not spec.get("container_path"):
            raise OpError(f"{tool} is not in the sealed runner image (the catalog has no container_path for it)",
                          "tool_unavailable")
        prefix = [spec["container_path"]]
    else:
        prefix = find(tool)
    if prefix is None:
        raise OpError(f"{tool} is not installed. Install: {spec['install']}", "tool_unavailable")
    args = list(argv[n_prefix:])
    forb = set(spec.get("forbidden") or [])
    longs = {f for f in forb if len(f) > 2}
    prefixes = tuple(spec.get("forbidden_prefixes") or [])
    url_flags = {_flag(f)[0] for f in spec.get("url_flags") or []}
    file_flags = {_flag(f)[0] for f in spec.get("file_flags") or []}
    rate = spec.get("rate") or None
    rate_keys = {_flag(f)[0] for f in ([rate["flag"]] + list(rate.get("aliases") or []))} if rate else set()
    maxes = {_flag(k)[0]: float(v) for k, v in (spec.get("max_values") or {}).items()}
    cap = float(scope.autonomy.get("tool_rate_max", DEFAULT_RATE_MAX))
    plan = Plan(tool=tool, prefix=prefix, args=args)
    seen: set[str] = set()
    if spec.get("subcommands"):
        first = next((a for a in args if not a.startswith("-")), None)
        if first is not None and first not in spec["subcommands"] and not SCHEME.match(first) \
                and not _host_like(first) and not (work / first).exists():
            raise OpError(f"{tool}: subcommand '{first}' is not allowed (allowed: {spec['subcommands']})",
                          "tool_flag_forbidden")
    i, prev_is_flag, targets = 0, False, 0
    while i < len(args):
        tok = args[i]
        is_flag = tok.startswith("-") and len(tok) > 1 and not SCHEME.match(tok)
        if is_flag:
            key, val = _flag(tok)
            seen.add(key)
            bad = key in forb or key.startswith(prefixes) if prefixes else key in forb
            if not bad and spec.get("abbrev") and tok.startswith("--") and len(key) >= 3 and val is None:
                bad = any(f.startswith(key) and f != key for f in longs)
            if bad:
                why = ("AIRT sets the proxy itself" if "proxy" in key else
                       "it is destructive, exfiltrates, calls third-party servers, or bypasses the scope proxy")
                raise OpError(f"{tool}: flag {tok.split('=')[0]} is forbidden in the toolbelt ({why})",
                              "tool_flag_forbidden")
            takes = key in url_flags or key in file_flags or key in rate_keys or key in maxes
            if val is None and takes and i + 1 < len(args):
                val, vi = args[i + 1], i + 1
            else:
                vi = None
            if key in url_flags and val is not None:
                for part in re.split(r"[,\s]+", val):
                    if part:
                        _check_target(scope, part, f"{tok.split('=')[0]} value", tool)
                        targets += 1
            elif key in file_flags and val is not None:
                targets += _check_file(scope, work, val, tool)
            elif key in rate_keys and val is not None:
                x = _num(val, tok.split("=")[0])
                new = None
                if rate["kind"] == "rps" and x > cap:
                    new = cap
                elif rate["kind"] == "delay_s" and x < 1.0 / cap:
                    new = 1.0 / cap
                if new is not None:
                    args[vi if vi is not None else i] = _fmt(new) if vi is not None else f"{tok.split('=')[0]}={_fmt(new)}"
                    plan.clamped.append(f"{tok.split('=')[0]} {_fmt(x)} -> {_fmt(new)} (autonomy.tool_rate_max {_fmt(cap)}/s)")
            elif key in maxes and val is not None and _num(val, tok.split("=")[0]) > maxes[key]:
                new = maxes[key]
                args[vi if vi is not None else i] = _fmt(new) if vi is not None else f"{tok.split('=')[0]}={_fmt(new)}"
                plan.clamped.append(f"{tok.split('=')[0]} {val} -> {_fmt(new)} (toolbelt limit)")
            elif val is not None and SCHEME.match(val):
                _check_target(scope, val, f"{tok.split('=')[0]} value", tool)
            if vi is not None:
                i += 1
            prev_is_flag = val is None and vi is None
        else:
            if SCHEME.match(tok):
                _check_target(scope, tok, "target", tool)
                targets += 1
            elif spec["positional"] == "host_port":
                _check_direct(scope, tok, tool)
                targets += 1
            elif spec["positional"] in ("url", "file_or_url") and not prev_is_flag:
                p = Path(tok) if Path(tok).is_absolute() else work / tok
                if p.exists() and spec["positional"] == "file_or_url":
                    targets += _check_file(scope, work, tok, tool)
                elif _host_like(tok) and not p.exists():
                    _check_target(scope, tok, "target", tool)
                    targets += 1
            prev_is_flag = False
        i += 1
    if spec["positional"] == "host_port" and not targets:
        raise OpError(f"{tool} needs an in-scope host:port to scan", "bad_input")
    plan.args = args
    # injections: required flags, rate default, TLS, proxy
    for r in spec.get("required") or []:
        r = r.replace("{work}", "/work" if container else str(work))
        if _flag(r)[0] not in seen:
            plan.args.append(r)
            plan.injected.append(r)
    if rate and not (rate_keys & seen):
        d = float(rate["default"])
        d = min(d, cap) if rate["kind"] == "rps" else max(d, 1.0 / cap)
        plan.args += [rate["flag"], _fmt(d)]
        plan.injected.append(f"{rate['flag']} {_fmt(d)}")
    if not rate:
        plan.notes.append("this tool has no rate-limit flag; it runs once with the options given")
    flags = spec.get("tls_insecure") or [] if not scope.tls_verify else spec.get("tls_secure") or []
    for f in flags:
        plan.args.append(f)
        plan.injected.append(f)
    px = spec.get("proxy")
    if isinstance(px, dict):
        plan.add_proxy = [px["flag"], px["value"]]
        plan.injected.append(f"{px['flag']} <scope proxy>")
    elif px == "direct":
        plan.direct, plan.proxy_mode = True, "none (direct connection)"
        plan.notes.append("connects itself: the scope proxy cannot see this traffic; the host:port was checked")
    elif px == "offline":
        plan.proxy_mode = "none (offline mode only: AIRT refuses its network flags)"
    else:
        plan.proxy_mode = "environment (HTTP_PROXY/HTTPS_PROXY set by run_shell)"
    return plan


def _check_direct(scope, token: str, tool: str) -> None:
    t = token.strip()
    m = re.fullmatch(r"(?:\[([0-9a-fA-F:]+)\]|([A-Za-z0-9._-]+))(?::(\d{1,5}))?", t)
    if not m:
        raise OpError(f"{tool}: '{t}' is not a host or host:port", "bad_input")
    host, port = (m.group(1) or m.group(2)), int(m.group(3) or 443)
    origin = f"https://{host}" + ("" if port == 443 else f":{port}")
    ok = any(o == f"https://{host}:{port}" or o == origin or o == f"http://{host}:{port}" for o in scope.origins)
    if not ok:
        raise OpError(f"{tool}: {host}:{port} is not an in-scope origin; this tool connects directly so AIRT only "
                      "allows approved host:port pairs", "out_of_scope")


def use_argv_error(tool: str, parts: list[str] | None, command: str) -> OpError:
    argv = parts or [tool]
    hint = json.dumps({"shell": "none", "argv": argv})
    return OpError(f"{tool} is a toolbelt tool: run it with shell 'none' and an argv array so AIRT can add the proxy, "
                   f"rate limit and required flags. hint: {hint}", "use_argv")


# ----------------------------------------------------------------------------- doctor
def _version(prefix: list[str], spec: dict) -> str:
    try:
        p = subprocess.run(prefix + list(spec.get("version_args") or ["--version"]), capture_output=True, text=True,
                           timeout=2, stdin=subprocess.DEVNULL, errors="replace")
        text = (p.stdout or p.stderr or "").strip().splitlines()
        return (text[0] if text else "no version output")[:80]
    except subprocess.TimeoutExpired:
        return "version check timed out"
    except OSError as e:
        return f"cannot start ({type(e).__name__})"


def doctor_entries() -> list[dict]:
    out = []
    for name, spec in catalog().items():
        prefix = find(name)
        if prefix:
            out.append({"name": f"toolbelt:{name}", "ok": True,
                        "detail": f"found {prefix[-1]} ({_version(prefix, spec)})"})
        else:
            out.append({"name": f"toolbelt:{name}", "ok": False, "detail": f"missing. Install: {spec['install']}"})
    return out


# ----------------------------------------------------------------------------- import_tool_output
MAX_IMPORT = 20_000_000
SEVERITIES = {"info": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}


def _work_file(store: Store, run_id: str, path: str) -> Path:
    work = (store.data_root / "workspace" / run_id).resolve()
    p = Path(str(path))
    p = (p if p.is_absolute() else work / p).resolve()
    if not p.is_relative_to(work):
        raise OpError(f"{path} is outside the run's work folder ({work}); write the tool output there", "bad_input")
    if not p.is_file():
        raise OpError(f"{path} does not exist in the run's work folder", "bad_input")
    if p.stat().st_size > MAX_IMPORT:
        raise OpError("the file is larger than 20 MB", "bad_input")
    return p


def _jsonl(text: str) -> tuple[list[dict], int]:
    rows, bad = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
            if isinstance(d, dict):
                rows.append(d)
                continue
        except ValueError:
            pass
        bad += 1
    return rows, bad


def _import_nuclei(store, scope, run, run_id: str, rows: list[dict]) -> dict:
    made = merged = dropped = families = 0
    for r in rows:
        info = r.get("info") or {}
        url = str(r.get("matched-at") or r.get("host") or "")
        if url and not SCHEME.match(url):
            url = "https://" + url
        cwe = ""
        cl = (info.get("classification") or {}).get("cwe-id")
        if isinstance(cl, str):
            cl = [cl]
        if cl:
            cwe = findings._norm_cwe(str(cl[0]))
        ev = evidence.store_json(store.data_root, {"tool": "nuclei", "record": r}, adapter="nuclei", run_id=run_id,
                                 row_id="", environment=scope.environment, build=run["build"],
                                 account_alias="anonymous", extra={"author": "tool"})
        with store.tx():
            store.insert("evidence", {k: ev[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                         "row_id", "ts_utc")}, replace=True)
            if url and scope.check_url(url)[0]:       # depth floors: the run counts as the families nuclei declares
                families += coverage.record_tool_attempts(store, run_id, "nuclei", [url], ev["id"])
        f = findings.record_finding(store, run_id, source="tool", adapter="nuclei", live_or_fixture="live",
                                    title=str(info.get("name") or r.get("template-id") or "nuclei finding"),
                                    severity=SEVERITIES.get(str(info.get("severity", "")).lower(), ""), cwe=cwe,
                                    url=url, tool_ref=str(r.get("template-id") or ""), evidence_id=ev["id"],
                                    scope=scope, merge_duplicates=True, method="GET")
        if f.get("dropped"):
            dropped += 1
        elif f.get("merged"):
            merged += 1
        else:
            made += 1
    return {"findings": made, "duplicates_merged": merged, "out_of_scope_dropped": dropped,
            "family_attempts_recorded": families}


def _surface_items(tool: str, data) -> list[tuple[str, str]]:
    items = []
    if tool == "ffuf":
        for r in (data.get("results") or []) if isinstance(data, dict) else []:
            if isinstance(r, dict) and r.get("url"):
                items.append(("GET", str(r["url"])))
    else:
        for r in data:
            req = r.get("request") or {}
            url = req.get("endpoint") or r.get("url") or ""
            if url:
                items.append((str(req.get("method") or "GET").upper(), str(url)))
    return items


@op(("run_id", "tool", "path"), (),
    "Import a pentest tool's output file from the run's work folder: tool=nuclei (-jsonl: findings, source tool, "
    "proposed, normal dedupe and affected URLs), tool=ffuf (-of json) or tool=katana (-jsonl): URLs join the "
    "coverage surface and the crawl frontier. Out-of-scope URLs are dropped and counted. Passive.")
def import_tool_output(run_id, tool, path):
    tool = str(tool).strip().lower()
    if tool not in ("nuclei", "ffuf", "katana"):
        raise OpError("tool must be nuclei, ffuf or katana", "bad_input")
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        p = _work_file(store, run_id, path)
        text = p.read_text(encoding="utf-8", errors="replace")
        out = {"run_id": run_id, "tool": tool, "file": p.name}
        if tool == "ffuf":
            try:
                data = json.loads(text)
            except ValueError:
                raise OpError("ffuf output must be the JSON file written by -of json -o <file>", "bad_input")
            rows, bad = [], 0
        else:
            rows, bad = _jsonl(text)
            data = rows
        out["records"] = len(rows) if tool != "ffuf" else len((data or {}).get("results") or [])
        out["unparsable_lines"] = bad
        if tool == "nuclei":
            out.update(_import_nuclei(store, scope, run, run_id, rows))
        else:
            items = _surface_items(tool, data)
            inside = [(m, u) for m, u in items if scope.check_url(u)[0]]
            out["out_of_scope_dropped"] = len(items) - len(inside)
            out.update(coverage.add_urls(store, scope, run_id, inside, tool))
        store.emit(run_id, "toolbelt.import", {k: v for k, v in out.items() if k != "run_id"})
        return redact.scrub(out)
    finally:
        store.close()


# ----------------------------------------------------------------------------- installer (opt-in)
PIP_PINS = {"sqlmap": "sqlmap==1.10.11", "arjun": "arjun==2.2.7", "wafw00f": "wafw00f==2.4.2"}
# Every tool is one file of one named release (never "latest"), and the file's SHA-256 is committed here: a
# download that is not that exact file is refused. scripts/gen_docs.py lists the tags in docs/TOOLS.md.
DOWNLOAD = "https://github.com/{repo}/releases/download/{tag}/{name}"
ALLOWED_HOSTS = ("github.com",)
RELEASES = {
    "ffuf": {"repo": "ffuf/ffuf", "tag": "v2.3.0", "assets": {
        "windows-amd64": ("ffuf_2.3.0_windows_amd64.zip",
                          "091c8a22d0c7fbe07d343b3ae2c213dbd37b38a8a2ed40631fcd3128ea1764fb"),
        "linux-amd64": ("ffuf_2.3.0_linux_amd64.tar.gz",
                        "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb"),
        "macos-arm64": ("ffuf_2.3.0_macOS_arm64.tar.gz",
                        "891e6358f7c72c951ce6fcef82a3736e91b34034e95edbd305505c9d31cfff13"),
        "macos-amd64": ("ffuf_2.3.0_macOS_amd64.tar.gz",
                        "c1d1a0320b299d2c7f3a62163b336fe861954ea865bab13b9e80f128eb985997"),
    }},
    "nuclei": {"repo": "projectdiscovery/nuclei", "tag": "v3.11.1", "assets": {
        "windows-amd64": ("nuclei_3.11.1_windows_amd64.zip",
                          "bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2"),
        "linux-amd64": ("nuclei_3.11.1_linux_amd64.zip",
                        "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"),
        "macos-arm64": ("nuclei_3.11.1_macOS_arm64.zip",
                        "7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0"),
        "macos-amd64": ("nuclei_3.11.1_macOS_amd64.zip",
                        "75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a"),
    }},
    "katana": {"repo": "projectdiscovery/katana", "tag": "v1.9.0", "assets": {
        "windows-amd64": ("katana_1.9.0_windows_amd64.zip",
                          "9e74ba15955c6dcff1548d027f0b2bbad9addffba2c6817cc2a237754d6e62bd"),
        "linux-amd64": ("katana_1.9.0_linux_amd64.zip",
                        "143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f"),
        "macos-arm64": ("katana_1.9.0_macOS_arm64.zip",
                        "6e5c8eeb91ae5db71a11f8fb1dac17b3ae08d6b6cbeb1bc90ae014d564f57d3a"),
        "macos-amd64": ("katana_1.9.0_macOS_amd64.zip",
                        "a493cdaceb10c4e86a86aec16d74f737ba9c7f8f4a1e67ad86708465c6a3a385"),
    }},
    "dalfox": {"repo": "hahwul/dalfox", "tag": "v3.3.0", "assets": {
        "windows-amd64": ("dalfox-v3.3.0-windows-x86_64.zip",
                          "b0f2b260c1f3f1a4bdfe6784c21e0029e073db7be1d9afc64642420603adbff4"),
        "linux-amd64": ("dalfox-v3.3.0-linux-x86_64.tar.gz",
                        "7b6deb400cda5a100b7a8978e46ef974133df61e9ad1df5ed014c37093037a1c"),
        "macos-arm64": ("dalfox-v3.3.0-macos-aarch64.tar.gz",
                        "081501f630d6df2bd83b8cdd98e9c2426f86025c0d14c4e8aff7193ec296818d"),
        "macos-amd64": ("dalfox-v3.3.0-macos-x86_64.tar.gz",
                        "9950048715a895c717545549fe9732c2e5dc059978c62238d506c03895ece9b8"),
    }},
}


def platform_key() -> str:
    import platform
    sysname = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}.get(platform.system(), "linux")
    m = platform.machine().lower()
    return f"{sysname}-{'arm64' if m in ('arm64', 'aarch64') else 'amd64'}"


def _fetch(url: str) -> bytes:
    p = urlsplit(url)
    if p.scheme != "https" or (p.hostname or "") not in ALLOWED_HOSTS:
        raise OpError(f"refusing to download from {url}: only https GitHub release hosts are allowed", "bad_input")
    req = urllib.request.Request(url, headers={"User-Agent": "airt-toolbelt-installer", "Accept": "*/*"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=120) as r:                     # noqa: S310 (host checked above)
        return r.read()


def check_digest(data: bytes, name: str, pinned: str) -> str:
    """Return the sha256 of data when it is the pinned one; raise ValueError otherwise (the installer then
    refuses, and nothing is written)."""
    got = hashlib.sha256(data).hexdigest()
    if got != pinned:
        raise ValueError(f"checksum mismatch for {name}: pinned {pinned}, downloaded {got}")
    return got


def _extract(data: bytes, name: str, binary: str, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    want = {binary, binary + ".exe"}
    if name.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(data))
        for m in z.namelist():
            if Path(m).name in want:
                out = dest / Path(m).name
                out.write_bytes(z.read(m))
                return out
    else:
        t = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        for m in t.getmembers():
            if m.isfile() and Path(m.name).name in want:
                out = dest / Path(m.name).name
                out.write_bytes(t.extractfile(m).read())
                out.chmod(0o755)
                return out
    raise ValueError(f"{name} does not contain {binary}")


def install_release(tool: str, dest: Path, fetch=None, plat: str | None = None, log=print) -> Path:
    """Download one Go tool from its official GitHub release and check it against the SHA-256 pinned in RELEASES
    before anything is written. Raises ValueError when the file is not the pinned one."""
    fetch = fetch or _fetch
    spec = RELEASES[tool]
    plat = plat or platform_key()
    if plat not in spec["assets"]:
        raise ValueError(f"{tool}: no pinned release file for {plat}")
    name, pinned = spec["assets"][plat]
    url = DOWNLOAD.format(repo=spec["repo"], tag=spec["tag"], name=name)
    log(f"  download {url}")
    blob = fetch(url)
    digest = check_digest(blob, name, pinned)
    out = _extract(blob, name, tool, dest)
    log(f"  verified sha256 {digest[:16]}... -> {out}")
    return out


def install(only=None, dest: Path | None = None, log=print) -> int:
    dest = dest or tools_dir()
    names = list(only) if only else [*PIP_PINS, *RELEASES]
    failed = 0
    pins = [PIP_PINS[n] for n in names if n in PIP_PINS]
    if pins:
        log(f"pip install {' '.join(pins)} (PyPI; versions pinned)")
        if subprocess.run([sys.executable, "-m", "pip", "install", *pins]).returncode:
            failed += 1
    for n in [x for x in names if x in RELEASES]:
        log(f"{n}:")
        try:
            path = install_release(n, dest, log=log)
            if n == "nuclei":
                log("  nuclei -update-templates (downloads https://github.com/projectdiscovery/nuclei-templates once)")
                subprocess.run([str(path), "-update-templates"], stdin=subprocess.DEVNULL, timeout=600)
        except (ValueError, OSError, OpError, subprocess.SubprocessError) as e:
            failed += 1
            log(f"  REFUSED: {e}")
    log("not installed here (see doctor for the install line): sslscan (no Windows release), jwt_tool and commix "
        "(git clone; the PyPI package named commix is a different project)")
    return 1 if failed else 0


def main(argv=None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    if argv[:1] == ["install"]:
        only = None
        if "--only" in argv:
            only = [x for x in argv[argv.index("--only") + 1].split(",") if x]
        return install(only)
    if argv[:1] == ["status"]:
        print(json.dumps(doctor_entries(), indent=1))
        return 0
    print("usage: python -m airt.toolbelt install [--only ffuf,nuclei,...] | status", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
