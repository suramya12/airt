"""Recon and infrastructure operations.

The model picks an operation and a target from a fixed schema. AIRT checks the target against the network scope
(airt/netscope.py), builds the command line itself from the catalog (airt/catalog/recon.yaml), runs network tools
in the gated container (airt/netgate.py), stores the raw output under its hash and returns parsed records. The
model never writes a flag, a port list entry AIRT did not check, or a wordlist.
"""
from __future__ import annotations

import ipaddress
import json
import re
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Callable
from urllib.parse import urlsplit

from . import assets, evidence, netgate, recon_parse, redact, runner, templates
from .common import OpError, data_root, now_iso, sha256_bytes
from .netscope import IN_SCOPE, PROFILES, normalize_host, parse_address
from .ops import op
from .scope import load_manifest
from .store import Store

USER_AGENT = "AIRT/recon"
MAX_NAMES = 500
MAX_PORTS_PER_ID = 100
HTTP_TIMEOUT = 8
EXCERPT = 4000


# ----------------------------------------------------------------------------- shared plumbing
class Ctx:
    def __init__(self, run_id: str):
        self.store = Store(data_root())
        try:
            self.run_id = run_id
            self.run = self.store.get_run(run_id)
            self.eng = self.store.get_engagement(self.run["engagement_id"])
            self.scope = load_manifest(self.eng["manifest_path"])
            if self.run["status"] in ("paused", "stopping", "stopped"):
                raise OpError(f"run {run_id} is {self.run['status']}; nothing runs until it is resumed",
                              "run_not_active")
            ok, why = self.scope.check_window()
            if not ok:
                raise OpError(why, "out_of_window")
        except BaseException:
            self.store.close()
            raise

    def __enter__(self) -> "Ctx":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.store.close()

    def power(self, name: str) -> Any:
        return netgate.require_power(self.store, self.run, self.scope, name)

    def spend(self, requests: int) -> None:
        """Count requests AIRT itself sends against the run's request budget."""
        limit = self.scope.budgets.get("max_requests")
        if not self.store.charge_requests(self.run_id, requests, limit):
            used = int(self.store.get_run(self.run_id)["requests_used"])
            raise netgate.refuse(self.store, self.run_id, f"request budget exhausted ({used} used, {requests} more "
                                 f"needed, limit {limit})", "budget_exhausted")

    def save(self, adapter: str, observation: dict, raw: str, covers: list[str],
             tool: dict | None = None) -> dict:
        """Store one evidence record. The raw tool output (or the requests and answers) is kept as its own file
        under its hash and named in the record; registered secrets are removed from both first. Every record has
        one: a record without what it was read from cannot be checked later."""
        if not isinstance(raw, str):
            raise OpError(f"{adapter} has no raw output to keep, so its result is not recorded", "internal_error")
        if not raw.strip():
            raw = "(the tool printed nothing)"
        values = set()
        try:
            from . import sessions
            values = sessions.redaction_values(self.store, self.run_id)
        except Exception:
            pass
        extra: dict[str, Any] = {"author": "airt", "covers": list(dict.fromkeys(covers))}
        text, withheld = redact.output(raw, values)
        stored = evidence.store_raw(self.store.data_root, text.encode("utf-8"))
        extra["raw"] = {**stored, "secrets_withheld": withheld}
        self.store.insert("evidence", {"id": stored["id"], "sha256": stored["sha256"], "path": stored["path"],
                                       "kind": "text", "adapter": adapter + ".raw", "run_id": self.run_id,
                                       "row_id": "", "ts_utc": now_iso()}, replace=True)
        observation = {**observation, "output_excerpt": text[:EXCERPT], "output_chars": len(text)}
        if tool:
            extra["tool"] = tool
        rec = evidence.store_json(self.store.data_root, observation, adapter=adapter, run_id=self.run_id, row_id="",
                                  environment=self.scope.environment, build=self.run["build"],
                                  account_alias="anonymous", extra=extra)
        self.store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                           "row_id", "ts_utc")}, replace=True)
        return rec


def catalog_tool(tool: str) -> dict | None:
    """A network tool of the runner image, one of AIRT's own programs in it, or the template scanner of the
    toolbelt (airt/catalog/recon.yaml)."""
    cat = assets.recon_catalog()
    return ((cat.get("tools") or {}).get(tool) or (cat.get("scripts") or {}).get(tool)
            or (cat.get("toolbelt") or {}).get(tool))


def tool_version(store: Store, rt: runner.Runtime, tool: str) -> str:
    """The tool's own version line, asked once per image and kept in the audit log."""
    row = store.conn.execute("SELECT payload_json FROM events WHERE type='tool.version' ORDER BY id DESC LIMIT 200")
    for r in row:
        p = json.loads(r["payload_json"])
        if p.get("image_id") == rt.image_id and p.get("tool") == tool:
            return str(p.get("version") or "")
    spec = catalog_tool(tool) or {}
    p = runner.docker(rt.binary, ["run", "--rm", "--pull", "never", "--network", "none", "--cap-drop", "ALL",
                                  "--user", "1000:1000", rt.image, spec.get("path") or tool,
                                  *(spec.get("version_args") or ["--version"])], timeout=30)
    text = ((p.stdout or "") + (p.stderr or "")).strip()
    if spec.get("version_match"):                      # a tool that prints more than its version names the line
        found = re.search(str(spec["version_match"]), text)
        return found.group(1)[:120] if found else ""
    version = next((line.strip() for line in text.splitlines() if re.search(r"\d", line)), "")[:120]
    return version


def runner_problem() -> str | None:
    """Why the recon tools cannot run on this workstation, or None. They run only in the sealed container. This
    reads the configuration alone: a Docker daemon that is not started is something the analyst fixes in a moment,
    a workstation that was never set up for the runner is not."""
    from . import runner
    if runner.config()["mode"] == "docker":
        return None
    return ("the recon tools run only in the sealed runner, and this workstation is not set up for it (set "
            "runner.mode: docker in config.yaml and build the image with setup.ps1 -Runner or setup.sh --runner)")


def gated(ctx: Ctx, tool: str, args: list[str], egress: netgate.Egress, timeout: int) -> tuple[dict, dict]:
    """Run one catalog tool behind the firewall. Returns (result, tool facts for the evidence record)."""
    spec = catalog_tool(tool)
    if not spec:
        raise OpError(f"{tool} is not in the recon tool catalog", "internal_error")
    rt = netgate.runtime()
    command = [spec["path"], *(spec.get("args") or []), *args]
    if spec.get("env"):
        command = ["/usr/bin/env", *[f"{k}={v}" for k, v in sorted(spec["env"].items())], *command]
    version = tool_version(ctx.store, rt, tool)
    if version:
        ctx.store.emit(ctx.run_id, "tool.version", {"image_id": rt.image_id, "tool": tool, "version": version})
    result = netgate.run_gated(ctx.store, ctx.run_id, egress, command, timeout, rt=rt)
    facts = {"name": tool, "version": version, "command": command, "exit_code": result["exit_code"],
             "timed_out": result["timed_out"],
             "allowed": result["allowed"], "rate": result["rate"], "firewall": result["firewall"],
             "source_address": str((result["firewall"] or {}).get("source") or "unknown"),
             "container": result["container"], "ts_utc": now_iso()}
    ctx.store.emit(ctx.run_id, "recon.tool", {"tool": tool, "exit_code": result["exit_code"],
                                              "allowed": result["allowed"][:20], "firewall": result["firewall"]})
    return result, facts


def _port_list(text: Any) -> list[int]:
    out: set[int] = set()
    for part in re.split(r"[,\s]+", str(text or "").strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m:
            raise OpError(f"ports: '{part[:20]}' is not a port or a range like 8000-8100", "bad_input")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= lo <= hi <= 65535:
            raise OpError(f"ports: '{part[:20]}' is outside 1-65535", "bad_input")
        out.update(range(lo, hi + 1))
    return sorted(out)


def _spec(ports: list[int]) -> str:
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in netgate.spans(ports))


def profile_ports(profile: str) -> list[int]:
    P = assets.recon_catalog().get("profiles") or {}
    if profile == "top100":
        return sorted(set(int(p) for p in P["top100"]))
    if profile == "top1000":
        lo, hi = P["top1000_low"]
        return sorted(set(range(int(lo), int(hi) + 1)) | {int(p) for p in P["top1000_high"]})
    lo, hi = P["full"]
    return list(range(int(lo), int(hi) + 1))


def _host_key(target: netgate.Target) -> str:
    return target.host or target.address


def _only_targets(parsed: dict, found: list, ports: list[int]) -> dict:
    """Tool output is data: an entry for an address or a port that this call did not ask about is dropped."""
    wanted, asked = {t.address for t in found}, set(ports)
    return {**parsed, "hosts": [{**h, "ports": [p for p in h["ports"] if p["port"] in asked]}
                                for h in parsed["hosts"] if h["address"] in wanted]}


def _family_runs(found: list) -> list[tuple[list[str], list]]:
    """One nmap run per address family (a run cannot mix them, and an IPv6 target needs -6): [(extra args, targets)],
    IPv4 first."""
    v4 = [t for t in found if ipaddress.ip_address(t.address).version == 4]
    v6 = [t for t in found if ipaddress.ip_address(t.address).version == 6]
    return [run for run in (([], v4), (["-6"], v6)) if run[1]]


def _joined(runs: list, outputs: list[str]) -> str:
    """The raw output of every run in one text; with two runs, a line before each says which it is."""
    if len(runs) == 1:
        return outputs[0]
    return "\n".join(f"# nmap run {n} of {len(runs)} ({'IPv6' if fam else 'IPv4'})\n{out}"
                     for n, ((fam, _), out) in enumerate(zip(runs, outputs), 1))


def _state_lists(scope, names: list[str]) -> dict:
    out: dict[str, list[str]] = {IN_SCOPE: [], "discovered_unapproved": [], "out_of_scope": []}
    for n in names:
        out[scope.net.state(n)[0]].append(n)
    return out


def _note_host(ctx: Ctx, name: str, source: str, evidence_id: str | None, detail: dict | None = None) -> str:
    """Record a host name (or an address) that recon found. In-scope ones get their HOST surface and cells."""
    is_address = parse_address(name) is not None
    assets.record(ctx.store, ctx.run_id, "address" if is_address else "host", name, "", source, evidence_id, detail)
    state = ctx.scope.net.state(name)[0]
    if state == IN_SCOPE:
        assets.host_surface(ctx.store, ctx.run_id, name, evidence_id)
    return state


# ----------------------------------------------------------------------------- third-party lookups
# The only services a lookup may go to, whatever the catalog says: the certificate log and the three storage
# endpoints. A catalog entry that names another place is refused before anything is sent.
_BUCKET = r"[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?"
LOOKUP_HOSTS = (re.compile(r"crt\.sh"), re.compile(r"api\.certspotter\.com"), re.compile(r"api\.hackertarget\.com"),
                re.compile(r"otx\.alienvault\.com"), re.compile(_BUCKET + r"\.s3\.amazonaws\.com"),
                re.compile(_BUCKET + r"\.blob\.core\.windows\.net"), re.compile(r"storage\.googleapis\.com"))


def lookup_allowed(url: Any) -> bool:
    """An https URL, default port, no user part, on one of the fixed lookup services."""
    try:
        sp = urlsplit(str(url))
        port = sp.port
    except ValueError:
        return False
    host = (sp.hostname or "").lower()
    return (sp.scheme == "https" and port in (None, 443) and "@" not in sp.netloc
            and any(p.fullmatch(host) for p in LOOKUP_HOSTS))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kw: Any) -> None:
        return None                      # a redirect is an answer to record, never a new place to go


def fetch(url: str, timeout: int = 30, limit: int = 5_000_000) -> tuple[int, str]:
    """GET a third-party URL on the fixed list (a passive source or a cloud provider endpoint). Never the target,
    and never a redirect's destination."""
    if not lookup_allowed(url):
        raise OpError(f"{urlsplit(str(url)).hostname} is not one of AIRT's lookup services", "out_of_scope")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})  # noqa: S310
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            return int(r.status), r.read(limit).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return int(e.code), e.read(limit).decode("utf-8", "replace")
    except (OSError, ValueError) as e:
        raise OpError(f"cannot reach {urlsplit(url).hostname} ({type(e).__name__})", "tool_unavailable")


FETCH: Callable[..., tuple[int, str]] = fetch


def lookup(ctx: Ctx, url: str, timeout: int = 30, limit: int = 5_000_000) -> tuple[int, str]:
    """One lookup at a third-party service. The URL comes from the catalog and is checked against the fixed list
    here, so an edited catalog cannot point a lookup anywhere else."""
    if not lookup_allowed(url):
        raise netgate.refuse(ctx.store, ctx.run_id, f"{urlsplit(str(url)).hostname} is not one of AIRT's lookup "
                             "services (the passive sources of the catalog, Amazon S3, Azure Blob, Google Cloud "
                             "Storage); nothing was sent",
                             kind="lookup")
    return FETCH(url, timeout, limit)


# ----------------------------------------------------------------------------- HTTP to the target: gated
@dataclass
class Batch:
    """What one batch of requests gave. `answers` has one entry per request: the facts of the answer, or None when
    nothing HTTP answered or the request was not sent. `sent` counts the requests that were sent: a batch stops
    early when a request's stop rule matches (runner/httpprobe.py)."""
    answers: list
    sent: int
    facts: dict
    raw: str


def request(target: netgate.Target | None, port: int, scheme: str, path: str = "/", host: str | None = None,
            address: str | None = None, **rules: Any) -> dict:
    """One GET for `probes`: to the target's checked address, with `host` (or the target's own name) in the Host
    header. `rules` are the client's `headers`, `find`, `contains` and `stop`."""
    return {"address": address or (target.address if target else ""), "port": int(port),
            "host": host or (target.host if target else None), "scheme": scheme, "path": path, **rules}


def probes(ctx: Ctx, jobs: list[dict]) -> Batch:
    """Send GET requests to already checked addresses and ports, in order, from the gated container. AIRT's own
    process sends nothing to a target: the firewall of the container allows exactly these addresses and ports,
    and its report and the request and response heads go into the evidence record."""
    egress = netgate.Egress(rate=netgate.rate_for(ctx.scope))
    for j in jobs:
        egress.allow(j["address"], int(j["port"]))
    work = ctx.store.data_root / "workspace" / ctx.run_id
    work.mkdir(parents=True, exist_ok=True)
    name = f".airt-probe-{secrets.token_hex(6)}.json"
    (work / name).write_text(json.dumps(jobs), encoding="utf-8")
    try:
        result, facts = gated(ctx, "httpprobe", [f"{runner.WORK_MOUNT}/{name}"], egress,
                              60 + len(jobs) * (HTTP_TIMEOUT + 2))
    finally:
        (work / name).unlink(missing_ok=True)
    answers: list[dict | None] = [None] * len(jobs)
    heads, sent = [], 0
    for line in str(result.get("stdout") or "").splitlines():
        if not line.startswith(PROBE_LINE):
            continue
        try:
            d = json.loads(line[len(PROBE_LINE):])
            i = int(d["index"])
        except (ValueError, KeyError, TypeError):
            continue
        if not 0 <= i < len(jobs):
            continue                                   # output is data: an entry nobody asked for is dropped
        sent = max(sent, i + 1)
        j = jobs[i]
        heads.append(f"--- request {i + 1} of {len(jobs)} to {j['address']} port {j['port']} ({j['scheme']})"
                     + chr(10) + str(d.get("transcript") or ""))
        if d.get("answered"):
            answers[i] = {k: v for k, v in d.items() if k not in ("index", "answered", "transcript")}
    if not sent:
        raise OpError("the HTTP client in the gated container sent nothing (exit code "
                      f"{result.get('exit_code')}): " + re.sub(r"\s+", " ", str(result.get("stderr") or ""))[-200:],
                      "tool_unavailable")
    return Batch(answers, sent, facts, (chr(10) * 2).join(heads))


PROBE_LINE = "AIRT_HTTP_RESULT "
HARDENING_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                     "x-frame-options", "referrer-policy", "permissions-policy")


def _public(result: dict) -> dict:
    """The facts of an answer for the record, without what only this module reads (the client's search results)."""
    return {k: v for k, v in result.items() if k not in ("found", "contained")}


# ----------------------------------------------------------------------------- 1. discover_hosts
def _source_names(src: dict, text: str, domain: str) -> list[str]:
    """The host names under `domain` in one passive source's answer, read the way the catalog says."""
    return recon_parse.crtsh(text, domain) if src.get("parse") == "crtsh" else recon_parse.names_in(text, domain)


@op(("run_id", "domain"), (),
    "Passive host discovery: list the host names under an in-scope domain from certificate transparency logs. "
    "Nothing is sent to the target; the domain name goes to the passive source. Each name is recorded in the "
    "inventory with its scope state: in_scope names can be tested, discovered_unapproved ones get no traffic until "
    "the analyst approves a scope amendment. Needs the passive_discovery power.")
def discover_hosts(run_id, domain):
    with Ctx(run_id) as ctx:
        ctx.power("passive_discovery")
        try:
            name = normalize_host(domain)
        except ValueError as e:
            raise OpError(str(e), "bad_input")
        covered = ctx.scope.net.host_state(name)[0] == IN_SCOPE or any(
            r.wildcard and r.name == name for r in ctx.scope.net.hosts)
        if not covered:
            raise netgate.refuse(ctx.store, run_id, f"{name} is not an in-scope host or the base of an in-scope "
                                 "wildcard, so AIRT will not look up its subdomains", host=name, kind="passive")
        found: dict[str, str] = {}                          # name -> the kind of source that listed it first
        used, raw_parts, failures = [], [], []
        for sid, src in (assets.recon_catalog().get("passive_sources") or {}).items():
            url = src["url"].format(domain=name)
            entry = {"source": sid, "what": src["what"], "url": url}
            try:
                status, text = lookup(ctx, url, timeout=20)
                listed = _source_names(src, text, name) if status == 200 else []
            except OpError as e:
                if e.code == "out_of_scope":
                    raise
                failures.append(e)                           # one source down does not stop the others
                used.append({**entry, "status": None, "error": str(e)[:160], "names": 0})
                raw_parts.append(f"# GET {url} -> no usable answer ({e.code})")
                continue
            used.append({**entry, "status": status, "names": len(listed)})
            raw_parts.append(f"# GET {url} -> {status}\n{text}")
            for n in listed:
                found.setdefault(n, str(src.get("kind") or "passive_dns"))
        if failures and len(failures) == len(used):
            raise failures[0]
        names = sorted(found)[:MAX_NAMES]
        by_state = _state_lists(ctx.scope, names)
        observation = {"operation": "discover_hosts", "domain": name, "sources": used, "names_total": len(found),
                       "by_state": {k: len(v) for k, v in by_state.items()}, "names": names}
        with ctx.store.tx():
            rec = ctx.save("discover_hosts", observation, "\n".join(raw_parts),
                           [assets.host_template(n) for n in by_state[IN_SCOPE]])
            for n in names:
                _note_host(ctx, n, found[n], rec["id"])
            if ctx.scope.net.host_state(name)[0] == IN_SCOPE:
                assets.note_families(ctx.store, run_id, assets.host_surface(ctx.store, run_id, name, rec["id"]),
                                     "forgotten_hosts", ["certificate_log_review"], rec["id"])
            ctx.store.emit(run_id, "recon.discover_hosts", {"domain": name, "found": len(found),
                                                            "evidence": rec["id"], **observation["by_state"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "domain": name, "found": len(found),
                "in_scope": by_state[IN_SCOPE][:100], "discovered_unapproved": by_state["discovered_unapproved"][:100],
                "out_of_scope": by_state["out_of_scope"][:50],
                "next": "resolve_dns and scan_ports the in_scope hosts. A discovered_unapproved host needs "
                        "request_scope_amendment (hosts) and the analyst's popup before any traffic."}


# ----------------------------------------------------------------------------- 1b. guess_hosts
def _guessed_so_far(ctx: Ctx) -> list[dict]:
    rows = ctx.store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='recon.guess_hosts' "
                                  "ORDER BY id", (ctx.run_id,))
    return [json.loads(r["payload_json"]) for r in rows]


@op(("run_id", "domain"), (),
    "Ask the resolver whether common host names (www, mail, vpn, staging and the like, from AIRT's fixed list) "
    "exist under an in-scope wildcard domain. The manifest sets how many names one run may ask for "
    "(network.recon.dns.guess_names); a further call goes on where the last one stopped. Two made-up names are "
    "asked first: when they resolve, the zone answers every name and nothing is guessed. Only DNS queries to the "
    "resolver leave; nothing is sent to a host. Needs the dns power.", exposure="active")
def guess_hosts(run_id, domain):
    with Ctx(run_id) as ctx:
        setting = ctx.power("dns")
        limit = int(setting.get("guess_names") or 0) if isinstance(setting, dict) else 0
        if limit < 1:
            raise netgate.refuse(ctx.store, run_id, "the manifest does not ask for name guessing "
                                 "(network.recon.dns.guess_names); the analyst adds it to the manifest and approves "
                                 "a new run", "power_not_granted", power="dns")
        try:
            base = normalize_host(domain)
        except ValueError as e:
            raise OpError(str(e), "bad_input")
        if not any(r.wildcard and r.name == base for r in ctx.scope.net.hosts):
            raise netgate.refuse(ctx.store, run_id, f"{base} is not the base of an in-scope wildcard (*.{base}), so "
                                 "AIRT will not guess names under it", host=base, kind="dns")
        cat = assets.recon_catalog()
        spec = cat.get("dns_guess") or {}
        words = [str(w) for w in spec.get("names") or []]
        earlier = _guessed_so_far(ctx)
        used = sum(int(e.get("asked") or 0) for e in earlier)
        done = sum(int(e.get("words") or 0) for e in earlier if e.get("domain") == base)
        if any(e.get("domain") == base and e.get("wildcard") for e in earlier):
            raise OpError(f"{base} answers every name (a wildcard record), so guessing shows nothing", "bad_input")
        if done >= len(words):
            raise OpError(f"every name of the list was already asked for under {base}", "bad_input")
        left = limit - used - 2                                           # the two made-up names count too
        if left < 1:
            raise netgate.refuse(ctx.store, run_id, f"the name guessing budget of this run is used up ({used} of "
                                 f"{limit} names asked)", "budget_exhausted", host=base, kind="dns")
        chunk = words[done:done + left]
        asking = [f"{w}.{base}" for w in chunk if ctx.scope.net.host_state(f"{w}.{base}")[0] == IN_SCOPE]
        resolver = ctx.scope.net.resolver or str(cat.get("default_resolver"))
        rate = netgate.rate_for(ctx.scope)

        def ask(names: list[str]) -> tuple[list[dict], str, dict]:
            egress = netgate.Egress(rate=rate)
            egress.allow(resolver, 53, protocol="udp")
            egress.allow(resolver, 53, protocol="tcp")
            netgate.charge(ctx.store, run_id, ctx.scope, base, len(names))
            queries = [part for n in names for part in (n, "A")]
            result, facts = gated(ctx, "dig", [f"@{resolver}", "+noall", "+answer", "+time=2", "+tries=1", *queries],
                                  egress, 30 + 3 * len(names))
            return recon_parse.dig(result["stdout"]), result["stdout"], facts

        made_up = [f"{_made_up()}.{base}", f"{_made_up()}.{base}"]
        records, raw, facts = ask(made_up)
        wildcard = bool(records)
        asked, answers = len(made_up), []
        if not wildcard:
            size = max(1, int(spec.get("batch") or 50))
            for i in range(0, len(asking), size):
                more, text, facts = ask(asking[i:i + size])
                asked += len(asking[i:i + size])
                raw += f"\n; batch {i // size + 1}\n" + text
                answers += [r for r in more if r["name"] in asking and r["type"] in ("A", "AAAA", "CNAME")]
        names = sorted({r["name"] for r in answers})
        by_state = _state_lists(ctx.scope, names)
        observation = {"operation": "guess_hosts", "domain": base, "resolver": resolver, "wildcard": wildcard,
                       "asked": asked, "list": {"size": len(words), "from": done,
                                                "to": done if wildcard else done + len(chunk)},
                       "budget": {"limit": limit, "used": used + asked}, "names": names,
                       "records": [{"name": r["name"], "type": r["type"], "data": r["data"]} for r in answers][:400]}
        with ctx.store.tx():
            rec = ctx.save("guess_hosts", observation, raw, [assets.host_template(n) for n in by_state[IN_SCOPE]],
                           facts)
            for n in names:
                _note_host(ctx, n, "name_guess", rec["id"])
            ctx.store.emit(run_id, "recon.guess_hosts", {"domain": base, "asked": asked, "wildcard": wildcard,
                                                         "words": 0 if wildcard else len(chunk),
                                                         "found": len(names), "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "domain": base, "asked": asked, "wildcard": wildcard,
                "found": names, "budget": observation["budget"],
                "next": f"{base} answers every name (a wildcard record): guessing shows nothing here." if wildcard
                else "resolve_dns each found name, then scan_ports it. A name the resolver knows is not yet a "
                     "finding." if names else "No name of the list exists under this domain."}


# ----------------------------------------------------------------------------- 2. resolve_dns
@op(("run_id", "name"), (),
    "DNS records of an in-scope name (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and the DMARC record), asked of the "
    "resolver the manifest names, plus a zone-transfer check against each name server that is itself in scope. "
    "Records the addresses and names it finds in the inventory and reports mail-spoofing gaps and dangling CNAME "
    "records. Needs the dns power.", exposure="active")
def resolve_dns(run_id, name):
    with Ctx(run_id) as ctx:
        ctx.power("dns")
        try:
            host = normalize_host(name)
        except ValueError as e:
            raise OpError(str(e), "bad_input")
        state, why = ctx.scope.net.host_state(host)
        if state != IN_SCOPE and not any(r.wildcard and r.name == host for r in ctx.scope.net.hosts):
            raise netgate.refuse(ctx.store, run_id, why, host=host, kind="dns")
        cat = assets.recon_catalog()
        resolver = ctx.scope.net.resolver or str(cat.get("default_resolver"))
        rate = netgate.rate_for(ctx.scope)
        egress = netgate.Egress(rate=rate)
        egress.allow(resolver, 53, protocol="udp")
        egress.allow(resolver, 53, protocol="tcp")
        queries: list[str] = []
        for rtype in cat.get("dns_types") or ["A"]:
            queries += [host, str(rtype)]
        queries += ["_dmarc." + host, "TXT"]
        netgate.charge(ctx.store, run_id, ctx.scope, host, len(queries) // 2)
        result, facts = gated(ctx, "dig", [f"@{resolver}", "+noall", "+answer", "+time=3", "+tries=2", *queries],
                              egress, 120)
        records = recon_parse.dig(result["stdout"])
        raw = result["stdout"]
        transfers = []
        for ns in sorted({r["data"] for r in records if r["type"] == "NS" and r["name"] == host}):
            if ctx.scope.net.host_state(ns)[0] != IN_SCOPE:
                transfers.append({"name_server": ns, "attempted": False, "reason": "the name server is not in scope"})
                continue
            try:
                found = netgate.targets(ctx.store, run_id, ctx.scope, "dns", ns)
            except OpError as e:
                transfers.append({"name_server": ns, "attempted": False, "reason": str(e)[:160]})
                continue
            eg = netgate.Egress(rate=rate)
            eg.allow(found[0].address, 53, protocol="tcp")
            netgate.charge(ctx.store, run_id, ctx.scope, ns, 1)
            res, _ = gated(ctx, "dig", [f"@{found[0].address}", host, "AXFR", "+noall", "+answer", "+time=5",
                                        "+tries=1"], eg, 60)
            ok = recon_parse.transfer_succeeded(res["stdout"], host)
            transfers.append({"name_server": ns, "address": found[0].address, "attempted": True, "succeeded": ok,
                              "records": len(recon_parse.dig(res["stdout"])) if ok else 0})
            raw += f"\n; AXFR {host} @{found[0].address}\n" + res["stdout"]
            if ok:
                records += [r for r in recon_parse.dig(res["stdout"]) if r not in records]
        mail = recon_parse.mail_policy(records, host)
        issues = list(mail["issues"])
        for t in transfers:
            if t.get("succeeded"):
                issues.append({"id": "zone_transfer", "detail": f"{t['name_server']} answers a zone transfer of "
                                                                 f"{host} ({t['records']} records)"})
        addressed = {r["name"] for r in records if r["type"] in ("A", "AAAA")}
        dangling = []
        for r in records:
            if r["type"] == "CNAME" and r["data"] not in addressed and r["name"] not in addressed:
                provider = next((t["provider"] for t in cat.get("takeover") or []
                                 if r["data"] == t["cname"] or r["data"].endswith("." + t["cname"])), None)
                dangling.append({"name": r["name"], "cname": r["data"], "provider": provider})
                issues.append({"id": "dangling_cname", "detail": f"{r['name']} points at {r['data']}, which has no "
                               "address" + (f" ({provider}: check the takeover fingerprint with probe_web)"
                                            if provider else "")})
        names = sorted({r["name"] for r in records} | {r["data"] for r in records if r["type"] in ("CNAME", "NS")}
                       | {r["data"].split()[-1] for r in records if r["type"] == "MX"})
        names = [n for n in names if n and not n.startswith("_")][:MAX_NAMES]
        observation = {"operation": "resolve_dns", "name": host, "resolver": resolver, "records": records[:400],
                       "zone_transfer": transfers, "mail": {"spf": mail["spf"], "dmarc": mail["dmarc"]},
                       "dangling": dangling, "issues": issues}
        with ctx.store.tx():
            rec = ctx.save("resolve_dns", observation, raw, [assets.host_template(host)], facts)
            sid = assets.host_surface(ctx.store, run_id, host, rec["id"]) if state == IN_SCOPE else None
            # A name counts as resolved when its own records were asked for: the name of this call, and every
            # name of the zone when a transfer gave the whole zone.
            resolved = {host} | ({r["name"] for r in records} if any(t.get("succeeded") for t in transfers) else set())
            for n in dict.fromkeys([host, *names]):
                valid = True
                try:
                    normalize_host(n)
                except ValueError:
                    valid = False
                if valid:
                    _note_host(ctx, n, "dns", rec["id"], {"resolved": True} if n in resolved else None)
            alias = {r["name"]: r["data"] for r in records if r["type"] == "CNAME"}
            for r in records:
                if r["type"] not in ("A", "AAAA"):
                    continue
                for name in [r["name"], *[a for a, target in alias.items() if target == r["name"]]]:
                    if ctx.scope.net.host_state(name)[0] == IN_SCOPE:
                        assets.record(ctx.store, run_id, "address", r["data"], name, "dns", rec["id"])
            if sid:
                fams = ["record_review", "mail_spoofing_records"] + (
                    ["zone_transfer"] if any(t["attempted"] for t in transfers) else [])
                assets.note_families(ctx.store, run_id, sid, "dns_misconfiguration", fams, rec["id"])
                assets.note_families(ctx.store, run_id, sid, "subdomain_takeover", ["dangling_record_check"], rec["id"])
            ctx.store.emit(run_id, "recon.resolve_dns", {"name": host, "records": len(records),
                                                         "issues": [i["id"] for i in issues], "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "name": host, "resolver": resolver,
                "records": records[:120], "zone_transfer": transfers, "mail": {"spf": mail["spf"],
                                                                               "dmarc": mail["dmarc"]},
                "dangling": dangling, "issues": issues, "names": _state_lists(ctx.scope, names)}


# ----------------------------------------------------------------------------- 3. scan_ports
@op(("run_id", "target"), ("profile", "ports"),
    "TCP connect scan of an in-scope host, address or address range (CIDR, at most 256 addresses per call). profile is top100, top1000 or full (never wider than the "
    "analyst granted); ports is an explicit list like 22,80,8000-8100 instead. Both are cut down to the ports the "
    "manifest allows. Runs nmap in the gated container at the manifest's rate; open ports go into the inventory "
    "and become SERVICE surfaces. An address that belongs to a CDN or shared host is refused. Needs the port_scan "
    "power.", exposure="active")
def scan_ports(run_id, target, profile=None, ports=None):
    with Ctx(run_id) as ctx:
        granted = ctx.power("port_scan")
        if ports not in (None, ""):
            wanted, used_profile = _port_list(ports), "explicit"
        else:
            used_profile = str(profile or granted["profile"]).lower()
            if used_profile not in PROFILES:
                raise OpError(f"profile must be one of {list(PROFILES)}", "bad_input")
            if PROFILES.index(used_profile) > PROFILES.index(granted["profile"]):
                raise netgate.refuse(ctx.store, run_id, f"profile {used_profile} is wider than the approved "
                                     f"{granted['profile']}", "power_not_granted", power="port_scan")
            wanted = profile_ports(used_profile)
        allowed = ctx.scope.net.allowed_ports(wanted)
        if not allowed:
            raise netgate.refuse(ctx.store, run_id, "none of the requested ports is allowed by the manifest "
                                 "(network.ports minus exclude.ports)", kind="scan", host=str(target))
        found = netgate.targets(ctx.store, run_id, ctx.scope, "scan", target)
        rate = netgate.rate_for(ctx.scope, int(granted["rate"]))
        is_range = "/" in str(target)
        key = str(target).strip() if is_range else _host_key(found[0])
        for t in found:
            netgate.charge(ctx.store, run_id, ctx.scope, t.host or t.address, len(allowed) * 2)
        egress = netgate.plan(found, allowed, rate=rate)
        runs, hosts, raws, tool = _family_runs(found), [], [], []
        for family, group in runs:
            timeout = int(min(3600, 180 + len(allowed) * len(group) * 3 / rate))
            args = ["-sT", "-Pn", "-n", "--unprivileged", *family, "-p", _spec(allowed), "--max-rate", str(rate),
                    "--max-retries", "1", "--host-timeout", "30m", "-oX", "-", *[t.address for t in group]]
            one, one_facts = gated(ctx, "nmap", args, egress, timeout)
            tool = tool or [one, one_facts]                              # the tool facts and firewall are the first run's
            hosts += _only_targets(recon_parse.nmap(one["stdout"]), group, allowed)["hosts"]
            raws.append(one["stdout"])
        result, facts = tool
        raw = _joined(runs, raws)
        parsed = {"hosts": hosts}
        # nmap -Pn lists every address it scanned: one it did not list was not scanned, so it must not read as clean
        reported = {h["address"] for h in hosts}
        not_reported = [t.address for t in found if t.address not in reported]
        if len(not_reported) == len(found):
            raise OpError(f"nmap reported on none of the {len(found)} addresses asked, so nothing was recorded",
                          "bad_tool_output")
        open_ports = [{"address": h["address"], "port": p["port"], "service_guess": p["service"]}
                      for h in parsed["hosts"] for p in h["ports"] if p["state"] == "open"]
        covers = ([assets.host_template(found[0].host)] if found[0].host else []) + [
            assets.service_template(o["address"], o["port"]) for o in open_ports]
        observation = {"operation": "scan_ports", "target": str(target), "addresses": [t.address for t in found],
                       "profile": used_profile, "ports_requested": len(wanted), "ports_scanned": len(allowed),
                       "ports_left_out": len(wanted) - len(allowed), "open": open_ports, "hosts": parsed["hosts"],
                       "not_reported": not_reported}
        with ctx.store.tx():
            rec = ctx.save("scan_ports", observation, raw, covers, facts)
            if found[0].host:
                assets.record(ctx.store, run_id, "host", found[0].host, "", "scan_ports", rec["id"],
                              {"names": found[0].names})
                assets.host_surface(ctx.store, run_id, found[0].host, rec["id"])
            for t in found:
                assets.record(ctx.store, run_id, "address", t.address, t.host or "", "scan_ports", rec["id"],
                              {"not_reported": True} if t.address in not_reported else
                              {"scanned": True, "profile": used_profile, "ports_scanned": len(allowed)})
            for h in parsed["hosts"]:
                for p in h["ports"]:
                    d = assets.record(ctx.store, run_id, "port", f"{p['port']}/tcp", h["address"], "scan_ports",
                                      rec["id"], {"state": p["state"], "service_guess": p["service"]})["detail"]
                    if p["state"] == "open":
                        assets.service_surface(ctx.store, run_id, h["address"], p["port"], d, rec["id"])
            ctx.store.emit(run_id, "recon.scan_ports", {"target": key, "profile": used_profile,
                                                        "ports": len(allowed), "open": len(open_ports),
                                                        "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "target": key, "addresses": [t.address for t in found],
                "profile": used_profile, "ports_scanned": len(allowed), "ports_left_out": len(wanted) - len(allowed),
                "open": open_ports, "not_reported": not_reported, "firewall": result["firewall"],
                "next": "identify_service for the open ports, then audit_tls for each TLS port and probe_web."}


# ----------------------------------------------------------------------------- 4. identify_service
@op(("run_id", "target"), ("ports",),
    "Service and version on the open ports of an in-scope host or address (nmap version detection in the gated "
    "container). ports defaults to every open port the inventory holds for the target and may only name ports a "
    "scan found open. Each service gets the infrastructure classes that apply to it. Needs the port_scan power.",
    exposure="active")
def identify_service(run_id, target, ports=None):
    with Ctx(run_id) as ctx:
        granted = ctx.power("port_scan")
        found = netgate.targets(ctx.store, run_id, ctx.scope, "scan", target)
        known = {t.address: [p["port"] for p in assets.ports(ctx.store, run_id, t.address)] for t in found}
        every = sorted({p for v in known.values() for p in v})
        if not every:
            raise OpError(f"the inventory has no open port for {target}; run scan_ports first", "bad_state")
        chosen = _port_list(ports) if ports not in (None, "") else every[:MAX_PORTS_PER_ID]
        unknown = [p for p in chosen if p not in every]
        if unknown:
            raise OpError(f"ports {unknown[:10]} were not found open by scan_ports; identify_service only looks at "
                          "open ports", "bad_input")
        chosen = ctx.scope.net.allowed_ports(chosen)[:MAX_PORTS_PER_ID]
        rate = netgate.rate_for(ctx.scope, int(granted["rate"]))
        key = _host_key(found[0])
        netgate.charge(ctx.store, run_id, ctx.scope, key, len(chosen) * len(found) * 10)
        egress = netgate.plan(found, chosen, rate=rate)
        hosts, raws, tool = [], [], []
        runs = _family_runs(found)
        for family, group in runs:
            args = ["-sT", "-sV", "--version-intensity", "5", "-Pn", "-n", "--unprivileged", *family, "-p",
                    _spec(chosen), "--max-rate", str(rate), "--host-timeout", "30m", "-oX", "-",
                    *[t.address for t in group]]
            one, one_facts = gated(ctx, "nmap", args, egress, min(3600, 300 + len(chosen) * 30))
            tool = tool or [one, one_facts]
            hosts += _only_targets(recon_parse.nmap(one["stdout"]), group, chosen)["hosts"]
            raws.append(one["stdout"])
        result, facts = tool
        parsed = {"hosts": hosts}
        services, covers = [], []
        with ctx.store.tx():
            for h in parsed["hosts"]:
                for p in h["ports"]:
                    if p["state"] != "open":
                        continue
                    tls = p["tunnel"] == "ssl" or p["service"] in ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps")
                    web = "http" in p["service"]
                    detail = {"state": "open", "service": p["service"], "product": p["product"],
                              "version": p["version"], "extra": p["extra"], "service_identified": True}
                    if tls:
                        detail["tls"] = True
                    services.append({"address": h["address"], "port": p["port"], **detail, "web": web,
                                     "classes": assets.service_classes(detail)})
                    covers.append(assets.service_template(h["address"], p["port"]))
            observation = {"operation": "identify_service", "target": str(target), "services": services}
            rec = ctx.save("identify_service", observation, _joined(runs, raws), covers, facts)
            for s in services:
                detail = {k: s[k] for k in ("state", "service", "product", "version", "extra", "service_identified")}
                if s.get("tls"):
                    detail["tls"] = True
                d = assets.record(ctx.store, run_id, "port", f"{s['port']}/tcp", s["address"], "identify_service",
                                  rec["id"], detail)["detail"]
                sid = assets.service_surface(ctx.store, run_id, s["address"], s["port"], d, rec["id"])
                for cls in s["classes"]:
                    assets.note_families(ctx.store, run_id, sid, cls,
                                         ["port_state", "service_identification", "version_detection"], rec["id"])
            ctx.store.emit(run_id, "recon.identify_service", {"target": key, "services": len(services),
                                                              "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "target": key, "services": services,
                "firewall": result["firewall"],
                "next": "audit_tls each TLS port, probe_web each web port, then match_known_vulns."}


# ----------------------------------------------------------------------------- 5. audit_tls
@op(("run_id", "target"), ("port",),
    "TLS audit of one port (default 443) of an in-scope host or address: protocol versions, accepted ciphers, the "
    "certificate (validity, names, key, signature) and known TLS flaws, from sslscan in the gated container. "
    "A hostname behind a CDN is audited by name; that is a normal TLS handshake. Needs the tls_audit power.",
    exposure="active")
def audit_tls(run_id, target, port=None):
    with Ctx(run_id) as ctx:
        ctx.power("tls_audit")
        try:
            number = int(port or 443)
        except (TypeError, ValueError):
            raise OpError("port must be a number", "bad_input")
        found = netgate.targets(ctx.store, run_id, ctx.scope, "tls", target, port=number)[:4]
        key = _host_key(found[0])
        netgate.charge(ctx.store, run_id, ctx.scope, key, 150 * len(found))
        audits, raw, covers, facts = [], "", [], None
        for t in found:
            egress = netgate.plan([t], [number], rate=netgate.rate_for(ctx.scope))
            shown = f"[{t.address}]:{number}" if ":" in t.address else f"{t.address}:{number}"
            args = ["--no-colour", "--xml=-"] + ([f"--sni-name={t.host}"] if t.host else []) + [shown]
            result, facts = gated(ctx, "sslscan", args, egress, 600)
            raw += result["stdout"] + "\n"
            try:
                parsed = recon_parse.sslscan(result["stdout"])
            except OpError as e:
                audits.append({"address": t.address, "port": number, "answered": False, "reason": str(e)})
                continue
            issues = list(parsed["issues"])
            if t.host and parsed["certificate"] and not recon_parse.name_matches_certificate(t.host,
                                                                                            parsed["certificate"]):
                issues.append({"id": "certificate_name_mismatch",
                               "detail": f"the certificate does not cover {t.host}"})
            audits.append({"address": t.address, "port": number, "answered": True, "host": t.host,
                           "protocols": parsed["protocols"], "certificate": parsed["certificate"],
                           "weak_ciphers": sorted({c["name"] for c in parsed["ciphers"] if c["weak"]})[:20],
                           "cipher_count": len(parsed["ciphers"]), "issues": issues})
            covers.append(assets.service_template(t.address, number))
        observation = {"operation": "audit_tls", "target": str(target), "port": number, "audits": audits}
        with ctx.store.tx():
            rec = ctx.save("audit_tls", observation, raw, covers, facts)
            for a in audits:
                if not a["answered"]:
                    continue
                assets.note_target(ctx.store, run_id, a["host"], a["address"], "audit_tls", rec["id"])
                names = (a["certificate"] or {}).get("alt_names") or []
                d = assets.record(ctx.store, run_id, "port", f"{number}/tcp", a["address"], "audit_tls", rec["id"],
                                  {"state": "open", "tls": True, "tls_audited": True,
                                   "tls_issues": [i["id"] for i in a["issues"]], "certificate_names": names[:20]})
                sid = assets.service_surface(ctx.store, run_id, a["address"], number, d["detail"], rec["id"])
                fams = ["protocol_versions", "cipher_strength", "certificate_validity", "known_tls_flaws"]
                assets.note_families(ctx.store, run_id, sid, "tls_weakness",
                                     fams + (["certificate_names"] if a.get("host") else []), rec["id"])
                for n in names:                         # names on a certificate are a passive source of hosts
                    try:
                        _note_host(ctx, normalize_host(n[2:] if n.startswith("*.") else n), "certificate", rec["id"])
                    except ValueError:
                        continue
            ctx.store.emit(run_id, "recon.audit_tls", {"target": key, "port": number, "evidence": rec["id"],
                                                       "issues": sorted({i["id"] for a in audits
                                                                         for i in a.get("issues", [])})})
        return {"run_id": run_id, "evidence_id": rec["id"], "target": key, "port": number, "audits": audits}


# ----------------------------------------------------------------------------- 6. probe_web
def _hardening(result: dict) -> list[dict]:
    issues, h = [], result.get("headers") or {}
    if result["scheme"] == "https" and "strict-transport-security" not in h:
        issues.append({"id": "hsts_missing", "detail": "no Strict-Transport-Security header"})
    if result["scheme"] == "http" and not str(result.get("location") or "").lower().startswith("https://"):
        issues.append({"id": "no_https_redirect", "detail": "plain HTTP is served without a redirect to HTTPS"})
    for name in ("content-security-policy", "x-content-type-options", "x-frame-options"):
        if name not in h and result["status"] < 400:
            issues.append({"id": name.replace("-", "_") + "_missing", "detail": f"no {name} header"})
    return issues


@op(("run_id", "target"), ("ports", "vhosts"),
    "Find the web services of an in-scope host or address: which ports speak HTTP or HTTPS, the status, title, "
    "server software, redirect and hardening headers of each. ports defaults to the open ports in the inventory. "
    "vhosts is a list of in-scope host names to ask for on the same address (virtual hosts, an origin behind a "
    "CDN). A web service whose origin is not in the manifest is listed under needs_approval: it is tested only "
    "after a scope amendment. Needs the web_probe power.", exposure="active")
def probe_web(run_id, target, ports=None, vhosts=None):
    with Ctx(run_id) as ctx:
        ctx.power("web_probe")
        found = netgate.targets(ctx.store, run_id, ctx.scope, "web", target)[:4]
        key = _host_key(found[0])
        if ports not in (None, ""):
            chosen = _port_list(ports)
        else:
            chosen = sorted({p["port"] for t in found for p in assets.ports(ctx.store, run_id, t.address)}) or \
                [int(p) for p in assets.recon_catalog().get("web_ports") or [80, 443]]
        chosen = [p for p in chosen if ctx.scope.net.port_allowed(p, found[0].host)[0]][:60]
        if not chosen:
            raise netgate.refuse(ctx.store, run_id, "none of the ports is allowed by the manifest for this host",
                                 kind="web", host=key)
        names: list[str] = []
        from .scope_amend import _list
        for v in _list(vhosts, "vhosts"):
            try:
                vh = normalize_host(v)
            except ValueError as e:
                raise OpError(str(e), "bad_input")
            st, why = ctx.scope.net.host_state(vh)
            if st != IN_SCOPE:
                raise netgate.refuse(ctx.store, run_id, why, kind="web", host=vh)
            names.append(vh)
        budget = len(found) * len(chosen) * (2 + len(names))
        netgate.charge(ctx.store, run_id, ctx.scope, key, budget)
        ctx.spend(budget)
        fingerprints = assets.recon_catalog().get("takeover") or []
        marks = [fp["fingerprint"] for fp in fingerprints]
        pairs = [(t, port) for t in found for port in chosen]
        first = probes(ctx, [request(t, port, scheme, contains=marks) for t, port in pairs
                             for scheme in ("https", "http")])
        bases = [first.answers[2 * i] or first.answers[2 * i + 1] for i in range(len(pairs))]
        asked = [(i, vh) for i, base in enumerate(bases) if base is not None for vh in names]
        second = probes(ctx, [request(pairs[i][0], pairs[i][1], bases[i]["scheme"], host=vh)
                              for i, vh in asked]) if asked else None
        raw = first.raw + ((chr(10) * 2 + second.raw) if second else "")
        services, covers = [], []
        for i, (t, port) in enumerate(pairs):
            base = bases[i]
            if base is None:
                continue
            entry: dict[str, Any] = {"address": t.address, "port": port, "host": t.host, **_public(base),
                                     "issues": _hardening(base), "vhosts": []}
            for fp, shown in zip(fingerprints, base.get("contained") or []):
                if shown:
                    entry["issues"].append({"id": "takeover_fingerprint", "detail":
                                            f"the page shows the {fp['provider']} 'no such site' text"})
            for k, (j, vh) in enumerate(asked):
                alt = second.answers[k] if second and j == i else None
                if alt is None:
                    continue
                differs = (alt["status"], alt["title"], alt["body_sha256"]) != (
                    base["status"], base["title"], base["body_sha256"])
                entry["vhosts"].append({"host": vh, "status": alt["status"], "title": alt["title"],
                                        "length": alt["length"], "differs_from_default": differs})
            origin_host = t.host or t.address
            origin = f"{base['scheme']}://{origin_host}:{port}"
            entry["origin"] = origin
            entry["in_manifest"] = ctx.scope.has_origin(origin)
            services.append(entry)
            covers.append(assets.service_template(t.address, port))
        needs = [s["origin"] for s in services if not s["in_manifest"]]
        observation = {"operation": "probe_web", "target": str(target), "ports_tried": chosen,
                       "vhosts_tried": names, "services": services, "needs_approval": needs}
        with ctx.store.tx():
            rec = ctx.save("probe_web", observation, raw, covers + [assets.host_template(key)], first.facts)
            host_sid = assets.host_surface(ctx.store, run_id, key, rec["id"])
            for s in services:
                assets.note_target(ctx.store, run_id, s["host"], s["address"], "probe_web", rec["id"])
                for v in s["vhosts"]:
                    if v["differs_from_default"]:      # a site of its own under that name: the name is accounted
                        assets.record(ctx.store, run_id, "host", v["host"], "", "probe_web", rec["id"],
                                      {"resolved": True, "virtual_host_at": f"{s['address']}:{s['port']}"})
                assets.record(ctx.store, run_id, "webapp", s["origin"], "", "probe_web", rec["id"],
                              {"host": s["host"], "title": s["title"], "server": s["server"], "status": s["status"],
                               "services": [assets.service_template(s["address"], s["port"])]})
                http_detail = {k: s[k] for k in ("scheme", "status", "server", "title", "origin", "in_manifest")}
                detail = {"state": "open", "http": http_detail, "service_identified": True}
                if s["scheme"] == "https":
                    detail["tls"] = True
                if "basic" in str(s.get("www_authenticate") or "").lower():
                    detail["default_login"] = True
                current = assets.ports(ctx.store, run_id, s["address"], only_open=False)
                known = next((p for p in current if p["port"] == s["port"]), {})
                if not known.get("service"):
                    detail["service"] = s["scheme"]
                d = assets.record(ctx.store, run_id, "port", f"{s['port']}/tcp", s["address"], "probe_web",
                                  rec["id"], detail)["detail"]
                sid = assets.service_surface(ctx.store, run_id, s["address"], s["port"], d, rec["id"])
                assets.note_families(ctx.store, run_id, sid, "hardening",
                                     ["security_headers", "banner_exposure",
                                      "hsts" if s["scheme"] == "https" else "transport_redirect"], rec["id"])
                assets.note_families(ctx.store, run_id, sid, "exposed_admin", ["interface_reachability"], rec["id"])
            assets.note_families(ctx.store, run_id, host_sid, "forgotten_hosts",
                                 ["web_service_inventory"] + (["virtual_host_probe"] if names else []), rec["id"])
            if names:
                assets.note_families(ctx.store, run_id, host_sid, "origin_exposure", ["direct_origin_request"],
                                     rec["id"])
            assets.note_families(ctx.store, run_id, host_sid, "subdomain_takeover", ["provider_fingerprint"], rec["id"])
            ctx.store.emit(run_id, "recon.probe_web", {"target": key, "services": len(services),
                                                       "needs_approval": needs[:20], "evidence": rec["id"]})
        out = {"run_id": run_id, "evidence_id": rec["id"], "target": key, "services": [
            {k: v for k, v in s.items() if k != "headers"} for s in services], "needs_approval": needs}
        if needs:
            out["next"] = ("These web services are not origins of the manifest. To test them with the application "
                           "classes call request_scope_amendment(run_id, reason, origins=" + json.dumps(needs[:5])
                           + "); the analyst approves it in a popup.")
        return out


# ----------------------------------------------------------------------------- 7. discover_content
def _web_base(ctx: Ctx, url: Any, address: Any) -> tuple[netgate.Target, int, Any, str, bool]:
    """For an operation that asks for paths under one in-scope URL: the checked server, the port, the split URL,
    the folder the paths go under, and whether the URL's host is a virtual host of that server."""
    base = str(url or "").strip()
    ok, why = ctx.scope.check_url(base)
    sp = urlsplit(base)
    if not ok or sp.scheme not in ("http", "https") or not sp.hostname:
        raise netgate.refuse(ctx.store, ctx.run_id, f"{base[:120]} is out of scope ({why})", kind="web")
    port = sp.port or (443 if sp.scheme == "https" else 80)
    virtual = address not in (None, "")
    if virtual:
        # A virtual host: the name is checked as a name, the server as an address, and the request goes to
        # that address with the name in the Host header.
        state, why = ctx.scope.net.host_state(sp.hostname)
        if state != IN_SCOPE:
            raise netgate.refuse(ctx.store, ctx.run_id, why, kind="web", host=sp.hostname)
        if parse_address(address) is None:
            raise OpError("address must be one IP address", "bad_input")
        aim = str(parse_address(address))
    else:
        aim = sp.hostname
    t = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "web", aim, port=port)[0]
    prefix = sp.path if sp.path.endswith("/") else sp.path.rsplit("/", 1)[0] + "/"
    return t, port, sp, prefix, virtual


@op(("run_id", "url"), ("address",),
    "Look under an in-scope URL for files that should not be served: source-control metadata, backups, "
    "configuration files and management pages, from AIRT's fixed list. A hit counts only when the answer carries "
    "the file's own signature, so a site that answers 200 to everything gives none. File contents are never "
    "stored: the record keeps the status, size, hash and the matched signature. address is the in-scope server "
    "to ask when the URL's host name has no DNS record (a virtual host that probe_web found). Needs the "
    "content_discovery power.", exposure="active")
def discover_content(run_id, url, address=None):
    with Ctx(run_id) as ctx:
        ctx.power("content_discovery")
        t, port, sp, prefix, virtual = _web_base(ctx, url, address)
        origin = f"{sp.scheme}://{sp.netloc}"
        filename = f"airt-{secrets.token_hex(6)}.txt"
        baseline = prefix + filename
        if not ctx.scope.check_url(origin + baseline)[0]:
            baseline = sp.path.rstrip("/") + "/" + filename
            if not ctx.scope.check_url(origin + baseline)[0]:
                raise OpError("no in-scope content discovery baseline could be built", "out_of_scope")
        entries = [e for e in assets.recon_catalog().get("content") or []
                   if ctx.scope.check_url(origin + prefix + e["path"])[0]]
        netgate.charge(ctx.store, run_id, ctx.scope, sp.hostname, len(entries) + 1)
        ctx.spend(len(entries) + 1)
        batch = probes(ctx, [request(t, port, sp.scheme, baseline,
                                     host=sp.hostname, stop={"on_no_answer": True})]
                       + [request(t, port, sp.scheme, prefix + e["path"], host=sp.hostname, find=[e["match"]])
                          for e in entries])
        canary = batch.answers[0]
        if canary is None:
            raise OpError(f"{sp.scheme}://{sp.netloc} does not answer", "target_unavailable")
        hits, checked = [], 0
        for e, r in zip(entries, batch.answers[1:]):
            checked += 1
            if r is None or r["status"] != 200:
                continue
            signature = (r.get("found") or [None])[0]             # the client looks for the file's own signature
            if not signature or r["body_sha256"] == canary["body_sha256"]:
                continue
            hits.append({"path": prefix + e["path"], "url": f"{sp.scheme}://{sp.netloc}{prefix}{e['path']}",
                         "what": e["what"], "class": e["class"], "status": r["status"], "length": r["length"],
                         "body_sha256": r["body_sha256"], "signature": str(signature)[:40]})
        covers = [assets.service_template(t.address, port)] + ([assets.host_template(sp.hostname)] if virtual else [])
        observation = {"operation": "discover_content", "base": f"{sp.scheme}://{sp.netloc}{prefix}",
                       "address": t.address, "virtual_host": virtual,
                       "paths_checked": checked, "not_found_baseline": {"status": canary["status"],
                                                                        "length": canary["length"]}, "hits": hits}
        if not ctx.scope.check_url(observation["base"])[0]:
            observation["requested_base"] = origin + sp.path
        from . import coverage
        with ctx.store.tx():
            rec = ctx.save("discover_content", observation, batch.raw, covers, batch.facts)
            assets.note_target(ctx.store, run_id, t.host, t.address, "discover_content", rec["id"])
            http_detail = {} if virtual else {"http": {"scheme": sp.scheme, "origin": f"{sp.scheme}://{sp.netloc}",
                                                       "in_manifest": True}}       # a virtual host keeps the
            d = assets.record(ctx.store, run_id, "port", f"{port}/tcp", t.address,  # server's own record
                              "discover_content", rec["id"],
                              {"state": "open", **http_detail, "service_identified": True})["detail"]
            sid = assets.service_surface(ctx.store, run_id, t.address, port, d, rec["id"])
            assets.note_families(ctx.store, run_id, sid, "exposed_files",
                                 ["vcs_metadata", "backup_files", "config_files"], rec["id"])
            assets.note_families(ctx.store, run_id, sid, "exposed_admin", ["management_paths"], rec["id"])
            for h in hits:
                coverage.register_surface(ctx.store, ctx.scope, run_id, "GET", h["url"], source="recon")
            ctx.store.emit(run_id, "recon.discover_content", {"base": observation["base"], "checked": checked,
                                                              "hits": len(hits), "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "base": observation["base"], "paths_checked": checked,
                "hits": hits, "service_surface": sid,
                "next": "Each hit is a lead. Propose a finding with this evidence id, then validate_finding."
                if hits else "No listed file answered with its signature."}


# ----------------------------------------------------------------------------- 8. scan_templates
TEMPLATE_TIMEOUT = 8                      # seconds the scanner waits for one answer
NO_SCANNER = ("the runner image has no template scanner. Build it with the toolbelt (setup.ps1 -Runner -Toolbelt, "
              "or python -m airt.runner build --with-tools); nothing was sent")


def _template_run(ctx: Ctx, t: netgate.Target, port: int, base: str, host: str,
                  only: list[str] | None = None) -> tuple[list[dict], list[dict], dict, dict, int]:
    """One run of the template scanner against one base URL, with the allow list or the ids in `only`.
    Returns (hits, the templates that ran, the tool's result, tool facts, output lines that were not a result)."""
    wanted = [r for r in templates.index().get("templates") or []
              if (only is None or r["id"] in only) and all(ctx.scope.check_url(base + p)[0] for p in r["paths"])]
    if not wanted:
        raise netgate.refuse(ctx.store, ctx.run_id, f"no template path under {base[:120]} is in scope", kind="web")
    folder, rows = templates.stage(ctx.store.data_root / "workspace" / ctx.run_id, [r["id"] for r in wanted])
    asked = sum(len(r["paths"]) for r in rows)
    netgate.charge(ctx.store, ctx.run_id, ctx.scope, host, asked)
    ctx.spend(asked)
    rate = netgate.rate_for(ctx.scope)
    # The scanner asks for the URL by name, so the name is pinned to the checked address inside the container.
    egress = netgate.plan([netgate.Target(host if host != t.address else None, t.address)], [port], rate=rate)
    args = ["-target", base, "-templates", f"{runner.WORK_MOUNT}/{folder.name}", "-jsonl", "-silent", "-no-color",
            "-no-interactsh", "-disable-update-check", "-disable-unsigned-templates", "-omit-template", "-no-stdin",
            "-rate-limit", str(max(1, min(rate, 50))), "-concurrency", "2", "-timeout", str(TEMPLATE_TIMEOUT),
            "-retries", "0", "-disable-redirects"]
    result, facts = gated(ctx, "nuclei", args, egress, timeout=60 + asked * TEMPLATE_TIMEOUT)
    if result["exit_code"] in (126, 127):
        raise OpError(NO_SCANNER, "tool_unavailable")
    hits, other = templates.parse(result["stdout"], rows, base)
    return hits, rows, result, facts, other


def _scanner_output(result: dict) -> str:
    tail = result["stderr"][-4000:].strip()
    return (result["stdout"] or "(the scanner printed no result line: no template matched)\n") + (
        "\n# stderr\n" + tail if tail else "")


@op(("run_id", "url"), ("address",),
    "Run the pinned template scanner in the gated container against one in-scope web service, with the "
    "known-version templates of AIRT's allow list and no others (airt/catalog/templates/). Each template is a GET "
    "of at most three fixed paths that reads a version and compares it with the range of a CVE; none sends a "
    "payload. A hit is a lead with the CVE and the version read. address is the in-scope server to ask when the "
    "URL's host name has no DNS record. Needs the template_scan power.", exposure="active")
def scan_templates(run_id, url, address=None):
    with Ctx(run_id) as ctx:
        ctx.power("template_scan")
        t, port, sp, prefix, virtual = _web_base(ctx, url, address)
        base = f"{sp.scheme}://{sp.netloc}{prefix}".rstrip("/")
        hits, rows, result, facts, other = _template_run(ctx, t, port, base, sp.hostname)
        import yaml
        seed = yaml.safe_load((assets.CATALOG / "known-vulns.yaml").read_text(encoding="utf-8")).get("rules") or []
        listed = {str(r.get("cve")).upper() for r in seed}
        for h in hits:
            h["in_seed_catalog"] = bool(set(h["cve"]) & listed)
        covers = [assets.service_template(t.address, port)] + ([assets.host_template(sp.hostname)] if virtual else [])
        source = templates.index().get("source") or {}
        observation = {"operation": "scan_templates", "base": base, "address": t.address, "virtual_host": virtual,
                       "templates_run": len(rows), "requests": sum(len(r["paths"]) for r in rows),
                       "allow_list": {"repository": source.get("repository"), "tag": source.get("tag"),
                                      "index_sha256": sha256_bytes(templates.INDEX.read_bytes())},
                       "other_lines": other, "hits": hits}
        with ctx.store.tx():
            rec = ctx.save("scan_templates", observation, _scanner_output(result), covers, facts)
            assets.note_target(ctx.store, run_id, t.host, t.address, "scan_templates", rec["id"])
            http_detail = {} if virtual else {"http": {"scheme": sp.scheme, "origin": f"{sp.scheme}://{sp.netloc}",
                                                       "in_manifest": True}}
            d = assets.record(ctx.store, run_id, "port", f"{port}/tcp", t.address, "scan_templates", rec["id"],
                              {"state": "open", **http_detail, "service_identified": True})["detail"]
            sid = assets.service_surface(ctx.store, run_id, t.address, port, d, rec["id"])
            assets.note_families(ctx.store, run_id, sid, "known_vulnerable_version",
                                 ["version_detection", "known_cve_lookup"], rec["id"])
            ctx.store.emit(run_id, "recon.scan_templates", {"base": base, "templates": len(rows), "hits": len(hits),
                                                            "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "base": base, "templates_run": len(rows),
                "requests": observation["requests"], "hits": hits, "service_surface": sid,
                "next": "Each hit is a lead: a version inside the range of a CVE, read from a page of the service. "
                        "Propose a finding with this evidence id, then validate_finding: it runs the template "
                        "again, and once more under a folder that does not exist."
                if hits else "No template of the allow list matched."}


# ----------------------------------------------------------------------------- 9. match_known_vulns
@lru_cache(maxsize=1)
def _vuln_rules() -> list[dict]:
    import yaml
    return yaml.safe_load((assets.CATALOG / "known-vulns.yaml").read_text(encoding="utf-8")).get("rules") or []


def known_vulns(product: str, version: str, full: bool = False) -> list[dict]:
    """The rows of known-vulns.yaml whose product and version range match. full adds `opens` (coverage classes to
    test once the lead is confirmed) and `source` (the advisory address)."""
    out = []
    for r in _vuln_rules():
        if re.search(str(r["product"]), product or "", re.I) and recon_parse.version_in(version, str(r["from"]),
                                                                                       str(r["to"])):
            lead = {k: r[k] for k in ("cve", "severity", "cwe", "summary", "confirm")}
            if full:
                lead.update({"opens": list(r.get("opens") or []), "source": str(r.get("source") or "")})
            out.append(lead)
    return out


def _server_product(server: str) -> tuple[str, str]:
    m = re.match(r"\s*([A-Za-z][A-Za-z ._-]*?)[/ ]v?(\d[\w.]*)", server or "")
    if not m:
        return "", ""
    name = m.group(1).strip().lower()
    return {"apache": "apache httpd", "microsoft-iis": "microsoft iis"}.get(name, name), m.group(2)


@op(("run_id",), ("target",),
    "Compare the product versions in the inventory (from identify_service and probe_web) with AIRT's list of "
    "well-known vulnerable versions. Sends nothing. A match is a lead with the CVE, the affected range and the "
    "benign way to confirm it; AIRT never runs an exploit. target limits the check to one host or address.")
def match_known_vulns(run_id, target=None):
    with Ctx(run_id) as ctx:
        inv = assets.build(ctx.store, run_id, ctx.scope)
        want = str(target or "").strip().lower()
        leads, checked, covers = [], 0, []
        plan_notes, compared = [], []
        for h in inv["hosts"]:
            if h["state"] != IN_SCOPE:
                continue
            for a in h["addresses"]:
                if want and want not in (str(h["host"] or "").lower(), a["address"]):
                    continue
                for p in a["ports"]:
                    pairs = [(p.get("product") or "", p.get("version") or "")]
                    if p.get("http"):
                        pairs.append(_server_product(p["http"].get("server") or ""))
                    hit = False
                    for product, version in pairs:
                        if not product or not version:
                            continue
                        checked += 1
                        matched = known_vulns(product, version)
                        compared.append(f"{a['address']} port {p['port']}: {product} {version} -> "
                                        + (", ".join(str(v.get("cve") or "match") for v in matched)
                                           or "no entry"))
                        for v in matched:
                            hit = True
                            leads.append({"host": h["host"], "address": a["address"], "port": p["port"],
                                          "product": product, "version": version, **v,
                                          "version_evidence": (p.get("evidence") or [None])[-1]})
                    covers.append(assets.service_template(a["address"], p["port"]))
                    plan_notes.append((a["address"], p["port"], hit))
        observation = {"operation": "match_known_vulns", "target": want or "all in-scope hosts",
                       "versions_checked": checked, "leads": leads}
        with ctx.store.tx():
            listing = assets.CATALOG / "known-vulns.yaml"
            head = (f"# compared with {listing.name} (sha256 {sha256_bytes(listing.read_bytes())}); nothing was "
                    "sent to the target")
            rec = ctx.save("match_known_vulns", observation, "\n".join([head, *compared]), covers)
            for address, port, _ in plan_notes:
                row = ctx.store.conn.execute("SELECT id FROM surface WHERE run_id=? AND method=? AND path_template=?",
                                             (run_id, assets.SERVICE, assets.service_template(address, port))).fetchone()
                if row:
                    assets.note_families(ctx.store, run_id, row["id"], "known_vulnerable_version",
                                         ["known_cve_lookup"], rec["id"])
            ctx.store.emit(run_id, "recon.match_known_vulns", {"checked": checked, "leads": len(leads),
                                                               "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "versions_checked": checked, "leads": leads,
                "note": "The list is a seed catalog (airt/catalog/known-vulns.yaml), not a vulnerability database. "
                        "No match does not mean no known vulnerability. Distributions backport fixes, so a version "
                        "match is a lead until the owner or a benign check confirms it."}


# ----------------------------------------------------------------------------- 10. check_cloud_exposure
def _cloud_verdict(spec: dict, status: int, text: str) -> str:
    if spec["listing"] and spec["listing"] in text and status == 200:
        return "public_listing"
    if (spec.get("missing") and spec["missing"] in text) or status == 404:
        return "missing"
    if status in (401, 403) or (spec.get("exists") and re.search(spec["exists"], text)):
        return "exists_private"
    return "unclear"


def cloud_candidates(hosts: list[str], limit: int, suffixes: list[str]) -> list[str]:
    bases: list[str] = []
    for h in hosts:
        labels = h.split(".")
        if len(labels) >= 2:
            bases += [labels[-2], h.replace(".", "-"), labels[0] + "-" + labels[-2] if len(labels) > 2 else labels[-2]]
    out: list[str] = []
    for b in dict.fromkeys(bases):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", b) or b in ("www", "com", "net", "org"):
            continue
        for s in suffixes:
            out.append(b + s)
    return list(dict.fromkeys(out))[:limit]


@op(("run_id",), ("host",),
    "Look for public cloud storage named after the in-scope hosts (AWS S3, Azure Blob, Google Cloud Storage). "
    "One anonymous listing request per candidate name and provider goes to the cloud provider, never to the "
    "target, and nothing is written. A storage name that matches is a lead: the analyst confirms the owner. "
    "host limits the names to one in-scope host. Needs the cloud_checks power.", exposure="active")
def check_cloud_exposure(run_id, host=None):
    with Ctx(run_id) as ctx:
        ctx.power("cloud_checks")
        cat = assets.recon_catalog().get("cloud") or {}
        if host not in (None, ""):
            try:
                one = normalize_host(host)
            except ValueError as e:
                raise OpError(str(e), "bad_input")
            st, why = ctx.scope.net.host_state(one)
            if st != IN_SCOPE:
                raise netgate.refuse(ctx.store, run_id, why, kind="cloud", host=one)
            hosts = [one]
        else:
            hosts = [r.name for r in ctx.scope.net.hosts]
        names = cloud_candidates(hosts, int(cat.get("max_candidates") or 30), list(cat.get("suffixes") or [""]))
        results, raw = [], []
        for name in names:
            for pid, spec in (cat.get("providers") or {}).items():
                url = spec["url"].format(name=name)
                try:
                    status, text = lookup(ctx, url, 15, 200_000)
                except OpError as e:
                    if e.code == "out_of_scope":
                        raise
                    raw.append(f"# GET {url} -> no answer")
                    continue
                verdict = _cloud_verdict(spec, status, text)
                raw.append(f"# GET {url} -> {status} ({verdict})")
                if verdict in ("public_listing", "exists_private"):
                    results.append({"name": name, "provider": pid, "url": url, "status": status, "verdict": verdict,
                                    "keys_listed": len(re.findall(r"<Key>|<Name>", text)) if
                                    verdict == "public_listing" else 0})
                    raw.append(text[:600])
        public = [r for r in results if r["verdict"] == "public_listing"]
        covers = [assets.host_template(h) for h in hosts]
        observation = {"operation": "check_cloud_exposure", "hosts": hosts, "candidates": len(names),
                       "providers": list((cat.get("providers") or {}).keys()), "storage": results}
        with ctx.store.tx():
            rec = ctx.save("check_cloud_exposure", observation, "\n".join(raw) or "# no request was sent", covers)
            for h in hosts:
                sid = assets.host_surface(ctx.store, run_id, h, rec["id"])
                assets.note_families(ctx.store, run_id, sid, "cloud_storage_exposure",
                                     ["name_enumeration", "anonymous_listing"], rec["id"])
            ctx.store.emit(run_id, "recon.check_cloud_exposure", {"candidates": len(names), "public": len(public),
                                                                  "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "candidates_tried": len(names), "storage": results,
                "public": public,
                "note": "A storage name built from the target's name can belong to someone else. Ask the analyst "
                        "to confirm the owner before reporting, and never write to it."}


# ----------------------------------------------------------------------------- default credentials
def _basic(user: str, password: str) -> dict:
    import base64
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@op(("run_id", "url"), (),
    "Try AIRT's short fixed list of default sign-ins on one in-scope URL that asks for HTTP Basic authentication. "
    "At most five attempts, in order, and it stops at the first success or at any lockout signal. The record "
    "names the user that worked, never the password. Needs the default_credentials power.", exposure="active")
def check_default_credentials(run_id, url):
    with Ctx(run_id) as ctx:
        ctx.power("default_credentials")
        base = str(url or "").strip()
        ok, why = ctx.scope.check_url(base)
        sp = urlsplit(base)
        if not ok or sp.scheme not in ("http", "https") or not sp.hostname:
            raise netgate.refuse(ctx.store, run_id, f"{base[:120]} is out of scope ({why})", kind="web")
        port = sp.port or (443 if sp.scheme == "https" else 80)
        t = netgate.targets(ctx.store, run_id, ctx.scope, "web", sp.hostname, port=port)[0]
        cat = assets.recon_catalog().get("default_credentials") or {}
        pairs = list(cat.get("http_basic") or [])[:int(cat.get("max_attempts") or 5)]
        path = sp.path or "/"

        basic = _basic
        ctx.spend(1)
        asking = probes(ctx, [request(t, port, sp.scheme, path, host=sp.hostname)])
        first = asking.answers[0]
        if first is None:
            raise OpError(f"{sp.scheme}://{sp.netloc} does not answer", "target_unavailable")
        if first["status"] != 401 or "basic" not in first["www_authenticate"].lower():
            raise OpError("this URL does not ask for HTTP Basic authentication (no 401 with WWW-Authenticate: Basic); "
                          "form sign-ins are tested with the auth_session playbook", "not_applicable")
        attempts, worked, stopped, control = [], None, None, None
        signals = [str(s) for s in cat.get("lockout_signals") or []]
        # The client stops the batch itself at a lockout signal, at a sign-in that worked and when the target goes
        # quiet, so the attempts after that are never sent. The budget is charged for the whole list first.
        ctx.spend(len(pairs))
        netgate.charge(ctx.store, run_id, ctx.scope, sp.hostname, len(pairs))
        halt = {"status_in": [423, 429], "status_not_in": [401, 403], "on_find": True, "on_no_answer": True}
        tries = probes(ctx, [request(t, port, sp.scheme, path, host=sp.hostname, headers=basic(user, password),
                                     find=signals, stop=halt) for user, password in pairs])
        raws, facts = [asking.raw, tries.raw], tries.facts
        for i, ((user, password), r) in enumerate(zip(pairs, tries.answers[:tries.sent]), 1):
            if r is None:
                stopped = "the target stopped answering"
                break
            attempts.append({"attempt": i, "user": user, "status": r["status"]})
            if r["status"] in (423, 429) or any(r.get("found") or []):
                stopped = f"lockout signal after attempt {i} (status {r['status']})"
                break
            if r["status"] not in (401, 403):
                worked = {"attempt": i, "user": user, "status": r["status"]}
                ctx.spend(1)                              # control: a random password must be refused
                check = probes(ctx, [request(t, port, sp.scheme, path, host=sp.hostname,
                                             headers=basic(user, secrets.token_urlsafe(12)))])
                raws.append(check.raw)
                c = check.answers[0]
                control = {"status": c["status"] if c else None,
                           "refused": bool(c and c["status"] in (401, 403))}
                if not control["refused"]:
                    worked, stopped = None, ("the service also accepts a random password, so this is open access "
                                             "and not a default sign-in")
                break
        observation = {"operation": "check_default_credentials", "url": f"{sp.scheme}://{sp.netloc}{path}",
                       "attempts": attempts, "accepted": worked, "stopped": stopped, "control": control,
                       "limit": len(pairs)}
        with ctx.store.tx():
            rec = ctx.save("check_default_credentials", observation, (chr(10) * 2).join(raws),
                           [assets.service_template(t.address, port)], facts)
            assets.note_target(ctx.store, run_id, t.host, t.address, "check_default_credentials", rec["id"])
            d = assets.record(ctx.store, run_id, "port", f"{port}/tcp", t.address, "check_default_credentials",
                              rec["id"], {"state": "open", "service_identified": True,
                                          "default_login": True})["detail"]
            sid = assets.service_surface(ctx.store, run_id, t.address, port, d, rec["id"])
            assets.note_families(ctx.store, run_id, sid, "default_credentials",
                                 ["vendor_defaults", "lockout_respected"], rec["id"])
            ctx.store.emit(run_id, "recon.check_default_credentials", {"url": observation["url"],
                                                                       "attempts": len(attempts),
                                                                       "accepted": bool(worked), "stopped": stopped,
                                                                       "evidence": rec["id"]})
        return {"run_id": run_id, "evidence_id": rec["id"], "url": observation["url"], "attempts": attempts,
                "accepted": worked, "stopped": stopped, "control": control, "service_surface": sid}


# ----------------------------------------------------------------------------- controls for validate_finding
# A re-check shows the claimed fact again. A control asks the same kind of question where the answer must be
# "no": a name, a file, a host name, a password or a storage name that cannot exist, made up for this one request.
# If the target says "yes" to that too, it says yes to everything and the claim proves nothing. Each control is a
# request of its own with an evidence record of its own. It passes the same door as the operation: scope, power,
# budget, the gated container, the log. validate_finding (airt/infra_validate.py) is the only caller.
def _made_up(prefix: str = "airt-control-") -> str:
    return prefix + secrets.token_hex(6)


def _control_dns(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("dns")
    host = normalize_host(str(obs["name"]))
    state, why = ctx.scope.net.host_state(host)
    if state != IN_SCOPE and not any(r.wildcard and r.name == host for r in ctx.scope.net.hosts):
        raise netgate.refuse(ctx.store, ctx.run_id, why, host=host, kind="dns")
    cat = assets.recon_catalog()
    resolver = ctx.scope.net.resolver or str(cat.get("default_resolver"))
    egress = netgate.Egress(rate=netgate.rate_for(ctx.scope))
    egress.allow(resolver, 53, protocol="udp")
    egress.allow(resolver, 53, protocol="tcp")
    label = f"{_made_up()}.{host}"
    queries: list[str] = []
    for rtype in ("A", "AAAA", "CNAME", "TXT", "MX"):
        queries += [label, rtype]
    netgate.charge(ctx.store, ctx.run_id, ctx.scope, host, len(queries) // 2)
    result, facts = gated(ctx, "dig", [f"@{resolver}", "+noall", "+answer", "+time=3", "+tries=2", *queries], egress, 60)
    records = recon_parse.dig(result["stdout"])
    lines = [f"dns record {r['name']} {r['type']} {r['data']}" for r in records][:20] or \
        [f"dns control {label} has no record"]
    problems = [] if not records else [f"a name that cannot exist ({label}) has records too: the zone answers for "
                                       "every name, so a record under it proves nothing"]
    raw = f"; dig @{resolver} {' '.join(queries)}" + chr(10) + result["stdout"]
    for z in obs.get("zone_transfer") or []:              # a server that transferred the zone: ask it for a made-up one
        if not z.get("succeeded"):
            continue
        ns = str(z["name_server"])
        found = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "dns", ns)
        eg = netgate.Egress(rate=netgate.rate_for(ctx.scope))
        eg.allow(found[0].address, 53, protocol="tcp")
        netgate.charge(ctx.store, ctx.run_id, ctx.scope, ns, 1)
        res, _ = gated(ctx, "dig", [f"@{found[0].address}", label, "AXFR", "+noall", "+answer", "+time=5",
                                    "+tries=1"], eg, 60)
        given = recon_parse.transfer_succeeded(res["stdout"], label)
        raw += chr(10) + f"; AXFR {label} @{found[0].address}" + chr(10) + res["stdout"]
        lines.append(f"dns control zone transfer of {label} at {ns} " + ("given" if given else "refused"))
        if given:
            problems.append(f"{ns} also transfers a zone that cannot exist ({label}), so its answer to a transfer "
                            "request proves nothing")
    return ("the records of a made-up name under the same name, asked at the same resolver, and a transfer of that "
            "made-up zone where a transfer was claimed", lines, "; ".join(problems), raw,
            [assets.host_template(host)], facts)


def _response_headers(transcript: str) -> set[str]:
    """Header names of the answer in one request's transcript (runner/httpprobe.py), read from the text."""
    names, inside = set(), False
    for line in transcript.splitlines():
        if line.startswith("HTTP/"):
            inside = True
        elif inside and not line.strip():
            break
        elif inside and ":" in line:
            names.add(line.split(":", 1)[0].strip().lower())
    return names


def _control_web(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("web_probe")
    services = obs.get("services") or []
    if not services:
        raise OpError("this evidence names no web service to run a control against", "bad_input")
    text = chr(10).join(matched)
    s = next((x for x in services if x["origin"] in text or f"{x['address']}:{x['port']}" in text), services[0])
    port, scheme = int(s["port"]), str(s["scheme"])
    t = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "web", s["address"], port=port)[0]
    name, path = _made_up() + ".invalid", "/" + _made_up()
    netgate.charge(ctx.store, ctx.run_id, ctx.scope, _host_key(t), 3)
    ctx.spend(3)
    same = s.get("host") or None                       # the host name the claim was made under, on the same address
    batch = probes(ctx, [request(t, port, scheme, host=same), request(t, port, scheme, host=name),
                         request(t, port, scheme, path=path, host=same)])
    base, alt, other = batch.answers
    where = f"{t.address}:{port}"
    if base is None:
        return ("a second, independent request to the same service", [f"web control {where} no answer"],
                f"{where} did not answer the control request", batch.raw, [assets.service_template(t.address, port)],
                batch.facts)
    differs = alt is not None and (alt["status"], alt["title"], alt["body_sha256"]) != (
        base["status"], base["title"], base["body_sha256"])
    lines = [f"web control vhost {name} status {alt['status'] if alt else 'none'} at {where} "
             + ("differs from the default site" if differs else "same as the default site"),
             f"web control path {path} status {other['status'] if other else 'none'} at {where}"]
    seen = _response_headers(batch.raw.split("--- request 2 of")[0])
    for header in HARDENING_HEADERS:
        lines.append(f"web control header {header} {'present' if header in seen else 'absent'} at {where}")
    to_https = str(base.get("location") or "").lower().startswith("https://")
    lines.append(f"web control redirect {'to https' if to_https else 'none'} at {where}")
    problems = []
    if differs and any(line.startswith("web vhost ") and "differs from the default site" in line for line in matched):
        problems.append(f"a host name that cannot exist ({name}) gets a page of its own too: the server answers "
                        "differently for every name, so a different page under one name proves nothing")
    for issue in sorted(set(re.findall(r"web issue (\S+)_missing ", text))):
        header = issue.replace("_", "-")
        header = "strict-transport-security" if issue == "hsts" else header
        if header in seen:
            problems.append(f"the {header} header is present in a second, independent answer of {where}")
    if "web issue no_https_redirect " in text and scheme == "http" and to_https:
        problems.append(f"a second, independent answer of {where} redirects to HTTPS")
    return ("a second request to the same service, a made-up host name and a made-up path, with the headers read "
            "from the raw answer", lines, "; ".join(problems), batch.raw,
            [assets.service_template(t.address, port)], batch.facts)


def _control_content(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("content_discovery")
    base = str(obs["base"])
    sp = urlsplit(base)
    ok, why = ctx.scope.check_url(obs.get("requested_base", base))
    if not ok or not sp.hostname:
        raise netgate.refuse(ctx.store, ctx.run_id, f"{base[:120]} is out of scope ({why})", kind="web")
    port = sp.port or (443 if sp.scheme == "https" else 80)
    aim = str(obs["address"]) if obs.get("virtual_host") else sp.hostname
    t = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "web", aim, port=port)[0]
    text = chr(10).join(matched)
    hits = [h for h in obs.get("hits") or [] if f" {h['path']} " in text] or list(obs.get("hits") or [])
    if not hits:
        raise OpError("the re-check found no file, so there is nothing to run a control against", "bad_input")
    by_path = {sp.path + e["path"]: e for e in assets.recon_catalog().get("content") or []}
    jobs, siblings = [], []
    for h in hits[:3]:
        tail = "/" if h["path"].endswith("/") and len(h["path"]) > 1 else ""     # a folder: a made-up folder beside it
        folder, _, leaf = h["path"].rstrip("/").rpartition("/")
        ext = ("." + leaf.rsplit(".", 1)[1]) if "." in leaf.strip(".") else ""
        sibling = f"{folder}/{_made_up()}{ext}{tail}"
        ok, why = ctx.scope.check_url(f"{sp.scheme}://{sp.netloc}{sibling}")
        if not ok:
            raise OpError(f"no in-scope content control URL for {h['path']}: {why}", "out_of_scope")
        entry = by_path.get(h["path"]) or {}
        siblings.append((h, sibling))
        jobs.append(request(t, port, sp.scheme, sibling, host=sp.hostname, find=[entry.get("match") or "(?!)"]))
    netgate.charge(ctx.store, ctx.run_id, ctx.scope, sp.hostname, len(jobs))
    ctx.spend(len(jobs))
    batch = probes(ctx, jobs)
    lines, problems = [], []
    for (h, sibling), r in zip(siblings, batch.answers):
        signature = (r.get("found") or [None])[0] if r else None
        lines.append(f"content control {sibling} status {r['status'] if r else 'none'} signature "
                     f"{str(signature)[:40] if signature else 'none'}")
        if r is not None and r["status"] == 200 and signature:
            problems.append(f"a file that cannot exist ({sibling}) is answered with the same signature: the server "
                            f"answers every name there, so {h['path']} proves nothing")
    return ("a made-up file name next to the file, asked for in the same way", lines, "; ".join(problems), batch.raw,
            [assets.service_template(t.address, port)], batch.facts)


def _control_credentials(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("default_credentials")
    accepted = obs.get("accepted")
    if not accepted:
        raise OpError("the re-check shows no accepted sign-in, so there is nothing to run a control against",
                      "bad_input")
    url = str(obs["url"])
    sp = urlsplit(url)
    ok, why = ctx.scope.check_url(url)
    if not ok or not sp.hostname:
        raise netgate.refuse(ctx.store, ctx.run_id, f"{url[:120]} is out of scope ({why})", kind="web")
    port = sp.port or (443 if sp.scheme == "https" else 80)
    t = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "web", sp.hostname, port=port)[0]
    netgate.charge(ctx.store, ctx.run_id, ctx.scope, sp.hostname, 1)
    ctx.spend(1)
    batch = probes(ctx, [request(t, port, sp.scheme, sp.path or "/", host=sp.hostname,
                                 headers=_basic(str(accepted["user"]), secrets.token_urlsafe(12)))])
    c = batch.answers[0]
    refused = bool(c and c["status"] in (401, 403))
    lines = [f"default_credentials control random password status {c['status'] if c else 'none'} "
             + ("refused" if refused else "not refused")]
    problem = "" if refused else ("a random password for the same user is not refused, so the sign-in page lets "
                                  "anyone in and the default password proves nothing")
    return ("a random password for the same user, as a request of its own", lines, problem, batch.raw,
            [assets.service_template(t.address, port)], batch.facts)


def _control_cloud(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("cloud_checks")
    cat = assets.recon_catalog().get("cloud") or {}
    text = chr(10).join(matched)
    providers = {pid: spec for pid, spec in (cat.get("providers") or {}).items() if f" {pid} " in text} or \
        dict(cat.get("providers") or {})
    name = _made_up() + secrets.token_hex(4)
    lines, raw, problems, answered = [], [], [], 0
    for pid, spec in providers.items():
        url = spec["url"].format(name=name)
        try:
            status, body = lookup(ctx, url, 15, 200_000)
        except OpError as e:
            if e.code == "out_of_scope":
                raise
            raw.append(f"# GET {url} -> no answer")
            lines.append(f"cloud control no_answer {pid} {name}")
            continue
        answered += 1
        verdict = _cloud_verdict(spec, status, body)
        raw.append(f"# GET {url} -> {status} ({verdict})")
        lines.append(f"cloud control {verdict} {pid} {name}")
        if verdict in ("public_listing", "exists_private"):
            problems.append(f"a storage name that cannot exist ({name}) is reported as {verdict} by {pid}")
    if not answered:
        problems.append("no provider answered the control request")
    return ("a made-up storage name at the same providers", lines, "; ".join(problems), chr(10).join(raw),
            [assets.host_template(h) for h in obs.get("hosts") or []], None)


def _control_hosts(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("passive_discovery")
    domain = normalize_host(str(obs["domain"]))
    label = f"{_made_up()}.{domain}"
    names: set[str] = set()
    raw, answered = [], 0
    for sid, src in (assets.recon_catalog().get("passive_sources") or {}).items():
        url = src["url"].format(domain=label)
        try:
            status, body = lookup(ctx, url)
        except OpError as e:
            if e.code == "out_of_scope":
                raise
            raw.append(f"# GET {url} -> no answer")
            continue
        raw.append(f"# GET {url} -> {status}" + chr(10) + body[:2000])
        if status == 200:
            try:
                names.update(_source_names(src, body, label))
            except OpError:
                continue                                     # an answer nobody can read is no answer
            answered += 1
    lines = [f"host name {n}" for n in sorted(names)][:20] or [f"host control {label} is in no source"]
    problem = "" if answered and not names else (
        f"a name that cannot exist ({label}) is listed too" if names else "no source answered the control")
    return ("a made-up name under the same domain, looked up at the same sources", lines, problem, chr(10).join(raw),
            [assets.host_template(domain)], None)


def _control_templates(ctx: Ctx, obs: dict, matched: list[str]) -> tuple:
    ctx.power("template_scan")
    base = str(obs["base"])
    sp = urlsplit(base + "/")
    ok, why = ctx.scope.check_url(base + "/")
    if not ok or not sp.hostname:
        raise netgate.refuse(ctx.store, ctx.run_id, f"{base[:120]} is out of scope ({why})", kind="web")
    port = sp.port or (443 if sp.scheme == "https" else 80)
    aim = str(obs["address"]) if obs.get("virtual_host") else sp.hostname
    t = netgate.targets(ctx.store, ctx.run_id, ctx.scope, "web", aim, port=port)[0]
    text = chr(10).join(matched)
    hits = [h for h in obs.get("hits") or [] if f" {h['template']} " in text] or list(obs.get("hits") or [])
    if not hits:
        raise OpError("the re-check matched no template, so there is nothing to run a control against", "bad_input")
    only = sorted({str(h["template"]) for h in hits})[:5]
    elsewhere = f"{base}/{_made_up()}"
    again, _, result, facts, _ = _template_run(ctx, t, port, elsewhere, sp.hostname, only)
    said_yes = {str(h["template"]) for h in again}
    lines = [f"template control {name} under {elsewhere}: {'match' if name in said_yes else 'no match'}"
             for name in only]
    problem = "; ".join(f"the template {name} matches under a folder that cannot exist ({elsewhere}) too: the server "
                        "answers every path with that page, so the hit proves nothing" for name in sorted(said_yes))
    return ("the same templates, run under a made-up folder of the same service", lines, problem,
            _scanner_output(result), [assets.service_template(t.address, port)], facts)


CONTROLS: dict[str, Callable[..., tuple]] = {
    "resolve_dns": _control_dns, "probe_web": _control_web, "discover_content": _control_content,
    "check_default_credentials": _control_credentials, "check_cloud_exposure": _control_cloud,
    "discover_hosts": _control_hosts, "scan_templates": _control_templates}


def control(run_id: str, observation: dict, matched: list[str]) -> dict:
    """Run the control for a re-checked claim and store it as evidence of its own. `matched` are the fact lines
    of the re-check the claim matched. The answer: evidence id, what kind of control it was, its fact lines, and
    `problem`: empty when the control behaved as a control must, or why it did not."""
    operation = str(observation.get("operation") or "")
    run = CONTROLS.get(operation)
    if run is None:
        raise OpError(f"{operation} has no control of this kind", "bad_input")
    with Ctx(run_id) as ctx:
        kind, lines, problem, raw, covers, facts = run(ctx, observation, list(matched))
        record = {"operation": "control", "of": operation, "kind": kind, "facts": lines, "problem": problem}
        with ctx.store.tx():
            rec = ctx.save("control", record, raw, covers, facts)
            ctx.store.emit(run_id, "recon.control", {"of": operation, "kind": kind, "sound": not problem,
                                                     "evidence": rec["id"]})
        return {"evidence_id": rec["id"], "kind": kind, "lines": lines, "problem": problem}
