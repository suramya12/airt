"""Component inventory: which libraries and products a target runs, and which versions.

Collected only from what AIRT already has: script and stylesheet addresses, version banners in files, generator tags
and response headers (airt/catalog/component-fingerprints.yaml), exposed dependency manifests, and a dependency list
the client hands over (import_sbom). Nothing here sends a request. It records no body, no header value other than
the matched product and version, no cookie and no token: an entry is component, version, ecosystem, how it was
seen, the address without its query string and an evidence id.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import yaml

from .common import OpError, data_root
from .ops import op
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "component-fingerprints.yaml"
BODY_SCAN = 64 * 1024              # a body is read this far and no further
MAX_COMPONENTS = 500               # entries recorded per run
MAX_LINKED = 200                   # script and stylesheet addresses read from one page
MAX_FILE = 20 * 1024 * 1024
EVENT = "component.seen"
MANIFESTS = ("package.json", "package-lock.json", "composer.json", "composer.lock", "requirements.txt")
_LINKED = re.compile(r"""<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"'>\s]+)""", re.I)
_QUERY_VERSION = re.compile(r"^\d+(?:\.\d+){1,3}$")
ASSET_EXTENSIONS = (".js", ".mjs", ".css")
MIN_LEAD_VERSION = re.compile(r"^\d+\.\d+")      # a major version alone is too coarse to compare
_EXACT = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-+]+)?$")


@lru_cache(maxsize=1)
def catalog() -> list[dict]:
    """The fingerprint rows whose pattern compiles, with the compiled pattern under "rx"."""
    rows = (yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}).get("rules") or []
    return compile_rules(rows)


def compile_rules(rows) -> list[dict]:
    out = []
    for row in rows:
        try:
            if not row["component"] or row["where"] not in ("url", "body", "header") or \
                    (row["where"] == "header" and not row.get("header")):
                continue
            out.append({**row, "rx": re.compile(row["pattern"])})
        except (re.error, KeyError, TypeError):
            continue                                  # a broken row is skipped; the others still work
    return out


def _header_pairs(headers) -> list[tuple[str, str]]:
    if isinstance(headers, dict):
        return [(str(k).lower(), str(v)) for k, v in headers.items()]
    if isinstance(headers, (list, tuple)):
        return [(str(p[0]).lower(), str(p[1])) for p in headers if isinstance(p, (list, tuple)) and len(p) >= 2]
    return []


def _path(url: str) -> str:
    return urlsplit(str(url).strip()).path


def _item(rule: dict, version: str, how: str) -> dict:
    return {"component": rule["component"], "version": version[:100], "ecosystem": rule.get("ecosystem") or "generic",
            "how": how, "confidence": "read" if version else "seen"}


def _address(u: str, keep_query: bool = True) -> tuple[str, str]:
    p = urlsplit(str(u).strip())
    return p.path, p.query if keep_query else ""


def _query_version(query: str) -> str:
    """A version from the ver or v parameter of a script or stylesheet address, or ''."""
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key.lower() in ("ver", "v") and _QUERY_VERSION.match(value.strip()):
            return value.strip()
    return ""


def detect(url: str, headers, body, rules: list[dict] | None = None) -> list[dict]:
    """Components this one response names: its address, the script and stylesheet addresses its page links to,
    version banners in the first 64 kB of the body, and its headers. A rule without a version group records the
    component with version "" (confidence "seen", presence only); a url rule then takes the version from a ver= or
    v= parameter of the script or stylesheet address when it has one."""
    rules = catalog() if rules is None else rules
    text = str(body or "")[:BODY_SCAN]
    pairs = _header_pairs(headers)
    addresses = [_address(url, _path(url).lower().endswith(ASSET_EXTENSIONS))]
    addresses += [_address(u) for u in _LINKED.findall(text)[:MAX_LINKED]]
    found: dict[tuple, dict] = {}
    for rule in rules:
        where = rule["where"]
        if where == "url":
            hay = addresses
        elif where == "body":
            hay = [(text, "")]
        else:
            hay = [(v, "") for k, v in pairs if k == str(rule["header"]).lower()]
        for target, query in hay:
            m = rule["rx"].search(target)
            if not m:
                continue
            version = m.groupdict().get("version") or ""
            if not version and where == "url":
                version = _query_version(query)
            item = _item(rule, version, where)
            found.setdefault((item["component"], item["version"], where), item)
    versioned = {key[0] for key in found if key[1]}          # a version in this response replaces bare presence
    return [i for i in found.values() if i["version"] or i["component"] not in versioned]


# ------------------------------------------------------------------ manifests
def _clean_name(value) -> str:
    return str(value).strip()[:200]


def _entry(name, version, ecosystem: str, how: str, confidence: str) -> dict:
    return {"component": _clean_name(name), "version": str(version).strip()[:100], "ecosystem": ecosystem,
            "how": how, "confidence": confidence}


def _declared(deps, ecosystem: str, how: str, skip=lambda n: False) -> list[dict]:
    out = []
    if isinstance(deps, dict):
        for name, rng in deps.items():
            if isinstance(rng, str) and name and not skip(str(name)):
                exact = bool(_EXACT.match(rng.strip()))
                out.append(_entry(name, rng.strip().lstrip("v") if exact else rng, ecosystem, how,
                                  "read" if exact else "declared"))
    return out


def _lock_packages(data) -> list[tuple[str, str]]:
    found = []
    packages = data.get("packages")
    if isinstance(packages, dict):                      # lockfileVersion 2 and 3
        for key, meta in packages.items():
            if key and isinstance(meta, dict) and isinstance(meta.get("version"), str):
                found.append((key.rsplit("node_modules/", 1)[-1], meta["version"]))

    def walk(deps):                                     # lockfileVersion 1 (and the mirror in 2)
        if isinstance(deps, dict):
            for name, meta in deps.items():
                if isinstance(meta, dict):
                    if isinstance(meta.get("version"), str):
                        found.append((name, meta["version"]))
                    walk(meta.get("dependencies"))
    if not found:
        walk(data.get("dependencies"))
    return found


def _requirements(text: str, how: str) -> list[dict]:
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$", line)
        if not m:
            continue
        name, spec = m.group(1).lower().replace("_", "-"), m.group(2).strip()
        exact = re.match(r"^==\s*([0-9][0-9A-Za-z.\-+!]*)$", spec)
        out.append(_entry(name, exact.group(1) if exact else spec, "pypi", how, "read" if exact else "declared"))
    return out


def parse_manifest(name: str, text: str) -> list[dict]:
    """Components a dependency manifest lists. An unknown file name or text that does not parse gives []."""
    file = str(name).strip().lower().rsplit("/", 1)[-1]
    how = "manifest:" + file
    try:
        if file == "requirements.txt":
            return _requirements(str(text), how)
        if file not in MANIFESTS:
            return []
        data = json.loads(str(text))
        if not isinstance(data, dict):
            return []
        if file == "package.json":
            return _declared(data.get("dependencies"), "npm", how) + _declared(data.get("devDependencies"), "npm", how)
        if file == "package-lock.json":
            return [_entry(n, v, "npm", how, "read") for n, v in _lock_packages(data) if n]
        skip = lambda n: n == "php" or n.startswith("ext-") or n.startswith("lib-")      # noqa: E731
        if file == "composer.json":
            return _declared(data.get("require"), "composer", how, skip) + \
                _declared(data.get("require-dev"), "composer", how, skip)
        out = []                                                                          # composer.lock
        for key in ("packages", "packages-dev"):
            for p in data.get(key) or []:
                if isinstance(p, dict) and p.get("name") and isinstance(p.get("version"), str):
                    out.append(_entry(p["name"], p["version"].lstrip("v"), "composer", how, "read"))
        return out
    except (ValueError, TypeError, AttributeError, RecursionError):
        return []


# ------------------------------------------------------------------ client dependency list
def _purl_type(purl) -> str:
    m = re.match(r"^pkg:([A-Za-z0-9.+-]+)/", str(purl or "").strip())
    return m.group(1).lower() if m else "generic"


def _sbom(text: str) -> tuple[str | None, list[dict]]:
    """("cyclonedx" or "spdx" or None, the components with a name and a version)."""
    try:
        data = json.loads(str(text))
    except (ValueError, RecursionError):
        return None, []
    if not isinstance(data, dict):
        return None, []
    out = []

    def add(name, version, purl):
        if isinstance(name, str) and name.strip() and isinstance(version, str) and version.strip():
            out.append(_entry(name, version, _purl_type(purl), "client_sbom", "read"))

    if isinstance(data.get("components"), list) or data.get("bomFormat") == "CycloneDX":
        def walk(items, depth=0):
            for c in items if isinstance(items, list) else []:
                if isinstance(c, dict):
                    name = c.get("name")
                    group = c.get("group")
                    if isinstance(name, str) and isinstance(group, str) and group.startswith("@") and "/" not in name:
                        name = group + "/" + name
                    add(name, c.get("version"), c.get("purl"))
                    if depth < 5:
                        walk(c.get("components"), depth + 1)
        walk(data.get("components"))
        return "cyclonedx", out
    if isinstance(data.get("packages"), list) or data.get("spdxVersion"):
        packages = data.get("packages")
        for p in packages if isinstance(packages, list) else []:
            if isinstance(p, dict):
                ext = p.get("externalRefs")
                refs = [r.get("referenceLocator") for r in (ext if isinstance(ext, list) else [])
                        if isinstance(r, dict) and r.get("referenceType") == "purl"]
                add(p.get("name"), p.get("versionInfo"), refs[0] if refs else "")
        return "spdx", out
    return None, []


def parse_sbom(text: str) -> list[dict]:
    """Components of a CycloneDX JSON or SPDX JSON file; [] when it is neither."""
    return _sbom(text)[1]


# ------------------------------------------------------------------ the run's record
def _blank(url: str) -> str:
    if not str(url or "").strip():
        return ""
    from .coverage import blank_query
    return blank_query(url)


def _recorded(store: Store, run_id: str) -> list[dict]:
    out = []
    for r in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type=? ORDER BY id", (run_id, EVENT)):
        try:
            out.append(json.loads(r["payload_json"]))
        except ValueError:
            continue
    return out


def note(store: Store, run_id: str, items: list[dict], url: str, evidence_id: str | None = None) -> int:
    """Record each item not yet recorded for the run (same component, version and how) as a component.seen event.
    Returns how many were new. A run keeps at most 500."""
    known = _recorded(store, run_id)
    keys = {(e.get("component"), e.get("version"), e.get("how")) for e in known}
    added, address = 0, _blank(url)
    for it in items:
        key = (it["component"], it["version"], it["how"])
        if key in keys:
            continue
        if len(keys) >= MAX_COMPONENTS:
            break
        keys.add(key)
        store.emit(run_id, EVENT, {"component": it["component"], "version": it["version"],
                                   "ecosystem": it.get("ecosystem") or "generic", "how": it["how"],
                                   "confidence": it.get("confidence") or "read", "url": address,
                                   "evidence_id": evidence_id})
        added += 1
        _raise_hints(store, run_id, it["component"], it["version"], [address] if address else [])
    return added


def matches(component: str, version: str) -> list[dict]:
    """The known-vulnerable rows this component version falls in (airt/recon.py known_vulns, the matcher
    match_known_vulns uses). A version needs a minor part: a major version alone is too coarse to compare."""
    if not MIN_LEAD_VERSION.match(str(version or "")):
        return []
    from . import recon
    return recon.known_vulns(component, version, full=True)


def _raise_hints(store: Store, run_id: str, component: str, version: str, seen: list[str]) -> None:
    """One hint per component, version and CVE the first time the version is recorded. A failure here never
    undoes the record."""
    try:
        from . import hints
        for m in matches(component, version):
            hints.component_lead(store, run_id, {"component": component, "version": version, "seen": seen,
                                                 **{k: m[k] for k in ("cve", "severity", "summary", "confirm", "opens")}})
    except Exception:
        return


def inventory(store: Store, run_id: str) -> list[dict]:
    """One entry per component: its versions with the confidence and where each was seen. Sorted by name. A bare
    presence ("" version) is left out once the component has a version."""
    comps: dict[str, dict] = {}
    for e in _recorded(store, run_id):
        c = comps.setdefault(e["component"], {"component": e["component"], "ecosystem": e.get("ecosystem") or "generic",
                                              "versions": {}})
        if c["ecosystem"] == "generic" and e.get("ecosystem"):
            c["ecosystem"] = e["ecosystem"]
        v = c["versions"].setdefault(e["version"], {"version": e["version"], "confidence": e.get("confidence"), "seen": []})
        if e.get("confidence") == "read":
            v["confidence"] = "read"
        v["seen"].append({"url": e.get("url", ""), "how": e["how"], "evidence_id": e.get("evidence_id")})
    for c in comps.values():
        if len(c["versions"]) > 1:
            c["versions"].pop("", None)
    return [{**c, "versions": list(c["versions"].values())} for _, c in sorted(comps.items(), key=lambda kv: kv[0].lower())]


def leads(store: Store, run_id: str) -> list[dict]:
    """Each inventory version that falls in a known-vulnerable range, one lead per CVE row. A lead is a question
    for the analyst and the model, never a finding: `confirm` is a harmless read and `opens` names the coverage
    classes worth testing once it holds."""
    out = []
    for c in inventory(store, run_id):
        for v in c["versions"]:
            urls = list(dict.fromkeys(s["url"] for s in v["seen"] if s["url"]))
            for m in matches(c["component"], v["version"]):
                out.append({"component": c["component"], "version": v["version"],
                            **{k: m[k] for k in ("cve", "severity", "cwe", "summary", "confirm", "opens")},
                            "seen": urls})
    return out


def report_data(store: Store, run_id: str) -> list[dict]:
    """The report's component rows (findings.json `components`): one per component and version with how it was
    seen and the leads that version has."""
    by_version: dict[tuple, list[dict]] = {}
    for lead in leads(store, run_id):
        by_version.setdefault((lead["component"], lead["version"]), []).append(
            {k: lead[k] for k in ("cve", "severity", "cwe", "summary", "confirm", "opens")})
    rows = []
    for c in inventory(store, run_id):
        for v in c["versions"]:
            rows.append({"component": c["component"], "ecosystem": c["ecosystem"], "version": v["version"],
                         "confidence": v["confidence"], "how": list(dict.fromkeys(s["how"] for s in v["seen"])),
                         "seen": v["seen"][:10], "leads": by_version.get((c["component"], v["version"]), [])})
    return rows


# ------------------------------------------------------------------ hooks
def observe_response(store: Store, run_id: str, url: str, detail: dict) -> int:
    """After a response: note the components it names, and those a dependency manifest at its address lists.
    Never raises: a failure here records nothing and does not touch the request."""
    try:
        text = str(detail.get("text") or "")
        items = detect(url, detail.get("headers"), text)
        file = _path(url).rsplit("/", 1)[-1].lower()
        if file in MANIFESTS and int(detail.get("status") or 0) == 200:
            items += parse_manifest(file, text)
        return note(store, run_id, items, url, detail.get("evidence_id")) if items else 0
    except Exception:
        return 0


def observe_page(store: Store, run_id: str, url: str, headers, scripts, generator, evidence_id: str | None) -> int:
    """The same for a page the browser mapped: its response headers, script addresses and generator tag."""
    try:
        body = "".join('<script src="%s"></script>' % str(s.get("url") if isinstance(s, dict) else s).replace('"', "")
                       for s in scripts or ())
        if generator:
            body += '<meta name="generator" content="%s" />' % str(generator).replace('"', "")
        items = detect(url, headers, body)
        return note(store, run_id, items, url, evidence_id) if items else 0
    except Exception:
        return 0


# ------------------------------------------------------------------ operations
@op(("run_id",), (),
    "The component inventory of a run: each library or product AIRT could name from the traffic it already has "
    "(script and stylesheet addresses, version banners, generator tags, response headers, exposed dependency "
    "manifests) and from a dependency list the client handed over (import_sbom), with its versions, how each was "
    "seen (url, body, header, manifest:<file>, client_sbom), the address and the evidence id. confidence read means "
    "the version was read; declared means a manifest names a range; seen means only that the component is "
    "present. leads lists each version that falls in a known-vulnerable range of AIRT's list (the same list as "
    "match_known_vulns): component, version, cve, severity, cwe, summary, confirm (a harmless step) and opens "
    "(coverage classes worth testing once it holds). A lead is not a finding. Reads only; sends nothing.",
    exposure="passive")
def list_components(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        comps = inventory(store, run_id)
        found = leads(store, run_id)
        return {"run_id": run_id, "count": len(comps), "components": comps, "lead_count": len(found), "leads": found}
    finally:
        store.close()


@op(("run_id", "path"), (),
    "Read a CycloneDX or SPDX JSON dependency list the analyst names (a file outside AIRT's data folder) and add "
    "its components to the run's inventory (how client_sbom). Reads only; sends nothing. Any other file is refused "
    "with bad_input. Returns added (new entries) and the inventory.",
    exposure="passive")
def import_sbom(run_id, path):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        try:
            p = Path(str(path)).resolve(strict=True)
        except (OSError, RuntimeError):
            raise OpError(f"SBOM file not found: {path}", "bad_input")
        root = store.data_root.resolve()
        if p == root or root in p.parents:
            raise OpError("the SBOM file must not be inside the AIRT data directory", "bad_input")
        if not p.is_file() or p.stat().st_size > MAX_FILE:
            raise OpError("the SBOM must be a JSON file of at most 20 MB", "bad_input")
        kind, items = _sbom(p.read_text(encoding="utf-8-sig", errors="replace"))
        if kind is None:
            raise OpError("the file is neither CycloneDX JSON nor SPDX JSON", "bad_input")
        added = note(store, run_id, items, "", None)
        return {"run_id": run_id, "added": added, "components": inventory(store, run_id)}
    finally:
        store.close()
