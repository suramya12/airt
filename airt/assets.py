"""Asset inventory: host -> address -> port -> service -> version -> web application.

Every record names the evidence that produced it. A host's scope state is not stored: it is computed from the
manifest each time (airt/netscope.py), so an approved scope amendment changes it everywhere at once.

Hosts and services are also rows of the existing `surface` table (method HOST or SERVICE), so the coverage
matrix, depth floors, `coverage_status` and `record_coverage` work for infrastructure the way they do for pages.
"""
from __future__ import annotations

import json
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .common import OpError, data_root, now_iso
from .netscope import IN_SCOPE, OUT_OF_SCOPE, UNAPPROVED, parse_address, third_party
from .ops import op
from .scope import load_manifest
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog"
HOST, SERVICE = "HOST", "SERVICE"
OPEN_STATES = ("open",)
MAX_LIST = 200


@lru_cache(maxsize=1)
def recon_catalog() -> dict:
    return yaml.safe_load((CATALOG / "recon.yaml").read_text(encoding="utf-8")) or {}


def host_template(name: str) -> str:
    return f"host:{name}"


def service_template(address: str, port: int) -> str:
    return f"svc:{address}:{int(port)}"


# ----------------------------------------------------------------------------- records
def record(store: Store, run_id: str, kind: str, value: str, parent: str = "", source: str = "",
           evidence_id: str | None = None, detail: dict | None = None) -> dict:
    """Insert or merge one asset. `detail` keys are merged; the first evidence and first-seen time are kept."""
    if kind not in ("host", "address", "port"):
        raise ValueError(f"unknown asset kind {kind}")
    now = now_iso()
    row = store.conn.execute("SELECT * FROM assets WHERE run_id=? AND kind=? AND value=? AND parent=?",
                             (run_id, kind, value, parent)).fetchone()
    merged = {**(json.loads(row["detail_json"]) if row else {}), **{k: v for k, v in (detail or {}).items()
                                                                    if v not in (None, "", [], {})}}
    if evidence_id:
        merged["evidence"] = list(dict.fromkeys([*(merged.get("evidence") or []), evidence_id]))[-10:]
    if row:
        store.conn.execute("UPDATE assets SET detail_json=?, updated_at=? WHERE run_id=? AND kind=? AND value=? "
                           "AND parent=?", (json.dumps(merged), now, run_id, kind, value, parent))
    else:
        store.conn.execute("INSERT INTO assets(run_id,kind,value,parent,source,evidence_id,detail_json,first_seen,"
                           "updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                           (run_id, kind, value, parent, source, evidence_id, json.dumps(merged), now, now))
    return {"kind": kind, "value": value, "parent": parent, "new": row is None, "detail": merged}


def note_target(store: Store, run_id: str, host: str | None, address: str, source: str,
                evidence_id: str | None = None) -> None:
    """Keep the host and the address an operation touched in the inventory (details already there are kept)."""
    if host:
        record(store, run_id, "host", host, "", source, evidence_id)
    record(store, run_id, "address", address, host or "", source, evidence_id)


def address_detail(store: Store, run_id: str, address: str) -> dict:
    """What is known about an address, whichever host it was recorded under."""
    out: dict = {}
    for r in store.conn.execute("SELECT detail_json FROM assets WHERE run_id=? AND kind='address' AND value=? "
                                "ORDER BY parent", (run_id, address)):
        d = json.loads(r["detail_json"] or "{}")
        out = {**out, **d, "scanned": bool(out.get("scanned") or d.get("scanned"))}
    return out


def _rows(store: Store, run_id: str, kind: str, parent: str | None = None) -> list[dict]:
    sql, args = "SELECT * FROM assets WHERE run_id=? AND kind=?", [run_id, kind]
    if parent is not None:
        sql, args = sql + " AND parent=?", args + [parent]
    return [{**dict(r), "detail": json.loads(r["detail_json"] or "{}")} for r in
            store.conn.execute(sql + " ORDER BY value", args)]


def ports(store: Store, run_id: str, address: str, only_open: bool = True) -> list[dict]:
    out = []
    for r in _rows(store, run_id, "port", address):
        d = r["detail"]
        if only_open and d.get("state") not in OPEN_STATES:
            continue
        out.append({"port": int(r["value"].split("/")[0]), "protocol": r["value"].split("/")[1], **d})
    return sorted(out, key=lambda p: p["port"])


def addresses_of(store: Store, run_id: str, host: str) -> list[str]:
    return [r["value"] for r in _rows(store, run_id, "address", host)]


# ----------------------------------------------------------------------------- surfaces and cells
def _surface(store: Store, run_id: str, method: str, template: str, example: str, evidence_id: str | None) -> str:
    r = store.conn.execute("SELECT id FROM surface WHERE run_id=? AND method=? AND path_template=?",
                           (run_id, method, template)).fetchone()
    if r:
        return r["id"]
    sid = "S-" + secrets.token_hex(4)
    store.conn.execute("INSERT INTO surface(run_id,id,method,path_template,params,source,page_evidence_id,first_seen,"
                       "example_url,provenance) VALUES (?,?,?,?,'[]','recon',?,?,?,'[]')",
                       (run_id, sid, method, template, evidence_id, now_iso(), example))
    return sid


def _cells(store: Store, run_id: str, sid: str, classes: list[str]) -> int:
    from . import coverage
    known, before = set(coverage.class_order()), store.conn.total_changes
    for cls in dict.fromkeys(classes):
        if cls in known:
            store.conn.execute("INSERT OR IGNORE INTO coverage(run_id,surface_id,param,vuln_class,status,evidence_ids,"
                               "updated_at) VALUES (?,?,'*',?,'open','[]',?)", (run_id, sid, cls, now_iso()))
    return store.conn.total_changes - before


def infra_rules() -> dict:
    from . import coverage
    return coverage.rules().get("infra") or {}


def host_surface(store: Store, run_id: str, host: str, evidence_id: str | None = None) -> str:
    """The HOST surface of an in-scope host, with its host-level cells."""
    sid = _surface(store, run_id, HOST, host_template(host), f"host://{host}", evidence_id)
    _cells(store, run_id, sid, list(infra_rules().get("host_cells") or []))
    return sid


def service_classes(detail: dict) -> list[str]:
    """Infrastructure classes that apply to one open port, from what is known about it so far."""
    R = infra_rules()
    out = list(R.get("service_cells") or [])
    name = str(detail.get("service") or "").lower()
    for cls, names in (recon_catalog().get("service_classes") or {}).items():
        if name and name in names:
            out.append(cls)
            out += list((R.get("with_class") or {}).get(cls) or [])
    if detail.get("tls"):
        out += list(R.get("tls_cells") or [])
    if detail.get("http"):
        out += list(R.get("web_cells") or [])
    if detail.get("default_login"):
        out += list(R.get("login_cells") or [])
    return out


def service_surface(store: Store, run_id: str, address: str, port: int, detail: dict,
                    evidence_id: str | None = None) -> str:
    sid = _surface(store, run_id, SERVICE, service_template(address, port), f"tcp://{address}:{port}", evidence_id)
    _cells(store, run_id, sid, service_classes(detail))
    return sid


def note_families(store: Store, run_id: str, sid: str, vuln_class: str, families: list[str], evidence_id: str) -> None:
    """A recon operation counts as the check families it ran (the same table the payload families use)."""
    from . import coverage
    valid = {f["id"] for f in coverage.class_families(vuln_class)}
    for fam in families:
        if fam in valid:
            store.conn.execute("INSERT OR IGNORE INTO coverage_attempts(run_id,surface_id,param,vuln_class,family,"
                               "evidence_id,session,source,ts) VALUES (?,?,'*',?,?,?,NULL,'recon',?)",
                               (run_id, sid, vuln_class, fam, evidence_id, now_iso()))


def surface_target(template: str) -> dict | None:
    """{kind: host|service, host | address+port} for an infrastructure surface template, else None."""
    if template.startswith("host:"):
        return {"kind": "host", "host": template[5:]}
    if template.startswith("svc:"):
        address, _, port = template[4:].rpartition(":")
        return {"kind": "service", "address": address, "port": int(port)} if port.isdigit() else None
    return None


def evidence_covers(store: Store, evidence_id: str, template: str) -> dict | None:
    """Recon evidence counts for a surface when its stored record lists that surface under `covers`."""
    from . import evidence
    row = store.conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row or row["kind"] != "json":
        return None
    data, status = evidence.checked_bytes(store.data_root, row)
    if status != "ok" or data is None:
        return None
    try:
        record_ = json.loads(data.decode("utf-8"))
    except ValueError:
        return None
    if template in (record_.get("covers") or []):
        return {"adapter": record_.get("adapter") or row["adapter"], "method": "RECON", "url": template}
    return None


# ----------------------------------------------------------------------------- recon completeness
def recon_gaps(store: Store, run_id: str, scope, host: str) -> list[str]:
    """What is still missing before a host counts as recon complete (coverage-rules.yaml, infra.recon_complete):
    its ports scanned, a service identified on every open port, every TLS port audited."""
    need = set(infra_rules().get("recon_complete") or ["ports_scanned", "services_identified", "tls_audited"])
    gaps: list[str] = []
    names: list[str] = []
    if parse_address(host) is not None:
        addresses, name = [str(parse_address(host))], None
    else:
        name = str(host).lower().rstrip(".")
        pin = store.conn.execute("SELECT addresses, names FROM dns_pins WHERE run_id=? AND host=?",
                                 (run_id, name)).fetchone()
        if pin:
            addresses, names = json.loads(pin["addresses"]), json.loads(pin["names"])
        else:
            # Never used as a target by name. What resolve_dns recorded stands in: the addresses of the name, or
            # the fact that the name was asked about and has none (a dangling record has nothing to scan).
            addresses = [r["value"] for r in _rows(store, run_id, "address", name)]
            asked = any(r["detail"].get("resolved") for r in _rows(store, run_id, "host", "") if r["value"] == name)
            if not addresses and not asked:
                return [f"{name} has not been resolved or scanned yet (scan_ports)"]
    for address in addresses:
        if not scope.net.check("scan", host=name, address=address, names=names)[0]:
            continue                # a CDN, shared or excluded address: no scan is allowed, so none is owed
        detail = address_detail(store, run_id, address)
        if "ports_scanned" in need and not detail.get("scanned"):
            gaps.append(f"{address}: ports not scanned (scan_ports)")
            continue
        for p in ports(store, run_id, address):
            if "services_identified" in need and not p.get("service_identified"):
                gaps.append(f"{address}:{p['port']}: open port with no identified service (identify_service)")
            if "tls_audited" in need and p.get("tls") and not p.get("tls_audited"):
                gaps.append(f"{address}:{p['port']}: TLS port not audited (audit_tls)")
    return gaps


def recon_summary(store: Store, run_id: str, scope) -> dict:
    """Which in-scope hosts and address ranges still miss recon. Empty when the manifest does not ask for port
    scanning (then recon is optional)."""
    if not recon_expected(scope):
        return {"expected": False, "open": [], "open_total": 0}
    open_: list[str] = []

    def add(label: str, gaps: list[str]) -> None:
        if gaps:
            open_.append(f"{label}: {gaps[0]}" + (f" (+{len(gaps) - 1} more)" if len(gaps) > 1 else ""))

    hosts = [r.name for r in scope.net.hosts if not r.wildcard]
    for name in dict.fromkeys(hosts + in_scope_hosts(store, run_id, scope)):
        add(name, recon_gaps(store, run_id, scope, name))
    scanned = {r["value"] for r in _rows(store, run_id, "address") if r["detail"].get("scanned")}
    for net in dict.fromkeys(scope.net.nets):
        members = list(net.hosts()) if net.num_addresses > 2 else list(net)
        missing = [str(a) for a in members if str(a) not in scanned and scope.net.check("scan", address=a)[0]]
        if missing and net.num_addresses > 1:
            open_.append(f"{net}: {len(missing)} addresses not scanned (scan_ports {net}), first {missing[0]}")
        elif missing and str(members[0]) not in hosts:
            add(str(members[0]), recon_gaps(store, run_id, scope, str(members[0])))
    open_ = list(dict.fromkeys(open_))
    return {"expected": True, "open": open_[:40], "open_total": len(open_)}


def recon_expected(scope) -> bool:
    """Recon completeness is enforced only when the manifest asks for port scanning."""
    return bool(scope.net.explicit and scope.net.recon.get("port_scan"))


def require_recon_complete(store: Store, run_id: str, scope, host: str, action: str) -> None:
    if not recon_expected(scope):
        return
    gaps = recon_gaps(store, run_id, scope, host)
    if gaps:
        raise OpError(f"recon_incomplete: {action} must wait until recon of {host} is complete. Missing: "
                      + "; ".join(gaps[:8]) + ("" if len(gaps) <= 8 else f" (+{len(gaps) - 8} more)"),
                      "recon_incomplete")


def in_scope_hosts(store: Store, run_id: str, scope) -> list[str]:
    out = [r["value"] for r in _rows(store, run_id, "host") if scope.net.state(r["value"])[0] == IN_SCOPE]
    for r in _rows(store, run_id, "address", ""):
        if scope.net.state(r["value"])[0] == IN_SCOPE:
            out.append(r["value"])
    return out


# ----------------------------------------------------------------------------- the inventory view
def build(store: Store, run_id: str, scope) -> dict:
    hosts: list[dict] = []
    seen_addresses: set[str] = set()

    def address_entry(address: str, names: list[str]) -> dict:
        seen_addresses.add(address)
        state, _ = scope.net.address_state(address)
        detail = address_detail(store, run_id, address)
        owner = third_party(address, names)
        return {"address": address, "listed": state == IN_SCOPE, "excluded": state == OUT_OF_SCOPE,
                "third_party": owner["provider"] if owner else None, "scanned": bool(detail.get("scanned")),
                "scan_profile": detail.get("profile"), "ports": ports(store, run_id, address)}

    for r in _rows(store, run_id, "host"):
        state, why = scope.net.host_state(r["value"])
        names = list(r["detail"].get("names") or [])
        entry = {"host": r["value"], "state": state, "reason": why, "source": r["source"],
                 "evidence": r["detail"].get("evidence") or [],
                 "addresses": [address_entry(a, names) for a in addresses_of(store, run_id, r["value"])]}
        if r["detail"].get("virtual_host_at"):             # no record of its own: a name a server answers to
            entry["virtual_host_at"] = r["detail"]["virtual_host_at"]
        if state == IN_SCOPE and recon_expected(scope):
            entry["recon_gaps"] = recon_gaps(store, run_id, scope, r["value"])
        hosts.append(entry)
    for r in _rows(store, run_id, "address", ""):
        if r["value"] in seen_addresses:
            continue
        state, why = scope.net.address_state(r["value"])
        entry = {"host": None, "state": state, "reason": why, "source": r["source"],
                 "evidence": r["detail"].get("evidence") or [], "addresses": [address_entry(r["value"], [])]}
        if state == IN_SCOPE and recon_expected(scope):
            entry["recon_gaps"] = recon_gaps(store, run_id, scope, r["value"])
        hosts.append(entry)
    counts = {s: sum(1 for h in hosts if h["state"] == s) for s in (IN_SCOPE, UNAPPROVED, OUT_OF_SCOPE)}
    open_ports = sum(len(a["ports"]) for h in hosts for a in h["addresses"])
    web = [{"host": h["host"] or a["address"], "address": a["address"], "port": p["port"], **p["http"]}
           for h in hosts for a in h["addresses"] for p in a["ports"] if p.get("http")]
    return {"hosts": hosts, "counts": {**counts, "open_ports": open_ports, "web_services": len(web)},
            "web_services": web,
            "unapproved": [h["host"] or h["addresses"][0]["address"] for h in hosts if h["state"] == UNAPPROVED],
            "recon_complete": all(not h.get("recon_gaps") for h in hosts if h["state"] == IN_SCOPE)}


@op(("run_id",), ("state",),
    "The asset inventory of a run: hosts, their addresses, open ports, services, versions and web services, each "
    "with its scope state (in_scope, discovered_unapproved, out_of_scope), the evidence that found it and what "
    "recon is still missing. state filters by scope state. Reads only.")
def inventory(run_id, state=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        inv = build(store, run_id, scope)
        if state not in (None, ""):
            if state not in (IN_SCOPE, UNAPPROVED, OUT_OF_SCOPE):
                raise OpError(f"state must be one of {[IN_SCOPE, UNAPPROVED, OUT_OF_SCOPE]}", "bad_input")
            inv["hosts"] = [h for h in inv["hosts"] if h["state"] == state]
        total = len(inv["hosts"])
        inv["hosts"] = inv["hosts"][:MAX_LIST]
        out: dict[str, Any] = {"run_id": run_id, **inv, "hosts_total": total}
        if inv["unapproved"]:
            out["note"] = ("discovered_unapproved hosts get no active traffic. To test one, call "
                           "request_scope_amendment with hosts (and the authorization reference you were given); the "
                           "analyst approves it in a popup.")
        return out
    finally:
        store.close()
