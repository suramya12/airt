"""The console's "Map hosts" stage: AIRT's own recon operations, one host after another, in a fixed order.

It runs only after the analyst approved the run, and it approves nothing. Every operation is called through
`bridge.invoke`, so each one checks the run's approval, its power, the scope and the budget itself. A refusal is passed
on, never worked around: a hard stop (approval missing, budget used up, run paused or stopped, outside the window) ends
the stage, any other refusal is recorded and the stage goes on. Only recon operations a person would start by hand appear
here; content discovery, template scans, default credentials, cloud checks and name guessing stay out.
"""
import sqlite3

from . import bridge
from .common import OpError, data_root
from .scope import load_manifest

MAX_HOSTS = 50
MAPPING_POWERS = ("dns", "port_scan", "tls_audit", "web_probe")
# What the recon operations answer when the whole stage must stop: no approval, no budget left, a paused or stopped
# run, or a closed engagement window. Anything else (a power the analyst did not tick, an address in a CDN) is per step.
HARD_STOPS = ("active_not_authorized", "budget_exhausted", "run_not_active", "out_of_window")


def manifest_path(run_id):
    """The manifest file of a run, found read-only. None when the run is unknown or the data cannot be read."""
    try:
        conn = sqlite3.connect((data_root() / "airt.db").resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute("SELECT e.manifest_path FROM runs r JOIN engagements e ON e.id=r.engagement_id "
                               "WHERE r.run_id=?", (run_id,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return row[0] if row else None


def manifest_asks(run_id):
    """What the run's manifest says about mapping: the powers it asks for, and the host names it lists one by one
    (wildcard entries name no single host). Both empty when the manifest cannot be read."""
    path = manifest_path(run_id)
    if path is None:
        return set(), []
    try:
        net = load_manifest(path).net
        names = list(dict.fromkeys(rule.name for rule in net.hosts if not rule.wildcard))
        return {power for power in MAPPING_POWERS if net.recon.get(power)}, names
    except (OpError, OSError, AttributeError, TypeError):
        return set(), []


def asked_powers(run_id):
    """The mapping powers the run's manifest asks for. Empty when the manifest cannot be read."""
    return manifest_asks(run_id)[0]


def named_hosts(run_id):
    """The host names the run's manifest lists one by one. Empty when the manifest cannot be read."""
    return manifest_asks(run_id)[1]


class _Halt(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _port_table(entry):
    """address -> {port: what the inventory already knows} for the inventory entry of one host."""
    table = {}
    for a in entry.get("addresses") or []:
        table[a["address"]] = {p["port"]: {"identified": bool(p.get("service_identified")), "tls": bool(p.get("tls")),
                                           "audited": bool(p.get("tls_audited")), "http": p.get("http") is not None}
                               for p in a.get("ports") or []}
    return table


def map_hosts(run_id, emit, cancelled):
    """Map every in-scope host of a run (at most 50). `emit` gets {"host", "step", "ok", "code"} after each operation;
    `cancelled()` is asked before each one. First every host without an address is resolved; then the inventory is
    read again, so the addresses and any further hosts DNS showed are mapped in the same press. Steps the inventory
    already shows as finished are skipped, so a second press repeats no traffic for them.
    Returns {"run_id", "hosts", "steps_run", "refused", "stopped"}."""
    out = {"run_id": run_id, "hosts": 0, "steps_run": 0, "refused": 0, "stopped": None}
    asked, named = asked_powers(run_id), named_hosts(run_id)

    def listed():
        # The inventory lists what recon has recorded. A host the manifest names and nothing has looked at yet is
        # not in it, so it is added: the first press has something to resolve.
        ok, inv = bridge.invoke("inventory", {"run_id": run_id, "state": "in_scope"})
        if not ok:
            raise _Halt(inv.get("code") or "error")
        seen = {h.get("host") for h in inv["hosts"]}
        return (inv["hosts"] + [{"host": n, "addresses": []} for n in named if n not in seen])[:MAX_HOSTS]

    def call(label, step, args):
        if cancelled():
            raise _Halt("cancelled")
        done, res = bridge.invoke(step, {"run_id": run_id, **args})
        code = None if done else res.get("code") or "error"
        out["steps_run"] += 1
        emit({"host": label, "step": step, "ok": done, "code": code})
        if not done:
            out["refused"] += 1
            if code in HARD_STOPS:
                raise _Halt(code)
            return None
        return res

    try:
        entries = listed()
        if "dns" in asked:
            resolved = [call(e["host"], "resolve_dns", {"name": e["host"]})
                        for e in entries if e.get("host") and not e.get("addresses")]
            if any(r is not None for r in resolved):
                entries = listed()             # resolve_dns recorded the addresses, and a zone transfer further hosts
        for entry in entries:
            name = entry.get("host")
            addresses = entry.get("addresses") or []
            label = name or (addresses[0]["address"] if addresses else "")
            if not label:
                continue
            out["hosts"] += 1
            known = _port_table(entry)
            scanned = {a["address"] for a in addresses if a.get("scanned")}
            targets = [a["address"] for a in addresses if not (a.get("third_party") or a.get("excluded"))]
            if "port_scan" in asked:
                for address in targets:
                    if address in scanned:
                        continue
                    res = call(label, "scan_ports", {"target": address})
                    if res is not None:
                        scanned.add(address)
                        known[address] = {o["port"]: {"identified": False, "tls": False, "audited": False,
                                                      "http": False} for o in res.get("open") or []
                                          if o.get("address") == address}
                for address in targets:
                    ports = known.get(address) or {}
                    if address in scanned and ports and not all(p["identified"] for p in ports.values()):
                        res = call(label, "identify_service", {"target": address})
                        for s in (res or {}).get("services") or []:
                            if s.get("address") == address and s.get("port") in ports:
                                ports[s["port"]].update(identified=True, tls=bool(s.get("tls")))
                if "tls_audit" in asked:
                    for address in targets:
                        for port, p in (known.get(address) or {}).items():
                            if p["tls"] and not p["audited"]:
                                call(label, "audit_tls", {"target": address, "port": port})
                if "web_probe" in asked:
                    for address in targets:
                        ports = known.get(address) or {}
                        if ports and not any(p["http"] for p in ports.values()):
                            call(label, "probe_web", {"target": address})
            elif name:
                every = [p for ports in known.values() for p in ports.values()]
                if "tls_audit" in asked and not any(p["audited"] for p in every):
                    call(label, "audit_tls", {"target": name})
                if "web_probe" in asked and not any(p["http"] for p in every):
                    call(label, "probe_web", {"target": name})
    except _Halt as halt:
        out["stopped"] = halt.code
    return out
