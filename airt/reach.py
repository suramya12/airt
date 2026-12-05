"""The reach map: for each in-scope asset, three separate claims, each backed by evidence. Reach: the asset answered AIRT.
Access: it accepted a sign-in or a session. Permission: it allowed a named operation. The map is drawn from AIRT's own
position and nothing here sends a request: `record_reach` stores a claim, `reach_map` reads what the run holds (claims,
the recon inventory, findings and stop lines). A step beyond a finding stays a stop line (airt/paths.py), never performed.
"""
from __future__ import annotations

import json
import secrets
from typing import Any

from . import assets as asset_inv, findings, paths, reach_probe
from .common import OpError, data_root, now_iso
from .netscope import IN_SCOPE, normalize_host, parse_address
from .ops import op
from .paths import DEAD, ESTABLISHES, MAX_EVIDENCE, MAX_REASON, MAX_REASONS, _list, _text
from .scope import load_manifest, origin_of
from .store import Store

EVENT = "reach.claim"
VERDICTS = ("real", "likely_decoy", "undetermined")
LEVELS = ("permission", "access", "reach")
ACCOUNT_MAX, OPERATION_MIN, OPERATION_MAX = 60, 10, 200
MAX_ROWS = 200
MAX_SWEEPS = 20
VANTAGE = ("Drawn from AIRT's own position: no request is sent from a system AIRT got into, and a step beyond a finding "
           "stays an untaken stop line.")
NOTE = ("Each asset holds three separate claims: reach (it answered AIRT), access (it accepted a sign-in or a session) "
        "and permission (it allowed a named operation). Reach never implies access, and access never implies "
        "permission; AIRT went no further than the listed evidence.")
OUT_OF_SCOPE = ("{asset} is not in the approved scope, so no claim is recorded for it. Record the untaken step with "
                "record_stop_line (why_stopped scope).")


# ------------------------------------------------------------------ assets and scope
def parse_asset(value) -> dict | None:
    """{asset, kind, host, port} for an origin, host, address, host:port or address:port (a URL is cut to its origin),
    else None. The asset text is the normalized form: lower-case host, address in its short form."""
    text = " ".join(str(value or "").split())
    if not text or len(text) > 400:
        return None
    if text.lower().startswith("svc:"):                       # the recon template of a service: svc:<address>:<port>
        text = text[4:]
    if "://" in text:
        origin = origin_of(text)
        if not origin:
            return None
        host, _, port = origin.split("://", 1)[1].rpartition(":")
        return {"asset": origin, "kind": "webapp", "host": host.strip("[]"), "port": int(port)}
    host, port = text, ""
    if text.startswith("["):
        head, _, rest = text.partition("]")
        host = head[1:]
        if rest and not rest.startswith(":"):
            return None
        port = rest[1:]
    elif parse_address(text) is None and text.count(":") == 1:
        host, _, port = text.partition(":")
    number = None
    if port:
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return None
        number = int(port)
    addr = parse_address(host)
    try:
        name = str(addr) if addr is not None else normalize_host(host)
    except ValueError:
        return None
    kind = "service" if number else ("address" if addr is not None else "host")
    shown = f"[{name}]" if addr is not None and addr.version == 6 and number else name
    return {"asset": f"{shown}:{number}" if number else name, "kind": kind, "host": name, "port": number}


def in_scope(scope, parsed: dict | None) -> bool:
    """Is the asset inside the approved scope? An origin of the manifest is. Any other asset must have its host or
    address in scope by the network scope, and a given port must be allowed by it."""
    if not parsed:
        return False
    if parsed["kind"] == "webapp" and parsed["asset"] in scope.origins:
        return True
    if scope.net.state(parsed["host"])[0] != IN_SCOPE:
        return False
    return parsed["port"] is None or scope.net.port_allowed(parsed["port"], parsed["host"])[0]


def _scope_of(store: Store, run_id: str):
    run = store.get_run(run_id)
    return load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])


# ------------------------------------------------------------------ the claims
def _events(store: Store, run_id: str, kind: str) -> list[tuple[str, dict]]:
    out = []
    for r in store.conn.execute("SELECT ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id",
                                (run_id, kind)):
        try:
            out.append((r["ts_utc"], json.loads(r["payload_json"])))
        except ValueError:
            continue
    return out


def claims(store: Store, run_id: str) -> list[dict]:
    """The run's reach claims, the latest record for each asset and kind of claim, oldest first."""
    latest: dict[tuple, dict] = {}
    for _, e in _events(store, run_id, EVENT):
        key = (e.get("asset"), e.get("establishes"))
        latest.pop(key, None)                       # a later record replaces the earlier one and moves to the end
        latest[key] = e
    return list(latest.values())


@op(("run_id", "asset", "establishes", "evidence_ids"),
    ("account", "operation", "finding_id", "verdict", "reasons"),
    "Record what the evidence shows about one in-scope asset: the reach map's claim. asset is an origin "
    "(https://host:port), a host, an address, or host:port or address:port; it must be inside the approved scope "
    "(out of scope answers out_of_scope: record the untaken step with record_stop_line, why_stopped scope). "
    "establishes is reach (the asset answered AIRT), access (it accepted a sign-in or a session; account, 1 to 60 "
    "characters, names the account that was let in, a label and never a secret) or permission (it allowed a named "
    "operation; operation, 10 to 200 characters, says which). Each claim is separate: reach never implies access and "
    "access never implies permission. evidence_ids (1 to 30) are evidence of this run that show it. finding_id "
    "(optional) is the live finding it belongs to. verdict (optional) is real, likely_decoy or undetermined; "
    "reasons (up to 6 short strings) say why, and likely_decoy needs at least one. Recording the same asset and "
    "kind of claim again replaces the earlier record. Passive: it records and sends nothing; read the map with "
    "reach_map.", exposure="passive")
def record_reach(run_id, asset, establishes, evidence_ids, account=None, operation=None, finding_id=None, verdict=None,
                 reasons=None):
    store = Store(data_root())
    try:
        scope = _scope_of(store, run_id)
        parsed = parse_asset(asset)
        if parsed is None:
            raise OpError("asset must be an origin (https://host:port), a host, an address, or host:port or "
                          "address:port", "bad_input")
        if not in_scope(scope, parsed):
            raise OpError(OUT_OF_SCOPE.format(asset=parsed["asset"]), "out_of_scope")
        shows = str(establishes or "").strip().lower()
        if shows not in ESTABLISHES:
            raise OpError(f"establishes must be one of {list(ESTABLISHES)}", "bad_input")
        who = None
        if shows == "access":
            who = _text(account, "account", ACCOUNT_MAX, required=True)
        what = None
        if shows == "permission":
            what = _text(operation, "operation", OPERATION_MAX, required=True)
            if len(what) < OPERATION_MIN:
                raise OpError(f"operation must name in {OPERATION_MIN} to {OPERATION_MAX} characters what the asset "
                              "allowed", "bad_input")
        ids = _list(evidence_ids, "evidence_ids")
        if not 1 <= len(ids) <= MAX_EVIDENCE:
            raise OpError(f"evidence_ids needs 1 to {MAX_EVIDENCE} evidence ids of this run that show the claim",
                          "bad_input")
        checked = []
        for e in ids:
            e = str(e).strip()
            if not store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND run_id=?", (e, run_id)).fetchone():
                raise OpError(f"evidence {e} is not in this run", "bad_input")
            checked.append(e)
        fid = None
        if finding_id not in (None, ""):
            f = store.conn.execute("SELECT * FROM findings WHERE id=? AND run_id=?",
                                   (str(finding_id).strip(), run_id)).fetchone()
            if not f:
                raise OpError(f"unknown finding '{finding_id}' in this run", "finding_not_found")
            if (f["review_status"] or "proposed") in DEAD:
                raise OpError(f"finding {f['id']} is {f['review_status']}; tie a claim to a live finding", "bad_input")
            fid = f["id"]
        said = str(verdict or "").strip().lower() or None
        if said is not None and said not in VERDICTS:
            raise OpError(f"verdict must be one of {list(VERDICTS)}, or left out", "bad_input")
        why = _list(reasons, "reasons")
        if len(why) > MAX_REASONS:
            raise OpError(f"reasons has at most {MAX_REASONS} entries", "bad_input")
        why = [_text(r, "a reason", MAX_REASON, required=True) for r in why]
        if said == "likely_decoy" and not why:
            raise OpError("a likely_decoy verdict needs reasons: at least one short sentence saying why", "bad_input")
        payload = {"claim_id": "RC-" + secrets.token_hex(4), "asset": parsed["asset"], "kind": parsed["kind"],
                   "establishes": shows, "evidence_ids": list(dict.fromkeys(checked)), "account": who,
                   "operation": what, "finding_id": fid, "verdict": said, "reasons": why, "recorded_at": now_iso()}
        store.emit(run_id, EVENT, payload)
        return {"run_id": run_id, **payload}
    finally:
        store.close()


# ------------------------------------------------------------------ the map
def _row(key: str, kind: str) -> dict:
    return {"asset": key, "kind": kind, "scope": "in_scope",
            "reach": {"shown": False, "evidence_ids": [], "sources": [], "at": None},
            "access": {"shown": False, "account": None, "evidence_ids": [], "at": None},
            "permission": {"shown": False, "operations": [], "evidence_ids": [], "finding_ids": [], "at": None},
            "by_vantage": {}, "proof": {"actions": [], "markers": []},
            "level": "none", "verdict": None, "verdict_reasons": [],
            "findings": {"total": 0, "discovered": 0, "verified": 0, "demonstrated": 0}}


def _mark(block: dict, ids, at, source: str | None = None) -> None:
    block["shown"] = True
    block["evidence_ids"] = list(dict.fromkeys([*block["evidence_ids"], *[str(i) for i in ids if i]]))[:MAX_EVIDENCE]
    if source and source not in block["sources"]:
        block["sources"].append(source)
    if at and (block["at"] is None or str(at) > block["at"]):
        block["at"] = str(at)


class _Map:
    def __init__(self, scope):
        self.scope = scope
        self.rows: dict[str, dict] = {}
        self.decoys: dict[str, dict] = {}

    def add(self, text, kind: str | None = None) -> dict | None:
        """The row of an in-scope asset (made when new), or None when the text is no asset or is out of scope."""
        parsed = parse_asset(text)
        if parsed is None or not in_scope(self.scope, parsed):
            return None
        return self.rows.setdefault(parsed["asset"], _row(parsed["asset"], kind or parsed["kind"]))


def _recon(m: _Map, store: Store, run_id: str) -> None:
    inv = asset_inv.build(store, run_id, m.scope)
    for h in inv["hosts"]:
        if h["state"] != IN_SCOPE:
            continue
        host_row = m.add(h["host"], "host") if h["host"] else None
        for a in h["addresses"]:
            ports = a["ports"]
            ids = [*(h.get("evidence") or []), *a.get("evidence", []),
                   *[e for p in ports for e in ((p.get("evidence") or []) if isinstance(p.get("evidence"), list) else [])]]
            addr_row = m.add(a["address"], "address") if a["listed"] else None
            for row in (host_row, addr_row):
                if row is not None and ports:
                    _mark(row["reach"], ids, None, "recon")
    for app in inv["web_applications"]:
        if app["state"] == IN_SCOPE and (app["evidence"] or app["services"]):
            row = m.add(app["origin"], "webapp")
            if row is not None:
                _mark(row["reach"], app["evidence"], None, "recon")


def _findings(m: _Map, store: Store, run_id: str) -> None:
    shown = findings.demonstrated_ids(store, run_id)
    for f in paths._live(store, run_id):
        origin = origin_of(str(f.get("url") or ""))
        row = m.add(origin) if origin else None
        if row is None:
            continue
        view = findings.finding_view(f, shown)
        _mark(row["reach"], view["evidence_ids"], f.get("created_at"), "finding")
        row["findings"]["total"] += 1
        row["findings"][view["claim_level"]] += 1       # discovered, verified and demonstrated keep their names


def _claims(m: _Map, store: Store, run_id: str) -> None:
    stops = {e.get("stop_id"): ts for ts, e in _events(store, run_id, paths.EVENT)}
    for s in paths.stop_lines(store, run_id):
        if s.get("establishes") not in ESTABLISHES:
            continue
        row = m.add(s.get("asset"))
        if row is None:
            continue
        at, ids = stops.get(s.get("stop_id")), s.get("evidence_ids") or []
        if s["establishes"] == "reach":
            _mark(row["reach"], ids, at, "stop_line")
        elif s["establishes"] == "access":
            _mark(row["access"], ids, at)
        else:
            _mark(row["permission"], ids, at)
            if s.get("finding_id"):
                fids = row["permission"]["finding_ids"]
                fids[:] = list(dict.fromkeys([*fids, s["finding_id"]]))
    latest_verdict: dict[str, dict] = {}
    for c in claims(store, run_id):
        row = m.add(c.get("asset"), c.get("kind"))
        if row is None:
            continue
        at, ids = c.get("recorded_at"), c.get("evidence_ids") or []
        if c["establishes"] == "reach":
            _mark(row["reach"], ids, at, "claim")
        elif c["establishes"] == "access":
            _mark(row["access"], ids, at)
            row["access"]["account"] = c.get("account")
        else:
            _mark(row["permission"], ids, at)
            block = row["permission"]
            block["operations"] = list(dict.fromkeys([*block["operations"], *([c["operation"]] if c.get("operation") else [])]))
            if c.get("finding_id"):
                block["finding_ids"] = list(dict.fromkeys([*block["finding_ids"], c["finding_id"]]))
        if c.get("verdict"):
            latest_verdict[row["asset"]] = c          # claims come oldest first, so the last one with a verdict wins
    for key, c in latest_verdict.items():
        m.rows[key]["verdict"], m.rows[key]["verdict_reasons"] = c["verdict"], list(c.get("reasons") or [])
        if c["verdict"] == "likely_decoy":
            m.decoys[key] = {"asset": key, "reasons": list(c.get("reasons") or []),
                             "evidence_ids": list(c.get("evidence_ids") or []), "at": c.get("recorded_at")}


def _measured(m: _Map, store: Store, run_id: str) -> dict[str, int]:
    """The vantage axis: what each position measured for each address. A measured answer shows reach, which is stronger
    than recon's (both stay in `sources`). It sets neither access nor permission. A decoy keeps its edges and is marked,
    and stays out of the counts."""
    stored = reach_probe.edges(store, run_id)
    evidence = {s.get("sweep_id"): s.get("evidence_id") for s in reach_probe.sweeps(store, run_id)}
    per: dict[str, dict[str, list[dict]]] = {}
    for e in stored:
        per.setdefault(str(e.get("address")), {}).setdefault(str(e.get("vantage")), []).append(e)
    measured = unstable = 0
    for address, seen in per.items():
        row = m.add(address, "address")
        if row is None:
            continue
        up_somewhere = shaky = False
        for name, found in seen.items():
            answered = sorted(e["port"] for e in found if e["result"] == "answered" and e.get("confirmed"))
            wobbly = sum(1 for e in found if e["result"] == "unstable")
            why = reach_probe.decoy_reason(len(answered), wobbly)
            results = {e["result"] for e in found}
            result = next((r for r in ("answered", "refused", "unstable", "no_answer") if r in results), "no_answer")
            entry = {"result": result, "ports_open": answered, "source": "measured",
                     "at": max(str(e.get("last_at") or "") for e in found) or None}
            if why:
                entry["decoy"] = why
                if row["verdict"] in (None, "likely_decoy"):
                    row["verdict"] = "likely_decoy"
                    row["verdict_reasons"] = list(dict.fromkeys([*row["verdict_reasons"], why]))
                    m.decoys.setdefault(row["asset"], {"asset": row["asset"], "reasons": [why], "evidence_ids": [],
                                                       "at": entry["at"]})
            elif answered:
                ids = [evidence[e.get("sweep_id")] for e in found if evidence.get(e.get("sweep_id"))]
                _mark(row["reach"], ids, entry["at"], "measured")
                up_somewhere = True
            shaky = shaky or (wobbly > 0 and not why)
            row["by_vantage"][name] = entry
        measured += up_somewhere
        unstable += shaky
    return {"measured": measured, "unstable": unstable}


def _proof(m: _Map, store: Store, run_id: str) -> int:
    """What the client can find in their own records for each asset, so depth is theirs to check: the correlation
    ids of the probes that reached it (airt/scorecard.py), and the proof markers written into it with the time each
    was removed (airt/markers.py). A marker is proof of a write the asset already allowed: it is no foothold, and
    nothing stays behind. Rows are annotated, never created: proof follows an asset the map already holds."""
    from . import markers as marker_log, scorecard
    for a in scorecard.actions(store, run_id):
        if a["kind"] != reach_probe.PROBED:
            continue
        parsed = parse_asset(a.get("target"))
        row = m.rows.get(parsed["asset"]) if parsed else None
        if row is not None and a["action_id"] not in row["proof"]["actions"]:
            row["proof"]["actions"] = [*row["proof"]["actions"], a["action_id"]][:MAX_EVIDENCE]
    for mk in marker_log.report_data(store, run_id):
        if not mk.get("placed_at"):
            continue                                       # planned or declined: nothing was written anywhere
        parsed = parse_asset(mk.get("url") or "")
        row = m.rows.get(parsed["asset"]) if parsed else None
        if row is None:
            continue
        clean = mk.get("cleanup") or {}
        row["proof"]["markers"] = [*row["proof"]["markers"], {
            "marker_id": mk["marker_id"], "status": mk["status"], "finding_id": mk.get("finding_id"),
            "placed_at": mk.get("placed_at"),
            "removed_at": clean.get("at") if clean.get("outcome") == "removed" else None}][:MAX_EVIDENCE]
    return sum(1 for row in m.rows.values() if row["proof"]["actions"] or row["proof"]["markers"])


def _onward(m: _Map, store: Store, run_id: str) -> list[dict]:
    hop_of: dict[str, int] = {}
    for chain in paths.paths(store, run_id):
        for step in chain["steps"]:
            hop_of[step["finding_id"]] = max(hop_of.get(step["finding_id"], 0), int(step["hop"]) + 1)
    urls = {f["id"]: f.get("url") or "" for f in findings.list_findings(store, run_id)}
    limit = m.scope.hop_limit
    out = []
    for s in paths.stop_lines(store, run_id):
        hop = hop_of.get(str(s.get("finding_id")), 1)
        out.append({"stop_id": s.get("stop_id"), "from_finding": s.get("finding_id"),
                    "from_asset": origin_of(urls.get(str(s.get("finding_id")), "")) or "", "asset": s.get("asset") or "",
                    "in_scope": in_scope(m.scope, parse_asset(s.get("asset"))), "next_step": s.get("next_step"),
                    "performed": False, "tier": s.get("tier"), "why_stopped": s.get("why_stopped"),
                    "opens": s.get("opens") or "", "hop": hop, "beyond_hop_limit": limit is not None and hop > limit})
    return out


def build(store: Store, run_id: str, scope) -> dict:
    m = _Map(scope)
    hosts_of_origins, listed = set(), set()
    for origin in scope.origins:
        m.add(origin, "webapp")
        listed.add(origin)
        hosts_of_origins.add((parse_asset(origin) or {}).get("host"))
    for rule in scope.net.hosts:                               # the hosts the manifest lists (not the hosts of its origins)
        if not rule.wildcard and rule.name not in hosts_of_origins and m.add(rule.name, "host") is not None:
            listed.add(rule.name)
    _recon(m, store, run_id)
    _findings(m, store, run_id)
    _claims(m, store, run_id)
    measured = _measured(m, store, run_id)
    proved = _proof(m, store, run_id)
    order = [*LEVELS, "none"]
    rows = list(m.rows.values())
    for row in rows:
        row["level"] = next((lv for lv in LEVELS if row[lv]["shown"]), "none")
    rows.sort(key=lambda r: (order.index(r["level"]), r["asset"]))
    not_reached = [r["asset"] for r in rows if r["asset"] in listed and not r["reach"]["shown"]]
    onward = _onward(m, store, run_id)
    decoys = sorted(m.decoys.values(), key=lambda d: d["asset"])
    desc = scope.net.describe()
    return {"run_id": run_id, "vantage": VANTAGE,
            "limits": {"hop_limit": scope.hop_limit, "origins": list(scope.origins), "hosts": desc["hosts"],
                       "addresses": desc["addresses"], "ports": desc["ports"], "budgets": dict(scope.budgets)},
            "vantages": [v.describe() for v in scope.vantages], "sweeps": reach_probe.sweeps(store, run_id)[:MAX_SWEEPS],
            "assets": rows[:MAX_ROWS], "not_reached": not_reached, "onward": onward[:MAX_ROWS], "decoys": decoys,
            "counts": {"assets": len(rows), "reach": sum(r["reach"]["shown"] for r in rows),
                       "access": sum(r["access"]["shown"] for r in rows),
                       "permission": sum(r["permission"]["shown"] for r in rows), "not_reached": len(not_reached),
                       "onward": len(onward), "onward_out_of_scope": sum(1 for o in onward if not o["in_scope"]),
                       "decoys": len(decoys), "proved": proved, **measured},
            "note": NOTE}


def report_data(store: Store, run_id: str, scope) -> dict[str, Any]:
    """What the report and the session pack need: the same dict reach_map returns."""
    return build(store, run_id, scope)


@op(("run_id",), (),
    "The run's reach map: for each in-scope asset three separate claims, each with its evidence: reach (it answered "
    "AIRT), access (it accepted a sign-in or a session) and permission (it allowed a named operation). Reach never "
    "implies access and access never implies permission; access and permission come only from record_reach claims and "
    "stop lines (record_stop_line establishes). Also lists the in-scope assets that did not answer, the steps recorded "
    "and not taken (onward, performed false, with the hop and whether it passes the manifest's hop_limit), the "
    "likely decoys and the scope limits. Each asset also carries what each position measured (by_vantage) and "
    "its proof: the correlation ids of the probes that reached it and any proof marker with the time it was "
    "removed. Drawn from AIRT's own position. Reads only; sends nothing.", exposure="passive")
def reach_map(run_id):
    store = Store(data_root())
    try:
        return build(store, run_id, _scope_of(store, run_id))
    finally:
        store.close()
