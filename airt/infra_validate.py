"""Validation of infrastructure findings: a narrow re-check plus a control.

An application finding is validated by replaying its request (airt/review.py). An infrastructure finding has no
request to replay, so AIRT runs the recon operation that produced the evidence again, against only the target the
evidence names, and turns the fresh result into fact lines (one fact per line, see `facts`). The finding's
`expect_regex` must match a fact line of the re-check, and must not match the control:

  open port, service, version     a port of the same address that is not open, scanned in the same way
  exposed file                    the random-name baseline request discover_content always sends
  default sign-in                 a random password, which must be refused (check_default_credentials sends it)
  TLS, DNS, web, cloud, versions  the bare "checked" line of the same target: the claim must be a specific fact,
                                  not something every result contains

The last row is a weaker control than the first three, and the result says which one was used.
"""
from __future__ import annotations

import json
import re

from . import assets, evidence, findings, redact
from .common import OpError, data_root
from .store import Store

RECHECKABLE = ("scan_ports", "identify_service", "audit_tls", "resolve_dns", "probe_web", "discover_content",
               "match_known_vulns", "check_cloud_exposure", "check_default_credentials", "discover_hosts")


# ----------------------------------------------------------------------------- fact lines
def facts(observation: dict) -> list[str]:
    """One line per fact an operation's stored observation establishes. Pure: the tests feed it fixtures."""
    op_ = str(observation.get("operation") or "")
    out: list[str] = []
    if op_ == "scan_ports":
        for h in observation.get("hosts") or []:
            for p in h.get("ports") or []:
                out.append(f"port {h['address']} {p['port']}/tcp {p['state']} {p.get('service') or ''}".strip())
    elif op_ == "identify_service":
        for s in observation.get("services") or []:
            out.append(" ".join(x for x in (f"port {s['address']} {s['port']}/tcp open", s.get("service") or "",
                                            s.get("product") or "", s.get("version") or "") if x))
    elif op_ == "audit_tls":
        for a in observation.get("audits") or []:
            where = f"{a['address']}:{a['port']}"
            if not a.get("answered"):
                out.append(f"tls {where} no answer")
                continue
            for p in a.get("protocols") or []:
                out.append(f"tls {where} protocol {p['name']} {'enabled' if p['enabled'] else 'disabled'}")
            for i in a.get("issues") or []:
                out.append(f"tls issue {i['id']} {where} {i['detail']}")
    elif op_ == "resolve_dns":
        for r in (observation.get("records") or [])[:200]:
            out.append(f"dns record {r['name']} {r['type']} {r['data']}")
        for i in observation.get("issues") or []:
            out.append(f"dns issue {i['id']} {i['detail']}")
    elif op_ == "probe_web":
        for s in observation.get("services") or []:
            out.append(f"web service {s['origin']} status {s['status']} server {s.get('server') or '-'} "
                       f"title {s.get('title') or '-'}")
            for i in s.get("issues") or []:
                out.append(f"web issue {i['id']} {s['origin']} {i['detail']}")
            for v in s.get("vhosts") or []:
                out.append(f"web vhost {v['host']} status {v['status']} at {s['address']}:{s['port']} "
                           + ("differs from the default site" if v["differs_from_default"] else "same as the default site"))
    elif op_ == "discover_content":
        for h in observation.get("hits") or []:
            out.append(f"content hit {h['path']} {h['class']} status {h['status']} signature {h['signature']}")
    elif op_ == "match_known_vulns":
        for lead in observation.get("leads") or []:
            out.append(f"known_vuln {lead['cve']} {lead['product']} {lead['version']} at "
                       f"{lead['address']}:{lead['port']}")
    elif op_ == "check_cloud_exposure":
        for s in observation.get("storage") or []:
            out.append(f"cloud {s['verdict']} {s['provider']} {s['name']} keys {s.get('keys_listed', 0)}")
    elif op_ == "check_default_credentials":
        acc = observation.get("accepted")
        if acc:
            out.append(f"default_credentials accepted user {acc['user']} at {observation['url']} status {acc['status']}")
        elif observation.get("stopped"):
            out.append(f"default_credentials stopped {observation['stopped']}")
    elif op_ == "discover_hosts":
        for n in (observation.get("names") or [])[:500]:
            out.append(f"host name {n}")
    return out


def control_facts(observation: dict) -> tuple[list[str], str]:
    """(fact lines the expectation must not match, what kind of control this is)."""
    op_ = str(observation.get("operation") or "")
    if op_ == "discover_content":
        b = observation.get("not_found_baseline") or {}
        return ([f"content baseline {observation.get('base')} status {b.get('status')} length {b.get('length')}"],
                "the random-name baseline request")
    if op_ == "check_default_credentials":
        c = observation.get("control") or {}
        return ([f"default_credentials control random password status {c.get('status')} "
                 + ("refused" if c.get("refused") else "accepted")], "a random password")
    target = observation.get("target") or observation.get("name") or observation.get("domain") or \
        observation.get("base") or ", ".join(observation.get("hosts") or [])
    return [f"{op_} {target} checked"], "the bare result line (the claim must be a specific fact)"


# ----------------------------------------------------------------------------- the re-check
def _record(store: Store, run_id: str, evidence_id: str) -> dict:
    row = store.conn.execute("SELECT * FROM evidence WHERE id=? AND run_id=?", (evidence_id, run_id)).fetchone()
    if not row or row["kind"] != "json":
        raise OpError(f"{evidence_id} is not evidence of this run", "evidence_not_found")
    data, state = evidence.checked_bytes(store.data_root, row)
    if state != "ok" or data is None:
        raise OpError(f"evidence {evidence_id} is {state}", "evidence_tampered" if state == "mismatch"
                      else "evidence_not_found")
    return json.loads(data.decode("utf-8"))


def is_recon_evidence(store: Store, evidence_id: str) -> bool:
    row = store.conn.execute("SELECT adapter FROM evidence WHERE id=?", (str(evidence_id or "").strip(),)).fetchone()
    return bool(row and row["adapter"] in RECHECKABLE)


def _narrow(observation: dict, target: str | None) -> tuple[str, dict, dict | None]:
    """(operation, arguments of the re-check, arguments of a negative control run or None)."""
    op_ = observation["operation"]
    if op_ in ("scan_ports", "identify_service"):
        pairs = [(o["address"], int(o["port"])) for o in (observation.get("open") or observation.get("services") or [])]
        if target:
            m = re.fullmatch(r"\[?([0-9a-fA-F:.]+)\]?:(\d{1,5})", target.strip())
            if not m:
                raise OpError("target must be address:port for a port or service finding", "bad_input")
            pairs = [(m.group(1), int(m.group(2)))]
        if not pairs:
            raise OpError("this evidence names no open port to check again; pass target=address:port", "bad_input")
        address, port = pairs[0]
        return "identify_service", {"target": address, "ports": str(port)}, {"address": address, "port": port}
    if op_ == "audit_tls":
        return op_, {"target": observation["target"], "port": observation["port"]}, None
    if op_ == "resolve_dns":
        return op_, {"name": observation["name"]}, None
    if op_ == "probe_web":
        args = {"target": observation["target"]}
        if observation.get("vhosts_tried"):
            args["vhosts"] = observation["vhosts_tried"]
        ports = sorted({s["port"] for s in observation.get("services") or []})
        if ports:
            args["ports"] = ",".join(str(p) for p in ports)
        return op_, args, None
    if op_ == "discover_content":
        args = {"url": observation["base"]}
        if observation.get("virtual_host"):                # a name without a DNS record: ask the same server again
            args["address"] = observation["address"]
        return op_, args, None
    if op_ == "check_default_credentials":
        return op_, {"url": observation["url"]}, None
    if op_ == "check_cloud_exposure":
        hosts = observation.get("hosts") or []
        return op_, ({"host": hosts[0]} if len(hosts) == 1 else {}), None
    if op_ == "discover_hosts":
        return op_, {"domain": observation["domain"]}, None
    if op_ == "match_known_vulns":
        return op_, ({} if str(observation.get("target") or "").startswith("all") else
                     {"target": observation["target"]}), None
    raise OpError(f"{op_} evidence cannot be checked again", "bad_input")


def _closed_port(store: Store, run_id: str, scope, address: str, avoid: int) -> int | None:
    """A port of this address that the manifest allows and no scan found open: the negative control."""
    open_ = {p["port"] for p in assets.ports(store, run_id, address)}
    known = [p["port"] for p in assets.ports(store, run_id, address, only_open=False) if p["port"] not in open_]
    for port in [*known, 1, 9, 65000, 60001, 49999]:
        if port != avoid and port not in open_ and scope.net.port_allowed(port)[0]:
            return port
    return None


def validate(run_id: str, finding_id: str, evidence_id: str, expect_regex, target=None) -> dict:
    """Re-check the claim of a recon evidence record and judge `expect_regex` against the fresh facts and a
    control. Sets the finding 'validated' on success, like the request replay does."""
    from . import ops, probe, review
    from .scope import load_manifest
    rx = probe._pattern(expect_regex)
    if rx is None:
        raise OpError("an infrastructure finding needs expect_regex: a pattern that matches the fact line you "
                      "claim (for example `port 10.0.0.5 6379/tcp open redis`)", "bad_input")
    store = Store(data_root())
    try:
        f = review._finding(store, finding_id)
        if f["run_id"] != run_id:
            raise OpError(f"finding {finding_id} belongs to another run", "finding_wrong_run")
        review._editable(f)
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        observation = _record(store, run_id, str(evidence_id).strip())["observation"]
        operation, args, negative = _narrow(observation, str(target).strip() if target not in (None, "") else None)
        control_port = _closed_port(store, run_id, scope, negative["address"], negative["port"]) if negative else None
    finally:
        store.close()

    fresh = ops.call(operation, {"run_id": run_id, **args})          # the same door: scope, powers, budget, log
    new_ids = [fresh["evidence_id"]]
    store = Store(data_root())
    try:
        fresh_obs = _record(store, run_id, fresh["evidence_id"])["observation"]
    finally:
        store.close()
    lines = facts(fresh_obs)
    hits = [line for line in lines if rx.search(line)]
    checks: dict = {"recheck": {"operation": operation, "facts": len(lines), "matched": hits[:5], "all": bool(hits)}}
    passed, why = bool(hits), ""
    if not passed:
        why = (f"the re-check ({operation}) does not show it: none of its {len(lines)} fact lines matches "
               "expect_regex. First lines: " + "; ".join(lines[:5]))
    else:
        if negative and control_port is not None:
            ctl = ops.call("scan_ports", {"run_id": run_id, "target": negative["address"], "ports": str(control_port)})
            new_ids.append(ctl["evidence_id"])
            store = Store(data_root())
            try:
                ctl_lines = facts(_record(store, run_id, ctl["evidence_id"])["observation"])
            finally:
                store.close()
            kind = f"port {control_port} of the same address, which is not open"
        else:
            ctl_lines, kind = control_facts(fresh_obs)
        ctl_hits = [line for line in ctl_lines if rx.search(line)]
        checks["control"] = {"kind": kind, "facts": ctl_lines[:5], "matched": ctl_hits[:5], "all": bool(ctl_hits)}
        if ctl_hits:
            passed, why = False, "the control also matched the expectation, so it proves nothing"

    store = Store(data_root())
    try:
        f = review._finding(store, finding_id)
        have = review._jlist(f["validation_evidence"])
        with store.tx():
            if passed:
                review._set(store, f["id"], review_status="validated", triage_note=None,
                            validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
                if evidence_id not in review._jlist(f["evidence_ids"]):
                    review._set(store, f["id"], evidence_ids=json.dumps(review._jlist(f["evidence_ids"]) + [evidence_id]))
                for cand in findings.list_instances(store, f["id"]):
                    if evidence_id in cand["evidence_ids"]:
                        findings.mark_instance_validated(store, cand["instance_id"], new_ids)
                        break
            else:
                review._set(store, f["id"], triage_note=review._text(f"validation failed: {why}"[:1000], "note", 1000),
                            validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
            store.emit(run_id, "finding.validated" if passed else "finding.validation_failed",
                       {"finding_id": f["id"], "evidence": new_ids, "checks": checks, "method": "recheck"})
        return redact.scrub({"run_id": run_id, "finding_id": f["id"], "passed": passed, "method": "recheck",
                             "review_status": "validated" if passed else f["review_status"],
                             "replay_evidence_ids": new_ids, "checks": checks, "note": why or
                             "validated by a fresh re-check and a control; the analyst still confirms with "
                             "review_finding"})
    finally:
        store.close()
