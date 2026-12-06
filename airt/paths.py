"""Attack paths and stop lines: reach, prove, stop.

When a finding shows that a further step is possible (credentials an attacker could take, another system they could
reach, a change they could make), AIRT does not take that step. The model records the decision with
`record_stop_line`; this module keeps it as an event and lays the run's findings out as chains (`chained_from`) that
end in the stop line, for `list_paths` and the report. Nothing here sends traffic, and a stop line is never
performed: the record has no way to say otherwise (`performed` is always false).
"""
from __future__ import annotations

import json
import re
import secrets

from . import coverage, findings, redact
from .common import OpError, data_root
from .ops import op
from .store import Store

EVENT = "path.stop_line"
TIERS = ("observed", "inferred", "assumed")
WHY_STOPPED = ("stop_line", "hop_limit", "scope", "budget")
# What the evidence at the stop line establishes. The three are separate claims: being able to reach a system
# does not show that it lets you in, and being let in does not show that an operation is permitted.
ESTABLISHES = ("reach", "access", "permission")
DEAD = ("duplicate", "false_positive", "model_false_positive")
NEXT_STEP_MIN, NEXT_STEP_MAX = 20, 400
MAX_REASONS, MAX_REASON, MAX_EVIDENCE, MAX_TEXT = 6, 200, 30, 300
MAX_DEPTH = 12
NOTE = ("A path ends where AIRT stopped. Record the stop with record_stop_line (the finding, the next step it would "
        "have taken, how sure you are and why you stopped). Nothing here was performed beyond the listed evidence.")


def _list(value, what: str) -> list:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value) if value.strip().startswith("[") else [value]
        except ValueError:
            raise OpError(f"{what} must be a list", "bad_input")
    if not isinstance(value, (list, tuple)):
        raise OpError(f"{what} must be a list", "bad_input")
    return list(value)


def _text(value, what: str, limit: int, required: bool = False) -> str:
    out = " ".join(str(value or "").split())
    if required and not out:
        raise OpError(f"{what} is required", "bad_input")
    if len(out) > limit:
        raise OpError(f"{what} is at most {limit} characters", "bad_input")
    return redact.scrub(out)


def stop_lines(store: Store, run_id: str) -> list[dict]:
    """The run's stop lines, the latest record for each finding and next step."""
    latest: dict[tuple, dict] = {}
    for e in [p for _, p in store.events(run_id, EVENT)]:
        key = (e.get("finding_id"), " ".join(str(e.get("next_step") or "").lower().split()))
        latest.pop(key, None)                       # a later record replaces the earlier one and moves to the end
        latest[key] = e
    return list(latest.values())


# ------------------------------------------------------------------ the chains
def _live(store: Store, run_id: str) -> list[dict]:
    return [f for f in findings.list_findings(store, run_id) if (f.get("review_status") or "proposed") not in DEAD]


def _step(store: Store, f: dict, hop: int, shown=()) -> dict:
    view = findings.finding_view(f, shown)
    return {"hop": hop, "finding_id": f["id"], "title": f["title"], "severity": f["severity"],
            "vuln_class": coverage.finding_class(store, f), "review_status": view["review_status"],
            "claim_level": view["claim_level"],
            "url": findings.endpoint_display(f["url"], f.get("param") or "") if f["url"] else "",
            "evidence_ids": view["evidence_ids"]}


def paths(store: Store, run_id: str) -> list[dict]:
    """Chains of live findings (a root and the findings chained from it, down to a leaf), each with the stop lines
    recorded for its findings. A finding with a stop line and no chain is a path of one step; a finding with neither
    is not a path. A finding chained from two parents appears in the path of each. Cycles are cut."""
    live = {f["id"]: f for f in _live(store, run_id)}
    order = list(live)
    parents = {fid: [p for p in findings._jl(f.get("chained_from")) if p in live and p != fid] for fid, f in live.items()}
    kids: dict[str, list[str]] = {fid: [] for fid in live}
    for fid in order:
        for p in parents[fid]:
            kids[p].append(fid)
    stops: dict[str, list[dict]] = {}
    for s in stop_lines(store, run_id):
        stops.setdefault(str(s.get("finding_id")), []).append(s)
    chains: list[list[str]] = []
    covered: set[str] = set()

    def walk(chain: list[str]) -> None:
        covered.update(chain)
        nxt = [k for k in kids[chain[-1]] if k not in chain]
        if not nxt or len(chain) >= MAX_DEPTH:
            chains.append(chain)
            return
        for k in nxt:
            walk(chain + [k])

    for fid in order:
        if not parents[fid] and (kids[fid] or fid in stops):
            walk([fid])
    for fid in order:                                          # a cycle has no root: start at its earliest finding
        if fid not in covered and (kids[fid] or parents[fid]):
            walk([fid])
    out = []
    shown = findings.demonstrated_ids(store, run_id)
    for chain in chains:
        lines = [s for fid in chain for s in stops.get(fid, [])]
        if len(chain) == 1 and not lines:
            continue
        out.append({"steps": [_step(store, live[fid], hop, shown) for hop, fid in enumerate(chain)], "stop_lines": lines})
    return out


# ------------------------------------------------------------------ operations
def _ids(value) -> list:
    """Evidence ids as a list, a JSON array in a string, or a comma-separated string."""
    if isinstance(value, str) and not value.strip().startswith("["):
        return [x for x in re.split(r"[,;\s]+", value) if x]
    return _list(value, "evidence_ids")


@op(("run_id", "finding_id", "next_step", "tier", "why_stopped"),
    ("reasons", "evidence_ids", "asset", "opens", "establishes", "note"),
    "Record where AIRT stopped on purpose (reach, prove, stop). When a finding shows that a further step is possible "
    "(credentials an attacker could take, another system they could reach, a change they could make), do not take "
    "it: record it. next_step (20 to 400 characters) says what the step would do; it is inferred, never performed. "
    "tier (observed, inferred or assumed): observed (AIRT saw the thing itself), inferred (the evidence implies it) "
    "or assumed (typical for this stack, no evidence); reasons (a list of up to 6 short strings, at least one unless "
    "the tier is observed) say why you are that sure. why_stopped (stop_line, hop_limit, scope or budget): stop_line "
    "(the engagement rule: prove the step is possible and leave it untaken), hop_limit, scope (the next asset is "
    "out of scope) or budget. evidence_ids (a list, a JSON array in a string, or comma-separated ids) are the "
    "evidence of this run that show what you saw; note (free text, at most 500 characters) is kept with the record; "
    "asset names the system the step would reach (default: the finding's address); "
    "opens is one plain sentence on what the step would give an attacker. establishes (optional) says what your "
    "evidence shows about the asset, and only that: reach (it answers from here), access (it accepted a sign-in or "
    "a session) or permission (it allowed a named operation). Each is its own claim: reach never implies access, "
    "and access never implies permission. Recording the same finding and next step "
    "again replaces the earlier record. Passive: it records and sends nothing; the record always says "
    "performed false.", exposure="passive")
def record_stop_line(run_id, finding_id, next_step, tier, why_stopped, reasons=None, evidence_ids=None, asset=None,
                     opens=None, establishes=None, note=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        f = store.conn.execute("SELECT * FROM findings WHERE id=? AND run_id=?", (str(finding_id or "").strip(), run_id)).fetchone()
        if not f:
            raise OpError(f"unknown finding '{finding_id}' in this run", "finding_not_found")
        f = dict(f)
        if (f.get("review_status") or "proposed") in DEAD:
            raise OpError(f"finding {f['id']} is {f['review_status']}; record a stop line against a live finding", "bad_input")
        step = " ".join(str(next_step or "").split())
        if not NEXT_STEP_MIN <= len(step) <= NEXT_STEP_MAX:
            raise OpError(f"next_step must say in {NEXT_STEP_MIN} to {NEXT_STEP_MAX} characters what the step would do",
                          "bad_input")
        tier, why = str(tier or "").strip().lower(), str(why_stopped or "").strip().lower()
        if tier not in TIERS:
            raise OpError(f"tier '{tier[:40]}' is not allowed; tier must be one of {', '.join(TIERS)}", "bad_input")
        if why not in WHY_STOPPED:
            raise OpError(f"why_stopped '{why[:40]}' is not allowed; why_stopped must be one of "
                          f"{', '.join(WHY_STOPPED)}", "bad_input")
        shows = str(establishes or "").strip().lower()
        if shows and shows not in ESTABLISHES:
            raise OpError(f"establishes must be one of {list(ESTABLISHES)}, or left out", "bad_input")
        if shows and tier != "observed":
            raise OpError("establishes says what AIRT saw, so it needs tier observed and the evidence ids; "
                          "leave it out for an inferred or assumed step", "bad_input")
        why_list = _list(reasons, "reasons")
        if len(why_list) > MAX_REASONS:
            raise OpError(f"reasons has at most {MAX_REASONS} entries", "bad_input")
        why_list = [_text(r, "a reason", MAX_REASON, required=True) for r in why_list]
        if tier != "observed" and not why_list:
            raise OpError(f"tier {tier} needs reasons: at least one short sentence saying why you are that sure",
                          "bad_input")
        ids = []
        for e in _ids(evidence_ids):
            e = str(e).strip()
            if not store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND run_id=?", (e, run_id)).fetchone():
                raise OpError(f"evidence {e} is not in this run", "bad_input")
            ids.append(e)
        if len(ids) > MAX_EVIDENCE:
            raise OpError(f"evidence_ids has at most {MAX_EVIDENCE} entries", "bad_input")
        where = _text(asset, "asset", MAX_REASON) or (findings.endpoint_display(f["url"], f.get("param") or "") if f["url"] else "")
        payload = {"stop_id": "SL-" + secrets.token_hex(4), "finding_id": f["id"], "asset": where,
                   "next_step": redact.scrub(step), "performed": False, "tier": tier, "why_stopped": why,
                   "reasons": why_list, "evidence_ids": list(dict.fromkeys(ids)), "opens": _text(opens, "opens", MAX_TEXT),
                   "establishes": shows or None}
        if note not in (None, ""):
            payload["note"] = _text(note, "note", 500)
        if shows and not payload["evidence_ids"]:
            raise OpError("establishes needs at least one evidence id that shows it", "bad_input")
        store.emit(run_id, EVENT, payload)
        return {"run_id": run_id, **payload}
    finally:
        store.close()


@op(("run_id",), (),
    "The run's attack paths: each chain of live findings (chained_from) from its first finding to its last, with the "
    "stop lines recorded for it (record_stop_line), the firewall blocks AIRT met (controls.waf) and how many leaked "
    "secrets and vulnerable components were noticed as leads. A path ends where AIRT stopped; nothing in it was "
    "performed beyond the listed evidence. Reads only; sends nothing.", exposure="passive")
def list_paths(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        from . import components, leaks, waf
        found = paths(store, run_id)
        blocks = waf.summary(store, run_id)
        return {"run_id": run_id, "count": len(found), "paths": found,
                "controls": {"waf": blocks if blocks.get("blocks") else None},
                "leads": {"secrets": len(leaks.leads(store, run_id)), "components": len(components.leads(store, run_id))},
                "note": NOTE}
    finally:
        store.close()


def report_data(store: Store, run_id: str) -> dict:
    """What the report needs: {"attack_paths": [...], "controls": {"waf": ...}, "secret_leads": [...]}."""
    from . import leaks, waf
    blocks = waf.summary(store, run_id)
    return {"attack_paths": paths(store, run_id), "controls": {"waf": blocks if blocks.get("blocks") else None},
            "secret_leads": leaks.leads(store, run_id)}

