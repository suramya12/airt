"""Impact-first order and pace for runs with little time.

A manifest with `autonomy.order: impact` changes the order of open test cells, nothing else: cells of classes that
lead to compromise or data come first on every surface, then the middle tier, then hardening. Classes a
component lead names move to the front. `pace` tells the model how much of the matrix fits in the time left, so it
spends that time on the first tier and the report says honestly what stayed untested. The tiers are data:
`impact_tiers` in airt/catalog/coverage-rules.yaml. Nothing here sends traffic or closes a cell."""
from __future__ import annotations

from datetime import datetime, timezone

LAST_TIER = 3
MODES = ("surface", "impact")


def tiers() -> dict[str, int]:
    from . import coverage
    out: dict[str, int] = {}
    for n, names in (coverage.rules().get("impact_tiers") or {}).items():
        for name in names or []:
            out.setdefault(str(name), int(n))
    return out


def mode(scope) -> str:
    m = str((getattr(scope, "autonomy", None) or {}).get("order") or "surface").lower()
    return m if m in MODES else "surface"


def lead_classes(store, run_id: str) -> set[str]:
    """Classes named by the run's component leads (`opens`). Empty when there are none or the inventory fails."""
    try:
        from . import components
        return {str(c) for lead in components.leads(store, run_id) for c in (lead.get("opens") or [])}
    except Exception:
        return set()


def sorter(store, run_id: str, order: dict):
    """The sort key for (row, depth) pairs in impact order: cells that still need requests, then lead classes,
    then tier, then the order the surfaces were seen."""
    tier, leads = tiers(), lead_classes(store, run_id)

    def key(pair):
        r, depth = pair
        cls = r["vuln_class"]
        return (depth.get("depth_met", True), 0 if cls in leads else 1, tier.get(cls, LAST_TIER),
                r["first_seen"] or "", r["surface_id"], order.get(cls, 99), r["param"])
    return key


def pace(store, run, scope, open_rows, now: datetime | None = None) -> dict:
    """Minutes used and left, cells closed per minute, open cells per tier, and how many open cells fit."""
    from .scope import _ts
    now, run_id = now or datetime.now(timezone.utc), run["run_id"]
    tier = tiers()
    open_by_tier = {str(n): 0 for n in range(1, LAST_TIER + 1)}
    for r, _ in open_rows:
        open_by_tier[str(tier.get(r["vuln_class"], LAST_TIER))] += 1
    closed = store.conn.execute("SELECT COUNT(*) FROM coverage WHERE run_id=? AND status!='open' AND "
                                "(note IS NULL OR note NOT LIKE 'auto:%')", (run_id,)).fetchone()[0]
    try:
        started = _ts(run["created_at"])
    except (KeyError, TypeError, ValueError):
        started = None
    used = max(0.0, (now - started).total_seconds() / 60) if started else None
    lefts = []
    mm = (getattr(scope, "budgets", None) or {}).get("max_minutes")
    if mm and used is not None:
        lefts.append(float(mm) - used)
    window = getattr(scope, "window", None)
    if window:
        lefts.append((window[1] - now).total_seconds() / 60)
    left = max(0.0, min(lefts)) if lefts else None
    out = {"order": "impact", "open_by_tier": open_by_tier, "cells_closed": closed,
           "minutes_used": round(used, 1) if used is not None else None,
           "minutes_left": round(left, 1) if left is not None else None}
    total_open = sum(open_by_tier.values())
    if used and closed and left is not None and used >= 1:
        fits = int(closed / used * left)
        out["fits"] = fits
        if fits < total_open:
            out["say"] = (f"At this pace about {fits} of the {total_open} open cells fit in the {round(left)} minutes "
                          f"left. Tier 1 has {open_by_tier['1']} open: finish those first. Cells still open when time "
                          "runs out stay open, and the report lists them as untested.")
    return out
