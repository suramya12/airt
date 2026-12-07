"""Related leads: what lies beside a run's own work list.

Looking beyond the current run is wanted; doing it by accident, unlabelled and as an order is not. A lead is one of:

- `chain`: two live findings of this run whose classes fit together (catalog/chain-leads.yaml) and that were not
  chained yet;
- `same_engagement`: another run of the same engagement that has open cells, findings, or endpoints this run
  never mapped;
- `other_run`: another run on the same data folder, with what it shares with this one (host, address,
  technology, component, a leaked secret).

Every lead names the run it came from and its scope status. `in scope` leads are read here: this module never
tells the model to call an operation with another run's id, because the guard would then count that run as the
session's own. `out of scope` leads carry the way to ask for the scope (`request_scope_amendment`, which prints
the analyst's `amend_scope` command) and the words "analyst approval"; the scope proxy keeps refusing traffic to
them until the analyst approves. Leads keep no run open, add no cell and never enter `next`.

A lead's text is built from run ids, engagement ids, origins, class ids, finding ids, endpoints and the catalog.
Finding titles and page text stay out: they are the target's words. Nothing here sends traffic or changes a run."""
from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import findings
from .common import OpError
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "chain-leads.yaml"
LABEL = "Related leads (not tested; beside this run's work list, never an order)"
DEAD = ("duplicate", "false_positive", "model_false_positive")
CLOSED = ("finished", "stopped", "stopping")
MAX_LEADS = 10            # leads coverage_status lists; the rest is a count
MAX_RUNS = 25             # other runs looked at, newest first
MAX_PER_FINDING = 2       # chain leads one finding opens per rule
MAX_ORIGINS = 3           # out-of-scope origins listed per other run
MAX_NAMES = 5
SHOWN_EVENT = "coverage.leads_shown"
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}


@lru_cache(maxsize=1)
def chain_rules() -> list[dict]:
    """[{id, first, second, lead}] from chain-leads.yaml, checked."""
    try:
        doc = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise OpError(f"chain-leads.yaml: cannot read the catalog: {e}", "bad_catalog")
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, list) or not rules:
        raise OpError("chain-leads.yaml: no rules", "bad_catalog")
    out = []
    for r in rules:
        ok = isinstance(r, dict) and str(r.get("id") or "").strip() and str(r.get("lead") or "").strip() \
            and isinstance(r.get("first"), list) and r["first"] and isinstance(r.get("second"), list) and r["second"]
        if not ok:
            raise OpError("chain-leads.yaml: every rule needs an id, a first list, a second list and a lead", "bad_catalog")
        out.append({"id": str(r["id"]).strip(), "first": [str(c) for c in r["first"]],
                    "second": [str(c) for c in r["second"]], "lead": " ".join(str(r["lead"]).split())})
    return out


def _id(*parts) -> str:
    return "RL-" + hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:8]


def _show(origin: str) -> str:
    """An origin the way a person writes it: no default port."""
    try:
        p = urlsplit(origin)
        if p.port == {"http": 80, "https": 443}.get(p.scheme):
            return f"{p.scheme}://{p.hostname}"
    except ValueError:
        pass
    return origin


def _host(origin: str) -> str:
    try:
        return (urlsplit(origin).hostname or "").lower()
    except ValueError:
        return ""


def _live(store: Store, run_id: str) -> list[dict]:
    return [f for f in findings.list_findings(store, run_id) if (f.get("review_status") or "proposed") not in DEAD]


def _where(f: dict) -> str:
    return findings.endpoint_display(f["url"], f.get("param") or "") if f.get("url") else "no address"


# ------------------------------------------------------------------ this run's own findings
def chain_leads(store: Store, run_id: str, plain: bool = False) -> list[dict]:
    """One lead for each pair of live findings a rule fits, unless one was chained from the other already.
    `plain` leaves out the operation that follows a lead up: the text for a reader who runs none."""
    from . import coverage
    live = [(f, coverage.finding_class(store, f)) for f in _live(store, run_id)]
    live = [(f, c) for f, c in live if c]
    linked = {f["id"]: set(findings._jl(f.get("chained_from"))) for f, _ in live}
    rank = lambda f: (_SEVERITY.get(str(f.get("severity") or "").lower(), 5), f["id"])
    out, seen = [], set()
    for rule in chain_rules():
        for a, ca in sorted(live, key=lambda x: rank(x[0])):
            if ca not in rule["first"]:
                continue
            taken = 0
            for b, cb in sorted(live, key=lambda x: rank(x[0])):
                pair = frozenset((a["id"], b["id"]))
                if b["id"] == a["id"] or cb not in rule["second"] or pair in seen:
                    continue
                if a["id"] in linked[b["id"]] or b["id"] in linked[a["id"]]:
                    continue
                if taken >= MAX_PER_FINDING:
                    break
                taken += 1
                seen.add(pair)
                out.append({
                    "lead_id": _id("chain", run_id, rule["id"], a["id"], b["id"]), "kind": "chain", "rule": rule["id"],
                    "from_run": run_id, "scope": "in scope", "findings": [a["id"], b["id"]],
                    "lead": f"{a['id']} ({ca}, {_where(a)}) with {b['id']} ({cb}, {_where(b)}): {rule['lead']}"
                            + ("" if plain else " Link new proof with propose_finding(chained_from="
                                                f"[\"{a['id']}\", \"{b['id']}\"]).")})
    return out


# ------------------------------------------------------------------ other runs on the same data folder
def _facts(store: Store, run_id: str) -> dict:
    """What a run knows that another run can share. Each part is read on its own: a failure leaves it empty."""
    out: dict[str, set] = {"tech": set(), "components": set(), "secrets": set(), "addresses": set()}
    try:
        from . import coverage
        out["tech"] = set(coverage.tech_summary(store, run_id)["detected"])
    except Exception:
        pass
    try:
        from . import components
        out["components"] = {c["component"] for c in components.inventory(store, run_id)}
    except Exception:
        pass
    try:
        from . import leaks
        out["secrets"] = {str(e.get("fingerprint")) for e in leaks._recorded(store, run_id) if e.get("fingerprint")}
    except Exception:
        pass
    try:
        for r in store.conn.execute("SELECT addresses FROM dns_pins WHERE run_id=?", (run_id,)):
            out["addresses"] |= {str(a) for a in json.loads(r["addresses"] or "[]")}
    except Exception:
        pass
    return out


def _n(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _names(values) -> str:
    values = sorted(values)
    return ", ".join(values[:MAX_NAMES]) + (f" and {len(values) - MAX_NAMES} more" if len(values) > MAX_NAMES else "")


def _basis(mine: dict, theirs: dict, my_hosts: set, their_hosts: set) -> list[str]:
    out = ["same data folder"]
    if my_hosts & their_hosts:
        out.append(f"shared host {_names(my_hosts & their_hosts)}")
    if mine["addresses"] & theirs["addresses"]:
        out.append("shared address")
    if mine["tech"] & theirs["tech"]:
        out.append(f"shared technology {_names(mine['tech'] & theirs['tech'])}")
    if mine["components"] & theirs["components"]:
        out.append(f"shared component {_names(mine['components'] & theirs['components'])}")
    if mine["secrets"] & theirs["secrets"]:
        out.append("the same leaked secret was seen in both")
    return out


def _unmapped(store: Store, run_id: str, other: str, scope, same: bool) -> list[str]:
    """Endpoints the other run mapped that this run has not, and that this run's scope allows."""
    have = {(r["method"], r["path_template"]) for r in store.conn.execute(
        "SELECT method, path_template FROM surface WHERE run_id=?", (run_id,))}
    out = []
    for r in store.conn.execute("SELECT method, path_template, example_url FROM surface WHERE run_id=? "
                                "ORDER BY first_seen, id", (other,)):
        if (r["method"], r["path_template"]) in have:
            continue
        if r["example_url"]:
            if not scope.check_url(r["example_url"])[0]:
                continue
        elif not same:
            continue
        out.append(f"{r['method']} {r['path_template']}")
    return out


def run_leads(store: Store, run_id: str, run, scope, plain: bool = False) -> list[dict]:
    from . import coverage
    mine, my_hosts, out = None, {_host(o) for o in scope.origins}, []
    rows = store.conn.execute("SELECT run_id, engagement_id, status FROM runs WHERE run_id<>? "
                              "ORDER BY created_at DESC, rowid DESC LIMIT ?", (run_id, MAX_RUNS)).fetchall()
    for r in rows:
        other = r["run_id"]
        open_cells = 0 if r["status"] in CLOSED else store.conn.execute(
            "SELECT COUNT(*) FROM coverage WHERE run_id=? AND status='open'", (other,)).fetchone()[0]
        found = _live(store, other)
        same = r["engagement_id"] == run["engagement_id"]
        try:
            _, theirs = coverage._run_scope(store, other)
        except Exception:
            continue                                   # its manifest is gone: nothing can be said about its scope
        inside = [o for o in theirs.origins if o in scope.origins]
        outside = [o for o in theirs.origins if o not in scope.origins]
        engagement = str(r["engagement_id"]).split("@")[0]
        state = f"{_n(open_cells, 'open test cell')}, {_n(len(found), 'finding')}"
        if inside:
            new = _unmapped(store, run_id, other, scope, same)
            if open_cells or found or new:
                lead = {"lead_id": _id("run", run_id, other, "in"), "kind": "same_engagement" if same else "other_run",
                        "from_run": other, "scope": "in scope",
                        "basis": ["same engagement"] if same else ["same data folder", "same origin"],
                        "surfaces": new[:MAX_NAMES], "surfaces_total": len(new),
                        "findings": [{"finding_id": f["id"], "vuln_class": coverage.finding_class(store, f),
                                      "endpoint": _where(f)} for f in found[:MAX_NAMES]],
                        "lead": f"run {other} ({engagement}) on {', '.join(_show(o) for o in inside)}: {state}."}
                if new:
                    lead["lead"] += (f" It mapped {_n(len(new), 'endpoint')} this run has not ({', '.join(new[:3])}"
                                     f"{', ...' if len(new) > 3 else ''})"
                                     + ("." if plain else ": register the ones worth testing here with add_surface."))
                if found and not plain:
                    lead["lead"] += " Its findings are listed in `findings`: see whether they chain with this run's."
                out.append(lead)
        if outside and (open_cells or found):
            if mine is None:
                mine = _facts(store, run_id)
            basis = _basis(mine, _facts(store, other), my_hosts, {_host(o) for o in outside})
            for o in outside[:MAX_ORIGINS]:
                shown = _show(o)
                out.append({
                    "lead_id": _id("run", run_id, other, o), "kind": "other_run", "from_run": other,
                    "scope": "out of scope", "origin": shown, "basis": basis, "needs": "analyst approval",
                    "lead": f"run {other} ({engagement}) on {shown}: {state}. Outside this run's scope "
                            f"({'; '.join(basis)}).",
                    "to_test": f"request_scope_amendment(run_id=\"{run_id}\", reason=\"<why this run should test it>\", "
                               f"origins=[\"{shown}\"]) records the request and prints the analyst's amend_scope "
                               "command. Nothing there may be tested before the analyst approves it."})
    out.sort(key=lambda x: (x["scope"] != "in scope", -len(x.get("basis") or [])))
    return out


# ------------------------------------------------------------------ the list, its text, and saying it once
def related(store: Store, run_id: str, limit: int = MAX_LEADS, plain: bool = False) -> dict:
    """{'related_leads': the first `limit` leads, 'related_leads_total': how many there are}. `plain` is the text
    for the report: what each lead is, without the operation that follows it up."""
    from . import coverage
    run, scope = coverage._run_scope(store, run_id)
    items = chain_leads(store, run_id, plain) + run_leads(store, run_id, run, scope, plain)
    return {"related_leads": items[:max(0, int(limit))], "related_leads_total": len(items)}


def section(found: dict, cap: int = 3) -> str:
    """The labelled text for the Stop hook; empty when there is no lead."""
    items = found.get("related_leads") or []
    if not items:
        return ""
    lines = [f"{LABEL}, {found['related_leads_total']}:"]
    for x in items[:cap]:
        lines.append(f"- [{x['scope']}; from run {x['from_run']}] {x['lead']}"
                     + (f" To ask for it: {x['to_test']} This needs {x['needs']}." if x.get("to_test") else ""))
    if found["related_leads_total"] > cap:
        lines.append(f"- {found['related_leads_total'] - cap} more in coverage_status (related_leads).")
    return "\n".join(lines)


def notice(store: Store, run_id: str, session_id: str | None, cap: int = 5) -> str:
    """The text to show when a turn ends without a block: the section, once per session until a lead is new."""
    found = related(store, run_id, cap)
    if not found["related_leads"]:
        return ""
    mark = hashlib.sha256("|".join(sorted(x["lead_id"] for x in found["related_leads"])).encode()).hexdigest()[:16]
    who = str(session_id or "")
    for _, e in reversed(store.events(run_id, SHOWN_EVENT)):
        if str(e.get("session") or "") == who:
            if e.get("mark") == mark:
                return ""
            break
    with store.tx():
        store.emit(run_id, SHOWN_EVENT, {"session": who, "mark": mark, "leads": found["related_leads_total"]})
    return "AIRT: " + section(found, cap)
