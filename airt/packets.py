"""Work packets (P13): one focused task for the model instead of a long cell list.

`next_task` picks the next open cell and returns what a mid-tier model needs to do that one thing well: the cell, what
the parameter looks like and where its value is reflected, the payload families tried and missing, the open hints for
the target, the matching family bullet of the class playbook, the baseline request and what a proof needs. The model
still chooses and writes the requests. Agent mode (coverage_status, next_task) and pilot mode (micro-prompts) read
the same packet, so both share one source of guidance. Nothing here sends a request or sets a verdict."""
from __future__ import annotations

import json
import re

from . import coverage, hints, observe, review_skills
from .common import OpError, data_root
from .ops import op
from .store import Store

MAX_CHARS = 5600          # about 1,500 tokens of JSON
_FAMILY = re.compile(r"^- `([a-z0-9_]+)` \(([^)]*)\): (.*)$")


def _classes(value) -> list[str] | None:
    return coverage._class_list(value)


def family_guidance(skill: str, family: str | None) -> dict:
    """{skill, family, proof} from the class playbook: the bullet of `family` under "## Families" and the first bullet
    under "## Proof". Empty strings when the skill or section is missing."""
    out = {"skill": skill, "family": "", "proof": ""}
    try:
        text = review_skills.read(skill)
    except OpError:
        return out
    section = ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue
        if section == "families" and family:
            m = _FAMILY.match(line.strip())
            if m and m.group(1) == family:
                out["family"] = f"{m.group(1)} ({m.group(2)}): {m.group(3)}"[:700]
        elif section == "proof" and line.startswith("- ") and not out["proof"]:
            out["proof"] = line[2:].strip()[:320]
    return out


def _reflection(store: Store, run_id: str, evidence_ids, param: str) -> list[str] | None:
    """Contexts in which the parameter's value comes back in the newest evidence of the cell; None when there is none."""
    from . import evidence as evidence_store
    for ev in reversed(list(evidence_ids)):
        r = store.conn.execute("SELECT path, kind, adapter FROM evidence WHERE id=? AND run_id=?", (ev, run_id)).fetchone()
        if not r or r["kind"] != "json" or r["adapter"] != "send_request":
            continue
        try:
            obs = evidence_store.read_json(store.data_root, r["path"]).get("observation") or {}
            req, resp = obs.get("request") or {}, obs.get("response") or {}
        except (OSError, ValueError):
            continue
        value = hints._request_params(req.get("url") or "", req.get("body")).get(param)
        if value:
            return observe.value_reflected(value, str(resp.get("body_full") or ""), resp.get("headers") or [])
    return None


def _line(h: dict, ack: bool = True) -> str:
    """One hint as a line: catalog id, the instance id to answer with ack_hint, its target and the full question."""
    return f"{h['id']}{' [' + h['hint_id'] + ']' if ack else ''} ({h['target']}): {h['say']}"[:420]


def cell_hints(store: Store, run_id: str, cls: str, surface: str, param: str) -> list[dict]:
    """Open hints that bear on this cell, nearest first: the parameter's own, the surface's, then run-wide ones.
    Only hints that name the cell's class (or no class at all) are kept, so the packet stays on its one task."""
    template = surface.split(" ", 1)[1]
    ranked = []
    for h in hints.open_hints(store, run_id, [cls], 60)["hints"]:
        named = [c for c in h["consider"] if c in coverage.class_entries()]
        if named and cls not in named:
            continue
        t = h["target"]
        if t == f"{surface} :: {param}":
            rank = 0
        elif t in (surface, template) or t.startswith(surface + " ::") or template in t.split(" | "):
            rank = 1
        elif t == "run" or t.startswith("cookie "):
            rank = 2
        else:
            continue
        ranked.append((rank, h))
    return [h for _, h in sorted(ranked, key=lambda x: x[0])]


def build(store: Store, run_id: str, classes=None) -> dict:
    """The next packet for the run, restricted to `classes` for a class worker."""
    st = coverage.status_data(store, run_id, 80, classes)
    pick = None
    for group in st["next"]:
        for cell in group["cells"]:
            if classes is None or cell["vuln_class"] in classes:
                pick = (group, cell)
                break
        if pick:
            break
    left = st["cells"]["by_status"]["open"]
    if not pick:
        if st["lenses_open"]:
            item = st["lenses_open"][0]
            return {"run_id": run_id, "task": "lens", "group": item["group"], "lens": item["lens"],
                    "question": item["question"], "lenses_open_total": st["lenses_open_total"],
                    "how": "think it through, test anything it turns up first (add_surface, send_request), then "
                           "record_lens with evidence_ids or a reason of 20+ characters. Read the airt-method skill.",
                    "left": {"open_cells": left}}
        return {"run_id": run_id, "task": None, "complete": st["complete"], "left": {"open_cells": left},
                "note": "no open cell for these classes" if classes else "nothing left; see coverage_status"}
    group, cell = pick
    cls, param = cell["vuln_class"], cell["param"]
    row = store.conn.execute("SELECT params FROM surface WHERE run_id=? AND id=?", (run_id, group["surface_id"])).fetchone()
    plist = json.loads(row["params"] or "[]") if row else []
    meta = next((p for p in plist if p["name"] == param), {})
    cell_row = store.conn.execute("SELECT evidence_ids FROM coverage WHERE run_id=? AND surface_id=? AND param=? "
                                  "AND vuln_class=?", (run_id, group["surface_id"], param, cls)).fetchone()
    ev = json.loads(cell_row["evidence_ids"] or "[]") if cell_row else []
    example = (group.get("example_url") or "").split("?", 1)[0]
    values = hints._request_params(group.get("example_url") or "", None)
    missing = cell.get("families_missing") or []
    nxt = missing[0] if missing else None
    guide = family_guidance(cell.get("skill") or coverage.playbook_skill(cls), nxt)
    surface = f"{group['method']} {group['path_template']}"
    mine = cell_hints(store, run_id, cls, surface, param)
    packet = {
        "run_id": run_id, "task": "cell",
        "cell": {"surface_id": group["surface_id"], "method": group["method"], "path_template": group["path_template"],
                 "url": group.get("example_url") or example, "param": param, "vuln_class": cls},
        "param": {"role": observe.param_role(param, values.get(param, "")) if param != "*" else None,
                  "location": meta.get("location"), "reflected_in": _reflection(store, run_id, ev, param)
                  if param != "*" else None},
        "families": {"tried": cell.get("families_tried") or [], "missing": missing, "next": nxt,
                     "need": cell.get("min_families")},
        "guidance": guide,
        "baseline": {"method": group["method"], "url": example or group["path_template"],
                     "params": [{"name": p["name"], "location": p["location"]} for p in plist][:12],
                     "note": "send this first, unchanged, and keep its evidence id as the control"},
        "hints": [_line(h) for h in mine[:3]],
        "proof_needs": "a control request and the payload request, both as evidence ids; what differs between them "
                       "in the response; and what that does not prove",
        "how": f"send_request with test_class={cls}, test_param={param}"
               + (f", test_family={nxt}" if nxt else "")
               + "; then record_coverage for the cell (tested_clean only after the family floor)",
        "left": {"open_cells": left},
    }
    if not guide["family"]:
        packet["guidance"].pop("family")
    # keep the packet within its budget: shed the longest optional parts first
    for key in ("hints", "baseline", "proof_needs"):
        if len(json.dumps(packet)) <= MAX_CHARS:
            break
        packet.pop(key, None)
    while len(json.dumps(packet)) > MAX_CHARS and packet["guidance"].get("proof"):
        packet["guidance"]["proof"] = packet["guidance"]["proof"][: len(packet["guidance"]["proof"]) // 2]
    return packet


@op(("run_id",), ("worker",),
    "The next focused task: one open cell with its parameter role and reflection context, the payload families "
    "tried and missing, the open hints for it, the matching family bullet of the class playbook, a baseline request "
    "and what a proof needs; when no cell is open, the next reflection lens. worker is a list of class ids when you "
    "own only some classes. You still write the requests. Reads only; about 1,500 tokens at most.",
    exposure="passive")
def next_task(run_id, worker=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        return build(store, run_id, _classes(worker))
    finally:
        store.close()
