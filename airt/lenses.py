"""Reflection lenses (P13): before a run completes, the agent answers a short set of general questions for each
surface group (the auth flows, the API, pages that share a path prefix). AIRT only keeps the groups and the answers;
what to answer is the model's job. An answer cites evidence ids or gives a reason of at least 20 characters.
Answering may open new cells; that is the point."""
from __future__ import annotations

import json
import re

from . import coverage, hints
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

MAX_GROUPS = 8
MIN_REASON = 20
_AUTH = re.compile(r"(?i)(log-?in|sign-?in|log-?on|log-?out|sign-?out|register|sign-?up|session|password|passwd|"
                   r"/auth|oauth|saml|sso|mfa|2fa|otp)")
_API = re.compile(r"(?i)(^|/)(api|rest|restapi|graphql|v\d+(\.\d+)?|services?|json)(/|$)|\.json$")


def group_of(method: str, template: str, params) -> str:
    """The surface group of one surface: auth, api, a directory prefix such as /account/, or site."""
    if _AUTH.search(template) or any(p.get("type_hint") == "password" for p in params):
        return "auth"
    if _API.search(template):
        return "api"
    segs = [s for s in template.split("/") if s]
    return f"/{segs[0]}/" if len(segs) >= 2 else "site"


def surface_groups(store: Store, run_id: str) -> dict[str, int]:
    """group -> number of surfaces. Directory groups with a single surface fold into `site`; at most MAX_GROUPS."""
    counts: dict[str, int] = {}
    for r in store.conn.execute("SELECT method, path_template, params FROM surface WHERE run_id=?", (run_id,)):
        if r["method"] == "WORKFLOW" or r["path_template"].endswith(coverage.STATIC_SEGMENT):
            continue
        g = group_of(r["method"], r["path_template"], json.loads(r["params"] or "[]"))
        counts[g] = counts.get(g, 0) + 1
    for g in [g for g, n in counts.items() if g.startswith("/") and n < 2]:
        counts["site"] = counts.get("site", 0) + counts.pop(g)
    if len(counts) > MAX_GROUPS:
        keep = sorted(counts, key=lambda g: (g not in ("auth", "api", "site"), -counts[g], g))[:MAX_GROUPS - 1]
        rest = sum(n for g, n in counts.items() if g not in keep)
        counts = {g: counts[g] for g in keep}
        counts["other"] = counts.get("other", 0) + rest
    return dict(sorted(counts.items()))


def state(store: Store, run_id: str) -> dict:
    """{groups: {group: n}, lenses: [ids], open: [{group, lens, question}], answered: n}."""
    groups = surface_groups(store, run_id)
    lenses = hints.lenses()
    done = {(r["grp"], r["lens"]) for r in store.conn.execute("SELECT grp, lens FROM lens_answers WHERE run_id=?", (run_id,))}
    open_ = [{"group": g, "lens": l["id"], "question": " ".join(str(l["question"]).split())}
             for g in groups for l in lenses if (g, l["id"]) not in done]
    return {"groups": groups, "lenses": [l["id"] for l in lenses], "open": open_,
            "answered": len(groups) * len(lenses) - len(open_)}


def summary(store: Store, run_id: str, limit: int = 12) -> dict:
    st = state(store, run_id)
    return {"lenses_open": st["open"][:limit], "lenses_open_total": len(st["open"]), "lens_groups": list(st["groups"])}


@op(("run_id", "group", "lens", "answer"), ("evidence_ids", "reason"),
    "Answer one reflection lens for one surface group before complete_run (coverage_status lists lenses_open with "
    "the question; groups are auth, api, site and directory prefixes like /account/). `answer` says what you found or "
    "did; cite evidence_ids of this run, or give a reason of at least 20 characters when nothing applies. group `*` "
    "answers the lens for every group (use it only when the answer really is the same). If thinking about a lens "
    "shows something untested, test it first (add_surface, send_request) and cite that evidence. Passive.",
    exposure="passive")
def record_lens(run_id, group, lens, answer, evidence_ids=None, reason=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        st = state(store, run_id)
        group, lens = str(group or "").strip(), str(lens or "").strip()
        if lens not in st["lenses"]:
            raise OpError(f"lens must be one of {st['lenses']}", "bad_input")
        targets = list(st["groups"]) if group == "*" else [group]
        if not st["groups"]:
            raise OpError("this run has no surface groups yet; map the target first", "bad_input")
        if any(g not in st["groups"] for g in targets):
            raise OpError(f"group must be one of {list(st['groups'])} (or *)", "bad_input")
        answer = str(answer or "").strip()
        if not answer or len(answer) > 1500:
            raise OpError("answer must be 1 to 1500 characters", "bad_input")
        ids = hints._evidence_ids(store, run_id, evidence_ids)
        reason = str(reason or "").strip()
        if not ids and len(reason) < MIN_REASON:
            seen = (f"the reason has {len(reason)} characters" if reason else "no reason was given")
            raise OpError(f"neither evidence_ids nor a long enough reason was given ({seen}): pass evidence_ids "
                          f"from this run, or a reason of at least {MIN_REASON} characters", "bad_input")
        from . import redact
        with store.tx():
            for g in targets:
                store.conn.execute(
                    "INSERT INTO lens_answers(run_id,grp,lens,answer,evidence_ids,reason,updated_at) VALUES (?,?,?,?,?,?,?) "
                    "ON CONFLICT(run_id,grp,lens) DO UPDATE SET answer=excluded.answer, evidence_ids=excluded.evidence_ids, "
                    "reason=excluded.reason, updated_at=excluded.updated_at",
                    (run_id, g, lens, redact.scrub(answer), json.dumps(ids), redact.scrub(reason)[:500], now_iso()))
            store.emit(run_id, "lens.answered", {"groups": targets, "lens": lens, "evidence_ids": ids,
                                                 "reason_given": bool(reason)})
        after = state(store, run_id)
        return {"run_id": run_id, "recorded": targets, "lens": lens, "lenses_open_total": len(after["open"]),
                "next": after["open"][:6]}
    finally:
        store.close()
