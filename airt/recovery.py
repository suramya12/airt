"""Waiting out a back-off hold, and what a run can do meanwhile.

A hold (airt/probe.py) lasts from thirty seconds to ten minutes. `target_health` with `wait_seconds` waits here, on
the host, and then probes, so the model never fills a hold with a sleeping shell command. One call waits at most
MAX_WAIT_SECONDS, and never longer than the hold has left: a client gives a tool call about a minute. During a hold
`meanwhile` names the work that needs no answer from the target, with the run's own numbers. Lifting a refusal
after the target answers again is in airt/silence.py.
"""
from __future__ import annotations

import time

from .common import OpError
from .store import Store

MAX_WAIT_SECONDS = 45
_sleep = time.sleep                         # tests replace this to move their own clock


def wait(asked, hold_left: int) -> int:
    """Wait for the shortest of `asked`, the hold's remaining seconds and MAX_WAIT_SECONDS. Returns the seconds waited."""
    try:
        want = int(str(asked).strip())
    except ValueError:
        want = -1
    if want < 0:
        raise OpError("wait_seconds must be a whole number of seconds, 0 or more", "bad_input")
    seconds = max(0, min(want, int(hold_left), MAX_WAIT_SECONDS))
    if seconds:
        _sleep(seconds)
    return seconds


def _n(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else plural or word + 's'}"


def meanwhile(store: Store, run_id: str, hold_left: int) -> dict:
    """Work for the length of a hold, none of which sends a request to the target: passive analysis of what the run
    already holds, report fields, and the leads beside the work list."""
    from . import findings, hints, hypothesis, leads
    do = []
    drafts = [f for f in findings.list_findings(store, run_id)
              if (f.get("review_status") or "proposed") not in ("duplicate", "false_positive", "model_false_positive")
              and findings.missing_report_fields(f)]
    if drafts:
        do.append(f"report drafting: {_n(len(drafts), 'finding')} still lack report fields ("
                  + ", ".join(f["id"] for f in drafts[:5]) + ("" if len(drafts) <= 5 else ", ...")
                  + "): write them with update_finding (observation, impact, scenario, remediation, references, "
                    "CVSS vector)")
    answers = store.conn.execute("SELECT COUNT(*) FROM events WHERE run_id=? AND type='probe.sent' AND "
                                 "json_extract(payload_json,'$.evidence') IS NOT NULL", (run_id,)).fetchone()[0]
    ideas = hypothesis.open_count(store, run_id)
    asked = hints.open_hints(store, run_id, limit=0)["total"]
    passive = [f"read the {_n(answers, 'answer')} the run already holds with get_evidence (match finds a pattern "
               "in a stored body)"] if answers else []
    passive.append(f"close or add to the {_n(ideas, 'open hypothesis', 'open hypotheses')} (hypothesis, "
                   "hypothesis_verdict)" if ideas else "record what you now suspect with hypothesis")
    if asked:
        passive.append(f"read the {_n(asked, 'open hint')} and plan the request each one needs")
    passive.append("list_components and list_secrets show what the stored answers gave away")
    do.append("passive analysis: " + "; ".join(passive))
    try:
        beside = int(leads.related(store, run_id, limit=0)["related_leads_total"])
    except (OpError, KeyError, TypeError, ValueError):
        beside = 0
    if beside:
        do.append(f"related leads: {_n(beside, 'lead')} beside the work list (coverage_status, related_leads): "
                  "think each one through now, and test the in-scope ones once the target answers")
    return {"note": f"The hold has {int(hold_left)} seconds left. This work sends nothing to the target.", "do": do,
            "then": f"call target_health with wait_seconds (one call waits at most {MAX_WAIT_SECONDS} seconds, then "
                    "probes): AIRT waits here and checks the target. Do not wait with a sleeping command in "
                    "run_shell."}
