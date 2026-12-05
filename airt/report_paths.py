"""The report's attack-paths section and its leaked-secrets table. Reach, prove, stop: each path is a chain of findings
(`chained_from`) that ends with the stop-line record the model made: how AIRT got there, what it saw, what the next
step would do (inferred, never performed), how sure AIRT is and why it stopped. Rows come from airt/paths.py
(findings.json `attack_paths`, `controls`, `secret_leads`); nothing is recomputed here. Only the masked form of a
secret is ever printed."""
from __future__ import annotations

import html as _html

from .common import local_stamp

SHOWS = {"reach": "the asset answers from where AIRT stood; nothing here shows it would let an attacker in",
         "access": "the asset accepted a sign-in or a session; nothing here shows which operations it permits",
         "permission": "the asset allowed the named operation"}
WHY = {"stop_line": "the engagement rule is to prove the step is possible and leave it untaken",
       "hop_limit": "the approved hop limit",
       "scope": "the next asset is outside the approved scope",
       "budget": "the run's budget or window ended"}
NO_STOP = "No stop line recorded for this path."
NOTE = ("Each path is a chain of findings, in the order AIRT reached them. A path ends where AIRT stopped on purpose: "
        "the next step is inferred from the evidence and was not performed.")
SECRETS_NOTE = ("Secrets the target's responses showed. Only a masked form is kept: the first characters and the "
                "length. AIRT does not keep, test or use the value.")
SECRET_HEAD = ("Kind", "Masked form", "Where seen", "What it opens", "Validation", "Identity check")
VALIDATION = {"untested": "untested", "suspected": "suspected live", "client_confirmed": "confirmed by the client",
              "invalid": "not valid"}
MAX_PATHS = 100
MAX_SECRETS = 200


def has_section(paths: list | None, controls: dict | None) -> bool:
    return bool(paths) or bool((controls or {}).get("waf"))


def _step_text(s: dict) -> str:
    return ", ".join(x for x in (s["finding_id"], s["title"], s["severity"], s.get("url") or "") if x)


def _title(p: dict) -> str:
    return p["steps"][0]["title"]


def stop_lines_for(p: dict) -> list[tuple[dict, list[tuple[str, str]]]]:
    """Each stop line of the path with its five labelled lines."""
    out = []
    ids = [s["finding_id"] for s in p["steps"]]
    for sl in p["stop_lines"]:
        upto = ids[:ids.index(sl["finding_id"]) + 1] if sl["finding_id"] in ids else ids
        next_step = sl["next_step"] + (f" It would give an attacker: {sl['opens']}" if sl.get("opens") else "")
        reasons = "; ".join(sl.get("reasons") or [])
        out.append((sl, [("How AIRT got here", " -> ".join(upto)),
                         ("What it saw", ", ".join(sl.get("evidence_ids") or []) or "no evidence ids recorded"),
                         ("Next step (inferred, not performed)", next_step),
                         ("Confidence", sl["tier"] + (f": {reasons}" if reasons else "")),
                         *([("What the evidence establishes", f"{sl['establishes']}: {SHOWS[sl['establishes']]}")]
                           if sl.get("establishes") in SHOWS else []),
                         ("Why AIRT stopped", WHY.get(sl["why_stopped"], sl["why_stopped"]))]))
    return out


def controls_text(controls: dict | None) -> str:
    waf = (controls or {}).get("waf")
    if not waf:
        return ""
    by = ", ".join(f"{k}: {v}" for k, v in sorted((waf.get("by_waf") or {}).items(), key=lambda kv: -kv[1]))
    return (f"Controls observed: a firewall blocked {waf['blocks']} request(s)" + (f" ({by})" if by else "")
            + ". Blocked requests were not counted as tests, and AIRT did not reshape them to get past the firewall.")


def _one_line(v) -> str:
    return " ".join(str(v).split())


# ----------------------------------------------------------------------------- Markdown
def render_md(paths: list[dict], controls: dict | None) -> list[str]:
    out = ["## Attack paths", ""]
    if paths:
        out += [NOTE, ""]
    for n, p in enumerate(paths[:MAX_PATHS], 1):
        out += [f"### Path {n}: {_one_line(_title(p))}", ""]
        out += [f"{i}. {_one_line(_step_text(s))}" for i, s in enumerate(p["steps"], 1)] + [""]
        lines = stop_lines_for(p)
        for _, labelled in lines:
            out += [f"- **{label}:** {_one_line(text)}" for label, text in labelled] + [""]
        if not lines:
            out += [NO_STOP, ""]
    if len(paths) > MAX_PATHS:
        out += [f"Showing {MAX_PATHS} of {len(paths)} paths.", ""]
    text = controls_text(controls)
    return out + ([text, ""] if text else [])


def render_secrets_md(items: list[dict]) -> list[str]:
    out = ["## Leaked secrets (masked)", "", SECRETS_NOTE, "", "| " + " | ".join(SECRET_HEAD) + " |",
           "|" + " --- |" * len(SECRET_HEAD)]
    out += ["| " + " | ".join(str(v).replace("|", "\\|").replace("\n", " ") for v in r) + " |" for r in secret_rows(items)]
    return out + [""]


def secret_rows(items: list[dict]) -> list[tuple]:
    return [(s.get("kind") or "", s.get("masked") or "", ", ".join(s.get("seen") or []) or "not recorded",
             s.get("opens") or "", _validation(s), identity_text(s.get("identity_check")))
            for s in items[:MAX_SECRETS]]


def _validation(s: dict) -> str:
    said = VALIDATION.get(str(s.get("validation") or "untested"), "untested")
    return f"{said} ({s['validation_by']})" if s.get("validation_by") else said


def identity_text(check: dict | None) -> str:
    """One cell: the provider's answer and what it leaves open. Not run is the normal case."""
    if not check:
        return "not run"
    who = "; ".join(f"{k}: {v}" for k, v in sorted((check.get("identity") or {}).items()) if v not in (None, ""))
    said = {"accepted": "the provider recognised it", "rejected": "the provider did not recognise it",
            "error": "the check did not finish"}.get(str(check.get("outcome")), str(check.get("outcome")))
    parts = [f"{said} ({check.get('provider')}, {local_stamp(check.get('at')) if check.get('at') else 'no time'})"]
    if who and check.get("outcome") == "accepted":
        parts.append(who)
    if check.get("does_not_prove") and check.get("outcome") == "accepted":
        parts.append(f"not shown: {check['does_not_prove']}")
    return ". ".join(parts)


# ----------------------------------------------------------------------------- HTML
def _e(v) -> str:
    return _html.escape(str(v), quote=True)


def render_html(paths: list[dict], controls: dict | None) -> str:
    b = ["<h2>Attack paths</h2>"]
    if paths:
        b.append(f"<p>{_e(NOTE)}</p>")
    for n, p in enumerate(paths[:MAX_PATHS], 1):
        b.append(f"<h3>Path {n}: {_e(_title(p))}</h3><ol>" + "".join(f"<li>{_e(_step_text(s))}</li>" for s in p["steps"]) + "</ol>")
        lines = stop_lines_for(p)
        for _, labelled in lines:
            b.append("<ul>" + "".join(f"<li><b>{_e(label)}:</b> {_e(text)}</li>" for label, text in labelled) + "</ul>")
        if not lines:
            b.append(f"<p>{_e(NO_STOP)}</p>")
    if len(paths) > MAX_PATHS:
        b.append(f"<p>Showing {MAX_PATHS} of {len(paths)} paths.</p>")
    text = controls_text(controls)
    if text:
        b.append(f"<p>{_e(text)}</p>")
    return "".join(b)


def render_secrets_html(items: list[dict]) -> str:
    table = ("<table class='plain'><tr>" + "".join(f"<th>{_e(h)}</th>" for h in SECRET_HEAD) + "</tr>"
             + "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r) + "</tr>" for r in secret_rows(items)) + "</table>")
    return f"<h2>Leaked secrets (masked)</h2><p>{_e(SECRETS_NOTE)}</p>{table}"


# ----------------------------------------------------------------------------- Word
def render_docx(doc, table, paths: list[dict], controls: dict | None) -> None:
    """`table(doc, header, rows)` is the report's own table helper."""
    doc.add_heading("Attack paths", 1)
    if paths:
        doc.add_paragraph(NOTE)
    for n, p in enumerate(paths[:MAX_PATHS], 1):
        doc.add_heading(f"Path {n}: {_one_line(_title(p))}", 2)
        for i, s in enumerate(p["steps"], 1):
            doc.add_paragraph(f"{i}. {_one_line(_step_text(s))}")
        lines = stop_lines_for(p)
        for _, labelled in lines:
            for label, text in labelled:
                para = doc.add_paragraph()
                para.add_run(label + ": ").bold = True
                para.add_run(_one_line(text))
        if not lines:
            doc.add_paragraph(NO_STOP)
    if len(paths) > MAX_PATHS:
        doc.add_paragraph(f"Showing {MAX_PATHS} of {len(paths)} paths.")
    text = controls_text(controls)
    if text:
        doc.add_paragraph(text)


def render_secrets_docx(doc, table, items: list[dict]) -> None:
    doc.add_heading("Leaked secrets (masked)", 1)
    doc.add_paragraph(SECRETS_NOTE)
    table(doc, SECRET_HEAD, secret_rows(items))
