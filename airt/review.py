"""Findings the model can record and prove, and the analyst's final word on them.

propose_finding records a model-claimed finding (status `proposed`) backed by evidence. validate_finding
replays a stored send_request through the very same send path (airt/probe.py::perform), so scope,
window, budget, pause, method and header rules all apply, and checks an expectation plus an optional
control. triage_finding is the model's own verdict; only review_finding (human only, confirmed in the
approval popup) can set `confirmed` or `false_positive`. annotate_row attaches a model-proposed verdict
to a checklist row without touching AIRT's own verdict. recheck_scanner_findings flags scanner findings
whose URL is a 404 page.
"""
from __future__ import annotations

import getpass
import json
import math
import re
import secrets
import sys
from urllib.parse import urlsplit

from . import evidence as evidence_store
from . import anticsrf, findings, probe, redact
from . import decision as decision_replay
from .common import OpError, data_root, now_iso, truthy
from .ops import call, op, parse_row
from .scope import load_manifest
from .store import Store
from .trust.provider import PresenceUnavailable, get_platform_provider

SEVERITIES = ("critical", "high", "medium", "low", "info")
HUMAN_FINAL = ("confirmed", "false_positive")
ROW_VERDICTS = ("pass", "fail", "not_applicable", "inconclusive")
MAX_TEXT = 8000


# ------------------------------------------------------------------ CVSS 3.1 base score (no dependency)
_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0},
      "I": {"H": 0.56, "L": 0.22, "N": 0.0}, "A": {"H": 0.56, "L": 0.22, "N": 0.0}}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_ALLOWED = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}


def _roundup(x: float) -> float:
    n = round(x * 100000)
    return n / 100000.0 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10.0


def cvss_parse(vector: str) -> dict:
    """Validate a CVSS:3.1 vector string; returns {metric: value}. OpError(bad_input) when malformed."""
    parts = str(vector).strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise OpError("cvss_vector must start with CVSS:3.1/ (a CVSS:4.0 vector with its score goes through "
                      "update_finding)", "bad_input")
    metrics: dict = {}
    for p in parts[1:]:
        k, _, v = p.partition(":")
        if k not in _ALLOWED or v == "" or len(v) != 1 or v not in _ALLOWED[k] or k in metrics:
            raise OpError(f"cvss_vector has an invalid or repeated metric '{p}'", "bad_input")
        metrics[k] = v
    missing = [m for m in _METRICS if m not in metrics]
    if missing:
        raise OpError(f"cvss_vector lacks base metric(s) {missing}", "bad_input")
    return metrics


def cvss_score(vector: str) -> float:
    m = cvss_parse(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[m["S"]][m["PR"]] * _W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1.0) * (impact + expl), 10))


_score_of = cvss_score                      # update_finding has a parameter named cvss_score


def cvss_severity(score: float) -> str:
    return ("info" if score == 0 else "low" if score < 4 else "medium" if score < 7
            else "high" if score < 9 else "critical")


def severity_note(given: str, score: float) -> tuple[str, str]:
    """(severity to store, note). The CVSS base-score band wins over the severity a model typed."""
    band = cvss_severity(score)
    given = str(given or "").strip().lower()
    if given == band:
        return band, ""
    return band, (f"severity set to {band}, the CVSS 3.1/4.0 band of base score {score}" +
                  (f" (you sent {given}); to change the severity, change the vector" if given else ""))


_band_note = severity_note                  # update_finding has a parameter named severity_note


# ------------------------------------------------------------------ helpers
def _text(value, name: str, limit=MAX_TEXT, required=False) -> str:
    v = "" if value is None else str(value).strip()
    if required and not v:
        raise OpError(f"{name} is required", "bad_input")
    if len(v) > limit:
        raise OpError(f"{name} is longer than {limit} characters", "bad_input")
    return redact.scrub(v)


def id_list(value, name="evidence_ids") -> list[str]:
    """A list of ids from a JSON array, a JSON string of one, or 'A,B' text."""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("["):
            try:
                value = json.loads(v)
            except ValueError as e:
                raise OpError(f"{name} must be a JSON list of ids: {e}", "bad_input")
        else:
            value = [x for x in re.split(r"[,;\s]+", v) if x]
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise OpError(f"{name} must be a list of evidence ids", "bad_input")
    return list(dict.fromkeys(x.strip() for x in value))


def _own_evidence(store: Store, run_id: str, ids: list[str], name="evidence_ids") -> None:
    for i in ids:
        r = store.conn.execute("SELECT run_id FROM evidence WHERE id=?", (i,)).fetchone()
        if not r:
            raise OpError(f"{name}: unknown evidence id '{i}'", "evidence_not_found")
        if r["run_id"] != run_id:
            raise OpError(f"{name}: evidence '{i}' belongs to another run", "evidence_wrong_run")


def _finding(store: Store, finding_id: str):
    r = store.conn.execute("SELECT * FROM findings WHERE id=?", (str(finding_id).strip(),)).fetchone()
    if not r:
        from .common import not_found_hint
        raise OpError(f"unknown finding '{finding_id}'{not_found_hint()}", "finding_not_found")
    return r


def _stored_expectation(expect_regex, status) -> dict:
    """What a later recheck applies. A pattern the scrubber would alter is not kept: a recheck with an altered
    pattern would report a change that never happened."""
    if expect_regex is None:
        return {"regex": None, "status": status}
    text = str(expect_regex)
    if redact.scrub(text) != text:
        return {"regex": None, "status": status, "withheld": True}
    return {"regex": text, "status": status}


def _chain_depth(store: Store, finding_id: str, seen: frozenset = frozenset(), memo: dict | None = None) -> int:
    """How many chained_from steps lie between this finding and the start of its longest chain (0 for a first
    finding). A loop in the recorded links ends the walk. Each finding is read once per call (memo)."""
    memo = {} if memo is None else memo
    if finding_id in memo:
        return memo[finding_id]
    if finding_id in seen or len(seen) > 24:
        return 0
    row = store.conn.execute("SELECT chained_from FROM findings WHERE id=?", (finding_id,)).fetchone()
    parents = _jlist(row["chained_from"]) if row else []
    depth = 1 + max(_chain_depth(store, p, seen | {finding_id}, memo) for p in parents) if parents else 0
    memo[finding_id] = depth
    return depth


def _jlist(value) -> list:
    try:
        return json.loads(value) if value else []
    except ValueError:
        return []


def _set(store: Store, finding_id: str, **cols) -> None:
    sets = ",".join(f"{k}=?" for k in cols)
    store.conn.execute(f"UPDATE findings SET {sets} WHERE id=?", [*cols.values(), finding_id])  # noqa: S608


def _editable(f) -> None:
    if f["review_status"] in HUMAN_FINAL:
        raise OpError(f"finding {f['id']} was decided by the analyst ({f['review_status']}); only the analyst "
                      "can reopen it", "already_reviewed")
    if f["review_status"] == "duplicate":
        raise OpError(f"finding {f['id']} is a duplicate of {f['duplicate_of']}; work on the original",
                      "is_duplicate")


# ------------------------------------------------------------------ propose_finding
def _endpoint_match(url: str, param: str, instance: dict) -> str | None:
    from .coverage import path_template

    if not url or not instance["url"] or param.casefold() != (instance["param"] or "").casefold():
        return None
    try:
        a, b = urlsplit(url), urlsplit(instance["url"])
    except ValueError:
        return None
    if not a.netloc or (a.scheme.lower(), a.netloc.lower()) != (b.scheme.lower(), b.netloc.lower()):
        return None
    left, right = (path_template(p.path).rstrip("/") or "/" for p in (a, b))
    if left == right:
        return "same_path_template_and_parameter"
    prefix = left.rsplit("/", 1)[0]
    if prefix == right.rsplit("/", 1)[0] and left != "/" and right != "/":
        return "same_path_prefix_and_parameter"
    return None


def _matches(store: Store, run_id: str, title: str, cwe: str, url: str, param: str, separate: bool):
    parent = duplicate = None
    reason = None
    related, leads = [], []
    key = findings.finding_key(title, cwe, url, param)
    for f in findings.list_findings(store, run_id):
        if f["superseded_by"] or f["review_status"] in ("duplicate", "false_positive", "model_false_positive"):
            continue
        same_cwe = bool(cwe) and findings._norm_cwe(f["cwe"]) == cwe
        instances = findings.list_instances(store, f["id"]) or [f]
        exact = next((i for i in instances if findings.finding_key(f["title"], f["cwe"], i["url"], i["param"]) == key), None)
        match = next((r for r in (_endpoint_match(url, param, i) for i in instances) if r), None) if same_cwe else None
        if f["source_kind"] == "model":
            if same_cwe:
                related.append(f["id"])
            if exact and duplicate is None:
                duplicate = (f["id"], exact.get("instance_id"))
            if match and parent is None and f["review_status"] not in HUMAN_FINAL:
                parent, reason = f, match
        elif (f["source_kind"] in (None, "tool") and f["review_status"] in (None, "proposed")
              and (exact or match)):
            leads.append((f, instances))
    return (None, None, None, related, []) if separate else (parent, reason, duplicate, related, leads)


def _supersede_leads(store: Store, run_id: str, finding_id: str, leads: list) -> None:
    for lead, instances in leads:
        for i in instances:
            if i["url"]:
                findings.add_instance(store, finding_id, method=i.get("method", "GET"), url=i["url"],
                                      param=i["param"], evidence_ids=i.get("evidence_ids") or _jlist(lead["evidence_ids"])
                                      or ([lead["evidence_id"]] if lead["evidence_id"] else []))
        _set(store, lead["id"], superseded_by=finding_id)
        store.emit(run_id, "finding.superseded", {"finding_id": lead["id"], "superseded_by": finding_id})


@op(("run_id", "title", "severity", "evidence_ids"),
    ("cwe", "owasp", "cvss_vector", "url", "param", "row_id", "description", "reproduction", "observation",
     "separate", "note", "chained_from", "about_url"),
    "Record a finding you can show evidence for (status 'proposed', source 'model'). severity is critical, "
    "high, medium, low or info; evidence_ids is a list of evidence ids from this run (for example from "
    "send_request); url must be in scope; cvss_vector is CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H style "
    "(a CVSS:4.0 vector goes through update_finding). observation is the same as description. "
    "A live model finding with the same CWE, endpoint pattern and parameter can receive another affected URL. "
    "Other findings sharing the CWE are listed as related. Pass separate=true "
    "with a note saying why to force a separate finding. A repeat of an existing URL and parameter is marked "
    "duplicate. chained_from is a list of finding ids of this run that this finding builds on (an escalation: "
    "see plan_escalation); a chained finding is always recorded separately and the report shows the chain. "
    "about_url (at most 500 characters) names the address the finding is about when that address is outside "
    "the scope, for example an undeclared port: it is stored and shown as about_url, AIRT never requests it, and "
    "the required in-scope url stays. "
    "Then run validate_finding (instance_id for an attached URL) to prove it with a replay; "
    "only the analyst can confirm it.")
def propose_finding(run_id, title, severity, evidence_ids, cwe="", owasp="", cvss_vector="", url="", param="",
                    row_id=None, description="", reproduction="", observation="", separate=False, note="",
                    chained_from=None, about_url=""):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        title = _text(title, "title", 200, required=True)
        sev = str(severity).strip().lower()
        if sev not in SEVERITIES:
            raise OpError(f"severity must be one of {list(SEVERITIES)}", "bad_input")
        ids = id_list(evidence_ids)
        if not ids:
            raise OpError("evidence_ids needs at least one evidence id; a finding must be provable", "bad_input")
        _own_evidence(store, run_id, ids)
        cwe = findings._norm_cwe(cwe)
        if cwe and not re.fullmatch(r"\d{1,5}", cwe):
            raise OpError("cwe must look like 79 or CWE-79", "bad_input")
        score = None
        if cvss_vector not in (None, ""):
            cvss_vector = str(cvss_vector).strip()
            score = cvss_score(cvss_vector)
        url = _text(url, "url", 2048)
        if url:
            ok, why = scope.check_url(url)
            if not ok or url.startswith(("about:", "data:")):
                raise OpError(f"url is out of scope: {why}", "out_of_scope")
        param = _text(param, "param", 200)
        about_url = _text(about_url, "about_url", 500)
        if row_id not in (None, ""):
            row_id = parse_row(row_id)
            store.get_row(run_id, row_id)
        else:
            row_id = None
        chain = id_list(chained_from, "chained_from")
        for cid in chain:
            src = store.conn.execute("SELECT run_id FROM findings WHERE id=?", (cid,)).fetchone()
            if not src or src["run_id"] != run_id:
                raise OpError(f"chained_from: '{cid}' is not a finding of this run", "bad_input")
        if chain and scope.hop_limit is not None:
            hop = 1 + max(_chain_depth(store, cid) for cid in chain)
            if hop > scope.hop_limit:
                raise OpError(f"this finding would be step {hop} of a chain, and the analyst set the hop limit to "
                              f"{scope.hop_limit}. Do not go further on this chain: record the untaken step with "
                              "record_stop_line (why_stopped hop_limit) and tell the analyst, who can raise the limit "
                              "in the manifest and approve the run again", "hop_limit")
        separate = truthy(separate) or bool(chain)
        note = _text(note, "note", 1000)
        if separate and not note and not chain:
            raise OpError("separate=true needs a note saying why this is not another affected URL of the "
                          "existing finding", "bad_input")
        req = next((r for r in (findings.evidence_request(store, i) for i in ids) if r and r.get("url")), None)
        method = (req or {}).get("method") or "GET"
        sev_note = ""
        if score is not None:
            sev, sev_note = severity_note(sev, score)
        extra = {"source_kind": "model",
                 "cvss_vector": cvss_vector or None,
                 "owasp": _text(owasp, "owasp", 100) or findings.owasp_for_cwe(cwe) or None,
                 "description": _text(description or observation, "description"),
                 "reproduction": _text(reproduction, "reproduction"),
                 "evidence_ids": json.dumps(ids), "validation_evidence": "[]",
                 "row_id": row_id, "triage_note": f"separate finding: {note}" if separate and note else None,
                 "chained_from": json.dumps(chain) if chain else None, "about_url": about_url or None}
        with store.tx():
            parent, reason, duplicate, related, leads = _matches(store, run_id, title, cwe, url, param, separate)
            dup, iid = duplicate or (None, None)
            if parent is not None and not dup:
                iid, _ = findings.add_instance(store, parent["id"], method=method, url=url, param=param,
                                               evidence_ids=ids)
                _supersede_leads(store, run_id, parent["id"], leads)
                if about_url and not parent.get("about_url"):
                    _set(store, parent["id"], about_url=about_url)
                store.emit(run_id, "finding.instance_added", {"finding_id": parent["id"], "instance_id": iid,
                                                              "evidence": ids, "merge_reason": reason})
                return {"run_id": run_id, "finding_id": parent["id"], "attached_to": parent["id"],
                        "instance_id": iid, "merge_reason": reason, "review_status": parent["review_status"],
                        "severity": parent["severity"], "duplicate_of": None, "row_id": row_id}
            extra.update(review_status="duplicate" if dup else "proposed", duplicate_of=dup,
                         related=json.dumps(related) if related and not dup else None)
            f = findings.record_finding(store, run_id, source="model", adapter="model", live_or_fixture="live",
                                        title=title, severity=sev, cwe=cwe, url=url, param=param,
                                        evidence_id=ids[0], confidence="", scope=scope, extra=extra, method=method)
            if not dup:
                instances = findings.list_instances(store, f["id"])
                iid = instances[0]["instance_id"] if instances else None
                _supersede_leads(store, run_id, f["id"], leads)
            store.emit(run_id, "finding.proposed", {"finding_id": f["id"], "severity": sev, "evidence": ids,
                                                    "duplicate_of": dup, "row_id": row_id})
        out = {"run_id": run_id, "finding_id": f["id"], "review_status": extra["review_status"],
               "severity": sev, "duplicate_of": dup, "row_id": row_id, "attached_to": None, "instance_id": iid,
               "merge_reason": "duplicate_endpoint_and_parameter" if dup else None}
        if not dup:
            out["related"] = related
        if score is not None:
            out.update({"cvss_score": score, "cvss_severity": cvss_severity(score)})
        if sev_note:
            out["severity_note"] = sev_note
        if chain:
            out["chained_from"] = chain
        out["note"] = (f"duplicate of {dup}: recorded and linked, not counted again" if dup else
                       "recorded as proposed; run validate_finding to prove it, the analyst confirms with review_finding")
        if not dup:
            from . import hints
            out["self_check"] = SELF_CHECK
            hints.attach(out, hints.observe_finding(store, run_id, {"cwe": cwe, "url": url, "param": param,
                                                                    "evidence_ids": ids}))
        return out
    finally:
        store.close()


@op(("finding_id", "instance_id"), (), "Move an affected URL and its evidence to a related finding.",
    exposure="passive")
def split_instance(finding_id, instance_id):
    store = Store(data_root())
    try:
        with store.tx():
            f = _finding(store, finding_id)
            _editable(f)
            instances = findings.list_instances(store, f["id"])
            moving = next((i for i in instances if i["instance_id"] == instance_id), None)
            if moving is None:
                raise OpError(f"finding {f['id']} has no affected URL '{instance_id}'", "instance_not_found")
            remaining = [i for i in instances if i is not moving]
            if not remaining:
                raise OpError("a finding must retain at least one affected URL", "bad_input")
            new_id = "F-" + secrets.token_hex(5)
            clone = {key: f[key] for key in ("run_id", "source", "source_kind", "adapter", "live_or_fixture",
                                             "tool_ref", "title", "severity", "cwe", "owasp", "row_id", "confidence",
                                             "cvss_vector", "cvss_score", "severity_override", "override_reason")}
            ev, val = moving["evidence_ids"], moving["validation_evidence"]
            store.insert("findings", {**clone, "id": new_id, "url": moving["url"], "param": moving["param"],
                                      "evidence_id": next(iter(ev), None), "evidence_ids": json.dumps(ev),
                                      "validation_evidence": json.dumps(val), "created_at": now_iso(),
                                      "review_status": ("model_false_positive" if moving["status"] == "false_positive"
                                                        else moving["status"]), "related": json.dumps([f["id"]])})
            store.conn.execute("UPDATE finding_instances SET finding_id=? WHERE id=?", (new_id, instance_id))
            remaining_ev = {e for i in remaining for e in i["evidence_ids"]}
            remaining_val = {e for i in remaining for e in i["validation_evidence"]}
            original_ev = _jlist(f["evidence_ids"]) or ([f["evidence_id"]] if f["evidence_id"] else [])
            original_ev = list(dict.fromkeys([e for e in original_ev if e not in ev or e in remaining_ev]
                                            + [e for i in remaining for e in i["evidence_ids"]]))
            original_val = [e for e in _jlist(f["validation_evidence"]) if e not in val or e in remaining_val]
            status = f["review_status"]
            if status == "validated" and not any(i["status"] == "validated" for i in remaining):
                status = "proposed"
            primary = remaining[0]
            _set(store, f["id"], url=primary["url"], param=primary["param"], review_status=status,
                 evidence_id=next(iter(original_ev), None), evidence_ids=json.dumps(original_ev),
                 validation_evidence=json.dumps(original_val), related=json.dumps([*_jlist(f["related"]), new_id]))
            moved_only = set(ev) - remaining_ev
            for cell in store.conn.execute("SELECT rowid, evidence_ids FROM coverage WHERE finding_id=?", (f["id"],)):
                linked = set(_jlist(cell["evidence_ids"]))
                if linked & moved_only and not linked & remaining_ev:
                    store.conn.execute("UPDATE coverage SET finding_id=? WHERE rowid=?", (new_id, cell["rowid"]))
            endpoint = findings.endpoint_display(moving["url"])
            if all(findings.endpoint_display(i["url"]) != endpoint for i in remaining):
                store.conn.execute("UPDATE scanner_alerts SET finding_id=? WHERE finding_id=? AND endpoint=?",
                                   (new_id, f["id"], endpoint))
            store.emit(f["run_id"], "finding.instance_split", {"finding_id": f["id"], "instance_id": instance_id,
                                                               "new_finding_id": new_id})
        return {"run_id": f["run_id"], "finding_id": new_id, "instance_id": instance_id, "split_from": f["id"]}
    finally:
        store.close()


# ------------------------------------------------------------------ validate_finding
def _header_text(headers) -> str:
    return "\n".join(f"{k}: {v}" for k, v in headers)


def _expectation(detail: dict, rx, status) -> dict:
    got = {}
    if status is not None:
        got["status"] = detail["status"] == status
    if rx is not None:
        got["regex"] = bool(rx.search(detail.get("stored_text", detail["text"]))      # what the model can read
                            or rx.search(_header_text(detail["headers"])))
    got["all"] = all(got.values())
    return got


def _stored_request(store: Store, run_id: str, evidence_id: str, name: str) -> tuple[dict, str]:
    _own_evidence(store, run_id, [evidence_id], name)
    row = store.conn.execute("SELECT path,kind FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    try:
        if row["kind"] != "json":
            raise ValueError("not a JSON evidence")
        doc = evidence_store.read_json(store.data_root, row["path"])
    except (OSError, ValueError):
        raise OpError(f"{name} {evidence_id} is not a send_request evidence", "bad_input")
    req = (doc.get("observation") or {}).get("request")
    if doc.get("adapter") != "send_request" or not isinstance(req, dict) or not req.get("url"):
        raise OpError(f"{name} {evidence_id} is not a send_request evidence", "bad_input")
    return req, doc.get("row") or ""


EMAIL = re.compile(r"([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})")


def fresh_identity(req: dict) -> dict | None:
    """The request again with every e-mail address in its body made new (a suffix on the local part), for a create
    request (POST, PUT) whose proof cannot be sent twice under the same address; None for any other request."""
    body = req.get("body")
    if str(req.get("method") or "GET").upper() not in ("POST", "PUT") or not isinstance(body, str) \
            or not EMAIL.search(body):
        return None
    tag = secrets.token_hex(3)
    return {**req, "body": EMAIL.sub(lambda m: f"{m.group(1)[:56]}-v{tag}@{m.group(2)}", body)}


@op(("run_id", "finding_id", "evidence_id"),
    ("expect_regex", "expect_status", "control_evidence_id", "session", "instance_id", "control_session",
     "target", "decision", "decision_expect", "repeat", "min_rate"),
    "Prove a finding: AIRT replays the stored request of a send_request evidence (same scope, budget, "
    "pause and header rules as send_request) and checks expect_regex (matches the full response body or "
    "headers) and/or expect_status. control_evidence_id is a harmless send_request that is replayed too; "
    "the expectation must NOT match it. session (a cookie jar name) replays as that signed-in user; "
    "without it each replay reuses the session its stored request used, if any. control_session (a jar name "
    "or `anonymous`) replays only the control in that session; when omitted the control uses `session`, else "
    "the session its own stored request used. instance_id names the "
    "affected URL being proved (from propose_finding or record_coverage); it becomes 'validated' too. "
    "On success the finding becomes 'validated'. When evidence_id is the evidence of a recon operation "
    "(scan_ports, identify_service, audit_tls, resolve_dns, probe_web, discover_content, ...), AIRT instead runs "
    "that operation again on the same target and expect_regex must match one of the fresh fact lines (for example "
    "`port 10.0.0.5 6379/tcp open redis`, `tls issue weak_protocol`, `content hit /.git/HEAD`) and must not match "
    "the control; target (address:port) picks one port of a scan. When evidence_id is a browser_xss_check that "
    "executed, AIRT loads the page again in its browser with the same library entry and a baseline load of its "
    "own; the replay must execute again (no expect_regex or expect_status is needed, and a control_evidence_id is "
    "not used). For something that decides and does not answer alike every time (an agent that approves or "
    "rejects), use decision replay instead of expect_regex and expect_status: decision says where the answer "
    "carries the decision (json:<dotted.path>, header:<Name> or regex:<pattern>, its first group), decision_expect "
    "is the decision the payload is claimed to cause, and control_evidence_id is required. AIRT sends the control "
    "and the payload repeat times each (default 5, 3 to 10), in turn, and validates only when the control never "
    "gave that decision and the payload gave it at least 3 times and at least at min_rate (default 0.8, 0.5 to 1). "
    "The counts are in checks.decision and stored as evidence (decision_evidence_id); it costs 2 x repeat requests.",
    exposure="active")
def validate_finding(run_id, finding_id, evidence_id, expect_regex=None, expect_status=None,
                     control_evidence_id=None, session=None, instance_id=None, control_session=None, target=None,
                     decision=None, decision_expect=None, repeat=None, min_rate=None):
    from . import infra_validate
    probe_store = Store(data_root())
    try:
        recon_evidence = infra_validate.is_recon_evidence(probe_store, evidence_id)
    finally:
        probe_store.close()
    if recon_evidence:             # an infrastructure finding: re-check the claim and a control (infra_validate.py)
        return infra_validate.validate(run_id, finding_id, evidence_id, expect_regex, target)
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        if f["run_id"] != run_id:
            raise OpError(f"finding {finding_id} belongs to another run", "finding_wrong_run")
        manifest = load_manifest(store.get_engagement(store.get_run(run_id)["engagement_id"])["manifest_path"])
        may_add_records = bool((getattr(manifest, "autonomy", None) or {}).get("test_records", True))
        inst = None
        if instance_id not in (None, ""):
            inst = store.conn.execute("SELECT * FROM finding_instances WHERE id=? AND finding_id=?",
                                      (str(instance_id).strip(), f["id"])).fetchone()
            if not inst:
                raise OpError(f"finding {f['id']} has no affected URL '{instance_id}'", "instance_not_found")
        if not (inst and f["review_status"] == "confirmed"):      # a confirmed finding may still gain proved URLs
            _editable(f)
        from . import default_signin
        dscheck = default_signin.stored_check(store, run_id, evidence_id)   # a default sign-in check, re-run (not replayed)
        if dscheck is not None:
            res = default_signin.recheck(run_id, dscheck)
            passed, new_ids, why = res["passed"], res["evidence_ids"], res["why"]
            checks = {"default_sign_in": {"verdict": res["verdict"], "attempts": res["attempts"]}}
            have = _jlist(f["validation_evidence"])
            with store.tx():
                if passed:
                    keep = f["review_status"] == "confirmed"
                    _set(store, f["id"], review_status=f["review_status"] if keep else "validated",
                         triage_note=f["triage_note"] if keep else None,
                         validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
                    if evidence_id not in _jlist(f["evidence_ids"]):
                        _set(store, f["id"], evidence_ids=json.dumps(_jlist(f["evidence_ids"]) + [evidence_id]))
                else:
                    _set(store, f["id"], triage_note=_text(f"validation failed: {why}"[:1000], "note", 1000),
                         validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
                store.emit(run_id, "finding.validated" if passed else "finding.validation_failed",
                           {"finding_id": f["id"], "evidence": new_ids, "checks": checks})
            return redact.scrub({"run_id": run_id, "finding_id": f["id"], "passed": passed,
                                 "review_status": "validated" if passed else f["review_status"],
                                 "replay_evidence_ids": new_ids, "checks": checks,
                                 "note": why or "validated by re-running the default sign-in check; the analyst "
                                 "still confirms with review_finding"})
        from .browser import xss
        browser = xss.stored_check(store, run_id, evidence_id)       # a browser check that ran script
        rx = probe._pattern(expect_regex)
        status = None if expect_status in (None, "") else probe._int(expect_status, "expect_status", 0, 100, 599)
        dspec = None                                                 # decision replay (airt/decision.py)
        if any(v not in (None, "") for v in (decision, decision_expect, repeat, min_rate)):
            dspec = decision_replay.spec(decision, decision_expect, repeat, min_rate)
            if rx is not None or status is not None or browser is not None:
                raise OpError("decision replay judges by the decision field alone: leave expect_regex and "
                              "expect_status out, and use it on a send_request evidence", "bad_input")
            if control_evidence_id in (None, "") or str(control_evidence_id) == str(evidence_id):
                raise OpError("decision replay needs control_evidence_id: the same request without the payload, "
                              "sent as often as the payload", "bad_input")
        if rx is None and status is None and browser is None and dspec is None:
            raise OpError("give expect_regex and/or expect_status, or decision and decision_expect", "bad_input")
        if browser is not None:
            req, ev_row = {"url": browser["url"]}, ""
        else:
            req, ev_row = _stored_request(store, run_id, evidence_id, "evidence_id")
        control = None
        if control_evidence_id not in (None, "") and browser is None:
            control = _stored_request(store, run_id, control_evidence_id, "control_evidence_id")[0]
        row_id = f["row_id"] or ev_row or None
        purpose = f"validate_finding {f['id']}"

        def replay(r, override=None):
            """override: a jar name, "" for no session at all, or None to follow `session` / the stored request."""
            use = session if session not in (None, "") else r.get("session")
            if override is not None:
                use = override or None
            return probe.perform(store, run_id, r.get("method") or "GET", r["url"], r.get("headers") or None,
                                 r.get("body") or None, row_id, purpose, session=use,
                                 token_variant=probe.replay_variant(r, use))

        ctl_session = None
        if control_session not in (None, ""):
            ctl_session = "" if str(control_session).strip().lower() == "anonymous" else str(control_session).strip()

        if browser is not None:       # the browser loads the page again; its own baseline load is the control
            again = xss.replay(run_id, browser, session)
            new_ids = [i for i in (again["evidence_id"], again["baseline_evidence_id"]) if i]
            checks = {"browser": {"executed": again["executed"], "signal": again["signal"],
                                  "entry_id": again["entry_id"]}}
            if again.get("baseline_evidence_id"):    # the same page loaded without the value: the control
                checks["control"] = {"kind": "browser_baseline", "evidence_id": again["baseline_evidence_id"],
                                     "executed": False, "all": False}
            passed = bool(again["executed"])
            why = "" if passed else "the page did not run script when the browser loaded it again"
        elif dspec is not None:       # control and payload several times each, judged by the decision they carry
            same = all((req.get(k) or "") == (control.get(k) or "") for k in ("method", "url", "body"))
            if same and ctl_session is None:
                raise OpError("the control is the same request as the proof; it must be the request without the "
                              "payload", "bad_input")
            res = decision_replay.run(store, run_id, dspec, lambda: replay(req), lambda: replay(control, ctl_session),
                                      row_id or "", f["id"])
            new_ids, passed, why = res["evidence_ids"], res["passed"], res["why"]
            gave = bool(res["check"]["control"]["flipped"])
            checks = {"decision": res["check"], "control": {"decision": gave, "all": gave}}
        else:
            main_out, main = replay(req)
            new_ids, checks = [main["evidence_id"]], {"expectation": _expectation(main, rx, status)}
            passed, why = checks["expectation"]["all"], ""
            # A create replayed under the same e-mail address meets "already exists". Where the run may add test
            # records of its own it is sent once more under a new address; the refused replay stays as evidence.
            fresh = fresh_identity(req) if not passed and may_add_records else None
            if fresh is not None:
                _, again = replay(fresh)
                new_ids.append(again["evidence_id"])
                exp = _expectation(again, rx, status)
                if exp["all"]:
                    main, passed, checks["expectation"] = again, True, exp
                    checks["fresh_identity"] = {"replaced": "e-mail address", "evidence_id": again["evidence_id"]}
            if not passed:
                why = f"expectation not met on the replay (status {main['status']}): {checks['expectation']}"
        if browser is None and dspec is None and passed and control is not None:
            ctl_out, ctl = replay(control, ctl_session)
            new_ids.append(ctl["evidence_id"])
            checks["control"] = _expectation(ctl, rx, status)
            ctl_use = ctl_session if ctl_session is not None else (session or control.get("session") or "")
            gap = anticsrf.control_gap(main_out, ctl_out, control.get("method"), ctl_use)
            if checks["control"]["all"]:
                passed, why = False, "the control request also matched the expectation, so it proves nothing"
            elif gap:                 # a control the application's CSRF check may have refused shows nothing
                checks["control"]["anti_csrf"] = "not sent"
                passed, why = False, gap
        have = _jlist(f["validation_evidence"])
        with store.tx():
            if passed:
                keep = f["review_status"] == "confirmed"
                _set(store, f["id"], review_status=f["review_status"] if keep else "validated",
                     triage_note=f["triage_note"] if keep else None,
                     validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
                if evidence_id not in _jlist(f["evidence_ids"]):
                    _set(store, f["id"], evidence_ids=json.dumps(_jlist(f["evidence_ids"]) + [evidence_id]))
                target = inst
                if target is None:                       # the affected URL whose evidence this replay proves
                    for cand in findings.list_instances(store, f["id"]):
                        same_place = findings._loc(cand["url"]) == findings._loc(req["url"]) and (
                            not cand["param"] or cand["param"] in req["url"] or cand["param"] in (req.get("body") or ""))
                        if evidence_id in cand["evidence_ids"] or same_place:
                            target = {"id": cand["instance_id"]}
                            break
                if target is not None:
                    findings.mark_instance_validated(store, target["id"], new_ids)
            else:
                _set(store, f["id"], triage_note=_text(f"validation failed: {why}"[:1000], "note", 1000),
                     validation_evidence=json.dumps(have + [i for i in new_ids if i not in have]))
            store.emit(run_id, "finding.validated" if passed else "finding.validation_failed",
                       {"finding_id": f["id"], "evidence": new_ids, "checks": checks,
                        "expect": {**_stored_expectation(expect_regex if rx is not None else None, status),
                                   **({"decision": {k: dspec[k] for k in ("field", "expect", "repeat", "min_rate")}}
                                      if dspec else {})}})
        note = "validated by replay; the analyst still confirms with review_finding"
        if dspec is not None:
            d = checks["decision"]
            note = (f"validated by decision replay: the payload gave '{d['expect']}' {d['payload']['flipped']} of "
                    f"{d['repeat']} times, the control never; the analyst still confirms with review_finding")
        return redact.scrub({"run_id": run_id, "finding_id": f["id"], "passed": passed,
                             "review_status": "validated" if passed else f["review_status"],
                             "replay_evidence_ids": new_ids, "checks": checks, "note": why or note,
                             **({"decision_evidence_id": res["evidence_id"]} if dspec is not None else {})})
    finally:
        store.close()


# ------------------------------------------------------------------ triage_finding
@op(("finding_id", "verdict"), ("evidence_ids", "note"),
    "Your own verdict on a finding: confirmed or false_positive, with the evidence ids that show it. "
    "'confirmed' becomes 'validated' only when the evidence includes a validate_finding replay; "
    "otherwise it stays 'proposed' and the note says so. false_positive becomes 'model_false_positive'. "
    "The analyst has the final word (review_finding).")
def triage_finding(finding_id, verdict, evidence_ids=None, note=""):
    verdict = str(verdict).strip().lower()
    if verdict not in ("confirmed", "false_positive"):
        raise OpError("verdict must be confirmed or false_positive", "bad_input")
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        _editable(f)
        ids = id_list(evidence_ids)
        _own_evidence(store, f["run_id"], ids)
        note = _text(note, "note", 2000)
        if verdict == "false_positive":
            status, msg = "model_false_positive", note
        elif f["review_status"] == "validated" or _has_successful_replay(store, f, ids):
            status, msg = "validated", note
        else:
            status = "proposed"
            msg = (note + " " if note else "") + ("[not validated: no validate_finding replay among the evidence; "
                                                  "run validate_finding]")
        have = _jlist(f["evidence_ids"])
        with store.tx():
            _set(store, f["id"], review_status=status, triage_note=msg or None,
                 evidence_ids=json.dumps(have + [i for i in ids if i not in have]))
            store.emit(f["run_id"], "finding.triaged", {"finding_id": f["id"], "verdict": verdict,
                                                        "review_status": status, "evidence": ids})
        return {"finding_id": f["id"], "verdict": verdict, "review_status": status,
                "validated": status == "validated", "note": msg}
    finally:
        store.close()


def _has_successful_replay(store: Store, finding, ids: list[str]) -> bool:
    cited = set(ids).intersection(_jlist(finding["validation_evidence"]))
    if not cited:
        return False
    # Older validation records also list failed attempts. A successful event or a validated instance is proof.
    for row in store.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type='finding.validated' "
                                  "AND json_extract(payload_json, '$.finding_id')=?",
                                  (finding["run_id"], finding["id"])):
        if cited.intersection(json.loads(row["payload_json"]).get("evidence") or []):
            return True
    return any(i["status"] == "validated" and cited.intersection(i["validation_evidence"])
               for i in findings.list_instances(store, finding["id"]))


# ------------------------------------------------------------------ review_finding (human only)
def review_finding_with_provider(provider, finding_id, decision, note="") -> dict:
    """Core of `review_finding`. The provider is a parameter so tests can inject one; the registered op
    always passes the platform provider, which needs a person at this machine's popup."""
    decision = str(decision).strip().lower()
    if decision not in ("confirmed", "false_positive", "reopen"):
        raise OpError("decision must be confirmed, false_positive or reopen", "bad_input")
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        note = _text(note, "note", 2000)
        proposal = {"id": f["id"], "action": f"Mark finding {f['id']} '{f['title']}' ({f['severity']}) as {decision}",
                    "account_alias": "n/a", "environment": store.get_engagement(
                        store.get_run(f["run_id"])["engagement_id"])["environment"],
                    "row_id": f["row_id"] or "-", "check_id": "finding review",
                    "reason": "The analyst's decision is final and appears in the report" + (f": {note}" if note else ""),
                    "expires_at": "when answered", "effect_if_declined": "The finding status stays unchanged"}
        print(f"\nAIRT finding review {f['id']}: {proposal['action']}\n", file=sys.stderr, flush=True)
        if not provider.available():
            return {"finding_id": f["id"], "status": "pending", "reason": "provider_unavailable"}
        try:
            answer = provider.confirm(proposal)
        except PresenceUnavailable as e:
            return {"finding_id": f["id"], "status": "pending", "reason": f"provider_unavailable: {e}"}
        if answer != "approved":
            return {"finding_id": f["id"], "status": "declined" if answer == "declined" else "pending",
                    "reason": answer if answer != "declined" else "analyst declined"}
        status = "proposed" if decision == "reopen" else decision
        who, ts = getpass.getuser(), now_iso()
        with store.tx():
            _set(store, f["id"], review_status=status, reviewer=who, reviewed_at=ts,
                 triage_note=note or f["triage_note"])
            store.emit(f["run_id"], "finding.reviewed", {"finding_id": f["id"], "decision": decision,
                                                         "review_status": status, "reviewer": who, "note": note})
        check = Store(data_root())                          # read back on a fresh connection: what is stored now
        try:
            stored = check.conn.execute("SELECT review_status, reviewer, reviewed_at FROM findings WHERE id=?",
                                        (f["id"],)).fetchone()
        finally:
            check.close()
        if stored is None or stored["review_status"] != status:
            raise OpError(f"the review of {f['id']} was not stored in the data folder {data_root()}: it reads "
                          f"{stored['review_status'] if stored is not None else 'nothing'}", "review_not_stored")
        return {"finding_id": f["id"], "status": "recorded", "review_status": status, "reviewer": who,
                "reviewed_at": ts, "read_back": {"review_status": stored["review_status"],
                                                 "reviewer": stored["reviewer"], "data_root": str(data_root())}}
    finally:
        store.close()


@op(("finding_id", "decision"), ("note",),
    "HUMAN ONLY. The analyst's final word on a finding: confirmed, false_positive or reopen. Confirmed in a "
    "popup on this machine; records the reviewer and time. The result's read_back is the status as stored, read "
    "again from the data folder it names.", human_only=True,
    values={"decision": ("confirmed", "false_positive", "reopen")})
def review_finding(finding_id, decision, note=""):
    return review_finding_with_provider(get_platform_provider(), finding_id, decision, note)


# ------------------------------------------------------------------ recheck_scanner_findings
_STOP_CODES = ("budget_exhausted", "run_not_active", "out_of_window", "active_not_authorized",
               "model_requests_disabled", "target_unavailable")


@op(("run_id",), (),
    "Re-check high and critical scanner findings: GET each finding's URL once (same rules and budget as "
    "send_request) and flag it as a likely false positive when it returns 404 or the same bytes as the "
    "site's not-found page. Returns the list.", exposure="active")
def recheck_scanner_findings(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        todo = [r for r in store.conn.execute(
            "SELECT * FROM findings WHERE run_id=? AND COALESCE(source_kind,'tool')='tool' AND url!='' "
            "AND COALESCE(review_status,'proposed')!='duplicate' ORDER BY rowid", (run_id,))
            if str(r["severity"]).strip().lower() in ("high", "critical")]
        notfound: dict = {}               # origin -> detail of the not-found probe (or None)
        results, stopped = [], None
        for f in todo:
            item = {"finding_id": f["id"], "url": f["url"], "checked": False, "likely_false_positive": None}
            results.append(item)
            if stopped:
                item["skipped"] = stopped
                continue
            try:
                _, got = probe.perform(store, run_id, "GET", f["url"], purpose=f"recheck {f['id']}",
                                       row_id=f["row_id"])
                p = urlsplit(f["url"])
                origin = f"{p.scheme}://{p.netloc}"
                if origin not in notfound:
                    try:
                        notfound[origin] = probe.perform(store, run_id, "GET",
                                                         f"{origin}/airt-404-probe-{secrets.token_hex(6)}",
                                                         purpose="recheck not-found probe")[1]
                    except OpError as e:
                        if e.code in _STOP_CODES:
                            raise
                        notfound[origin] = None
            except OpError as e:
                item["skipped"] = e.code
                if e.code in _STOP_CODES:
                    stopped = e.code
                continue
            item.update({"checked": True, "status": got["status"], "evidence_id": got["evidence_id"]})
            ref, reason = notfound.get(origin), None
            if got["status"] == 404:
                reason = "the URL returns 404 (not found), so the scanner's evidence does not point at a real page"
            elif ref is not None and got["body_sha256"] == ref["body_sha256"]:
                reason = (f"the response is byte-identical to the site's not-found page (status {ref['status']} "
                          "for a random path)")
            if reason:
                with store.tx():
                    _set(store, f["id"], likely_false_positive=reason)
                    store.emit(run_id, "finding.likely_false_positive", {"finding_id": f["id"], "reason": reason,
                                                                         "evidence": got["evidence_id"]})
                item["likely_false_positive"] = reason
        return {"run_id": run_id, "rechecked": sum(1 for r in results if r["checked"]), "candidates": len(results),
                "flagged": sum(1 for r in results if r["likely_false_positive"]), "stopped_reason": stopped,
                "findings": results}
    finally:
        store.close()


# ------------------------------------------------------------------ annotate_row
@op(("run_id", "row_id", "proposed_verdict"), ("evidence_ids", "note"),
    "Attach your proposed verdict (pass, fail, not_applicable, inconclusive) and evidence ids to a "
    "checklist row. It is shown next to AIRT's own verdict as 'model-proposed' and never replaces it.")
def annotate_row(run_id, row_id, proposed_verdict, evidence_ids=None, note=""):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        rid = parse_row(row_id)
        row = store.get_row(run_id, rid)
        verdict = str(proposed_verdict).strip().lower()
        if verdict not in ROW_VERDICTS:
            raise OpError(f"proposed_verdict must be one of {list(ROW_VERDICTS)}", "bad_input")
        ids = id_list(evidence_ids)
        _own_evidence(store, run_id, ids)
        note = _text(note, "note", 2000)
        with store.tx():
            store.insert("row_annotations", dict(run_id=run_id, row_id=rid, proposed_verdict=verdict,
                                                 evidence_ids=json.dumps(ids), note=note, author="model",
                                                 created_at=now_iso()))
            store.emit(run_id, "row.annotated", {"row": rid, "proposed_verdict": verdict, "evidence": ids})
            if row["state"] == "model_testing":          # open work the model has now dealt with
                store.update_row(run_id, rid, "row.state_changed", {"from": "model_testing", "to": "annotated"},
                                 state="annotated", needs=None,
                                 reason=f"model-annotated (proposed {verdict}); AIRT verdict not assessed")
        return {"run_id": run_id, "row_id": rid, "model_proposed": verdict, "airt_verdict": row["verdict"],
                "state": "annotated" if row["state"] == "model_testing" else row["state"],
                "note": "shown as model-proposed; AIRT's own verdict is unchanged"}
    finally:
        store.close()


# ------------------------------------------------------------------ update_finding (report fields)
def _str_list(value, name: str, maxn=20, each=600) -> list[str]:
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("["):
            try:
                value = json.loads(v)
            except ValueError as e:
                raise OpError(f"{name} must be a JSON list of strings: {e}", "bad_input")
        else:
            value = [re.sub(r"^\s*(?:[-*•]|\d+[.)])\s*", "", x) for x in v.splitlines() if x.strip()]
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise OpError(f"{name} must be a list of short strings", "bad_input")
    out = [_text(x, name, each) for x in value if str(x).strip()]
    if len(out) > maxn:
        raise OpError(f"{name} has more than {maxn} items", "bad_input")
    return out


def _references(value) -> list[dict]:
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("["):
            try:
                value = json.loads(v)
            except ValueError as e:
                raise OpError(f"references must be a JSON list of {{title, url}}: {e}", "bad_input")
        else:
            value = [{"title": a.strip(), "url": b.strip()} for a, _, b in
                     (line.partition("|") for line in v.splitlines() if line.strip())]
    if not isinstance(value, list):
        raise OpError("references must be a list of {title, url}", "bad_input")
    out = []
    for r in value[:20]:
        if isinstance(r, str) and r.strip():
            r = {"title": r.strip(), "url": r.strip()}
        if not isinstance(r, dict) or not str(r.get("title") or "").strip():
            raise OpError("each reference needs a descriptive title and a url", "bad_input")
        url = str(r.get("url") or "").strip()
        if not re.match(r"https?://[^\s]+$", url) or len(url) > 500:
            raise OpError(f"reference url '{url[:60]}' must be an http(s) link", "bad_input")
        out.append({"title": _text(r["title"], "reference title", 200, required=True), "url": redact.scrub(url)})
    return out


def _screenshots(store: Store, run_id: str, value) -> list[dict]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError as e:
            raise OpError(f"screenshots must be a JSON list of {{evidence_id, caption}}: {e}", "bad_input")
    if not isinstance(value, list):
        raise OpError("screenshots must be a list of {evidence_id, caption}", "bad_input")
    out = []
    for s in value[:20]:
        if not isinstance(s, dict) or not s.get("evidence_id"):
            raise OpError("each screenshot needs an evidence_id", "bad_input")
        eid = str(s["evidence_id"]).strip()
        _own_evidence(store, run_id, [eid], "screenshots")
        kind = store.conn.execute("SELECT kind FROM evidence WHERE id=?", (eid,)).fetchone()["kind"]
        if kind not in ("png", "jpeg"):
            raise OpError(f"screenshots: evidence {eid} is not an image", "bad_input")
        out.append({"evidence_id": eid, "caption": _text(s.get("caption"), "caption", 300)})
    return out


def attach_screenshot(store: Store, finding_id: str, evidence_id: str, caption: str) -> list[dict]:
    """Append a PNG evidence to a finding's screenshots (once per evidence id). Caller holds the transaction."""
    f = _finding(store, finding_id)
    shots = _jlist(f["screenshots"])
    if not any(s.get("evidence_id") == evidence_id for s in shots):
        shots.append({"evidence_id": evidence_id, "caption": caption})
        _set(store, finding_id, screenshots=json.dumps(shots))
        store.emit(f["run_id"], "finding.screenshot_added", {"finding_id": finding_id, "evidence": evidence_id})
    return shots


RETEST_VALUES = ("repeatable", "needs_state", "one_time")


@op(("finding_id",),
    ("observation", "description", "impact", "scenario", "remediation", "references", "screenshots",
     "cvss_vector", "cvss_score", "retest", "retest_note", "severity_note", "review_note", "review_author",
     "severity_override", "override_reason", "run_id"),
    "Fill the report fields of one of your findings (run_id is optional: when given and the finding belongs to "
    "another run the call is refused with finding_wrong_run): observation (what was seen, where; the demonstrated "
    "outcome; `description` is the same), impact (the potential impact, kept apart), scenario (short "
    "exploitation bullets, a JSON list or lines), remediation (bullets), references ([{title, url}] with "
    "descriptive titles; a plain URL string is also accepted and becomes its own title), screenshots ([{evidence_id, caption}] of PNG evidence from this run; "
    "capture_evidence_screenshot and browser_screenshot can attach them directly), and a CVSS:4.0 vector "
    "with its cvss_score (3.1 vectors are checked and scored by AIRT). The severity follows the vector: it is set "
    "to the CVSS base-score band (0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10 critical) and a "
    "severity_note says when that changed it. retest (repeatable, needs_state or one_time) with an optional "
    "retest_note says whether a later retest can simply replay the proof. severity_note explains a severity "
    "above the CVSS band (critique gate G5); review_note appends a short reviewer note (shown in the report's "
    "Reviewer checks box; review_author is replaced by AIRT in the built-in chat). Never changes the review "
    "status or reviewer. severity_override sets the report severity and requires override_reason; the CVSS "
    "score and band are retained separately.")
def update_finding(finding_id, observation=None, description=None, impact=None, scenario=None, remediation=None,
                   references=None, screenshots=None, cvss_vector=None, cvss_score=None, retest=None,
                   retest_note=None, severity_note=None, review_note=None, review_author=None,
                   severity_override=None, override_reason=None, run_id=None):
    store = Store(data_root())
    try:
        f = _finding(store, finding_id)
        if run_id not in (None, "") and f["run_id"] != str(run_id).strip():
            raise OpError(f"finding {f['id']} is not in run {run_id}", "finding_wrong_run")
        if f["review_status"] == "duplicate":
            raise OpError(f"finding {f['id']} is a duplicate of {f['duplicate_of']}; work on the original",
                          "is_duplicate")
        sets: dict = {}
        sev_note = ""
        obs = observation if observation not in (None, "") else description
        if obs not in (None, ""):
            sets["description"] = _text(obs, "observation")
        if impact not in (None, ""):
            sets["impact"] = _text(impact, "impact")
        if scenario not in (None, ""):
            sets["scenario"] = json.dumps(_str_list(scenario, "scenario"))
        if remediation not in (None, ""):
            sets["remediation"] = json.dumps(_str_list(remediation, "remediation"))
        if references not in (None, ""):
            sets["references_json"] = json.dumps(_references(references))
        if screenshots not in (None, ""):
            sets["screenshots"] = json.dumps(_screenshots(store, f["run_id"], screenshots))
        if cvss_vector not in (None, ""):
            vec = str(cvss_vector).strip()
            if vec.startswith("CVSS:4.0/"):
                try:
                    score = float(cvss_score)
                except (TypeError, ValueError):
                    raise OpError("a CVSS:4.0 vector needs its numeric cvss_score (0 to 10)", "bad_input")
                if not 0 <= score <= 10 or not re.fullmatch(r"CVSS:4\.0(/[A-Za-z]+:[A-Za-z]+)+", vec):
                    raise OpError("cvss_vector is not a CVSS:4.0 vector, or cvss_score is outside 0 to 10", "bad_input")
                sets["cvss_vector"], sets["cvss_score"] = vec, score
                new_sev, sev_note = _band_note(f["severity"], score)
            else:
                cvss_parse(vec)                          # 3.1 only; the score is computed, never taken
                sets["cvss_vector"], sets["cvss_score"] = vec, None
                new_sev, sev_note = _band_note(f["severity"], _score_of(vec))
            if new_sev != str(f["severity"] or "").strip().lower() and f["review_status"] not in HUMAN_FINAL:
                sets["severity"] = new_sev
        elif cvss_score not in (None, ""):
            raise OpError("cvss_score goes with a CVSS:4.0 cvss_vector", "bad_input")
        if retest not in (None, ""):
            value = str(retest).strip().lower()
            if value not in RETEST_VALUES:
                raise OpError(f"retest must be one of {', '.join(RETEST_VALUES)}", "bad_input")
            sets["retest"] = value
        if retest_note not in (None, ""):
            sets["retest_note"] = _text(retest_note, "retest_note", 300)
        if severity_note not in (None, ""):
            sets["severity_note"] = _text(severity_note, "severity_note", 500)
        if severity_override is not None or override_reason is not None:
            _editable(f)
            override = str(severity_override or "").strip().lower()
            if override not in SEVERITIES:
                raise OpError(f"severity_override must be one of {list(SEVERITIES)}", "bad_input")
            sets.update(severity_override=override, override_reason=_text(override_reason, "override_reason", 500,
                                                                          required=True))
        if review_note not in (None, ""):
            notes = _jlist(f["review_notes"])
            author = "reviewer" if str(review_author or "").strip().lower() == "reviewer" else "model"
            notes.append({"author": author, "text": _text(review_note, "review_note", 800), "ts": now_iso()})
            sets["review_notes"] = json.dumps(notes[-20:])
        if not sets:
            raise OpError("give at least one field to update", "bad_input")
        with store.tx():
            _set(store, f["id"], **sets)
            store.emit(f["run_id"], "finding.updated", {"finding_id": f["id"], "fields": sorted(sets)})
        fresh = dict(_finding(store, f["id"]))
        out = {"finding_id": f["id"], "updated": sorted(sets), "review_status": fresh["review_status"],
               "severity": fresh["severity"], "missing_report_fields": findings.missing_report_fields(fresh)}
        if sev_note and "severity" in sets:
            out["severity_note"] = sev_note
        if fresh["severity_override"]:
            out.update(severity_override=fresh["severity_override"], override_reason=fresh["override_reason"])
        return out
    finally:
        store.close()


SELF_CHECK = ["What did the control request show (the same request without the payload, or as another identity)?",
              "What does the evidence not establish? Say so in update_finding (observation).",
              "Is another URL or parameter built the same way? Add each as an affected URL of this finding."]


def _finding_batch(name, items, run_id):
    if isinstance(items, str):
        try:
            items = json.loads(items)
        except ValueError as exc:
            raise OpError("items must be a JSON array", "bad_input") from exc
    if not isinstance(items, list) or not 1 <= len(items) <= 100:
        raise OpError("items must be an array of 1 to 100 entries", "bad_input")
    store = Store(data_root())
    try:
        if run_id is not None:
            store.get_run(run_id)
        results = []
        for index, item in enumerate(items, 1):
            try:
                if not isinstance(item, dict) or not all(isinstance(key, str) for key in item):
                    raise OpError("item must be an object with string keys", "bad_input")
                if "run_id" in item or "review_author" in item:
                    raise OpError("items cannot set run_id or review_author", "bad_input")
                args = dict(item)
                if name == "propose_finding":
                    args["run_id"] = run_id
                elif run_id is not None and args.get("finding_id") not in (None, ""):
                    if _finding(store, args["finding_id"])["run_id"] != run_id:
                        raise OpError("finding belongs to another run", "finding_wrong_run")
                result = {"ok": True, **call(name, args)}
            except OpError as exc:
                result = {"ok": False, "error": redact.scrub(str(exc)), "code": exc.code}
            results.append({"index": index, **result})
        return {"results": results}
    finally:
        store.close()


@op(("run_id", "items"), (),
    "Record up to 100 propose_finding items for one run. Each item receives its own result in input order. "
    "Uses evidence already stored in the run and sends no requests.", exposure="passive")
def propose_findings(run_id, items):
    return _finding_batch("propose_finding", items, run_id)


@op(("items",), ("run_id",),
    "Apply up to 100 update_finding items. Each item receives its own result in input order. "
    "Pass run_id to restrict updates to that run. Sends no requests.", exposure="passive")
def update_findings(items, run_id=None):
    return _finding_batch("update_finding", items, run_id)


def latest_annotations(store: Store, run_id: str) -> dict:
    """row_id -> newest annotation (latest wins)."""
    out = {}
    for r in store.conn.execute("SELECT * FROM row_annotations WHERE run_id=? ORDER BY rowid", (run_id,)):
        out[r["row_id"]] = {"proposed_verdict": r["proposed_verdict"], "evidence_ids": _jlist(r["evidence_ids"]),
                            "note": r["note"] or "", "author": r["author"], "created_at": r["created_at"]}
    return out


__all__ = ["propose_finding", "validate_finding", "triage_finding", "review_finding", "annotate_row",
           "recheck_scanner_findings", "cvss_score", "update_finding"]
