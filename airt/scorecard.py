"""Detection scorecard: what AIRT did that a defender could have seen, and what the defenders say they saw.

The run's event log already records every request, scan and recon step AIRT made. `actions` derives from it the list of
things sent to the target, each with a correlation id (A-000123: the event id), the technique it resembles and the log
evidence a defender should find (airt/catalog/telemetry.yaml). Nothing is stored for an action. The only thing this
module adds to the log is the verdicts the defenders give (`record_detection`, `import_detections`), kept as
`detection.recorded` events. `export_activity` writes the ledger for a defence team's alert queue. A verdict is never
inferred: an action nobody reviewed stays `not_reviewed`. Nothing here sends traffic.
"""
from __future__ import annotations

import calendar
import csv
import hashlib
import json
import re
import socket
import zipfile
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import yaml

from . import __version__, coverage, findings, paths, redact, reference, waf
from .common import OpError, data_root, local_iso, now_iso, time_display
from .ops import guard, op
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "telemetry.yaml"
EVENT = "detection.recorded"
EXPORT_EVENT = "activity.exported"
SCHEMA = "airt.activity/1"
STATES = ("not_reviewed", "detected", "detected_late", "not_detected", "telemetry_unavailable")
RECORDABLE = STATES[1:]
KINDS = ("probe.sent", "state_change.sent", "session.created", "shell.run", "newman.run", "zap.spider", "zap.active_scan", "burp.scan",
         "browser.navigate", "browser.crawl", "browser.extract", "browser.interact", "browser.screenshot",
         "browser.attack_surface", "recon.tool", "recon.discover_hosts", "recon.guess_hosts", "recon.resolve_dns",
         "recon.scan_ports", "recon.identify_service", "recon.audit_tls", "recon.probe_web", "recon.discover_content",
         "recon.scan_templates", "recon.check_cloud_exposure", "recon.check_default_credentials", "recon.control")
OFFLINE = ("recon.match_known_vulns",)          # reads what recon found: sends nothing
ACTION_ID = re.compile(r"A-(\d{6,})")
MAX_IDS, MAX_ROWS, MAX_FILE = 5000, 5000, 5 * 1024 * 1024
BY_MIN, BY_MAX, REF_MAX, NOTE_MAX, SOURCE_MAX, REMEDIATION_MAX = 2, 100, 100, 300, 100, 300
NOTE = ("Three states are easy to confuse. not_detected: the defenders looked and found nothing. "
        "telemetry_unavailable: the defenders had no log source that could show the action. not_reviewed: nobody "
        "looked. Only verdicts the defenders gave are counted; AIRT never infers one.")


# ------------------------------------------------------------------ the catalog
@lru_cache(maxsize=1)
def catalog() -> dict:
    """{"class": {name: row}, "kind": {name: row}, "default": row} from telemetry.yaml; rows hold technique, attack
    and expected_telemetry. An unreadable file gives the built-in default row only."""
    out: dict = {"class": {}, "kind": {}, "default": {"technique": "Application-layer test", "attack": "T1190",
                                                      "expected_telemetry": ["web access log: requests from the tester's source address"]}}
    try:
        rows = (yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}).get("rules") or []
    except (OSError, yaml.YAMLError, AttributeError):
        return out
    for row in rows:
        match = row.get("match") if isinstance(row, dict) else None
        if not isinstance(match, dict):
            continue
        if match.get("class"):
            out["class"][str(match["class"])] = row
        elif match.get("kind"):
            out["kind"][str(match["kind"])] = row
        elif match.get("default"):
            out["default"] = row
    return out


def label(kind: str, test_class) -> dict:
    """The catalog row for an action: its class when the catalog has one, else its kind, else the default."""
    cat = catalog()
    return cat["class"].get(str(test_class or "")) or cat["kind"].get(kind) or cat["default"]


def is_action(type_: str) -> bool:
    return type_ in KINDS or (type_.startswith("recon.") and type_ not in OFFLINE)


# ------------------------------------------------------------------ the actions
def _json(text) -> dict:
    try:
        out = json.loads(text)
    except (TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def _split(value: str) -> tuple[str, str]:
    """(target, host) for a URL (query blanked) or a recon address such as host, host:port or a network."""
    value = str(value or "").strip()
    if not value:
        return "", ""
    if "://" in value:
        try:
            from urllib.parse import urlsplit
            return coverage.blank_query(value), (urlsplit(value).hostname or "")
        except ValueError:
            return "", ""
    value = redact.scrub(value)[:200]
    head, _, tail = value.rpartition(":")
    return value, head if head and tail.isdigit() else value


def _target(kind: str, p: dict, probe: dict | None, fallback: str) -> str:
    """The raw address an event names: normalised by _split. Events that name none (a scan of the whole target) use the
    engagement's target."""
    if kind == "state_change.sent":
        return str((probe or {}).get("url") or fallback)
    if kind == "probe.sent":
        return str(p.get("url") or "")
    if kind == "browser.crawl":
        return str(p.get("start") or fallback)
    if kind == "browser.interact":
        return str(p.get("final_url") or fallback)
    if kind.startswith("browser."):
        return str(p.get("url") or fallback)
    if kind.startswith("recon."):
        where = p.get("target") or p.get("base") or p.get("url") or p.get("domain") or p.get("name")
        if where and p.get("port") and ":" not in str(where) and "://" not in str(where):
            where = f"{where}:{p['port']}"
        return str(where or fallback)
    return fallback


def _status(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def actions(store: Store, run_id: str) -> list[dict]:
    """Everything AIRT sent to the target in this run, oldest first, derived from the event log on every call. Requests
    AIRT refused (probe.blocked, scope.blocked, guard.blocked, toolbelt.refused) are not actions: nothing was sent."""
    eng = store.conn.execute("SELECT e.target_url FROM runs r JOIN engagements e ON e.id=r.engagement_id "
                             "WHERE r.run_id=?", (run_id,)).fetchone()
    fallback = (eng["target_url"] if eng else "") or ""
    events = [(r["id"], r["ts_utc"], r["type"], _json(r["payload_json"])) for r in store.conn.execute(
        "SELECT id, ts_utc, type, payload_json FROM events WHERE run_id=? ORDER BY id", (run_id,))]
    tags: dict[str, dict] = {}                                   # what each request was testing, by evidence id
    for r in store.conn.execute("SELECT vuln_class, family, param, evidence_id FROM coverage_attempts WHERE run_id=? "
                                "ORDER BY id", (run_id,)):
        tags.setdefault(r["evidence_id"], {"test_class": r["vuln_class"], "test_family": r["family"],
                                           "test_param": r["param"]})
    blocks: dict[str, dict] = {}
    sent: dict[str, dict] = {}
    for _, _, type_, p in events:
        if type_ == waf.EVENT and p.get("evidence_id"):
            blocks.setdefault(p["evidence_id"], p)
        elif type_ == "probe.sent" and p.get("evidence"):
            sent[p["evidence"]] = p
    verdicts = _verdicts(events)
    written = {str(p.get("evidence_id")) for _, _, type_, p in events if type_ == "state_change.sent"}
    out = []
    for eid, ts, type_, p in events:
        if not is_action(type_) or (type_ == "session.created" and p.get("via")):
            continue                                     # a jar the analyst filled sent nothing
        evidence: str = str(p.get("evidence") or p.get("evidence_id") or "")
        if type_ == "probe.sent" and evidence and evidence in written:
            continue                                     # the approved write is one action: its state_change.sent row
        probe = sent.get(evidence) if type_ == "state_change.sent" else None
        target, host = _split(_target(type_, p, probe, fallback))
        block = blocks.get(evidence)
        tag = tags.get(evidence) or ({k: block.get(k) for k in ("test_class", "test_family", "test_param")} if block else {})
        status = _status(p.get("status"))
        outcome = "blocked_by_control" if block else ("error" if p.get("error") and status is None else "sent")
        cls = tag.get("test_class")
        row = label(type_, cls)
        aid = f"A-{eid:06d}"
        out.append({"action_id": aid, "ts_utc": ts, "kind": type_,
                    "method": str(p.get("method") or (probe or {}).get("method") or "").upper() or None,
                    "target": target, "host": host, "test_class": cls or None,
                    "test_family": tag.get("test_family") or None, "test_param": tag.get("test_param") or None,
                    "evidence_id": evidence or None, "status": status, "outcome": outcome,
                    **({"vantage": p["vantage"]} if p.get("vantage") else {}),   # a reach sweep: which position
                    **({"control": block.get("waf")} if block else {}),
                    "technique": row.get("technique"), "attack_id": row.get("attack"),
                    "expected_telemetry": list(row.get("expected_telemetry") or []),
                    "detection": verdicts.get(aid) or {"verdict": "not_reviewed"}})
    return out


# ------------------------------------------------------------------ verdicts
def _when(value, what: str) -> datetime:
    """An ISO 8601 time as UTC; a time without a zone is read as UTC."""
    text = str(value or "").strip()
    try:
        dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text)
    except ValueError:
        raise OpError(f"{what} must be an ISO 8601 time such as 2026-12-05T09:30:00Z", "bad_input")
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _verdicts(events) -> dict[str, dict]:
    """The latest verdict that covers each action, from the run's detection.recorded events (in event order)."""
    out: dict[str, dict] = {}
    for eid, ts, type_, p in events:
        if type_ != EVENT:
            continue
        rec = {"verdict": p.get("verdict"), "by": p.get("by"), "alert_ref": p.get("alert_ref"),
               "detected_at": p.get("detected_at"), "note": p.get("note"), "recorded_at": ts, "record_id": f"D-{eid:06d}"}
        for aid in p.get("action_ids") or []:
            out[str(aid)] = rec
    return out


def _text(value, what: str, limit: int, low: int = 0) -> str | None:
    out = " ".join(str(value or "").split())
    if not out and low == 0:
        return None
    if not low <= len(out) <= limit:
        raise OpError(f"{what} must be {low} to {limit} characters" if low else f"{what} is at most {limit} characters",
                      "bad_input")
    return redact.scrub(out)


def _clean(verdict, by, alert_ref, detected_at, note) -> dict:
    """The fields of one verdict, checked and scrubbed. Raises bad_input."""
    verdict = str(verdict or "").strip().lower()
    if verdict not in RECORDABLE:
        hint = " (an action nobody looked at is not_reviewed: do not record it)" if verdict == "not_reviewed" else ""
        raise OpError(f"verdict must be one of {list(RECORDABLE)}{hint}", "bad_input")
    return {"verdict": verdict, "by": _text(by, "by (the person or team on the defending side who gave the verdict)",
                                            BY_MAX, BY_MIN),
            "alert_ref": _text(alert_ref, "alert_ref", REF_MAX),
            "detected_at": _iso(_when(detected_at, "detected_at")) if str(detected_at or "").strip() else None,
            "note": _text(note, "note", NOTE_MAX)}


def _list(value, what: str) -> list:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value) if value.strip().startswith("[") else [v for v in re.split(r"[,\s]+", value) if v]
        except ValueError:
            raise OpError(f"{what} must be a list", "bad_input")
    if not isinstance(value, (list, tuple)):
        raise OpError(f"{what} must be a list", "bad_input")
    return list(value)


def _record(store: Store, run_id: str, fields: dict, ids: list[str], selector: dict) -> int:
    return store.emit(run_id, EVENT, {"selector": selector, "action_ids": ids, **fields})


def _select(acts: list[dict], action_ids, test_class, kind, from_ts, to_ts) -> tuple[list[str], dict]:
    ids = [str(i).strip().upper() for i in _list(action_ids, "action_ids")]
    by_id = {a["action_id"]: a for a in acts}
    unknown = [i for i in ids if i not in by_id]
    if unknown:
        raise OpError(f"{len(unknown)} action id(s) are not in this run, for example {unknown[:5]}", "bad_input")
    cls = str(test_class or "").strip().lower() or None
    knd = str(kind or "").strip().lower() or None
    lo = _when(from_ts, "from_ts") if str(from_ts or "").strip() else None
    hi = _when(to_ts, "to_ts") if str(to_ts or "").strip() else None
    if not (ids or cls or knd or lo or hi):
        raise OpError("name what the verdict covers: action_ids, or test_class, kind and/or from_ts and to_ts",
                      "bad_input")
    if lo and hi and lo > hi:
        raise OpError("from_ts is after to_ts", "bad_input")
    pool = [by_id[i] for i in dict.fromkeys(ids)] if ids else acts
    chosen = [a["action_id"] for a in pool
              if (not cls or str(a["test_class"] or "").lower() == cls) and (not knd or a["kind"] == knd)
              and (not lo or _when(a["ts_utc"], "ts") >= lo) and (not hi or _when(a["ts_utc"], "ts") <= hi)]
    if not chosen:
        raise OpError("no action of this run matches the selector", "bad_input")
    if len(chosen) > MAX_IDS:
        raise OpError(f"the selector matches {len(chosen)} actions; one verdict covers at most {MAX_IDS}. Narrow it "
                      "with a time window or a class", "bad_input")
    selector = {"action_ids": ids[:50] if ids else None, "test_class": cls, "kind": knd,
                "from_ts": _iso(lo) if lo else None, "to_ts": _iso(hi) if hi else None}
    return chosen, selector


@op(("run_id", "verdict", "by"),
    ("action_ids", "test_class", "kind", "from_ts", "to_ts", "alert_ref", "detected_at", "note"),
    "Analyst only: record the verdict the defenders gave for AIRT's actions. Record only a verdict the defenders gave; never infer "
    "one. verdict: detected, detected_late, not_detected or telemetry_unavailable. not_detected means the defenders "
    "looked and found nothing; telemetry_unavailable means they had no log source that could show it; an action "
    "nobody looked at stays not_reviewed (it is never recorded). by (2 to 100 characters) names the person or team "
    "on the defending side who gave the verdict. Choose the actions with action_ids (from detection_scorecard's "
    "ledger or export_activity), or with a filter: test_class, kind and/or a UTC time window from_ts, to_ts "
    "(at least one selector; with action_ids the filter narrows them further). One verdict covers up to 5000 actions. "
    "alert_ref (100 characters) is the defenders' alert or ticket id, detected_at the time they noticed, note up to "
    "300 characters. The latest record that covers an action wins. Reads the log and records the verdict; sends "
    "nothing.", human_only=True, exposure="passive")
def record_detection(run_id, verdict, by, action_ids=None, test_class=None, kind=None, from_ts=None, to_ts=None,
                     alert_ref=None, detected_at=None, note=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        fields = _clean(verdict, by, alert_ref, detected_at, note)
        ids, selector = _select(actions(store, run_id), action_ids, test_class, kind, from_ts, to_ts)
        event_id = _record(store, run_id, fields, ids, selector)
        return {"run_id": run_id, "record_id": f"D-{event_id:06d}", "covered": len(ids), "action_ids": ids[:20],
                "selector": selector, **fields}
    finally:
        store.close()


def _rows(path: Path) -> list[dict]:
    if path.stat().st_size > MAX_FILE:
        raise OpError(f"the file is over {MAX_FILE // (1024 * 1024)} MB", "bad_input")
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            rows = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(rows, list):
                raise OpError("the JSON file must hold a list of rows", "bad_input")
        elif suffix == ".csv":
            with open(path, newline="", encoding="utf-8-sig") as f:
                rows = [{str(k or "").strip().lower(): v for k, v in r.items()} for r in csv.DictReader(f)]
        else:
            raise OpError("the file must end in .json (a list of rows) or .csv", "bad_input")
    except (ValueError, csv.Error, UnicodeDecodeError) as e:
        raise OpError(f"the file could not be read: {type(e).__name__}", "bad_input")
    if len(rows) > MAX_ROWS:
        raise OpError(f"the file has {len(rows)} rows; at most {MAX_ROWS} per import", "bad_input")
    return rows


@op(("run_id", "path"), (),
    "Analyst only: read the verdicts the defenders filled in a JSON list or a CSV (columns action_id, verdict, by, alert_ref, "
    "detected_at, note; the action ids come from export_activity) and record each valid row like record_detection. "
    "Record only verdicts the defenders gave; never infer one. Rows with an unknown action id, a verdict outside "
    "detected, detected_late, not_detected, telemetry_unavailable, or no by are rejected, not guessed. The file must "
    "be outside the AIRT data folder, at most 5000 rows. Returns rows, recorded, rejected and the first 20 row errors. "
    "Reads one local file; sends nothing.", human_only=True, exposure="passive")
def import_detections(run_id, path):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        try:
            p = Path(str(path)).resolve(strict=True)
        except (OSError, RuntimeError):
            raise OpError(f"file not found: {path}", "bad_input")
        root = store.data_root.resolve()
        if p == root or root in p.parents:
            raise OpError("the file must not be inside the AIRT data directory", "bad_input")
        if not p.is_file():
            raise OpError(f"not a file: {path}", "bad_input")
        rows = _rows(p)
        known = {a["action_id"] for a in actions(store, run_id)}
        errors, recorded = [], 0
        for n, row in enumerate(rows, 1):
            try:
                if not isinstance(row, dict):
                    raise OpError("the row is not an object", "bad_input")
                aid = str(row.get("action_id") or "").strip().upper()
                if aid not in known:
                    raise OpError(f"action_id {aid or '(empty)'} is not in this run", "bad_input")
                fields = _clean(row.get("verdict"), row.get("by"), row.get("alert_ref"), row.get("detected_at"),
                                row.get("note"))
            except OpError as e:
                errors.append({"row": n, "error": str(e)[:200]})
                continue
            _record(store, run_id, fields, [aid], {"action_ids": [aid], "test_class": None, "kind": None,
                                                   "from_ts": None, "to_ts": None, "source_file": p.name})
            recorded += 1
        return {"run_id": run_id, "rows": len(rows), "recorded": recorded, "rejected": len(rows) - recorded,
                "errors": errors[:20]}
    finally:
        store.close()


# ------------------------------------------------------------------ the scorecard
def _group(acts: list[dict], key) -> list[dict]:
    groups: dict = {}
    for a in acts:
        k = key(a)
        if k is None:
            continue
        g = groups.setdefault(k, {"actions": 0, "blocked_by_control": 0, "verdicts": {s: 0 for s in STATES},
                                  "first_ts": a["ts_utc"], "last_ts": a["ts_utc"]})
        g["actions"] += 1
        g["blocked_by_control"] += a["outcome"] == "blocked_by_control"
        g["verdicts"][a["detection"]["verdict"]] += 1
        g["first_ts"], g["last_ts"] = min(g["first_ts"], a["ts_utc"]), max(g["last_ts"], a["ts_utc"])
    return [{"_key": k, **g} for k, g in sorted(groups.items(), key=lambda kv: (-kv[1]["actions"], str(kv[0])))]


def scorecard(store: Store, run_id: str) -> dict:
    acts = actions(store, run_id)
    by_verdict = {s: sum(1 for a in acts if a["detection"]["verdict"] == s) for s in STATES}
    techniques = []
    for g in _group(acts, lambda a: (a["attack_id"], a["technique"])):
        attack_id, technique = g.pop("_key")
        techniques.append({"attack_id": attack_id, "technique": technique, **g})
    classes = []
    for g in _group(acts, lambda a: a["test_class"]):
        classes.append({"test_class": g.pop("_key"), **g})
    blocked = [a for a in acts if a["outcome"] == "blocked_by_control"]
    controls: dict[str, int] = {}
    for a in blocked:
        controls[a.get("control") or "unknown"] = controls.get(a.get("control") or "unknown", 0) + 1
    return {"run_id": run_id, "actions": len(acts), "reviewed": len(acts) - by_verdict["not_reviewed"],
            "by_verdict": by_verdict, "by_technique": techniques, "by_class": classes,
            "response_observations": {"blocked_by_control": len(blocked), "by_control": controls},
            "window": {"first_ts": acts[0]["ts_utc"] if acts else None, "last_ts": acts[-1]["ts_utc"] if acts else None},
            "note": NOTE}


@op(("run_id",), (),
    "The detection scorecard: how many of AIRT's actions (the things it sent to the target) the defenders have given "
    "a verdict for, by state (not_reviewed, detected, detected_late, not_detected, telemetry_unavailable), by "
    "technique (MITRE ATT&CK) and by vulnerability class, with the requests a control such as a firewall blocked and "
    "the first and last action time. Verdicts come only from record_detection and import_detections; an action nobody "
    "looked at stays not_reviewed. Reads the log; sends nothing.", exposure="passive")
def detection_scorecard(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        return scorecard(store, run_id)
    finally:
        store.close()


def report_data(store: Store, run_id: str) -> dict:
    """What the report needs: the scorecard (findings.json `detection_scorecard`)."""
    return scorecard(store, run_id)


# ------------------------------------------------------------------ the export
CSV_COLUMNS = ("action_id", "ts_utc", "time_local", "kind", "method", "target", "host", "test_class", "test_family", "test_param",
               "evidence_id", "status", "outcome", "control", "technique", "attack_id", "expected_telemetry",
               "verdict", "by", "alert_ref", "detected_at", "note")


def _action_record(a: dict) -> dict:
    """An action as the JSONL export writes it: ts_local (the analyst's zone) follows the UTC time."""
    out: dict = {"record": "action"}
    for k, v in a.items():
        out[k] = v
        if k == "ts_utc":
            out["ts_local"] = local_iso(v)
    return out


def _control_blocks(store: Store, run_id: str, acts: list[dict], after: int) -> list[dict]:
    """The firewall blocks of the request actions after `after`; a block belongs to the action with its evidence id."""
    by_evidence = {a["evidence_id"]: a["action_id"] for a in acts if a["evidence_id"] and a["kind"] == "probe.sent"}
    out = []
    for r in store.conn.execute("SELECT id, ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id",
                                (run_id, waf.EVENT)):
        p = _json(r["payload_json"])
        owner = by_evidence.get(p.get("evidence_id"))
        if (int(owner[2:]) if owner else r["id"]) <= after:
            continue
        target, host = _split(p.get("url") or "")
        out.append({"record": "control_block", "block_id": f"B-{r['id']:06d}", "ts_utc": r["ts_utc"],
                    "action_id": owner, "control": p.get("waf"), "rule": p.get("rule"),
                    "method": p.get("method"), "target": target, "host": host, "test_class": p.get("test_class"),
                    "test_family": p.get("test_family"), "test_param": p.get("test_param"),
                    "evidence_id": p.get("evidence_id")})
    return out


def _finding_records(store: Store, run_id: str) -> list[dict]:
    out = []
    shown = findings.demonstrated_ids(store, run_id)
    for f in findings.list_findings(store, run_id):
        view = findings.finding_view(f, shown)
        if view["review_status"] in paths.DEAD:
            continue
        out.append({"record": "finding", "id": f["id"], "title": f["title"], "severity": f["severity"],
                    "vuln_class": coverage.finding_class(store, f), "cwe": f["cwe"],
                    "url": _split(f["url"])[0] if f["url"] else "", "review_status": view["review_status"],
                    "claim_level": view["claim_level"], "evidence_ids": view["evidence_ids"],
                    "remediation": " ".join(str(x) for x in view["remediation"])[:REMEDIATION_MAX]})
    return out


def _stop_records(store: Store, run_id: str) -> list[dict]:
    keys = ("stop_id", "finding_id", "asset", "next_step", "tier", "why_stopped", "performed", "evidence_ids")
    return [{"record": "stop_line", **{k: s.get(k) for k in keys}} for s in paths.stop_lines(store, run_id)]


# The constant fields of an OCSF Detection Finding event. Names and ids are from schema.ocsf.io, version 1.10.0, class
# detection_finding (uid 2004); an activity record states what AIRT did, so it is informational and not an alert.
OCSF = {"version": "1.10.0", "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2,
        "category_name": "Findings", "activity_id": 1, "activity_name": "Create", "type_uid": 200401,
        "severity_id": 1, "severity": "Informational", "is_alert": False, "finding_type": "Red team activity"}


def _millis(ts: str) -> int:
    dt = _when(ts, "ts_utc")
    return calendar.timegm(dt.utctimetuple()) * 1000 + dt.microsecond // 1000


def _attack(attack_id: str, fallback) -> dict:
    """The ATT&CK entry of a technique: name from the offline reference, and the tactic only when the reference holds it."""
    entry = next((e for e in reference._entries() if e["type"] == "attack" and e["id"] == attack_id), {})
    out = {"technique": {"uid": attack_id, "name": entry.get("name") or fallback or attack_id}}
    tactic = entry.get("tactic")
    if isinstance(tactic, dict) and tactic.get("uid") and tactic.get("name"):
        out["tactic"] = {"uid": tactic["uid"], "name": tactic["name"]}
    return out


def _message(record: dict) -> str:
    """The one plain sentence both the OCSF message and the UDM description use."""
    title = record.get("technique") or record.get("kind")
    where = record.get("target") or record.get("host") or "the target"
    return f"AIRT ran {title} against {where}: outcome {record.get('outcome')}."


def ocsf_event(record: dict, run_id: str, engagement) -> dict:
    """One OCSF Detection Finding event from an action record as the JSONL export writes it (already scrubbed). The
    action id is the correlation id: the record has no other. Every field of the record stays under unmapped.airt."""
    when = _millis(record["ts_utc"])
    aid = record["action_id"]
    title = record.get("technique") or record.get("kind")
    info = {"uid": aid, "title": title, "created_time": when, "types": [OCSF["finding_type"]]}
    if record.get("attack_id"):
        info["attacks"] = [_attack(record["attack_id"], record.get("technique"))]
    event = {"class_uid": OCSF["class_uid"], "class_name": OCSF["class_name"], "category_uid": OCSF["category_uid"],
             "category_name": OCSF["category_name"], "activity_id": OCSF["activity_id"],
             "activity_name": OCSF["activity_name"], "type_uid": OCSF["type_uid"], "time": when,
             "timezone_offset": time_display()[0], "severity_id": OCSF["severity_id"], "severity": OCSF["severity"], "is_alert": OCSF["is_alert"],
             "message": _message(record),
             "metadata": {"version": OCSF["version"], "product": {"name": "AIRT", "vendor_name": "AIRT",
                                                                  "version": __version__},
                          "correlation_uid": aid, "uid": aid},
             "finding_info": info,
             "unmapped": {"airt": {"run_id": run_id, "engagement": engagement,
                                   **{k: v for k, v in record.items() if k != "record"}}}}
    return redact.scrub(event)


# Field names of a Google SecOps UDM event, from Google's UDM field list (cloud.google.com/chronicle/docs/reference/udm-field-list).
UDM = {"vendor_name": "AIRT", "product_name": "AIRT", "application": "AIRT", "severity": "INFORMATIONAL",
       "http_type": "NETWORK_HTTP", "generic_type": "GENERIC_EVENT", "outcome_key": "airt_outcome",
       "detection_key": "airt_detection", "local_key": "airt_time_local", "run_key": "airt_run_id",
       "telemetry_key": "airt_expected_telemetry"}


def udm_event(record: dict, run_id: str) -> dict:
    """One UDM event from an action record as the JSONL export writes it (already scrubbed). NETWORK_HTTP when the
    record has an http(s) target and a method, else GENERIC_EVENT. No other top-level keys than UDM's."""
    from urllib.parse import urlsplit
    target = str(record.get("target") or "")
    method = record.get("method")
    try:
        parts = urlsplit(target)
        port = parts.port
    except ValueError:
        parts, port = urlsplit(""), None
    http = parts.scheme in ("http", "https") and bool(method)
    title = record.get("technique") or record.get("kind")
    event: dict = {"metadata": {"event_timestamp": _iso(_when(record["ts_utc"], "ts_utc")),
                                "event_type": UDM["http_type"] if http else UDM["generic_type"],
                                "vendor_name": UDM["vendor_name"], "product_name": UDM["product_name"],
                                "product_version": __version__, "product_log_id": record["action_id"],
                                "product_event_type": record.get("kind"), "description": _message(record)},
                   "principal": {"hostname": socket.gethostname(), "application": UDM["application"]}}
    if target:
        where: dict = {}
        if parts.scheme:
            where["url"] = target
        host = record.get("host") or parts.hostname
        if host:
            where["hostname"] = host
        if port is None and parts.scheme in ("http", "https"):
            port = 443 if parts.scheme == "https" else 80
        if port is None and not parts.scheme and target.rpartition(":")[2].isdigit():
            port = int(target.rpartition(":")[2])
        if port is not None:
            where["port"] = port
        event["target"] = where
    if http:
        status = record.get("status")
        event["network"] = {"application_protocol": parts.scheme.upper(),
                            "http": {"method": str(method), **({"response_code": int(status)} if status is not None else {})}}
    detection = (record.get("detection") or {}).get("verdict")
    fields = [{"key": UDM["outcome_key"], "value": str(record.get("outcome"))},
              {"key": UDM["detection_key"], "value": str(detection)},
              {"key": UDM["local_key"], "value": str(record.get("ts_local"))},
              {"key": UDM["run_key"], "value": str(run_id)}]
    if record.get("expected_telemetry"):
        fields.append({"key": UDM["telemetry_key"], "value": " | ".join(str(x) for x in record["expected_telemetry"])})
    result: dict = {"summary": str(title), "severity": UDM["severity"], "detection_fields": fields}
    if record.get("attack_id"):
        tech = _attack(record["attack_id"], record.get("technique"))["technique"]
        result["attack_details"] = {"techniques": [{"id": tech["uid"], "name": tech["name"]}]}
    event["security_result"] = [result]
    return redact.scrub(event)


def _csv_text(acts: list[dict]) -> str:
    import io
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for a in acts:
        flat = {**a, **a["detection"], "time_local": local_iso(a["ts_utc"]),
                "expected_telemetry": " | ".join(a["expected_telemetry"])}
        w.writerow([guard(flat.get(c)) for c in CSV_COLUMNS])
    return buf.getvalue()


@op(("run_id",), ("format", "since", "source"),
    "Write the run's activity ledger for a defence team: every action AIRT sent to the target (a correlation id "
    "A-nnnnnn, time, kind, target with the query string blanked, the class it tested, the position a reach sweep "
    "measured from, the technique and ATT&CK id, "
    "the log evidence a defender should find, the verdict recorded for it), the requests a control blocked, the "
    "findings and the stop lines. format jsonl (default; first line a header with schema airt.activity/1, then one "
    "record per line), csv (actions only), ocsf (actions only, one OCSF 1.10.0 Detection Finding event per line, "
    "file name ending .ocsf.jsonl, the detection state under unmapped.airt) or udm (actions only, one Google SecOps "
    "UDM event per line, file name ending .udm.jsonl, the detection state in security_result.detection_fields). "
    "Every format also carries the time in the analyst's zone (config.yaml time offset and label). since is an action id: only actions and control blocks after it are "
    "written, so a reader can poll. source (up to 100 characters) is the tester's source address, for the defenders "
    "to match. Never writes headers, bodies, cookie or token values. Writes a file in the run's exports folder and "
    "returns path, format, records, sha256, last_action_id and schema; sends nothing.", exposure="passive")
def export_activity(run_id, format="jsonl", since=None, source=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        fmt = str(format or "jsonl").strip().lower()
        if fmt not in ("jsonl", "csv", "ocsf", "udm"):
            raise OpError("format must be jsonl, csv, ocsf or udm", "bad_input")
        after = 0
        if str(since or "").strip():
            m = ACTION_ID.fullmatch(str(since).strip().upper())
            if not m:
                raise OpError("since must be an action id such as A-000123", "bad_input")
            after = int(m.group(1))
        origin = _text(source, "source", SOURCE_MAX)
        every = actions(store, run_id)
        acts = [a for a in every if int(a["action_id"][2:]) > after]
        blocks = _control_blocks(store, run_id, every, after)
        if fmt == "csv":
            text_out = _csv_text(acts)
            records = len(acts)
            counts = {"actions": records}
        elif fmt == "ocsf":
            text_out = "".join(json.dumps(ocsf_event(redact.scrub(_action_record(a)), run_id, run["engagement_id"]),
                                          ensure_ascii=False, separators=(",", ":")) + "\n" for a in acts)
            records = len(acts)
            counts = {"actions": records}
        elif fmt == "udm":
            text_out = "".join(json.dumps(udm_event(redact.scrub(_action_record(a)), run_id), ensure_ascii=False,
                                          separators=(",", ":")) + chr(10) for a in acts)
            records = len(acts)
            counts = {"actions": records}
        else:
            found, stops = _finding_records(store, run_id), _stop_records(store, run_id)
            body = [_action_record(a) for a in acts] + blocks + found + stops
            counts = {"actions": len(acts), "control_blocks": len(blocks), "findings": len(found), "stop_lines": len(stops)}
            head = {"record": "header", "schema": SCHEMA, "run_id": run_id, "engagement": run["engagement_id"],
                    "generated_at": now_iso(), "source": origin, "counts": counts}
            text_out = "".join(json.dumps(redact.scrub(r), ensure_ascii=False, separators=(",", ":")) + "\n"
                               for r in [head] + body)
            records = len(body)
        data = text_out.encode("utf-8")
        out_dir = store.data_root / "exports" / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / (f"activity.{fmt}.jsonl" if fmt in ("ocsf", "udm") else f"activity.{fmt}")
        out.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        last = acts[-1]["action_id"] if acts else (str(since).strip().upper() if after else None)
        store.emit(run_id, EXPORT_EVENT, {"path": str(out), "format": fmt, "records": records, "sha256": digest,
                                          "last_action_id": last, "since": str(since).strip().upper() if after else None,
                                          "counts": counts})
        return {"run_id": run_id, "path": str(out), "format": fmt, "records": records, "sha256": digest,
                "last_action_id": last, "schema": SCHEMA}
    finally:
        store.close()


PACK_README = ("AIRT session pack for run {run_id}. Times a person reads are in {zone}; stored times are UTC.",
               "activity.jsonl: every action AIRT sent, with the control blocks, findings and stop lines (airt.activity/1).",
               "activity.csv: the actions only, one row each, for a spreadsheet.",
               "activity.ocsf.jsonl: the actions as OCSF 1.10.0 Detection Finding events.",
               "activity.udm.jsonl: the actions as Google SecOps UDM events.",
               "report.pdf: the engagement report (a draft).",
               "report.html: the same report as one self-contained web page.",
               "findings.json: the report's data (schema airt.findings/1).",
               "reach-map.json: for each in-scope asset, what the evidence shows about reach, access and permission, "
               "the steps recorded and not taken, and the likely decoys.",
               "A verdict appears only when the defenders gave one; not_reviewed means nobody looked.")


@op(("run_id",), (),
    "Write the session pack for the defence team: one zip, session-pack-<run_id>.zip, in the run's exports folder with "
    "the activity ledger as JSONL, CSV, OCSF and Google UDM (export_activity), the draft report as PDF and HTML, "
    "findings.json and a README.txt that names each file and the time zone used for local times. A PDF that cannot be "
    "built on this machine is left out and the result says so in note. Returns path, files [{name, bytes}], actions "
    "and time_zone. Writes files; sends nothing to the target.", exposure="passive")
def export_session_pack(run_id):
    from .report import build_report
    store = Store(data_root())
    try:
        store.get_run(run_id)
        out_dir = store.data_root / "exports" / run_id
    finally:
        store.close()
    sources, note = {}, None
    exported = {fmt: export_activity(run_id, fmt) for fmt in ("jsonl", "csv", "ocsf", "udm")}
    for fmt, name in (("jsonl", "activity.jsonl"), ("csv", "activity.csv"), ("ocsf", "activity.ocsf.jsonl"),
                      ("udm", "activity.udm.jsonl")):
        sources[name] = Path(exported[fmt]["path"])
    made = build_report(run_id, "html,json", False)["files"]
    sources["report.html"], sources["findings.json"] = Path(made["html"]), Path(made["json"])
    from .reach import reach_map
    reach_json = json.dumps(redact.scrub(reach_map(run_id)), indent=2, ensure_ascii=False).encode("utf-8")
    try:
        sources["report.pdf"] = Path(build_report(run_id, "pdf", False)["files"]["pdf"])
    except OpError as e:
        note = f"the PDF was left out: {e}"
    zone = time_display()[1]
    lines = [t.format(run_id=run_id, zone=zone) for t in PACK_README if note is None or not t.startswith("report.pdf")]
    readme = chr(10).join(lines) + chr(10)
    order = ("activity.jsonl", "activity.csv", "activity.ocsf.jsonl", "activity.udm.jsonl", "report.pdf", "report.html",
             "findings.json")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "reach-map.json").write_bytes(reach_json)
    sources["reach-map.json"] = out_dir / "reach-map.json"
    order = (*order, "reach-map.json")
    path = out_dir / f"session-pack-{run_id}.zip"
    files = []
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in order:
            if name in sources:
                data = sources[name].read_bytes()
                z.writestr(name, data)
                files.append({"name": name, "bytes": len(data)})
        z.writestr("README.txt", readme.encode("utf-8"))
        files.append({"name": "README.txt", "bytes": len(readme.encode("utf-8"))})
    store = Store(data_root())
    try:
        store.emit(run_id, "activity.pack_exported", {"path": str(path), "files": [f["name"] for f in files],
                                                      "actions": exported["ocsf"]["records"]})
    finally:
        store.close()
    return {"run_id": run_id, "path": str(path), "files": files, "actions": exported["ocsf"]["records"],
            "time_zone": zone, **({"note": note} if note else {})}
