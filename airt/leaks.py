"""Secrets in responses: notice them, mask them, never keep or use the value.

Every response send_request stores is scanned against airt/catalog/secret-patterns.yaml. A hit becomes a
`secret.seen` event with a masked form and a fingerprint, never the value; list_secrets lists the leads.
This is detection and bookkeeping only: nothing here uses a value it found. (airt/redact.py is another thing: it
withholds the run's own session values from output.)"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from . import redact
from .common import OpError, data_root
from .ops import guard, op
from .store import Store

CATALOG = Path(__file__).resolve().parent / "catalog" / "secret-patterns.yaml"
SCAN_LIMIT = 512_000                 # characters of a body that are scanned
MAX_EVENTS = 200                     # secret.seen events per run
EVENT = "secret.seen"
STATUS_EVENT = "secret.status"
VALIDATION = ("untested", "suspected", "client_confirmed", "invalid")
CLIENT_STATES = ("client_confirmed", "invalid")      # what the client said: only the analyst records these
BY_MIN, BY_MAX, NOTE_MIN, NOTE_MAX = 2, 100, 20, 500
QUEUE_COLUMNS = ("fingerprint", "kind", "rule", "masked", "where", "first_seen", "validation", "by", "note")
QUEUE_FORMATS = ("csv", "json")
QUEUE_MAX_BYTES, QUEUE_MAX_ROWS, QUEUE_ERRORS_SHOWN = 2_000_000, 1000, 20
PLACEHOLDERS = ("example", "changeme", "your_", "xxxx", "<", "${")
TEXTUAL = ("html", "javascript", "ecmascript", "json", "xml", "yaml", "text/")
NOTE = ("These are leads, not findings. Confirm each by reading the place again, report it under information "
        "disclosure with the masked form, write what it opens as inferred and not performed, and never use the value.")


@lru_cache(maxsize=1)
def catalog() -> list:
    """The catalog rows; an unreadable file means no rows. Rows are checked when they are used."""
    try:
        rows = (yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}).get("rows")
    except (OSError, yaml.YAMLError, AttributeError):
        return []
    return rows if isinstance(rows, list) else []


def _entropy(value: str) -> float:
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values()) if n else 0.0


def _placeholder(value: str) -> bool:
    low = value.lower()
    return len(set(value)) <= 1 or any(p in low for p in PLACEHOLDERS)


def _mask(value: str) -> str:
    if value.startswith("-----BEGIN"):                      # a key block: the header line, nothing of the key
        return value.splitlines()[0].strip()
    return f"{value[:4]}…[{len(value)}]"


def scan(text, limit: int = SCAN_LIMIT, keep_placeholders: bool = False) -> list[dict]:
    """Each secret in the text as {kind, rule, masked, fingerprint, opens}; the value is not returned. The same value
    found by two rows is reported once, by the first. A broken row is skipped."""
    body = str(text or "")[:limit]
    hits, seen = [], set()
    for row in catalog():
        try:
            rx = re.compile(str(row["pattern"]))
            floor = row.get("min_entropy")
            for m in rx.finditer(body):
                value = m.group("value")
                if not value or (not keep_placeholders and _placeholder(value)):
                    continue
                if floor is not None and _entropy(value) < float(floor):
                    continue
                fp = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]
                if fp in seen:
                    continue
                seen.add(fp)
                hits.append({"kind": str(row["kind"]), "rule": str(row["id"]), "masked": _mask(value),
                             "fingerprint": fp, "opens": str(row["opens"])})
        except Exception:
            continue
    return hits


def withhold(text: str, stored: bool = False) -> tuple[str, int]:
    """The text with each secret the catalog finds replaced by its masked form, and how many were replaced. For
    text that goes back to the model: it reads where the secret is and what kind, never the value. With `stored`
    the text is a body about to be written to evidence: rows marked `in_evidence: kept` are left alone there."""
    body, spans = str(text or ""), []
    for row in catalog():
        try:
            if stored and row.get("in_evidence") == "kept":
                continue
            floor = row.get("min_entropy")
            for m in re.finditer(str(row["pattern"]), body):
                value = m.group("value")
                if not value or _placeholder(value) or (floor is not None and _entropy(value) < float(floor)):
                    continue
                spans.append((m.start("value"), m.end("value"), _mask(value)))
        except Exception:
            continue
    out: list[str] = []
    end = n = 0
    for start, stop, masked in sorted(spans):
        if start < end:
            continue                                     # an overlap: the earlier match already covers it
        out.extend((body[end:start], masked))
        end, n = stop, n + 1
    return "".join([*out, body[end:]]), n


def _textual(headers) -> bool:
    for pair in (headers.items() if isinstance(headers, dict) else headers or []):
        try:
            if str(pair[0]).lower() == "content-type":
                kind = str(pair[1]).lower()
                return any(t in kind for t in TEXTUAL)
        except (TypeError, IndexError):
            continue
    return True                                          # no content type: look


def _address(url: str) -> str:
    p = urlsplit(str(url or "").strip())
    return f"{p.scheme.lower()}://{p.netloc.lower()}{p.path or '/'}"


def _events(store: Store, run_id: str, type_: str) -> list[tuple[str, dict]]:
    out = []
    for r in store.conn.execute("SELECT ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id",
                                (run_id, type_)):
        try:
            payload = json.loads(r["payload_json"])
        except ValueError:
            continue
        if isinstance(payload, dict):
            out.append((r["ts_utc"], payload))
    return out


def _recorded(store: Store, run_id: str) -> list[dict]:
    return [p for _, p in _events(store, run_id, EVENT)]


def _statuses(store: Store, run_id: str) -> dict[str, dict]:
    """The latest validation record of each fingerprint: {status, by, note, at}. No record means untested."""
    out: dict[str, dict] = {}
    for ts, e in _events(store, run_id, STATUS_EVENT):
        out[str(e.get("fingerprint"))] = {"status": e.get("status"), "by": e.get("by"), "note": e.get("note"), "at": ts}
    return out


def observe_response(store: Store, run_id: str, url: str, detail: dict) -> list[dict]:
    """After a response: scan a textual body and record each secret not yet seen at this address. Returns the new
    hits (kind, rule, masked, fingerprint, opens; never the value). Never raises."""
    try:
        if not _textual(detail.get("headers")):
            return []
        hits = scan(detail.get("text"))
        if not hits:
            return []
        from .coverage import blank_query
        known = _recorded(store, run_id)
        keys = {(e.get("fingerprint"), _address(str(e.get("url") or ""))) for e in known}
        new, here = [], blank_query(url)
        for h in hits:
            key = (h["fingerprint"], _address(url))
            if key in keys:
                continue
            if len(keys) >= MAX_EVENTS:
                break
            keys.add(key)
            store.emit(run_id, EVENT, {"url": here, "kind": h["kind"], "rule": h["rule"], "masked": h["masked"],
                                       "fingerprint": h["fingerprint"], "opens": h["opens"],
                                       "evidence_id": detail.get("evidence_id")})
            new.append(h)
            try:                                         # one question per secret; a failure never undoes the record
                from . import hints
                hints.secret_lead(store, run_id, h, here)
            except Exception:
                pass
        return new
    except Exception:
        return []


def leads(store: Store, run_id: str) -> list[dict]:
    """One entry per fingerprint: kind, rule, masked form, what it opens, the addresses and evidence ids."""
    from . import secretcheck
    out: dict[str, dict] = {}
    said, checked = _statuses(store, run_id), secretcheck.checks(store, run_id)
    for e in _recorded(store, run_id):
        s = said.get(str(e.get("fingerprint"))) or {}
        lead = out.setdefault(str(e.get("fingerprint")), {"kind": e.get("kind"), "rule": e.get("rule"),
                                                     "masked": e.get("masked"), "fingerprint": e.get("fingerprint"),
                                                     "opens": e.get("opens"), "seen": [], "evidence_ids": [],
                                                     "validation": s.get("status") or "untested",
                                                     "validation_by": s.get("by"), "validation_at": s.get("at"),
                                                     "identity_check": checked.get(str(e.get("fingerprint")))})
        if e.get("url") and e["url"] not in lead["seen"]:
            lead["seen"].append(e["url"])
        if e.get("evidence_id") and e["evidence_id"] not in lead["evidence_ids"]:
            lead["evidence_ids"].append(e["evidence_id"])
    return list(out.values())


def _by_validation(found: list[dict]) -> dict[str, int]:
    counts = Counter(x["validation"] for x in found)
    return {k: counts.get(k, 0) for k in VALIDATION}


@op(("run_id",), (),
    "The secrets AIRT noticed in the responses it received (keys, tokens, passwords, private key blocks, web "
    "addresses and database addresses with a password): one lead per value, with its kind, the rule, a masked form "
    "(first four characters and the length; for a key block the header line only), a fingerprint, what holding it "
    "could open (a possibility, not something performed), the addresses it was seen at and the evidence ids. The "
    "value itself is never stored. Each lead also carries validation (untested, suspected, client_confirmed or "
    "invalid), who said so and when; by_validation counts them. identity_check is the result of an approved "
    "check_secret (outcome, provider, time, the identity the provider named, what that proves and what it leaves "
    "open), or null. A lead is not a finding. Reads only; sends nothing "
    "and uses nothing.",
    exposure="passive")
def list_secrets(run_id):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        found = leads(store, run_id)
        return {"run_id": run_id, "count": len(found), "leads": found, "note": NOTE,
                "by_validation": _by_validation(found)}
    finally:
        store.close()


# ------------------------------------------------------------------ the validation queue
def _person(value, what: str, required: bool) -> str | None:
    text = " ".join(str(value or "").split())
    if not text:
        if required:
            raise OpError(f"{what} is required: who at the client said so ({BY_MIN} to {BY_MAX} characters)", "bad_input")
        return None
    if not BY_MIN <= len(text) <= BY_MAX:
        raise OpError(f"{what} must be {BY_MIN} to {BY_MAX} characters", "bad_input")
    return redact.scrub(withhold(text)[0])


def _validated(fingerprint, status, by, note, known) -> tuple[str, str, str | None, str | None]:
    """The checked and cleaned fields of one validation record. Raises OpError."""
    fp = str(fingerprint or "").strip().lower()
    if fp not in known:
        raise OpError(f"no secret with fingerprint '{fp}' was seen in this run (list_secrets shows them)", "secret_not_found")
    st = str(status or "").strip().lower()
    if st not in VALIDATION:
        raise OpError(f"status must be one of {list(VALIDATION)}", "bad_input")
    who = _person(by, "by", st in ("client_confirmed", "invalid"))
    text = " ".join(str(note or "").split())
    if st == "suspected" and len(text) < NOTE_MIN:
        raise OpError(f"a suspected secret needs a note of at least {NOTE_MIN} characters saying why the context "
                      "suggests the value is real", "bad_input")
    if len(text) > NOTE_MAX:
        raise OpError(f"note is at most {NOTE_MAX} characters", "bad_input")
    return fp, st, who, (redact.scrub(withhold(text)[0]) or None)


def _record(store: Store, run_id: str, fp: str, st: str, who: str | None, text: str | None) -> dict:
    store.emit(run_id, STATUS_EVENT, {"fingerprint": fp, "status": st, "by": who, "note": text})
    return {"run_id": run_id, "fingerprint": fp, "status": st, "by": who, "note": text}


def _known(store: Store, run_id: str) -> set[str]:
    return {str(e.get("fingerprint")) for e in _recorded(store, run_id)}


@op(("run_id", "fingerprint", "status"), ("note",),
    "Record your own reading of one secret AIRT noticed (a fingerprint from list_secrets). status: suspected (the "
    "context suggests the value is real; needs a note of at least 20 characters saying why) or untested (back to "
    "the default). What the client says about a secret (client_confirmed, invalid) is not yours to record: the "
    "analyst does that with confirm_secret_status or import_secret_queue in their own terminal, and this operation "
    "answers analyst_only for those. The latest record wins. AIRT never tries the value. Passive: it sends nothing.",
    exposure="passive")
def record_secret_status(run_id, fingerprint, status, note=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        if str(status or "").strip().lower() in CLIENT_STATES:
            raise OpError("client_confirmed and invalid record what the client said. The analyst records them, in "
                          "their own terminal, with confirm_secret_status or import_secret_queue.", "analyst_only")
        fp, st, who, text = _validated(fingerprint, status, None, note, _known(store, run_id))
        return _record(store, run_id, fp, st, who, text)
    finally:
        store.close()


@op(("run_id", "fingerprint", "status"), ("by", "note"),
    "Analyst only: record what the client said about one secret AIRT noticed (a fingerprint from list_secrets). "
    "status: client_confirmed (the client says it is real) or invalid (the client says it is not). by names who at "
    "the client said so (2 to 100 characters). The latest record wins. AIRT never tries the value. Passive: it "
    "sends nothing.", human_only=True, exposure="passive")
def confirm_secret_status(run_id, fingerprint, status, by=None, note=None):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        if str(status or "").strip().lower() not in CLIENT_STATES:
            raise OpError(f"status must be one of {list(CLIENT_STATES)}", "bad_input")
        fp, st, who, text = _validated(fingerprint, status, by, note, _known(store, run_id))
        return _record(store, run_id, fp, st, who, text)
    finally:
        store.close()


def _queue_rows(store: Store, run_id: str) -> list[dict]:
    said = _statuses(store, run_id)
    first: dict[str, str] = {}
    for ts, e in _events(store, run_id, EVENT):
        first.setdefault(str(e.get("fingerprint")), ts)
    rows = []
    for lead in leads(store, run_id):
        fp = str(lead["fingerprint"])
        s = said.get(fp) or {}
        where = list(dict.fromkeys(_address(u) for u in lead["seen"]))
        rows.append({"fingerprint": fp, "kind": lead["kind"], "rule": lead["rule"], "masked": lead["masked"],
                     "where": "; ".join(where), "first_seen": first.get(fp, ""), "validation": lead["validation"],
                     "by": s.get("by") or "", "note": s.get("note") or ""})
    return rows


@op(("run_id",), ("format",),
    "Write the client's validation queue for the secrets AIRT noticed: one row per secret with fingerprint, kind, "
    "rule, masked form, where it was seen (addresses without the query string), first_seen, validation, by and note. "
    "format csv (default) or json. The file goes in this run's exports folder; the value of a secret is never in it. "
    "The client fills validation (suspected, client_confirmed, invalid), by and note and hands the file back to "
    "import_secret_queue from a folder outside AIRT's data directory. Returns {path, format, rows, sha256}. "
    "Passive: it writes one file and sends nothing.", exposure="passive")
def export_secret_queue(run_id, format="csv"):
    fmt = str(format or "csv").strip().lower()
    if fmt not in QUEUE_FORMATS:
        raise OpError(f"format must be one of {list(QUEUE_FORMATS)}", "bad_input")
    store = Store(data_root())
    try:
        store.get_run(run_id)
        rows = _queue_rows(store, run_id)
        out_dir = store.data_root / "exports" / run_id
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"secret-queue.{fmt}"
        if fmt == "json":
            data = json.dumps({"run_id": run_id, "columns": list(QUEUE_COLUMNS), "rows": rows}, indent=2,
                              ensure_ascii=False).encode("utf-8")
        else:
            buf = io.StringIO(newline="")
            w = csv.writer(buf, lineterminator="\r\n")
            w.writerow(QUEUE_COLUMNS)
            for r in rows:
                w.writerow([guard(r[c]) for c in QUEUE_COLUMNS])
            data = ("﻿" + buf.getvalue()).encode("utf-8")
        out.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        store.emit(run_id, "export.secret_queue", {"path": str(out), "format": fmt, "rows": len(rows), "sha256": digest})
        return {"run_id": run_id, "path": str(out), "format": fmt, "rows": len(rows), "sha256": digest}
    finally:
        store.close()


def _read_queue(p: Path) -> list[dict]:
    if p.stat().st_size > QUEUE_MAX_BYTES:
        raise OpError(f"the queue file is larger than {QUEUE_MAX_BYTES} bytes", "bad_input")
    try:
        text = p.read_text(encoding="utf-8-sig")
        if p.suffix.lower() == ".json":
            data = json.loads(text)
            rows = data.get("rows") if isinstance(data, dict) else data
            if not isinstance(rows, list):
                raise ValueError("no rows list")
            items = [r if isinstance(r, dict) else {} for r in rows]
        else:
            reader = csv.DictReader(io.StringIO(text, newline=""))
            if not reader.fieldnames:
                raise ValueError("no header row")
            items = [{(k or "").strip().lower(): v for k, v in r.items()} for r in reader]
    except (OSError, ValueError, UnicodeDecodeError, csv.Error) as e:
        raise OpError(f"the queue file could not be read: {e}", "bad_input")
    if len(items) > QUEUE_MAX_ROWS:
        raise OpError(f"the queue file has more than {QUEUE_MAX_ROWS} rows", "bad_input")
    return [{(str(k).strip().lower()): v for k, v in r.items()} for r in items]


def _unguard(value) -> str:
    s = "" if value is None else str(value).strip()
    return s[1:] if len(s) > 1 and s[0] == "'" and s[1] in "=+-@\t\r" else s


@op(("run_id", "path"), (),
    "Analyst only: read the client's filled validation queue (a csv or json file from export_secret_queue, kept "
    "outside AIRT's data directory) and record each valid row: columns fingerprint, validation, by, note. "
    "A row with an empty validation is skipped; a row that fails the same checks is counted and listed (the first 20). "
    "This records what a person said; AIRT never tries a value. Passive: it reads one file and sends nothing.",
    human_only=True, exposure="passive")
def import_secret_queue(run_id, path):
    store = Store(data_root())
    try:
        store.get_run(run_id)
        try:
            p = Path(str(path)).resolve(strict=True)
        except (OSError, RuntimeError):
            raise OpError(f"queue file not found: {path}", "bad_input")
        root = store.data_root.resolve()
        if p == root or root in p.parents:
            raise OpError("the queue file must not be inside the AIRT data directory", "bad_input")
        if not p.is_file():
            raise OpError(f"queue file not found: {path}", "bad_input")
        items = _read_queue(p)
        known, recorded, skipped, errors = _known(store, run_id), 0, 0, []
        for n, r in enumerate(items, 1):
            status = _unguard(r.get("validation"))
            if not status:
                skipped += 1
                continue
            try:
                fp, st, who, text = _validated(_unguard(r.get("fingerprint")), status, _unguard(r.get("by")),
                                               _unguard(r.get("note")), known)
                _record(store, run_id, fp, st, who, text)
                recorded += 1
            except OpError as e:
                errors.append({"row": n, "fingerprint": _unguard(r.get("fingerprint"))[:40], "code": e.code,
                               "error": str(e)})
        return {"run_id": run_id, "rows": len(items), "recorded": recorded, "skipped": skipped,
                "rejected": len(errors), "errors": errors[:QUEUE_ERRORS_SHOWN],
                "by_validation": _by_validation(leads(store, run_id))}
    finally:
        store.close()
