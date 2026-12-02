"""Computer-control handoff: when AIRT cannot do a step itself (a GUI-only tool feature), the model asks
for a handoff, the orchestrator does the step with computer control and drops screenshots or exports
into a folder AIRT made, and `submit_handoff` ingests them as evidence.

AIRT never drives the screen. It only (1) writes instructions with fixed rules, (2) reads files from
inside the handoff's own drop folder, and (3) records both steps in the event log. The approval
popup stays out of reach: its window title is fixed (`airt.trust.provider.POPUP_TITLE`) and the
instructions name it as off limits.
"""
from __future__ import annotations

import json
import re
import secrets
from contextlib import contextmanager
from pathlib import Path

from . import evidence, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .scope import load_manifest
from .store import Store
from .trust.provider import POPUP_TITLE

TOOLS = ("burp", "zap", "browser", "other")
EXPECTED = ("screenshot", "file", "text")
ID_RE = re.compile(r"H-[0-9a-f]{8}")
MAX_TASK = 2000
MAX_FILES = 20
MAX_TEXT = 1024 * 1024
MAX_IMAGE = 10 * 1024 * 1024
MAX_XML = 50 * 1024 * 1024
PNG, JPEG = b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff"


def rules(folder: Path) -> str:
    return (f"Use computer control only on this target's in-scope pages and on the named tool. "
            f"Never click, type into, or move any window titled '{POPUP_TITLE}' - only the analyst answers it. "
            f"Never type passwords, tokens, or MFA codes. "
            f"Save screenshots and exports into {folder}, then call submit_handoff.")


def handoff_hint(run_id: str, tool: str, task: str, expected: str = "file") -> str:
    """The exact request_handoff call to make when an op cannot act (carried in OpError messages)."""
    call = {"run_id": run_id, "tool": tool, "task": task, "expected": expected}
    return f" handoff_hint: call request_handoff with {json.dumps(call)}"


@contextmanager
def hint_on_unavailable(run_id: str, tool: str, task: str, expected: str = "file"):
    """Re-raise a tool_unavailable error with the matching handoff_hint appended to its message."""
    try:
        yield
    except OpError as e:
        if e.code in ("tool_unavailable", "adapter_unavailable"):
            raise OpError(str(e) + handoff_hint(run_id, tool, task, expected), e.code) from None
        raise


def _base(store: Store, run_id: str) -> Path:
    return store.data_root / "handoffs" / run_id


def _meta_path(store: Store, run_id: str, hid: str) -> Path:
    return _base(store, run_id) / f"{hid}.json"


def _find(store: Store, hid: str) -> tuple[dict, Path]:
    if not ID_RE.fullmatch(str(hid or "")):
        raise OpError("handoff_id looks like H-1a2b3c4d", "bad_input")
    for p in sorted((store.data_root / "handoffs").glob(f"*/{hid}.json")):
        return json.loads(p.read_text(encoding="utf-8")), p
    raise OpError(f"unknown handoff '{hid}'", "handoff_not_found")


def open_handoffs(store: Store, run_id: str) -> list[dict]:
    out = []
    for p in sorted(_base(store, run_id).glob("H-*.json")) if _base(store, run_id).is_dir() else []:
        m = json.loads(p.read_text(encoding="utf-8"))
        if m.get("status") == "open":
            out.append({"handoff_id": m["id"], "tool": m["tool"], "expected": m["expected"],
                        "task": m["task"][:200], "drop_folder": m["drop_folder"], "created_at": m["created_at"],
                        "next_action": "do it with computer control, then submit_handoff --handoff-id " + m["id"]})
    return out


@op(("run_id", "tool", "task", "expected"), ("target_url",),
    "Ask the orchestrator to do a GUI-only step with computer control (Burp Repeater or Intruder, ZAP report "
    "export, a browser step that needs human-like interaction). tool: burp|zap|browser|other; task: what to "
    "do, in your own words; expected: screenshot|file|text; target_url: optional, must be in scope. Returns "
    "the instructions to follow and a drop folder for the results; then call submit_handoff.")
def request_handoff(run_id, tool, task, expected, target_url=None):
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        tool, expected = str(tool).strip().lower(), str(expected).strip().lower()
        if tool not in TOOLS:
            raise OpError(f"tool must be one of {list(TOOLS)}", "bad_input")
        if expected not in EXPECTED:
            raise OpError(f"expected must be one of {list(EXPECTED)}", "bad_input")
        task = str(task or "").strip()
        if not task or len(task) > MAX_TASK:
            raise OpError(f"task must be 1 to {MAX_TASK} characters", "bad_input")
        if redact.contains(task) or redact.contains(str(target_url or "")):
            raise OpError("the task contains a registered secret; AIRT will not hand it over", "secret_in_request")
        if run["status"] in ("paused", "stopping", "stopped"):
            raise OpError(f"run {run_id} is {run['status']}; no handoff until it is resumed", "run_not_active")
        target_url = str(target_url).strip() if target_url not in (None, "") else None
        if target_url:
            ok, why = scope.check_url(target_url)
            if not ok:
                raise OpError(f"target_url is out of scope: {why}", "out_of_scope")
        hid = "H-" + secrets.token_hex(4)
        folder = _base(store, run_id) / hid
        folder.mkdir(parents=True, exist_ok=True)
        meta = {"id": hid, "run_id": run_id, "tool": tool, "task": task, "expected": expected,
                "target_url": target_url, "status": "open", "created_at": now_iso(), "drop_folder": str(folder)}
        _meta_path(store, run_id, hid).write_text(json.dumps(meta), encoding="utf-8")
        store.emit(run_id, "handoff.requested", {"handoff_id": hid, "tool": tool, "expected": expected,
                                                   "target_url": target_url, "task": task[:300]})
        instructions = task + (f"\nTarget: {target_url}" if target_url else "") + "\n\n" + rules(folder)
        return {"run_id": run_id, "handoff_id": hid, "tool": tool, "expected": expected,
                "drop_folder": str(folder), "instructions": instructions,
                "next_action": f"after the step is done: submit_handoff --handoff-id {hid}"}
    finally:
        store.close()


def _files(folder: Path, files) -> list[Path]:
    if files in (None, "", []):
        names = [str(p) for p in sorted(folder.rglob("*")) if p.is_file()]
    elif isinstance(files, list):
        names = [str(f) for f in files]
    else:
        text = str(files).strip()
        try:
            doc = json.loads(text)
            names = [str(f) for f in doc] if isinstance(doc, list) else [text]
        except ValueError:
            names = [text]
    if len(names) > MAX_FILES:
        raise OpError(f"at most {MAX_FILES} files per submit_handoff", "bad_input")
    root, out = folder.resolve(), []
    for n in names:
        p = Path(n)
        p = (p if p.is_absolute() else folder / p).resolve()
        if root not in p.parents:
            raise OpError(f"'{n}' is outside the handoff's drop folder; only files inside it are accepted",
                          "path_outside_handoff")
        if not p.is_file():
            raise OpError(f"file '{n}' not found in the drop folder", "bad_input")
        out.append(p)
    return out


def _register(store: Store, rec: dict, run_id: str) -> None:
    with store.tx():
        store.insert("evidence", {k: rec[k] for k in ("id", "sha256", "path", "kind", "adapter", "run_id",
                                                      "row_id", "ts_utc")}, replace=True)


def _ingest(store: Store, run, scope, p: Path, hid: str, folder: Path) -> dict:
    from .adapters import ops as adapter_ops
    from .adapters.zap import ZapAdapter
    run_id, size = run["run_id"], p.stat().st_size
    data = p.read_bytes() if size <= MAX_XML else b""
    rel = str(p.relative_to(folder.resolve()))
    if data.startswith(PNG) or data.startswith(JPEG):
        if size > MAX_IMAGE:
            return {"file": rel, "rejected": f"image larger than {MAX_IMAGE} bytes"}
        kind, ext = ("png", "png") if data.startswith(PNG) else ("jpeg", "jpg")
        rec = evidence.store_image(store.data_root, data, ext, kind=kind, adapter="handoff", run_id=run_id,
                                   row_id="")
        _register(store, rec, run_id)
        return {"file": rel, "type": kind, "evidence_ids": [rec["id"]]}
    if not data:
        return {"file": rel, "rejected": f"file larger than {MAX_XML} bytes" if size else "file is empty"}
    sniff = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if sniff.startswith(b"<"):
        if b"<items" in data[:4096]:
            res = adapter_ops.import_items(store, run, scope, data, source="handoff")
            return {"file": rel, "type": "burp_items", "evidence_ids": [i["evidence_id"] for i in res["items"]],
                    "imported": res["imported"], "dropped_out_of_scope": res["dropped_out_of_scope"]}
        if b"<issues" in data[:4096]:
            from .adapters.burp import BurpAdapter
            issues = BurpAdapter.parse_issues_xml(data.decode("utf-8", "replace"))
            out = adapter_ops._record_findings(store, run_id, "burp", "import", issues, scope, "imported")
            store.emit(run_id, "burp.import_issues", {"path": rel, "via": "handoff", **out})
            return {"file": rel, "type": "burp_issues", "evidence_ids": [], **out}
    if sniff.startswith(b"{") and b'"site"' in data[:200000]:
        try:
            alerts = ZapAdapter.parse_report(data.decode("utf-8")).get("alerts", [])
        except (OpError, UnicodeDecodeError):
            alerts = None
        if alerts is not None:
            out = adapter_ops._record_alerts(store, run_id, "zap", "import", alerts, scope)
            store.emit(run_id, "zap.import_report", {"path": rel, "via": "handoff", **out})
            return {"file": rel, "type": "zap_report", "evidence_ids": [], **out}
    if size > MAX_TEXT:
        return {"file": rel, "rejected": f"text larger than {MAX_TEXT} bytes"}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {"file": rel, "rejected": "unsupported file type (not an image or UTF-8 text)"}
    rec = evidence.store_json(store.data_root, {"handoff": hid, "filename": p.name, "text": text},
                              adapter="handoff", run_id=run_id, row_id="", environment=scope.environment,
                              build=run["build"], account_alias="anonymous", extra={"author": "computer_use"})
    _register(store, rec, run_id)
    return {"file": rel, "type": "text", "evidence_ids": [rec["id"]]}


@op(("handoff_id",), ("files", "note"),
    "Hand back the results of a request_handoff: AIRT reads the files from the handoff's drop folder and "
    "stores them as evidence (PNG/JPEG screenshots, Burp 'Save items' XML via burp_import_items, Burp issues "
    "XML, ZAP JSON report, other text up to 1 MB). files: optional JSON array of file names inside the drop "
    "folder (default: all files in it); files outside it are refused. note: optional comment.")
def submit_handoff(handoff_id, files=None, note=""):
    store = Store(data_root())
    try:
        meta, mpath = _find(store, handoff_id)
        run_id = meta["run_id"]
        run = store.get_run(run_id)
        scope = load_manifest(store.get_engagement(run["engagement_id"])["manifest_path"])
        folder = Path(meta["drop_folder"])
        picked = _files(folder, files)
        if not picked:
            raise OpError(f"the drop folder is empty: save the screenshot or export into {folder} first",
                          "handoff_empty")
        results = [_ingest(store, run, scope, p, meta["id"], folder) for p in picked]
        ids = [i for r in results for i in r.get("evidence_ids", [])]
        done = [r for r in results if "rejected" not in r]
        if done:
            meta["status"] = "submitted"
            meta["submitted_at"] = now_iso()
            mpath.write_text(json.dumps(meta), encoding="utf-8")
        store.emit(run_id, "handoff.submitted", {"handoff_id": meta["id"], "evidence": ids,
                                                   "files": len(picked), "rejected": len(results) - len(done),
                                                   "note": str(note or "")[:300]})
        return redact.scrub({"run_id": run_id, "handoff_id": meta["id"], "status": meta["status"],
                             "evidence_ids": ids, "files": results})
    finally:
        store.close()
