"""Run isolation: kit folders that share one data folder never touch each other's runs.

- An engagement record is keyed by the manifest's engagement ID and the folder the manifest lives in. The first
  folder to use an ID keeps the plain ID; any other folder gets `<id>@<8 hex of its folder>`. The analyst always
  sees the manifest's own ID; the key is internal.
- A manifest write that would land on an engagement with an open approved run is refused and names the run.
- A stale approval says which manifest changed, when, and what last re-pointed the engagement record.
- Runs left in `created` with no approval are listed first; the analyst closes the ones they name.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .common import OpError, data_root, data_root_flag, now_iso, sha256_bytes
from .store import Store

CLOSED = ("finished", "stopped", "stopping")
ORPHAN_AFTER = timedelta(minutes=60)


def _home(manifest_path) -> str:
    """The folder a manifest lives in, in a form that compares equal for the same folder."""
    if not manifest_path:
        return ""
    try:
        return os.path.normcase(str(Path(str(manifest_path)).resolve().parent))
    except OSError:
        return os.path.normcase(str(Path(str(manifest_path)).parent))


def kit_folder(manifest_path) -> str:
    """The folder that holds `projects/<project>/engagements/<scope>.yaml`; the manifest's own folder for any
    other layout."""
    if not manifest_path:
        return "unknown"
    path = Path(str(manifest_path))
    parents = path.parents
    if len(parents) > 3 and parents[0].name == "engagements":
        return str(parents[3])
    return str(path.parent)


def _records(store: Store, engagement_id: str) -> list:
    """Every engagement record that carries this ID, plain or folder-qualified."""
    prefix = f"{engagement_id}@"
    return store.conn.execute(
        "SELECT * FROM engagements WHERE id=? OR substr(id, 1, ?)=? ORDER BY created_at, id",
        (engagement_id, len(prefix), prefix)).fetchall()


def engagement_key(store: Store, engagement_id: str, manifest_path) -> str:
    """The record key for this engagement ID in this manifest folder."""
    home, rows = _home(manifest_path), _records(store, engagement_id)
    for r in rows:
        if _home(r["manifest_path"]) == home:
            return r["id"]
    if not any(r["id"] == engagement_id for r in rows):
        return engagement_id
    return f"{engagement_id}@{sha256_bytes(home.encode('utf-8'))[:8]}"


def open_approved_runs(store: Store, engagement_id: str) -> list[dict]:
    """Runs of this engagement ID, in any folder, that are open and hold a current approval."""
    from . import authz
    out = []
    for eng in _records(store, engagement_id):
        for run in store.conn.execute("SELECT * FROM runs WHERE engagement_id=? ORDER BY created_at", (eng["id"],)):
            if run["status"] in CLOSED:
                continue
            try:
                ok = authz.is_authorized(store, run, "active")[0]
            except Exception:                                        # an approval that cannot be read holds nothing
                ok = False
            if ok:
                out.append({"run_id": run["run_id"], "status": run["status"], "manifest": eng["manifest_path"],
                            "folder": kit_folder(eng["manifest_path"]), "home": _home(eng["manifest_path"])})
    return out


def guard_manifest_write(engagement_id: str, dest: Path) -> None:
    """Refuse a manifest write while a run of this engagement ID is open and approved. Reads only."""
    if not (data_root() / "airt.db").exists():
        return
    store = Store(data_root())
    try:
        held = open_approved_runs(store, engagement_id)
    finally:
        store.close()
    if not held:
        return
    first, same = held[0], [h for h in held if h["home"] == _home(dest)]
    runs = ", ".join(h["run_id"] for h in held)
    if same:
        raise OpError(
            f"manifest_in_use: {dest} is the manifest of an open approved run ({runs}); writing it would end that "
            f"approval. Ways out: for more origins or paths call request_scope_amendment (the approval stays), or "
            f"finish the run first (complete_run, or stop --run-id {same[0]['run_id']}) and write the manifest then.",
            "manifest_in_use")
    raise OpError(
        f"manifest_in_use: engagement '{engagement_id}' has an open approved run in this data folder: {runs}, "
        f"started from the kit folder {first['folder']} (manifest {first['manifest']}). A second manifest under "
        f"the same ID would put two engagements under one name. Nothing was written. Ways out: give this manifest "
        f"another scope_id, or finish that run first (complete_run, or stop --run-id {first['run_id']}), or use a "
        f"data folder of its own for this kit (--data-root).", "manifest_in_use")


def other_open_runs(store: Store, engagement_id: str, key: str) -> list[str]:
    """Warnings for a new run: approved open runs of the same engagement ID that belong to another folder."""
    return [f"other_run_open: run {h['run_id']} of engagement '{engagement_id}' is open and approved from the kit "
            f"folder {h['folder']}. This run is separate from it (its own record, its own approval), and both "
            f"send traffic to the same target. Tell the analyst."
            for h in open_approved_runs(store, engagement_id)
            if engagement_key(store, engagement_id, h["manifest"]) != key]


def record_pointer(store: Store, key: str, new_path, new_digest: str, by: str) -> None:
    """Note when and by what an engagement record was pointed at another manifest. Call inside a transaction,
    before the record is updated."""
    row = store.get_engagement(key)
    if row is not None and (row["manifest_path"] != str(new_path) or row["manifest_digest"] != new_digest):
        store.conn.execute("UPDATE engagements SET manifest_changed_at=?, manifest_changed_by=? WHERE id=?",
                           (now_iso(), f"{by}, kit folder {kit_folder(new_path)}", key))


def _short(digest) -> str | None:
    return str(digest)[:12] if digest else None


def stale_detail(store: Store, run) -> dict:
    """Why an approval went stale: which manifest, what differs, and when it changed."""
    from . import authz
    eng = store.get_engagement(run["engagement_id"])
    path = eng["manifest_path"] if eng is not None else None
    approval = authz.latest_for_class(store, run["run_id"], "active") or {}
    on_disk, modified = None, None
    try:
        raw = Path(str(path)).read_bytes()
        on_disk = sha256_bytes(raw)
        modified = datetime.fromtimestamp(Path(str(path)).stat().st_mtime, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
    except (OSError, TypeError):
        pass
    approved, bound = approval.get("scope_digest"), run["manifest_digest"]
    if on_disk is None:
        what = f"the manifest file {path} is gone"
    elif on_disk != bound:
        what = (f"the manifest file {path} was modified at {modified}, after this run started: the run is bound to "
                f"digest {_short(bound)}, the file now has {_short(on_disk)}")
    else:
        what = (f"the approval was given for digest {_short(approved)}; the run and the manifest file {path} now "
                f"have {_short(bound)}")
    changed_at = eng["manifest_changed_at"] if eng is not None else None
    if changed_at:
        what += f". The engagement record was last pointed at a manifest at {changed_at} by {eng['manifest_changed_by']}"
    out = {"manifest": path, "folder": kit_folder(path), "approved_digest": approved, "run_digest": bound,
           "on_disk_digest": on_disk, "file_modified": modified, "what": what,
           "way_out": ("the analyst approves again: authorize_active --run-id " + run["run_id"]
                       if on_disk is not None and on_disk == bound else
                       "a run is bound to the manifest it started with: the analyst restores the file, or a new "
                       "run starts from the changed one (start_engagement)")}
    if changed_at:
        out["record_changed_at"], out["record_changed_by"] = changed_at, eng["manifest_changed_by"]
    return out


def stale_text(store: Store, run) -> str:
    try:
        detail = stale_detail(store, run)
    except Exception:
        return ""
    return f": {detail['what']}. Way out: {detail['way_out']}"


# ----------------------------------------------------------------------------- runs nobody approved
def _last_activity(store: Store, run) -> datetime:
    last = store.conn.execute("SELECT MAX(ts_utc) FROM events WHERE run_id=?", (run["run_id"],)).fetchone()[0]
    stamps = [s for s in (last, run["updated_at"], run["created_at"]) if s]
    best = datetime.min.replace(tzinfo=timezone.utc)
    for s in stamps:
        try:
            t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        except ValueError:
            continue
        best = max(best, t if t.tzinfo else t.replace(tzinfo=timezone.utc))
    return best


def _now() -> datetime:
    return datetime.now(timezone.utc)


def orphaned_runs(store: Store) -> list[dict]:
    """Runs in `created` that were never approved and have been idle for an hour or more."""
    now = _now()
    out = []
    for run in store.conn.execute("SELECT * FROM runs WHERE status='created' ORDER BY created_at"):
        approved = store.conn.execute(
            "SELECT COUNT(*) FROM authorizations WHERE run_id=? AND status='approved'", (run["run_id"],)).fetchone()[0]
        last = _last_activity(store, run)
        if approved or now - last < ORPHAN_AFTER:
            continue
        eng = store.get_engagement(run["engagement_id"])
        out.append({"run_id": run["run_id"], "engagement": (eng["scope_id"] if eng is not None else None)
                    or run["engagement_id"], "created_at": run["created_at"],
                    "last_activity": last.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "idle_hours": round((now - last).total_seconds() / 3600, 1),
                    "folder": kit_folder(eng["manifest_path"] if eng is not None else None),
                    "requests_used": run["requests_used"]})
    return out


def cleanup(close=None) -> dict:
    from . import authz
    store = Store(data_root())
    try:
        found = orphaned_runs(store)
        ids = [r["run_id"] for r in found]
        wanted = [] if close in (None, "", False) else (
            ids if str(close).strip().lower() == "all" else [c.strip() for c in str(close).split(",") if c.strip()])
        bad = [w for w in wanted if w not in ids]
        if bad:
            raise OpError(f"not_orphaned: {', '.join(bad)} is not on the list (a run is listed only while it is in "
                          f"'created', was never approved and has been idle for an hour). Nothing was closed. "
                          f"Listed: {', '.join(ids) or 'none'}", "not_orphaned")
        for run_id in wanted:
            with store.tx():
                authz.revoke_active(store, run_id, "closed by cleanup_runs")
            store.set_run_status(run_id, "stopped", "closed by cleanup_runs: created, never approved, idle",
                                 {"closed_by": "cleanup_runs"})
        left = [r for r in found if r["run_id"] not in wanted]
        out = {"data_root": str(data_root()), "orphaned": left, "closed": wanted}
        if left:
            out["next_action"] = ("Nothing more is closed until you name the runs: cleanup_runs --close "
                                  + ",".join(r["run_id"] for r in left) + data_root_flag() + " (or --close all)")
        elif not wanted:
            out["note"] = "No run is in 'created' without an approval and idle for an hour."
        return out
    finally:
        store.close()
