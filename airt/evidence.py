"""Sanitized evidence files: evidence/<sha[:2]>/<sha>.json|.png, id = EV-<sha[:12]> (images: EV-<first 12 of sha256 of "<sha>:<run>">)."""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import redact
from .common import now_iso, sha256_bytes


def checked_bytes(data_root, row):
    """Return verified bytes and status without parsing or trusting a file path."""
    try:
        data = (Path(data_root) / row["path"]).read_bytes()
    except OSError:
        return None, "missing"
    if sha256_bytes(data) != row["sha256"]:
        return None, "mismatch"
    return data, "ok"


def _write(data_root: Path, data: bytes, ext: str) -> tuple[str, str]:
    sha = sha256_bytes(data)
    rel = f"evidence/{sha[:2]}/{sha}.{ext}"
    path = Path(data_root) / rel
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
    return sha, rel


def _image_id(sha: str, run_id: str) -> str:
    """An image record belongs to one run: the file is shared by hash, the id is not."""
    return "EV-" + sha256_bytes(f"{sha}:{run_id}".encode("utf-8"))[:12]


def store_json(data_root, observation: dict, *, adapter: str, run_id: str, row_id: str,
               environment: str, build, account_alias: str, extra: dict | None = None) -> dict:
    ts = now_iso()
    record = {
        "adapter": adapter,
        "ts_utc": ts,
        "run": run_id,
        "row": row_id,
        "environment": environment,
        "build": build,
        "account_alias": account_alias,
        **(extra or {}),
        "observation": observation,
    }
    data = json.dumps(redact.scrub(record), sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")
    sha, rel = _write(Path(data_root), data, "json")
    return {"id": "EV-" + sha[:12], "sha256": sha, "path": rel, "kind": "json",
            "adapter": adapter, "run_id": run_id, "row_id": row_id, "ts_utc": ts}


def store_raw(data_root, data: bytes) -> dict:
    """Raw tool output kept as its own file under its hash. The caller removes secrets first."""
    sha, rel = _write(Path(data_root), data, "txt")
    return {"id": "EV-" + sha[:12], "sha256": sha, "path": rel, "bytes": len(data)}


def store_png(data_root, data: bytes, *, adapter: str, run_id: str, row_id: str) -> dict:
    sha, rel = _write(Path(data_root), data, "png")
    return {"id": _image_id(sha, run_id), "sha256": sha, "path": rel, "kind": "png",
            "adapter": adapter, "run_id": run_id, "row_id": row_id, "ts_utc": now_iso()}


def store_image(data_root, data: bytes, ext: str, *, kind: str, adapter: str, run_id: str, row_id: str) -> dict:
    """An image file kept as it came (png or jpg); kind is 'png' or 'jpeg'."""
    sha, rel = _write(Path(data_root), data, ext)
    return {"id": _image_id(sha, run_id), "sha256": sha, "path": rel, "kind": kind,
            "adapter": adapter, "run_id": run_id, "row_id": row_id, "ts_utc": now_iso()}


def read_json(data_root, rel_path: str) -> dict:
    return json.loads((Path(data_root) / rel_path).read_text(encoding="utf-8"))
