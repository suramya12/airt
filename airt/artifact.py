"""Attach an analyst-selected local text export as sanitized evidence."""
from __future__ import annotations

import os
import re
import stat
from datetime import datetime
from pathlib import Path

from . import evidence, redact, sessions
from .common import OpError, data_root, projects_dir, sha256_bytes
from .ops import op
from .store import Store
from .trust.provider import PresenceUnavailable, get_platform_provider

MAX_BYTES = 50 * 1024 * 1024
ADAPTER = "attach_artifact"
SECRET_FIELD = re.compile(
    r'''(?i)\b((?:access[_-]?token|refresh[_-]?token|id[_-]?token|token|password|api[_-]?key)["']?[ \t]*[:=][ \t]*)'''
    r'''("(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s"',;}]+)'''
)


def _source_path(path, data):
    try:
        local = Path(path).expanduser()
        if str(local).startswith(("\\\\", "//")):
            raise OpError("artifact must be a local file", "bad_input")
        source = local.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise OpError("cannot resolve the artifact path", "bad_input") from exc
    if source.is_relative_to(data.resolve()):
        raise OpError("artifact must be outside AIRT's data folder", "bad_input")
    projects = projects_dir().resolve()
    if source.is_relative_to(projects) and any(
            part.casefold() == "credentials" for part in source.relative_to(projects).parts):
        raise OpError("artifact must be outside AIRT's credential folders", "bad_input")
    if str(source).startswith(("\\\\", "//")) or not source.is_file():
        raise OpError("artifact must be a local regular file", "bad_input")
    return source


def _read_source(source):
    try:
        with source.open("rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                raise OpError("artifact must be a regular file with one link", "bad_input")
            if info.st_size > MAX_BYTES:
                raise OpError(f"artifact exceeds {MAX_BYTES} bytes", "artifact_too_large")
            raw = stream.read(MAX_BYTES + 1)
    except OSError as exc:
        raise OpError("cannot read the artifact", "bad_input") from exc
    if len(raw) > MAX_BYTES:
        raise OpError(f"artifact exceeds {MAX_BYTES} bytes", "artifact_too_large")
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise OpError("artifact must be UTF-8 text", "bad_input") from exc
    if "\0" in content:
        raise OpError("artifact must be UTF-8 text", "bad_input")
    return content, sha256_bytes(raw), len(raw)


def _clean_text(text, values):
    clean, withheld = redact.output(text, values)

    def replace(match):
        nonlocal withheld
        prefix, value = match.groups()
        if value.strip("\"'") in ("[withheld]", redact.REDACTED):
            return match[0]
        withheld += 1
        marker = f"{value[0]}[withheld]{value[0]}" if value[0] in "\"'" else "[withheld]"
        return prefix + marker

    return SECRET_FIELD.sub(replace, clean), withheld


def _approve(run_id, source, environment, values):
    provider = get_platform_provider()
    proposal = {"id": run_id, "action": redact.output(f"Attach local file {source}", values)[0],
                "account_alias": "n/a", "environment": environment,
                "row_id": "-", "check_id": ADAPTER, "expires_at": "when answered",
                "reason": "The sanitized text will be stored as evidence and can appear in reports. "
                          "Approve only exports you have cleared of secrets.",
                "effect_if_declined": "The file stays outside the run's evidence"}
    try:
        answer = provider.confirm(proposal)
    except PresenceUnavailable as exc:
        raise OpError("artifact attachment needs the analyst's approval popup", "provider_unavailable") from exc
    if answer != "approved":
        raise OpError("artifact attachment was not approved", "not_approved")


@op(("run_id", "path", "tool", "captured_at"), ("note",),
    "HUMAN ONLY. Approve a local UTF-8 text export (up to 50 MiB) as sanitized evidence. "
    "captured_at is an ISO 8601 timestamp with a time zone. Run outside the data and credential folders.",
    human_only=True, exposure="passive")
def attach_artifact(run_id, path, tool, captured_at, note=""):
    try:
        stamp = datetime.fromisoformat(str(captured_at))
        if stamp.utcoffset() is None:
            raise ValueError
    except ValueError as exc:
        raise OpError("captured_at must be an ISO 8601 timestamp with a time zone", "bad_input") from exc
    if not isinstance(tool, str) or not tool.strip() or len(tool) > 100:
        raise OpError("tool must be 1 to 100 characters", "bad_input")
    if not isinstance(note, str) or len(note) > 2000:
        raise OpError("note must be text of at most 2000 characters", "bad_input")
    store = Store(data_root())
    try:
        run = store.get_run(run_id)
        engagement = store.get_engagement(run["engagement_id"])
        source = _source_path(path, store.data_root)
        content, source_sha256, size = _read_source(source)
        values = sessions.redaction_values(store, run_id)
        _approve(run_id, source, engagement["environment"], values)
        names = {"filename": source.name, "tool": tool.strip(), "note": note, "text": content}
        clean = {key: _clean_text(value, values) for key, value in names.items()}
        withheld = sum(count for _, count in clean.values())
        provenance = {"source_sha256": source_sha256, "source_bytes": size,
                      "captured_at": stamp.isoformat(), "secrets_withheld": withheld}
        observation = {**{key: value for key, (value, _) in clean.items()}, **provenance}
        with store.tx():
            record = evidence.store_json(store.data_root, observation, adapter=ADAPTER, run_id=run_id, row_id="",
                                         environment=engagement["environment"], build=run["build"],
                                         account_alias="n/a", extra={"author": "analyst"})
            if not store.conn.execute("SELECT 1 FROM evidence WHERE id=? AND sha256=?",
                                      (record["id"], record["sha256"])).fetchone():
                store.insert("evidence", record)
                store.emit(run_id, "artifact.attached", {"evidence_id": record["id"], **provenance})
        return {"run_id": run_id, "evidence_id": record["id"], "sha256": record["sha256"], **provenance}
    finally:
        store.close()
