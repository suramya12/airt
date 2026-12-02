"""Checklist import: CSV / JSON / XLSX -> normalized rows. Never modifies the source file."""
from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

from ..common import OpError, sha256_bytes

EDITION = "OWASP Top 10:2021"
DEFAULT_MAP = {
    "title": "Testcase Description",
    "severity": "Severity",
    "category": "Owasp Top 10 Category (2021)",
    "cwe": "CWE ID",
    "status": "Status (Pass/Fail/In progress)",
    "observation": "Observation",
}
# Used only when the default column is absent and the caller gave no column_map entry for it.
FALLBACK_COLUMNS = {"title": ("test", "test case", "testcase", "title"), "category": ("category",)}
_CODE = re.compile(r"\((A\d{2})\)")

csv.field_size_limit(50_000_000)


def import_checklist(path, column_map: dict | None = None, sheet: str | None = None):
    """Return (revision_sha256, rows). Row numbers follow the spreadsheet (header = row 1)."""
    p = Path(path)
    if not p.is_file():
        raise OpError(f"checklist file not found: {p}", "checklist_not_found")
    data = p.read_bytes()
    ext = p.suffix.lower()
    if ext == ".csv":
        header, body = _read_csv(data)
    elif ext == ".json":
        header, body = _read_json(data)
    elif ext == ".xlsx":
        header, body = _read_xlsx(p, sheet)
    else:
        raise OpError(f"unsupported checklist type '{ext}' (use .csv, .json, .xlsx)", "bad_checklist")
    return sha256_bytes(data), _normalize(header, body, column_map)


def _read_csv(data: bytes):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252")
    records = list(csv.reader(io.StringIO(text, newline="")))
    if not records:
        raise OpError("checklist is empty", "bad_checklist")
    return records[0], [(i, rec) for i, rec in enumerate(records[1:], start=2)]


def _read_json(data: bytes):
    try:
        items = json.loads(data.decode("utf-8-sig"))
    except ValueError as e:
        raise OpError(f"checklist JSON is invalid: {e}", "bad_checklist")
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        raise OpError("checklist JSON must be a list of objects", "bad_checklist")
    header: list[str] = []
    for item in items:
        for k in item:
            if k not in header:
                header.append(k)

    def cell(v):
        return "" if v is None else v if isinstance(v, str) else str(v)

    return header, [(i, [cell(item.get(h)) for h in header]) for i, item in enumerate(items, start=2)]


def _read_xlsx(path: Path, sheet: str | None):
    import openpyxl

    wb = openpyxl.load_workbook(str(path), data_only=True)
    try:
        if sheet:
            if sheet not in wb.sheetnames:
                raise OpError(f"sheet '{sheet}' not found; have {wb.sheetnames}", "bad_checklist")
            ws = wb[sheet]
        else:
            ws = wb.active
        body = []
        header: list[str] = []
        for cells in ws.iter_rows():
            if not cells:
                continue
            vals = ["" if c.value is None else str(c.value) for c in cells]
            rownum = cells[0].row
            if rownum == 1:
                header = vals
            else:
                body.append((rownum, vals))
        if not header:
            raise OpError("checklist sheet has no header row", "bad_checklist")
        return header, body
    finally:
        wb.close()


def _keys(header: list[str], width: int) -> list[str]:
    keys: list[str] = []
    seen: set[str] = set()
    for i in range(1, width + 1):
        h = header[i - 1] if i <= len(header) else ""
        k = h if h.strip() else f"__col{i}"
        if k in seen:
            k = f"{k}__col{i}"
        seen.add(k)
        keys.append(k)
    return keys


def _normalize(header: list[str], body, column_map: dict | None) -> list[dict]:
    mapping = dict(DEFAULT_MAP)
    for k, v in (column_map or {}).items():
        if k not in DEFAULT_MAP:
            raise OpError(f"column_map key '{k}' is not one of {sorted(DEFAULT_MAP)}", "bad_column_map")
        mapping[k] = v
    width = max([len(header)] + [len(v) for _, v in body])
    keys = _keys(header, width)
    norm = {(h or "").strip().casefold(): keys[i] for i, h in reversed(list(enumerate(header)))}
    resolved = {logical: norm.get(str(src).strip().casefold()) for logical, src in mapping.items()}
    for logical, alternatives in FALLBACK_COLUMNS.items():       # e.g. the WSTG sheet: ID,Category,Test,Description
        if resolved[logical] is None and logical not in (column_map or {}):
            resolved[logical] = next((norm[a] for a in alternatives if a in norm), None)
    if resolved["title"] is None:
        raise OpError(
            f"checklist has no title column (looked for '{mapping['title']}'); pass column_map",
            "bad_checklist",
        )
    rows = []
    for rownum, values in body:
        if all(not v.strip() for v in values):
            continue
        fields = {keys[i]: (values[i] if i < len(values) else "") for i in range(width)}

        def get(logical):
            k = resolved[logical]
            return fields[k] if k else ""

        label = get("category")
        m = _CODE.search(label)
        rows.append(
            {
                "row_id": f"R{rownum:03d}",
                "source_index": rownum,
                "title": get("title").strip(),
                "fields": fields,
                "severity": get("severity"),
                "cwe": get("cwe"),
                "taxonomy": {"edition": EDITION, "code": m.group(1) if m else None, "label": label},
                "prior": {"status": get("status"), "observation": get("observation")},
            }
        )
    return rows
