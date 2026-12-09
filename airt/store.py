"""SQLite store (WAL, foreign keys). Every state change and its event share one transaction."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from . import auditlog
from .common import OpError, data_root as default_data_root, now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements(
  id TEXT PRIMARY KEY, scope_id TEXT, project TEXT, target_url TEXT, account_alias TEXT,
  credential_profile TEXT, manifest_path TEXT, manifest_digest TEXT, environment TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS inputs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, engagement_id TEXT NOT NULL REFERENCES engagements(id),
  name TEXT, path TEXT, sha256 TEXT, rows_total INTEGER, column_map_json TEXT, imported_at TEXT,
  UNIQUE(engagement_id, sha256));
CREATE TABLE IF NOT EXISTS runs(
  run_id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(id),
  input_id INTEGER REFERENCES inputs(id), manifest_digest TEXT, build TEXT, status TEXT NOT NULL,
  requests_used INTEGER NOT NULL DEFAULT 0, created_at TEXT, updated_at TEXT,
  account_alias TEXT, credential_profile TEXT);
CREATE TABLE IF NOT EXISTS rows(
  run_id TEXT NOT NULL REFERENCES runs(run_id), row_id TEXT NOT NULL, source_index INTEGER,
  title TEXT, route TEXT, check_id TEXT, check_version INTEGER,
  state TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT, needs TEXT,
  prior_status TEXT, prior_observation TEXT, evidence_ids TEXT NOT NULL DEFAULT '[]',
  fields_json TEXT, taxonomy_json TEXT, severity TEXT, cwe TEXT, reviewer TEXT, notes TEXT,
  tool TEXT, finished_at TEXT, resume_after TEXT, attempts_n INTEGER NOT NULL DEFAULT 0, updated_at TEXT,
  PRIMARY KEY(run_id, row_id));
CREATE TABLE IF NOT EXISTS attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, row_id TEXT NOT NULL, n INTEGER,
  started_at TEXT, ended_at TEXT, outcome TEXT,
  FOREIGN KEY(run_id, row_id) REFERENCES rows(run_id, row_id));
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY, sha256 TEXT, path TEXT, kind TEXT, adapter TEXT, run_id TEXT, row_id TEXT, ts_utc TEXT);
CREATE TABLE IF NOT EXISTS decisions(
  id TEXT PRIMARY KEY, run_id TEXT, row_id TEXT, kind TEXT, status TEXT, payload_json TEXT,
  created_at TEXT, decided_at TEXT, check_id TEXT, action TEXT, account_alias TEXT, environment TEXT,
  manifest_digest TEXT, reason TEXT, effect_if_declined TEXT, expires_at TEXT, nonce TEXT,
  approved_digest TEXT, approved_via TEXT, approver_os_user TEXT);
CREATE TABLE IF NOT EXISTS authorizations(
  id TEXT PRIMARY KEY, run_id TEXT, exposure_class TEXT, status TEXT, created_at TEXT, decided_at TEXT,
  scope_digest TEXT, origins TEXT, account TEXT, environment TEXT, action_text TEXT, reason TEXT,
  effect_if_declined TEXT, expires_at TEXT, nonce TEXT, approved_digest TEXT, approved_via TEXT,
  approver_os_user TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, run_id TEXT, source TEXT, adapter TEXT, live_or_fixture TEXT, tool_ref TEXT,
  title TEXT, severity TEXT, cwe TEXT, url TEXT, evidence_id TEXT, row_id TEXT, confidence TEXT,
  created_at TEXT);
CREATE TABLE IF NOT EXISTS row_annotations(
  run_id TEXT NOT NULL, row_id TEXT NOT NULL, proposed_verdict TEXT NOT NULL, evidence_ids TEXT NOT NULL DEFAULT '[]',
  note TEXT, author TEXT, created_at TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS row_annotations_no_update BEFORE UPDATE ON row_annotations
  BEGIN SELECT RAISE(ABORT, 'row annotations are append-only'); END;
CREATE TRIGGER IF NOT EXISTS row_annotations_no_delete BEFORE DELETE ON row_annotations
  BEGIN SELECT RAISE(ABORT, 'row annotations are append-only'); END;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts_utc TEXT NOT NULL, run_id TEXT, type TEXT NOT NULL,
  payload_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_run_type ON events(run_id, type);
CREATE TABLE IF NOT EXISTS workers(
  run_id TEXT PRIMARY KEY, pid INTEGER, heartbeat REAL, started_at TEXT);
CREATE TABLE IF NOT EXISTS zap_alert_keys(
  run_id TEXT NOT NULL, mode TEXT NOT NULL, digest TEXT NOT NULL,
  finding_id TEXT NOT NULL REFERENCES findings(id), PRIMARY KEY(run_id,mode,digest));
CREATE TABLE IF NOT EXISTS scanner_alerts(
  run_id TEXT NOT NULL, adapter TEXT NOT NULL, digest TEXT NOT NULL,
  finding_id TEXT NOT NULL REFERENCES findings(id), endpoint TEXT NOT NULL,
  PRIMARY KEY(run_id,adapter,digest));
CREATE INDEX IF NOT EXISTS scanner_alerts_finding ON scanner_alerts(finding_id);
CREATE TABLE IF NOT EXISTS surface(
  run_id TEXT NOT NULL, id TEXT NOT NULL, method TEXT NOT NULL, path_template TEXT NOT NULL,
  params TEXT NOT NULL DEFAULT '[]', source TEXT, page_evidence_id TEXT, first_seen TEXT, example_url TEXT,
  provenance TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY(run_id, id), UNIQUE(run_id, method, path_template));
CREATE TABLE IF NOT EXISTS har_exchanges(
  run_id TEXT NOT NULL REFERENCES runs(run_id), digest TEXT NOT NULL, evidence_id TEXT NOT NULL REFERENCES evidence(id),
  PRIMARY KEY(run_id, digest));
CREATE TABLE IF NOT EXISTS retests(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(id), instance_id TEXT,
  original_run_id TEXT NOT NULL, retest_run_id TEXT NOT NULL, build TEXT, status TEXT NOT NULL DEFAULT 'planned',
  outcome TEXT, proposed_outcome TEXT, reason TEXT, evidence_ids TEXT NOT NULL DEFAULT '[]', note TEXT,
  proposed_by TEXT, decided_by TEXT, decision_note TEXT, created TEXT NOT NULL, decided TEXT);
CREATE INDEX IF NOT EXISTS retests_finding ON retests(finding_id);
CREATE INDEX IF NOT EXISTS retests_runs ON retests(original_run_id, retest_run_id);
CREATE TABLE IF NOT EXISTS frontier(
  run_id TEXT NOT NULL, url TEXT NOT NULL, depth INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'queued',
  reason TEXT, PRIMARY KEY(run_id, url));
CREATE TABLE IF NOT EXISTS coverage(
  run_id TEXT NOT NULL, surface_id TEXT NOT NULL, param TEXT NOT NULL, vuln_class TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', evidence_ids TEXT NOT NULL DEFAULT '[]', finding_id TEXT, note TEXT,
  updated_at TEXT, PRIMARY KEY(run_id, surface_id, param, vuln_class));
CREATE TABLE IF NOT EXISTS proxy_traffic(
  run_id TEXT NOT NULL, kind TEXT NOT NULL, method TEXT NOT NULL, host TEXT NOT NULL, path_template TEXT NOT NULL,
  url TEXT, params TEXT NOT NULL DEFAULT '[]', surface_id TEXT, hits INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT, last_seen TEXT, PRIMARY KEY(run_id, kind, method, host, path_template));
CREATE TABLE IF NOT EXISTS worker_notes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, ts TEXT NOT NULL, author TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS finding_instances(
  id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, method TEXT, url TEXT, param TEXT,
  evidence_ids TEXT NOT NULL DEFAULT '[]', validation_evidence TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'proposed', created_at TEXT);
CREATE TABLE IF NOT EXISTS coverage_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, surface_id TEXT NOT NULL, param TEXT NOT NULL,
  vuln_class TEXT NOT NULL, family TEXT NOT NULL, evidence_id TEXT NOT NULL, session TEXT, source TEXT, ts TEXT,
  UNIQUE(run_id, surface_id, param, vuln_class, family, evidence_id));
CREATE TABLE IF NOT EXISTS assets(
  run_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, parent TEXT NOT NULL DEFAULT '', source TEXT,
  evidence_id TEXT, detail_json TEXT NOT NULL DEFAULT '{}', first_seen TEXT, updated_at TEXT,
  PRIMARY KEY(run_id, kind, value, parent));
CREATE TABLE IF NOT EXISTS dns_pins(
  run_id TEXT NOT NULL, host TEXT NOT NULL, addresses TEXT NOT NULL, names TEXT NOT NULL DEFAULT '[]',
  resolved_at TEXT, PRIMARY KEY(run_id, host));
CREATE TABLE IF NOT EXISTS net_usage(
  run_id TEXT NOT NULL, host TEXT NOT NULL, requests INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(run_id, host));
CREATE TABLE IF NOT EXISTS workflows(
  run_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, surface_id TEXT NOT NULL,
  steps TEXT NOT NULL DEFAULT '[]', assumptions TEXT NOT NULL DEFAULT '[]', created_at TEXT,
  PRIMARY KEY(run_id, id));
CREATE TABLE IF NOT EXISTS agents(
  run_id TEXT NOT NULL, id TEXT NOT NULL, slug TEXT NOT NULL, name TEXT NOT NULL, surface_id TEXT NOT NULL,
  channels TEXT NOT NULL DEFAULT '[]', created_at TEXT, PRIMARY KEY(run_id, id), UNIQUE(run_id, slug));
CREATE TABLE IF NOT EXISTS agent_tags(
  run_id TEXT NOT NULL, id TEXT NOT NULL, part_a TEXT NOT NULL, part_b TEXT NOT NULL, surface_id TEXT NOT NULL,
  planted_at TEXT NOT NULL, field TEXT NOT NULL, label TEXT NOT NULL, evidence_id TEXT NOT NULL,
  hits TEXT NOT NULL DEFAULT '[]', created_at TEXT, PRIMARY KEY(run_id, id), UNIQUE(run_id, surface_id, field));
CREATE TABLE IF NOT EXISTS finding_checks(
  run_id TEXT NOT NULL, finding_id TEXT NOT NULL, gate TEXT NOT NULL, result TEXT NOT NULL, reason TEXT,
  ts TEXT, PRIMARY KEY(finding_id, gate));
CREATE TABLE IF NOT EXISTS escalations(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, finding_id TEXT NOT NULL, created_at TEXT, brief TEXT);
CREATE TABLE IF NOT EXISTS gate_state(
  run_id TEXT PRIMARY KEY, blocks INTEGER NOT NULL DEFAULT 0, fingerprint TEXT, released TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS hints(
  run_id TEXT NOT NULL, id TEXT NOT NULL, hint_id TEXT NOT NULL, target TEXT NOT NULL, say TEXT, consider TEXT NOT NULL
  DEFAULT '[]', skill TEXT, status TEXT NOT NULL DEFAULT 'open', note TEXT, evidence_ids TEXT NOT NULL DEFAULT '[]',
  created_at TEXT, updated_at TEXT, PRIMARY KEY(run_id, id), UNIQUE(run_id, hint_id, target));
CREATE TABLE IF NOT EXISTS lens_answers(
  run_id TEXT NOT NULL, grp TEXT NOT NULL, lens TEXT NOT NULL, answer TEXT, evidence_ids TEXT NOT NULL DEFAULT '[]',
  reason TEXT, updated_at TEXT, PRIMARY KEY(run_id, grp, lens));
CREATE TABLE IF NOT EXISTS hypotheses(
  run_id TEXT NOT NULL, id TEXT NOT NULL, statement TEXT NOT NULL, signal TEXT, disprove_if TEXT NOT NULL,
  vuln_class TEXT, surface_id TEXT, origin TEXT NOT NULL DEFAULT 'model', status TEXT NOT NULL DEFAULT 'active',
  verdict_note TEXT, evidence_ids TEXT NOT NULL DEFAULT '[]', revisit_when TEXT, created_at TEXT, updated_at TEXT,
  PRIMARY KEY(run_id, id));
CREATE TABLE IF NOT EXISTS impact_steps(
  run_id TEXT NOT NULL, finding_id TEXT NOT NULL, outcome TEXT NOT NULL, evidence_ids TEXT NOT NULL DEFAULT '[]',
  note TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS target_slots(
  family TEXT NOT NULL, holder TEXT PRIMARY KEY, run_id TEXT NOT NULL, signed INTEGER NOT NULL DEFAULT 0,
  taken_at REAL NOT NULL);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
"""

# Columns added to `decisions` after the first schema; applied to databases created earlier.
DECISION_COLS = ("check_id", "action", "account_alias", "environment", "manifest_digest", "reason",
                 "effect_if_declined", "expires_at", "nonce", "approved_digest", "approved_via",
                 "approver_os_user")

# Columns added to `findings` after the first schema (model-recorded findings, review state).
FINDING_COLS = (("source_kind", "TEXT DEFAULT 'tool'"), ("review_status", "TEXT DEFAULT 'proposed'"),
                ("cvss_vector", "TEXT"), ("owasp", "TEXT"), ("param", "TEXT"), ("description", "TEXT"),
                ("reproduction", "TEXT"), ("evidence_ids", "TEXT"), ("validation_evidence", "TEXT"),
                ("duplicate_of", "TEXT"), ("triage_note", "TEXT"), ("reviewer", "TEXT"), ("reviewed_at", "TEXT"),
                ("likely_false_positive", "TEXT"), ("impact", "TEXT"), ("scenario", "TEXT"), ("remediation", "TEXT"),
                ("references_json", "TEXT"), ("screenshots", "TEXT"), ("cvss_score", "REAL"),
                ("retest", "TEXT"), ("retest_note", "TEXT"), ("chained_from", "TEXT"), ("severity_note", "TEXT"),
                ("review_notes", "TEXT"), ("related", "TEXT"), ("superseded_by", "TEXT"),
                ("severity_override", "TEXT"), ("override_reason", "TEXT"), ("about_url", "TEXT"))

ROW_COLS = {"state", "verdict", "reason", "needs", "evidence_ids", "reviewer", "notes", "tool",
            "finished_at", "resume_after", "attempts_n"}

# Row states that count as accounted for (AIRT or the model dealt with them) / still open work.
ACCOUNTED_STATES = ("finished", "not_applicable", "annotated")
PENDING_STATES = ("queued", "running", "waiting", "interrupted")


def row_counts(rows: list[dict]) -> dict:
    """The one place row counts are computed: status, export_csv and build_report all use it."""
    by_state, by_verdict = {}, {}
    for r in rows:
        by_state[r["state"]] = by_state.get(r["state"], 0) + 1
        by_verdict[r["verdict"]] = by_verdict.get(r["verdict"], 0) + 1
    return {"total": len(rows), "by_state": by_state, "by_verdict": by_verdict,
            "tested": sum(1 for r in rows if r["state"] == "finished"
                          and r["verdict"] in ("pass", "fail", "inconclusive")),
            "accounted": sum(1 for r in rows if r["state"] in ACCOUNTED_STATES),
            "pending": sum(1 for r in rows if r["state"] in PENDING_STATES),
            "model_testing": by_state.get("model_testing", 0), "annotated": by_state.get("annotated", 0)}


def connect(data_root: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(Path(data_root) / "airt.db"), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


class Store:
    def __init__(self, data_root=None):
        self.data_root = Path(data_root) if data_root else default_data_root()
        self.data_root.mkdir(parents=True, exist_ok=True)
        self.conn = connect(self.data_root)
        self.conn.executescript(SCHEMA)
        self._depth = 0
        self._migrate()

    def _migrate(self):
        if "provenance" not in {r[1] for r in self.conn.execute("PRAGMA table_info(surface)")}:
            with self.tx():
                if "provenance" not in {r[1] for r in self.conn.execute("PRAGMA table_info(surface)")}:
                    self.conn.execute("ALTER TABLE surface ADD COLUMN provenance TEXT NOT NULL DEFAULT '[]'")
                    # Earlier crawls used the same source label for fetched pages and links.
                    self.conn.execute("UPDATE surface SET provenance=? WHERE source IN ('send_request','burp_items')",
                                      (json.dumps(["traffic"]),))
        if "credential_profile" not in {r[1] for r in self.conn.execute("PRAGMA table_info(runs)")}:
            with self.tx():
                if "credential_profile" not in {r[1] for r in self.conn.execute("PRAGMA table_info(runs)")}:
                    self.conn.execute("ALTER TABLE runs ADD COLUMN credential_profile TEXT")
                    self.conn.execute("ALTER TABLE runs ADD COLUMN account_alias TEXT")
                    self.conn.execute("UPDATE runs SET (credential_profile, account_alias) = "
                                      "(SELECT credential_profile, account_alias FROM engagements "
                                      "WHERE engagements.id = runs.engagement_id)")
        if "branch_of" not in {r[1] for r in self.conn.execute("PRAGMA table_info(runs)")}:
            try:                                # the first run of a family for its branches (airt/branches.py)
                self.conn.execute("ALTER TABLE runs ADD COLUMN branch_of TEXT")
            except sqlite3.OperationalError:  # another process added it first
                pass
        if "worker_ended_at" not in {r[1] for r in self.conn.execute("PRAGMA table_info(runs)")}:
            try:
                self.conn.execute("ALTER TABLE runs ADD COLUMN worker_ended_at TEXT")
            except sqlite3.OperationalError:  # another process added it first
                pass
        if "depth" not in {r[1] for r in self.conn.execute("PRAGMA table_info(coverage)")}:
            # P10: depth floors. Cells closed tested_clean before this release stay closed and are marked legacy.
            try:
                with self.tx():
                    self.conn.execute("ALTER TABLE coverage ADD COLUMN depth TEXT")
                    self.conn.execute("UPDATE coverage SET depth='legacy' WHERE status='tested_clean'")
            except sqlite3.OperationalError:  # another process added it first
                pass
        if "matrix_json" not in {r[1] for r in self.conn.execute("PRAGMA table_info(coverage)")}:
            try:
                self.conn.execute("ALTER TABLE coverage ADD COLUMN matrix_json TEXT")
            except sqlite3.OperationalError:
                pass
        have = {r[1] for r in self.conn.execute("PRAGMA table_info(findings)")}
        for col, decl in FINDING_COLS:
            if col not in have:
                try:
                    self.conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {decl}")
                except sqlite3.OperationalError:  # another process added it first
                    pass
        # Instance #1 of a finding is its own url/param (findings made before instances existed).
        self.conn.execute(
            "INSERT INTO finding_instances(id,finding_id,method,url,param,evidence_ids,validation_evidence,status,created_at) "
            "SELECT 'I-' || lower(hex(randomblob(5))), f.id, 'GET', f.url, COALESCE(f.param,''), "
            "COALESCE(f.evidence_ids,'[]'), COALESCE(f.validation_evidence,'[]'), "
            "CASE WHEN COALESCE(f.review_status,'proposed') IN ('validated','confirmed') THEN 'validated' "
            "WHEN COALESCE(f.review_status,'proposed') IN ('false_positive','model_false_positive') "
            "THEN 'false_positive' ELSE 'proposed' END, f.created_at FROM findings f "
            "WHERE f.url IS NOT NULL AND f.url!='' AND COALESCE(f.review_status,'proposed')!='duplicate' "
            "AND NOT EXISTS (SELECT 1 FROM finding_instances i WHERE i.finding_id=f.id)")
        have = {r[1] for r in self.conn.execute("PRAGMA table_info(engagements)")}
        for col in ("manifest_changed_at", "manifest_changed_by"):      # run isolation: what re-pointed a record
            if col not in have:
                try:
                    self.conn.execute(f"ALTER TABLE engagements ADD COLUMN {col} TEXT")
                except sqlite3.OperationalError:  # another process added it first
                    pass
        have = {r[1] for r in self.conn.execute("PRAGMA table_info(decisions)")}
        for col in DECISION_COLS:
            if col not in have:
                try:
                    self.conn.execute(f"ALTER TABLE decisions ADD COLUMN {col} TEXT")
                except sqlite3.OperationalError:  # another process added it first
                    pass

    def close(self):
        self.conn.close()

    @contextmanager
    def tx(self):
        outer = self._depth == 0
        if outer:
            self.conn.execute("BEGIN IMMEDIATE")
        self._depth += 1
        try:
            yield self.conn
        except BaseException:
            self._depth -= 1
            if outer:
                self.conn.execute("ROLLBACK")
            raise
        else:
            self._depth -= 1
            if outer:
                self.conn.execute("COMMIT")

    def events(self, run_id: str, type_: str) -> list[tuple[str, dict]]:
        """(time, payload) of each event of one type in a run, oldest first. An unreadable payload is left out."""
        out = []
        for r in self.conn.execute("SELECT ts_utc, payload_json FROM events WHERE run_id=? AND type=? ORDER BY id",
                                   (run_id, type_)):
            try:
                payload = json.loads(r["payload_json"])
            except ValueError:
                continue
            if isinstance(payload, dict):
                out.append((r["ts_utc"], payload))
        return out

    def emit(self, run_id, type_: str, payload: dict | None = None) -> int:
        with self.tx():
            return auditlog.append(self.conn, run_id, type_, payload)

    def insert(self, table: str, cols: dict, replace: bool = False) -> int:
        names = ",".join(cols)
        marks = ",".join("?" for _ in cols)
        verb = "INSERT OR REPLACE" if replace else "INSERT"
        return self.conn.execute(f"{verb} INTO {table}({names}) VALUES ({marks})", list(cols.values())).lastrowid

    # ---- reads
    def get_run(self, run_id: str) -> sqlite3.Row:
        r = self.conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if not r:
            from .common import not_found_hint
            held = self.conn.execute("SELECT run_id FROM runs ORDER BY rowid DESC").fetchall()
            holds = (f" It holds {len(held)} run{'' if len(held) == 1 else 's'}"
                     + (f", the latest {held[0][0]}" if held else "") + ".")
            raise OpError(f"unknown run '{run_id}'{not_found_hint()}.{holds}", "run_not_found")
        return r

    def get_engagement(self, engagement_id: str) -> sqlite3.Row:
        return self.conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()

    def get_row(self, run_id: str, row_id: str) -> dict:
        r = self.conn.execute("SELECT * FROM rows WHERE run_id=? AND row_id=?", (run_id, row_id)).fetchone()
        if not r:
            raise OpError(f"run {run_id} has no row {row_id}", "row_not_found")
        return row_dict(r)

    def list_rows(self, run_id: str) -> list[dict]:
        return [row_dict(r) for r in self.conn.execute(
            "SELECT * FROM rows WHERE run_id=? ORDER BY source_index", (run_id,))]

    def run_status(self, run_id: str) -> str:
        return self.get_run(run_id)["status"]

    # ---- state changes (each includes its event)
    def set_run_status(self, run_id: str, status: str, reason: str | None = None, payload: dict | None = None):
        with self.tx():
            self.conn.execute("UPDATE runs SET status=?, updated_at=? WHERE run_id=?", (status, now_iso(), run_id))
            auditlog.append(self.conn, run_id, "run.status", {"status": status, "reason": reason, **(payload or {})})

    def update_row(self, run_id: str, row_id: str, event_type: str, payload: dict, **cols):
        bad = set(cols) - ROW_COLS
        if bad:
            raise ValueError(f"unknown row columns {bad}")
        if "evidence_ids" in cols and not isinstance(cols["evidence_ids"], str):
            cols["evidence_ids"] = json.dumps(cols["evidence_ids"])
        sets = ",".join(f"{k}=?" for k in cols) + (",updated_at=?" if cols else "updated_at=?")
        with self.tx():
            self.conn.execute(f"UPDATE rows SET {sets} WHERE run_id=? AND row_id=?",  # noqa: S608
                              [*cols.values(), now_iso(), run_id, row_id])
            auditlog.append(self.conn, run_id, event_type, {"row": row_id, **payload})

    def start_attempt(self, run_id: str, row_id: str) -> int:
        with self.tx():
            n = self.conn.execute("SELECT attempts_n FROM rows WHERE run_id=? AND row_id=?",
                                  (run_id, row_id)).fetchone()[0] + 1
            ts = now_iso()
            self.conn.execute("INSERT INTO attempts(run_id,row_id,n,started_at,outcome) VALUES (?,?,?,?,'running')",
                              (run_id, row_id, n, ts))
            self.update_row(run_id, row_id, "row.started", {"attempt": n},
                            state="running", attempts_n=n, resume_after=None)
            return n

    def settle_row(self, run_id: str, row_id: str, *, state: str, event_type: str, payload: dict,
                   outcome: str | None = None, evidence_records=(), **cols):
        """Evidence rows + row update + attempt end + event, one transaction."""
        with self.tx():
            existing = json.loads(self.conn.execute(
                "SELECT evidence_ids FROM rows WHERE run_id=? AND row_id=?", (run_id, row_id)).fetchone()[0])
            for rec in evidence_records:
                self.conn.execute(
                    "INSERT OR IGNORE INTO evidence(id,sha256,path,kind,adapter,run_id,row_id,ts_utc) VALUES (?,?,?,?,?,?,?,?)",
                    (rec["id"], rec["sha256"], rec["path"], rec["kind"], rec["adapter"], rec["run_id"],
                     rec["row_id"], rec["ts_utc"]))
                if rec["id"] not in existing:
                    existing.append(rec["id"])
            if outcome:
                self.conn.execute(
                    "UPDATE attempts SET ended_at=?, outcome=? WHERE run_id=? AND row_id=? AND outcome='running'",
                    (now_iso(), outcome, run_id, row_id))
            if evidence_records:
                cols["evidence_ids"] = existing
            self.update_row(run_id, row_id, event_type, payload, state=state, **cols)

    def charge_requests(self, run_id: str, n: int, cap=None) -> bool:
        """Add n to the run's request counter in one statement. With a cap, nothing is added (False) when the total
        would pass it, so two operations running at once can never both take the last request."""
        if n <= 0:
            return True
        if cap is None:
            cur = self.conn.execute("UPDATE runs SET requests_used=requests_used+? WHERE run_id=?", (n, run_id))
        else:
            cur = self.conn.execute("UPDATE runs SET requests_used=requests_used+? WHERE run_id=? "
                                    "AND requests_used+?<=?", (n, run_id, n, int(cap)))
        return cur.rowcount == 1


def row_dict(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["evidence_ids"] = json.loads(d["evidence_ids"] or "[]")
    d["fields"] = json.loads(d.pop("fields_json") or "{}")
    d["taxonomy"] = json.loads(d.pop("taxonomy_json") or "{}")
    return d
