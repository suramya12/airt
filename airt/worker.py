"""Background run loop: single worker per run, heartbeat, pause/stop, interrupted-attempt recovery."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import credentials, decisions, evidence, redact
from .browser.adapter import ADAPTER, BrowserSession
from .browser.journeys import Cancelled, load_journeys
from .checklist import mapping
from .checks import REGISTRY
from .checks.env import CheckEnv
from .common import OpError, data_root as default_data_root, kit_root, now_iso, projects_dir
from .scope import load_manifest
from .store import Store, connect

STALE_S = 30
HEARTBEAT_S = 5


def pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    if os.name == "nt":
        import ctypes

        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = ctypes.c_void_p
        h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        code = ctypes.c_ulong()
        ok = k32.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(code))
        k32.CloseHandle(ctypes.c_void_p(h))
        return bool(ok) and code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def lock_holder_active(row) -> bool:
    return bool(row) and (time.time() - row["heartbeat"] < STALE_S or pid_alive(row["pid"]))


# How long run_worker waits for a worker that dies at once, so the caller sees the crash in the answer. A worker
# that dies later shows in `status` and `waiting`.
START_WAIT = 2.0


def _log_path(run_id: str) -> Path:
    p = default_data_root() / "logs"
    p.mkdir(parents=True, exist_ok=True)
    return p / f"{run_id}.log"


def last_worker_error(store: Store, run_id: str):
    row = store.conn.execute("SELECT type,payload_json FROM events WHERE run_id=? "
                             "AND type IN ('worker.claimed','worker.crashed') ORDER BY id DESC LIMIT 1",
                             (run_id,)).fetchone()
    return json.loads(row["payload_json"]) if row and row["type"] == "worker.crashed" else None


def spawn_worker(store: Store, run_id: str, headed: bool = False) -> dict:
    """Atomically claim the worker slot and start a detached worker. Idempotent."""
    status = store.get_run(run_id)["status"]
    if status in ("finished", "stopped"):
        raise OpError(f"run {run_id} is {status}; start a new run to assess again", "run_not_runnable")
    with store.tx():
        row = store.conn.execute("SELECT * FROM workers WHERE run_id=?", (run_id,)).fetchone()
        if lock_holder_active(row):
            return {"status": "already_running", "pid": row["pid"], "run_id": run_id}
        cmd = [sys.executable, "-m", "airt", "--data-root", str(default_data_root()),
               "worker", "--run", run_id, "--foreground"]
        if headed:
            cmd.append("--headed")
        env = dict(os.environ, PYTHONPATH=str(kit_root()), AIRT_KIT_ROOT=str(kit_root()),
                   AIRT_DATA_ROOT=str(default_data_root()), AIRT_PROJECTS_DIR=str(projects_dir()))
        kw = {}
        if os.name == "nt":
            kw["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        with open(_log_path(run_id), "ab") as log:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    cwd=str(kit_root()), env=env, **kw)
        # The claim row carries the pid we spawned. On Windows the venv python.exe is a launcher whose
        # child is the real worker, so the worker also accepts a claim made by its parent pid.
        store.conn.execute("INSERT OR REPLACE INTO workers(run_id,pid,heartbeat,started_at) VALUES (?,?,?,?)",
                           (run_id, proc.pid, time.time(), now_iso()))
        attempt = store.emit(run_id, "worker.spawned", {"pid": proc.pid})
    try:
        rc = proc.wait(timeout=START_WAIT)
    except subprocess.TimeoutExpired:
        row = store.conn.execute("SELECT pid FROM workers WHERE run_id=?", (run_id,)).fetchone()
        return {"status": "started", "pid": row["pid"] if row else proc.pid, "run_id": run_id}
    if rc == 0:
        status = store.run_status(run_id)
        return {"status": "idle" if status == "running" else status, "pid": proc.pid, "run_id": run_id}
    with store.tx():
        # A retry may have started while this caller was waiting. Inspect only this launch.
        row = store.conn.execute("SELECT type,payload_json FROM events WHERE run_id=? AND id>? "
                                 "AND type IN ('worker.crashed','worker.spawned') ORDER BY id LIMIT 1",
                                 (run_id, attempt)).fetchone()
        error = {"code": "worker_exit", "message": f"worker exited with code {rc}"}
        if row and row["type"] == "worker.crashed":
            error = json.loads(row["payload_json"])
        elif not row:
            store.emit(run_id, "worker.crashed", error)
        store.conn.execute("DELETE FROM workers WHERE run_id=? AND pid=?", (run_id, proc.pid))
    return {"status": "crashed", "error": error, "run_id": run_id, "pid": proc.pid}


class Worker:
    def __init__(self, run_id: str, headed=False, until_idle=False):
        self.run_id, self.headed, self.until_idle = run_id, headed, until_idle
        self.store = Store(default_data_root())
        self.pending: dict[str, dict] = {}   # row_id -> in-memory state of a waiting row
        self._hb_stop = threading.Event()

    def log(self, msg: str):
        print(f"[{now_iso()}] {redact.scrub(msg)}", flush=True)

    def _is_gated(self, row) -> bool:
        return row["route"] == "live" and row["check_id"] in self._gated_checks

    def _waits_on_decision(self, row) -> bool:
        return row["state"] == "waiting" and row["row_id"] not in self.pending and self._is_gated(row)

    # ---- lock + heartbeat
    def acquire(self):
        s = self.store
        with s.tx():
            row = s.conn.execute("SELECT * FROM workers WHERE run_id=?", (self.run_id,)).fetchone()
            mine = row and (row["pid"] in (os.getpid(), os.getppid()))
            if row and not mine and lock_holder_active(row):
                raise OpError(f"another worker (pid {row['pid']}) holds run {self.run_id}", "already_running")
            s.conn.execute("INSERT OR REPLACE INTO workers(run_id,pid,heartbeat,started_at) VALUES (?,?,?,?)",
                           (self.run_id, os.getpid(), time.time(), now_iso()))
            s.emit(self.run_id, "worker.claimed", {"pid": os.getpid()})

    def _heartbeat(self):
        conn = connect(default_data_root())
        while not self._hb_stop.wait(HEARTBEAT_S):
            try:
                conn.execute("UPDATE workers SET heartbeat=? WHERE run_id=? AND pid=?",
                             (time.time(), self.run_id, os.getpid()))
            except Exception:
                pass
        conn.close()

    def release(self):
        self._hb_stop.set()
        try:
            self.store.conn.execute("DELETE FROM workers WHERE run_id=? AND pid=?", (self.run_id, os.getpid()))
        except Exception:
            pass

    # ---- recovery
    def recover(self):
        s = self.store
        with s.tx():
            running = s.conn.execute("SELECT run_id,row_id FROM attempts WHERE run_id=? AND outcome='running'",
                                     (self.run_id,)).fetchall()
            for r in running:
                s.conn.execute("UPDATE attempts SET ended_at=?, outcome='interrupted' WHERE run_id=? AND row_id=? "
                               "AND outcome='running'", (now_iso(), r["run_id"], r["row_id"]))
                s.update_row(r["run_id"], r["row_id"], "row.interrupted", {"reason": "worker restarted"},
                             state="interrupted", resume_after=None)
        if running:
            self.log(f"recovered {len(running)} interrupted attempt(s)")

    # ---- loop
    def run(self) -> int:
        s = self.store
        run = s.get_run(self.run_id)
        self.acquire()
        try:
            eng = s.get_engagement(run["engagement_id"])
            scope = load_manifest(eng["manifest_path"])
            if scope.digest != run["manifest_digest"]:
                reason = "manifest changed since the run was created"
                s.emit(self.run_id, "worker.refused", {"reason": reason})
                raise OpError(reason, "stale_manifest")
            self._gated_checks = {cid for cid, c in mapping.load_checks().items() if c.get("decision")}
            threading.Thread(target=self._heartbeat, daemon=True).start()
            return self._run(run, eng, scope)
        except Exception as exc:
            error = {"code": exc.code if isinstance(exc, OpError) else "worker_error",
                     "message": redact.scrub(str(exc) or type(exc).__name__)}
            s.emit(self.run_id, "worker.crashed", error)
            self.log(f"worker error [{error['code']}]: {error['message']}")
            return 2
        finally:
            self.release()

    def _run(self, run, eng, scope) -> int:
        s = self.store
        project_dir = projects_dir() / eng["project"]
        alias = run["account_alias"]
        journeys, secrets = {}, {}
        if alias:
            journeys = load_journeys(project_dir)
            profile = credentials.load_profile(run["credential_profile"], project_dir)
            secrets = credentials.resolve(profile, alias)
        scope.requests_used = self._budget_synced = run["requests_used"]
        s.emit(self.run_id, "worker.started", {"pid": os.getpid(), "headed": self.headed,
                                                "until_idle": self.until_idle})
        self.recover()
        if s.run_status(self.run_id) in ("created", "interrupted", "stopped"):
            s.set_run_status(self.run_id, "running", "worker started")
        session = BrowserSession(s, scope, self.run_id, eng["id"], headless=not self.headed,
                                 anonymous=not alias).start()
        cancel = lambda: s.run_status(self.run_id) == "stopping"  # noqa: E731
        env_base = dict(scope=scope, session=session, secrets=secrets, account_alias=alias,
                        run_id=self.run_id, data_root=s.data_root, journeys=journeys, cancel_check=cancel)
        outcome = "idle"
        try:
            while True:
                status = s.run_status(self.run_id)
                if status == "stopping":
                    self._stop(session)
                    outcome = "stopped"
                    break
                if status == "paused":
                    if self.until_idle:
                        outcome = "paused"
                        break
                    time.sleep(1)
                    continue
                ok, why = scope.check_window()
                if not ok:
                    s.set_run_status(self.run_id, "paused", why)
                    s.emit(self.run_id, "scope.window_closed", {"reason": why})
                    outcome = "paused"
                    break
                rows = s.list_rows(self.run_id)
                now = datetime.now(timezone.utc)
                if self._gate_pass(rows, scope, env_base):
                    continue
                due = [r for r in rows if r["state"] == "waiting" and r["row_id"] in self.pending
                       and datetime.fromisoformat(r["resume_after"].replace("Z", "+00:00")) <= now]
                if due:
                    self._finish_waiting(due[0], CheckEnv(row_id=due[0]["row_id"], **env_base), scope)
                    continue
                queued = [r for r in rows if r["state"] == "queued" and r["route"] == "live"
                          and not self._is_gated(r)]
                if queued:
                    queued.sort(key=lambda r: (r["check_id"] != "session-timeout", r["source_index"]))
                    self._execute(queued[0], CheckEnv(row_id=queued[0]["row_id"], **env_base), scope)
                    continue
                if any(r["state"] == "waiting" and not self._waits_on_decision(r) for r in rows):
                    time.sleep(1)
                    continue
                break
            if outcome == "idle":
                rows = s.list_rows(self.run_id)
                left = [r for r in rows if r["state"] == "interrupted"]
                on_analyst = [r["row_id"] for r in rows if self._waits_on_decision(r)]
                if on_analyst:
                    outcome = "idle_waiting_on_analyst"
                    s.emit(self.run_id, "worker.idle_waiting_on_analyst", {"rows": on_analyst})
                else:
                    # The worker ending is not the run ending while the model can still test: an autonomous run
                    # stays active until the analyst stops it or complete_run says coverage is done.
                    open_work = scope.autonomous or bool(scope.model_requests.get("enabled"))
                    final = "interrupted" if left else "active" if open_work else "finished"
                    s.set_run_status(self.run_id, final, "no runnable rows left",
                                     {"interrupted_rows": [r["row_id"] for r in left]})
        finally:
            s.conn.execute("UPDATE runs SET worker_ended_at=? WHERE run_id=?", (now_iso(), self.run_id))
            session.close()
            s.emit(self.run_id, "worker.exited", {"pid": os.getpid(), "outcome": outcome})
        self.log(f"worker exit ({outcome})")
        return 0

    def _gate_pass(self, rows, scope, env_base) -> bool:
        """Service rows that need an analyst decision. True if something changed or ran (re-list rows).
        Rows waiting on a decision never block other rows."""
        s = self.store
        for r in rows:
            if not self._is_gated(r) or r["state"] not in ("queued", "waiting") or r["row_id"] in self.pending:
                continue
            run = s.get_run(self.run_id)
            outcome, d, why = decisions.gate(s, run, r, scope)
            if outcome == "approved":
                self.log(f"{r['row_id']}: decision {d['id']} verified; running")
                self._execute(r, CheckEnv(row_id=r["row_id"], **env_base), scope)
                return True
            if outcome == "declined":
                s.settle_row(self.run_id, r["row_id"], state="finished", event_type="row.finished",
                             payload={"verdict": "not_assessed", "reason": "decision declined by analyst",
                                      "decision_id": d["id"]},
                             verdict="not_assessed", reason="decision declined by analyst", needs=None,
                             tool=f"{r['check_id']} v{r['check_version']}", finished_at=now_iso(), resume_after=None)
                self.log(f"{r['row_id']}: decision {d['id']} declined; row not assessed")
                return True
            needs = f"decision {d['id']}"
            if r["state"] != "waiting" or r["needs"] != needs:
                s.settle_row(self.run_id, r["row_id"], state="waiting", event_type="row.waiting",
                             payload={"needs": needs, "decision_id": d["id"], **({"rejected": why} if why else {})},
                             needs=needs, resume_after=None)
                self.log(f"{r['row_id']}: waiting on {needs}")
                return True
            if why:
                return True   # a rejection changed decision state; look again
        return False

    def _stop(self, session):
        s = self.store
        cancelled = []
        for r in s.list_rows(self.run_id):
            if r["state"] in ("waiting", "running"):
                s.settle_row(self.run_id, r["row_id"], state="interrupted", event_type="row.cancelled",
                             payload={"reason": "run stopped"}, outcome="cancelled", resume_after=None)
                cancelled.append(r["row_id"])
        uncancellable = []
        try:
            session.close()
        except Exception as e:
            uncancellable.append(f"browser close failed: {type(e).__name__}")
        self.pending.clear()
        s.set_run_status(self.run_id, "stopped", "stop requested",
                         {"cancelled_rows": cancelled, "uncancellable": uncancellable})

    def _execute(self, row, env: CheckEnv, scope):
        s, rid = self.store, row["row_id"]
        s.start_attempt(self.run_id, rid)
        self.log(f"{rid} {row['check_id']}: start")
        impl = REGISTRY.get(row["check_id"])
        try:
            if impl is None:
                res = {"verdict": "inconclusive", "reason": f"check '{row['check_id']}' has no implementation",
                       "observation": {}, "route": None, "build": None, "account_alias": env.account_alias,
                       "needs": "implementation pending", "artifacts": []}
            elif "run" in impl:
                res = impl["run"](env)
            else:
                out = impl["start"](env)
                if out.get("waiting"):
                    self.pending[rid] = out["state"]
                    s.settle_row(self.run_id, rid, state="waiting", event_type="row.waiting",
                                 payload={"resume_after": out["resume_after"]}, resume_after=out["resume_after"])
                    self.log(f"{rid}: waiting until {out['resume_after']}")
                    self._sync_budget(scope)
                    return
                res = out
        except Cancelled:
            s.settle_row(self.run_id, rid, state="interrupted", event_type="row.cancelled",
                         payload={"reason": "run stopping"}, outcome="cancelled")
            return
        except Exception as e:
            res = {"verdict": "inconclusive", "reason": redact.scrub(f"check error: {type(e).__name__}: {e}"),
                   "observation": {"error": type(e).__name__}, "route": None, "build": None,
                   "account_alias": env.account_alias, "needs": "inspect the worker log", "artifacts": []}
            self._settle(row, env, res, "error")
            self._sync_budget(scope)
            return
        self._settle(row, env, res, "completed")
        self._sync_budget(scope)

    def _finish_waiting(self, row, env: CheckEnv, scope):
        rid = row["row_id"]
        st = self.pending.pop(rid)
        try:
            res = REGISTRY[row["check_id"]]["finish"](env, st)
            self._settle(row, env, res, "completed")
        except Cancelled:
            self.store.settle_row(self.run_id, rid, state="interrupted", event_type="row.cancelled",
                                  payload={"reason": "run stopping"}, outcome="cancelled")
        except Exception as e:
            res = {"verdict": "inconclusive", "reason": redact.scrub(f"check error: {type(e).__name__}: {e}"),
                   "observation": {"error": type(e).__name__}, "route": None, "build": None,
                   "account_alias": env.account_alias, "needs": "inspect the worker log", "artifacts": []}
            self._settle(row, env, res, "error")
        self._sync_budget(scope)

    def _settle(self, row, env: CheckEnv, res: dict, outcome: str):
        s = self.store
        rec = evidence.store_json(
            s.data_root, res["observation"], adapter=ADAPTER, run_id=self.run_id, row_id=row["row_id"],
            environment=env.scope.environment, build=res.get("build"), account_alias=res["account_alias"],
            extra={"check_id": row["check_id"], "check_version": row["check_version"], "verdict": res["verdict"],
                   "reason": res["reason"], "route": res.get("route")})
        recs = [rec] + res.get("artifacts", [])
        s.settle_row(self.run_id, row["row_id"], state="finished", event_type="row.finished",
                     payload={"verdict": res["verdict"], "reason": res["reason"], "evidence": rec["id"]},
                     outcome=outcome, evidence_records=recs, verdict=res["verdict"], reason=res["reason"],
                     needs=res.get("needs"), tool=f"{row['check_id']} v{row['check_version']}",
                     finished_at=now_iso(), resume_after=None)
        if res.get("build"):
            s.conn.execute("UPDATE runs SET build=? WHERE run_id=? AND build IS NULL", (res["build"], self.run_id))
        self.log(f"{row['row_id']} {row['check_id']}: {res['verdict']}")

    def _sync_budget(self, scope):
        """Add what this worker sent since the last sync; never overwrite what another operation added."""
        self.store.charge_requests(self.run_id, scope.requests_used - self._budget_synced)
        self._budget_synced = scope.requests_used


def main_worker(run_id: str, headed=False, until_idle=False) -> int:
    w = Worker(run_id, headed, until_idle)
    try:
        return w.run()
    except OpError as e:
        w.log(f"worker error [{e.code}]: {e}")
        return 2
    finally:
        w.store.close()
