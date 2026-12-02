"""Scope-proxy traffic kept as observations.

`run_shell` and the pentest tools reach the target through `ScopeProxy`. Every allowed plain-HTTP request
becomes a coverage surface with provenance `traffic` (method + path template; the query parameter names
become test cells; query values are blanked before anything is stored). HTTPS (CONNECT) is opaque, so only the
origin is counted. Inserts are rate limited: a repeated method + path template + parameter-name set touches the
database once and only bumps an in-memory counter that is written when the command ends. The proxy does not
parse responses, so no status code is recorded.
"""
from __future__ import annotations

import json
import threading
from urllib.parse import parse_qsl, urlsplit

from . import coverage, redact
from .common import OpError, data_root, now_iso
from .ops import op
from .store import Store

MAX_ENTRIES = 500             # distinct entries kept per run; more are only counted as dropped


def _clean(text: str) -> str:
    return redact.scrub(str(text))[:300]


class TrafficRecorder:
    """Passed to ScopeProxy as (part of) on_event. Never raises into the proxy."""

    def __init__(self, scope, run_id: str):
        self.scope, self.run_id = scope, run_id
        self._seen: set = set()
        self._hits: dict = {}
        self._lock = threading.Lock()
        self.dropped = 0

    def __call__(self, kind, data) -> None:
        if kind != "allowed":
            return
        try:
            self.record(str(data.get("method") or ""), str(data.get("target") or ""))
        except Exception:
            pass

    def record(self, method: str, target: str) -> None:
        method = method.upper()
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            key = ("connect", "CONNECT", _clean(f"{host.strip('[]').lower()}:{port or 443}"), "", ())
            url = None
        else:
            p = urlsplit(target)
            names = tuple(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
            key = ("http", method, _clean(p.netloc.lower()), _clean(coverage.path_template(p.path or "/")), names)
            url = target
        with self._lock:
            self._hits[key] = self._hits.get(key, 0) + 1
            if key in self._seen:
                return
            self._seen.add(key)
        self._store(key, url)

    def _store(self, key, url) -> None:
        kind, method, host, template, names = key
        store = Store(data_root())
        try:
            n = store.conn.execute("SELECT COUNT(*) FROM proxy_traffic WHERE run_id=?", (self.run_id,)).fetchone()[0]
            old = store.conn.execute("SELECT 1 FROM proxy_traffic WHERE run_id=? AND kind=? AND method=? AND host=? "
                                     "AND path_template=?", (self.run_id, kind, method, host, template)).fetchone()
            if n >= MAX_ENTRIES and not old:
                with self._lock:
                    self.dropped += 1
                return
            sid, example = None, None
            if kind == "http":
                example = coverage.blank_query(url)
                sid, _ = coverage.register_surface(store, self.scope, self.run_id, method, url, source="proxy",
                                                   example=example, provenance="traffic")
            now = now_iso()
            with store.tx():
                store.conn.execute(
                    "INSERT INTO proxy_traffic(run_id,kind,method,host,path_template,url,params,surface_id,hits,"
                    "first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,0,?,?) ON CONFLICT(run_id,kind,method,host,"
                    "path_template) DO UPDATE SET params=excluded.params, surface_id=COALESCE(surface_id, "
                    "excluded.surface_id), last_seen=excluded.last_seen",
                    (self.run_id, kind, method, _clean(host), _clean(template), example, json.dumps(
                        [_clean(x) for x in names]), sid, now, now))
        finally:
            store.close()

    def flush(self) -> None:
        """Write the counted hits. Called when the proxied command has ended."""
        with self._lock:
            hits, self._hits = self._hits, {}
        if not hits:
            return
        store = Store(data_root())
        try:
            now = now_iso()
            with store.tx():
                for (kind, method, host, template, _names), n in hits.items():
                    store.conn.execute("UPDATE proxy_traffic SET hits=hits+?, last_seen=? WHERE run_id=? AND kind=? "
                                       "AND method=? AND host=? AND path_template=?",
                                       (n, now, self.run_id, kind, method, _clean(host), _clean(template)))
        except Exception:
            pass
        finally:
            store.close()


@op(("run_id",), ("limit",),
    "Traffic that went through AIRT's scope proxy (run_shell and the pentest tools): plain-HTTP requests as "
    "method, host, path template, parameter names and hit count (query values are never stored), the HTTPS "
    "origins that were tunnelled (counted only; paths inside HTTPS are not visible), the coverage surface each "
    "request created, and how many entries were dropped by the cap. `limit` (default 50, max 200) = most recent first.")
def proxy_traffic(run_id, limit=50):
    try:
        limit = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        raise OpError("limit must be an integer", "bad_input")
    store = Store(data_root())
    try:
        store.get_run(run_id)
        rows = [dict(r) for r in store.conn.execute(
            "SELECT * FROM proxy_traffic WHERE run_id=? ORDER BY last_seen DESC, rowid DESC", (run_id,))]
        http = [{"method": r["method"], "host": r["host"], "path_template": r["path_template"],
                 "params": json.loads(r["params"] or "[]"), "example": r["url"], "surface_id": r["surface_id"],
                 "hits": r["hits"], "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
                for r in rows if r["kind"] == "http"]
        tunnels = [{"origin": "https://" + r["host"], "hits": r["hits"], "last_seen": r["last_seen"]}
                   for r in rows if r["kind"] == "connect"]
        return {"run_id": run_id, "http": redact.scrub(http[:limit]), "https_origins": redact.scrub(tunnels[:limit]),
                "http_entries": len(http), "https_origins_count": len(tunnels),
                "note": "plain-HTTP requests became coverage surfaces with provenance `traffic`; HTTPS tunnels are "
                        "counted by origin only"}
    finally:
        store.close()
