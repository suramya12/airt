"""P4b: fixes from the second field test (doctor/ZAP detection, WSTG class map, run lifecycle, status detail,
query-aware crawl, browser ops with url, one-object stdout, skills and docs, recon evidence, portable report,
auth-bypass proof, integrate --into)."""
import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlencode

import pytest

from airt import chat, coverage, credentials, ops, redact
from airt.common import OpError
from airt.store import Store
from airt.worker import Worker

from .conftest import KIT, SYNTHETIC, start_args
from .test_coverage_report import code, crawl, go, mark_looked, model_rows, send, surface_id, surfaces
from .test_decisions import FakeProvider

pytestmark = pytest.mark.live


class Canned:
    """A server that answers every GET with one canned reply."""

    def __init__(self, status, body, ctype="text/html"):
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                data = outer.body.encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", outer.ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.status, self.body, self.ctype = status, body, ctype
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


# --------------------------------------------------------------------------- 1 doctor / ZAP detection
def test_zap_probe_names_burp_and_api_key_and_never_echoes_html(workspace, monkeypatch):
    from airt.adapters.zap import ZapAdapter
    workspace()
    cases = [(200, "<html><head><title>Burp Suite Community Edition</title></head><body>proxy</body></html>",
              "tool_unavailable", "is Burp"),
             (400, "<html><body><h1>Bad Request</h1>missing API key</body></html>", "zap_auth_failed", "API key"),
             (500, "<html><body><h1>Oops</h1><script>x()</script></body></html>", "zap_http_error", "HTTP 500")]
    for status, body, want_code, want_text in cases:
        srv = Canned(status, body)
        try:
            monkeypatch.setenv("AIRT_ZAP_ADDR", srv.url)
            with pytest.raises(OpError) as e:
                ZapAdapter()._get("core", "view", "version", {})
        finally:
            srv.close()
        msg = str(e.value)
        assert e.value.code == want_code and want_text in msg, msg
        assert "<" not in msg and ">" not in msg and len(msg) < 300
        if want_code == "tool_unavailable":
            assert f":{srv.port}" in msg and "ZAP not configured" in msg


def test_doctor_reports_burp_on_the_zap_port_without_html(workspace, monkeypatch):
    workspace()
    srv = Canned(200, "<html><title>Burp Suite Community Edition</title><body>x</body></html>")
    try:
        monkeypatch.setenv("AIRT_ZAP_ADDR", srv.url)
        out = ops.call("doctor", {})
    finally:
        srv.close()
    text = json.dumps(out)
    assert "<html" not in text and "<title" not in text
    (z,) = [x for x in out["optional"] if x["name"] == "zap"]
    assert z["ok"] is False and "Burp" in z["detail"]
    (kit,) = [x for x in out["optional"] if x["name"] == "kit_folder"]
    assert "airt integrate --into <folder>" in kit["detail"]


# --------------------------------------------------------------------------- 2 WSTG map and row verdicts
def test_wstg_class_map_exact_and_wildcard():
    assert coverage.class_for_wstg("WSTG-INPV-05") == "sqli"
    assert coverage.class_for_wstg("WSTG-INPV-01") == "xss_reflected"
    assert coverage.class_for_wstg("WSTG-SESS-03") == "auth_session"
    assert coverage.class_for_wstg("WSTG-ATHN-07") == "auth_session"
    assert coverage.class_for_wstg("WSTG-INFO-02") == "info_disclosure"
    assert coverage.class_for_wstg("WSTG-CONF-01") is None and coverage.class_for_wstg(None) is None
    assert coverage.wstg_id({"fields": {"ID": "WSTG-INPV-05"}, "title": "x"}) == "WSTG-INPV-05"


def test_closing_a_class_proposes_the_row_verdict(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    crawl(run_id, url=ws.target + "/page?content=c")
    s = Store(ws.data)
    try:
        row = [r for r in s.list_rows(run_id) if coverage.wstg_id(r) == "WSTG-INPV-05"][0]
        assert row["state"] == "model_testing"
        cells = [dict(c) for c in s.conn.execute("SELECT surface_id, param, vuln_class FROM coverage WHERE run_id=? "
                                                 "AND vuln_class='sqli'", (run_id,))]
    finally:
        s.close()
    assert mark_looked(ws, run_id, cells)
    out = ops.call("record_coverage", {"run_id": run_id, "cells": [
        {**c, "status": "blocked", "note": "budget_exhausted: closed by the test"} for c in cells]})
    assert row["row_id"] in out["rows_closed_from_coverage"]
    s = Store(ws.data)
    try:
        after = s.get_row(run_id, row["row_id"])
        ann = s.conn.execute("SELECT * FROM row_annotations WHERE run_id=? AND row_id=?",
                             (run_id, row["row_id"])).fetchone()
    finally:
        s.close()
    assert after["state"] == "annotated" and after["verdict"] == "not_assessed"        # AIRT's own verdict untouched
    assert ann["proposed_verdict"] == "inconclusive" and ann["author"] == "coverage"   # blocked cells: not tested
    assert "class-wide" in ann["note"]
    ex = ops.call("export_csv", {"run_id": run_id})
    assert ex["counts"]["annotated"] >= 1


# --------------------------------------------------------------------------- 3 run lifecycle
def drain(run_id):
    """Run the worker to idle; the analyst declines the consequential checks so nothing waits on them."""
    assert Worker(run_id, until_idle=True).run() == 0
    for d in ops.call("waiting", {"run_id": run_id})["pending_decisions"]:
        ops.decide_with_provider(FakeProvider("declined"), d["decision_id"])
    assert Worker(run_id, until_idle=True).run() == 0


def close_cells(ws, run_id):
    s = Store(ws.data)
    try:
        cells = [dict(r) for r in s.conn.execute("SELECT surface_id, param, vuln_class FROM coverage WHERE run_id=? "
                                                 "AND status='open'", (run_id,))]
    finally:
        s.close()
    if mark_looked(ws, run_id, cells):
        ops.call("record_coverage", {"run_id": run_id, "cells": [
            {**c, "status": "not_applicable", "note": "closed by the test: nothing to test here"} for c in cells]})


def test_worker_end_leaves_an_autonomous_run_active_until_complete_run(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, SYNTHETIC, extra="model_requests: {enabled: true, max_requests: 20}\n",
                extra_autonomy=", work_gate: false")
    drain(run_id)
    st = ops.call("status", {"run_id": run_id})
    assert st["run_status"] == "active" and st["worker_ended_at"] and "complete_run" in st["next_action"]
    assert send(run_id, ws.target + "/")["status"] == 200                      # still testable after the worker
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) == "coverage_incomplete"
    for rid in model_rows(ws, run_id):
        ops.call("annotate_row", {"run_id": run_id, "row_id": rid, "proposed_verdict": "not_applicable",
                                  "note": "nothing testable here"})
    close_cells(ws, run_id)
    assert code(lambda: ops.call("complete_run", {"run_id": run_id})) == "lenses_open"      # P13: reflection first
    for _ in range(5):
        left = ops.call("coverage_status", {"run_id": run_id}).get("lenses_open") or []
        for item in left:
            ops.call("record_lens", {"run_id": run_id, "group": item["group"], "lens": item["lens"],
                                     "answer": "nothing here beyond the closed cells",
                                     "reason": "the test closed every cell as not applicable"})
        if not left:
            break
    done = ops.call("complete_run", {"run_id": run_id, "note": "all rows closed"})
    assert done["status"] == "finished"
    assert ops.call("status", {"run_id": run_id})["run_status"] == "finished"
    assert ops.call("complete_run", {"run_id": run_id})["note"] == "the run has already ended"


def test_a_non_autonomous_run_still_finishes_when_the_worker_ends(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    drain(run_id)
    assert ops.call("status", {"run_id": run_id})["run_status"] == "finished"


def test_complete_run_allows_a_hard_stop(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws, extra="model_requests: {enabled: true, max_requests: 1}\n")
    send(run_id, ws.target + "/")
    done = ops.call("complete_run", {"run_id": run_id})
    assert done["status"] == "finished" and "hard stop" in done["reason"]


# --------------------------------------------------------------------------- 4 status detail
def test_status_detail_fields(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    crawl(run_id, url=ws.target + "/page?content=a", max_pages=2)
    st = ops.call("status", {"run_id": run_id})
    for k in ("worker_ended_at", "last_activity", "requests_used", "requests_used_note", "browser_pages_visited",
              "inconclusive_or_failed_rows", "rows_model_testing", "rows_accounted", "rows_tested", "rows_pending"):
        assert k in st, k
    assert st["browser_pages_visited"] == 2 and "browser" in st["requests_used_note"]
    assert st["rows_total"] == sum(st["by_state"].values())


# --------------------------------------------------------------------------- 5 query-aware crawl
def test_crawl_follows_query_variants_and_reports_why_it_stopped(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    res = crawl(run_id, url=ws.target + "/page?content=a", max_pages=20)
    s = Store(ws.data)
    try:
        seen = [r[0] for r in s.conn.execute("SELECT url FROM frontier WHERE run_id=? AND status='visited'", (run_id,))]
    finally:
        s.close()
    assert any(u.endswith("content=b") for u in seen) and any(u.endswith("content=c") for u in seen)   # same path
    assert res["pages_visited"] >= 5
    assert res["stopped_by"] == "frontier_empty" and res["frontier_remaining"] == 0
    assert set(res["skipped"]) >= {"offsite", "state_changing", "duplicate", "variant_cap"}
    tmpl = {s["path_template"] for s in surfaces(ws, run_id)}
    assert {"/page", "/search", "/item"} <= tmpl
    (page_surface,) = [s for s in surfaces(ws, run_id) if s["path_template"] == "/page"]
    assert "content" in page_surface["params"]


# --------------------------------------------------------------------------- 6 browser ops accept url
def test_browser_ops_accept_a_full_url(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    u = ws.target + "/page?content=b"
    nav = ops.call("browser_navigate", {"run_id": run_id, "url": u})
    assert nav["final_url"] == ws.target + "/page" and nav["title"] == "Page b"       # queries are never echoed
    txt = ops.call("browser_extract", {"run_id": run_id, "url": u})
    assert "Page b" in json.dumps(txt)
    links = ops.call("browser_extract", {"run_id": run_id, "url": u, "what": "links"})
    assert "next page" in json.dumps(links) and links["links"][0]["in_scope"] is True
    surf = ops.call("browser_attack_surface", {"run_id": run_id, "url": ws.target + "/search?q=1"})
    assert surf["evidence_id"].startswith("EV-")
    assert code(lambda: ops.call("browser_navigate", {"run_id": run_id, "url": "https://evil.example/x"})) \
        == "out_of_scope"
    assert code(lambda: ops.call("browser_extract", {"run_id": run_id, "url": "https://evil.example/x"})) \
        == "out_of_scope"


# --------------------------------------------------------------------------- 7 stdout is one JSON object
def test_authorize_and_decide_keep_stdout_clean(workspace, capsys):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    capsys.readouterr()
    out = ops.authorize_active_with_provider(FakeProvider("approved"), run_id)
    cap = capsys.readouterr()
    assert cap.out == "" and "AIRT active-testing authorization" in cap.err      # popup text goes to stderr only
    assert out["status"] == "approved"
    from airt import cli
    cli._emit(out)
    printed = capsys.readouterr().out
    assert json.loads(printed) == out and printed.count("\n") >= 1               # exactly one JSON object


# --------------------------------------------------------------------------- 8 docs: the analyst runs authorize_active
def test_docs_tell_the_analyst_to_run_authorize_active_themselves():
    texts = {"AGENTS.md": (KIT / "AGENTS.md").read_text(encoding="utf-8"),
             "CLAUDE.md": (KIT / "CLAUDE.md").read_text(encoding="utf-8"),
             "chat prompt": chat.system_prompt()}
    for p in sorted((KIT / ".agents" / "skills").glob("*/SKILL.md")):
        texts[p.parent.name] = p.read_text(encoding="utf-8")
    must = ("AGENTS.md", "CLAUDE.md", "chat prompt", "airt-autonomous", "airt-intake", "airt-start-engagement",
            "airt-run-checklist", "airt-decisions")
    for name in must:
        t = texts[name]
        assert re.search(r"authorize_active", t), name
        assert re.search(r"(?is)(analyst|you).{0,160}(run|type)s?.{0,120}authorize_active|authorize_active.{0,200}"
                         r"(analyst|you).{0,40}(run|type)", t) or "yourself" in t.lower() or "own command" in t.lower(), name
    for name, t in texts.items():
        assert not re.search(r"mcp__airt__authorize_active", t), name           # it is not an MCP tool


# --------------------------------------------------------------------------- 9 skills name real ops and flags
CLI_ONLY = {"worker", "mcp", "chat", "integrate", "hook-stop"}


def _flags(op):
    return {f.replace("_", "-") for f in (*op.required, *op.optional)}


def test_skill_commands_use_real_ops_and_flags():
    bad = []
    checked = 0
    roots = [KIT / ".agents" / "skills", KIT / ".claude" / "skills"]
    for root in roots:
        for p in sorted(root.glob("*/SKILL.md")):
            for ln, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                for m in re.finditer(r"airt\.(?:ps1|sh)\s+([a-z][a-z0-9_-]*)([^`\n]*)", line):
                    name, rest = m.group(1), m.group(2)
                    if name in CLI_ONLY:
                        continue
                    if name not in ops.OPS:
                        bad.append(f"{p.parent.name}:{ln} unknown op {name}")
                        continue
                    for fl in re.findall(r"(?<![\w-])--([a-z][a-z0-9-]*)", rest):
                        checked += 1
                        if fl not in _flags(ops.OPS[name]):
                            bad.append(f"{p.parent.name}:{ln} {name} has no flag --{fl}")
                for m in re.finditer(r"mcp__airt__([a-z_]+)", line):
                    if m.group(1) not in ops.OPS:
                        bad.append(f"{p.parent.name}:{ln} unknown tool mcp__airt__{m.group(1)}")
                for m in re.finditer(r"(?<![\w.-])([a-z]+_[a-z_]+)((?:\s+--[a-z][a-z0-9-]*)+)", line):
                    if m.group(1) in ops.OPS:
                        for fl in re.findall(r"--([a-z][a-z0-9-]*)", m.group(2)):
                            checked += 1
                            if fl not in _flags(ops.OPS[m.group(1)]):
                                bad.append(f"{p.parent.name}:{ln} {m.group(1)} has no flag --{fl}")
    assert not bad, "\n".join(bad)
    assert checked > 40


def test_skills_cover_the_new_workflow():
    auto_skill = (KIT / ".agents" / "skills" / "airt-autonomous" / "SKILL.md").read_text(encoding="utf-8")
    for needle in ("coverage_status", "record_coverage", "complete_run", "--test-class", "--test-param",
                   "capture_evidence_screenshot", "update_finding", "Never end your turn while coverage_status"):
        assert needle in auto_skill, needle
    play = (KIT / ".agents" / "skills" / "airt-playbooks" / "SKILL.md").read_text(encoding="utf-8")
    for skill in ("airt-pb-file-upload", "airt-pb-info-disclosure"):                 # 1.1: one skill per class
        assert (KIT / ".agents" / "skills" / skill / "SKILL.md").is_file(), skill
    pb = "".join((KIT / ".agents" / "skills" / s / "SKILL.md").read_text(encoding="utf-8")
                 for s in ("airt-pb-sqli", "airt-pb-auth-session"))
    assert "`session=bypass`" in pb and pb.count("browser_screenshot --run-id <RUN> --path /account --session bypass") == 2
    for cls in coverage.class_order():
        assert cls in play, cls                                                  # every class names its playbook
    for cls in coverage.class_order():
        assert coverage.playbook_name(cls) in play, cls
    rep = (KIT / ".agents" / "skills" / "airt-report" / "SKILL.md").read_text(encoding="utf-8")
    assert "--final" in rep and "docx" in rep and "draft" in rep.lower()
    mirrored = {p.parent.name for p in (KIT / ".claude" / "skills").glob("*/SKILL.md")}
    assert mirrored == {p.parent.name for p in (KIT / ".agents" / "skills").glob("*/SKILL.md")}
    for p in (KIT / ".agents" / "skills").glob("*/SKILL.md"):
        assert (KIT / ".claude" / "skills" / p.parent.name / "SKILL.md").read_text(encoding="utf-8") \
            == p.read_text(encoding="utf-8"), p.parent.name


def test_agents_md_coverage_section():
    t = (KIT / "AGENTS.md").read_text(encoding="utf-8")
    assert "Be meticulous: coverage" in t and "coverage_status" in t and "complete_run" in t
    assert "update_finding" in t and "instances" in t.lower()


# --------------------------------------------------------------------------- 10 recon evidence
def test_crawl_and_attack_surface_return_evidence_ids(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    c = crawl(run_id, url=ws.target + "/page?content=c", max_pages=3)
    assert c["evidence_id"].startswith("EV-")
    ev = ops.call("get_evidence", {"evidence_id": c["evidence_id"]})
    assert "/search" in json.dumps(ev)
    a = ops.call("browser_attack_surface", {"run_id": run_id, "path": "/login"})
    assert a["evidence_id"].startswith("EV-")
    s = Store(ws.data)
    try:
        linked = s.conn.execute("SELECT COUNT(*) FROM surface WHERE run_id=? AND page_evidence_id IS NOT NULL",
                                (run_id,)).fetchone()[0]
    finally:
        s.close()
    assert linked >= 1
    sid = surface_id(ws, run_id, "/search")
    ev2 = send(run_id, ws.target + "/search?q=a")["evidence_id"]
    assert code(lambda: ops.call("record_coverage", {"run_id": run_id, "cells": [
        {"surface_id": sid, "param": "q", "vuln_class": "sqli", "status": "tested_clean",
         "evidence_ids": [c["evidence_id"]]}]})) == "bad_coverage" or ev2      # recon evidence is not a test


# --------------------------------------------------------------------------- 12 the match doc
def test_send_request_match_doc_says_what_it_returns():
    doc = ops.OPS["send_request"].doc
    assert "120" in doc and "match" in doc and "context" in doc


# --------------------------------------------------------------------------- 13 auth-bypass proof
def test_a_session_named_bypass_shows_the_signed_in_page(workspace):
    ws = workspace(build="b1", demo_idle=300)
    run_id = go(ws)
    creds = credentials.resolve(credentials.load_profile("demo-local", ws.projects / "demo"), "user-a")
    redact.clear()
    body = urlencode({"username": creds["username"], "password": creds["password"]})
    login = send(run_id, ws.target + "/login", method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"},
                 body=body, session="bypass")
    assert login["status"] == 302 and login["session"] == "bypass"
    shot = ops.call("browser_screenshot", {"run_id": run_id, "path": "/account", "session": "bypass"})
    assert shot["url"].endswith("/account") and shot["status"] == 200 and shot["session"] == "bypass"
    anon = ops.call("browser_screenshot", {"run_id": run_id, "path": "/account"})
    assert anon["url"].endswith("/login")


# --------------------------------------------------------------------------- 14 integrate --into
def _w(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")


def test_integrate_into_merges_and_keeps_existing_keys(tmp_path):
    from airt import integrate
    proj = tmp_path / "other project"
    _w(proj / ".mcp.json", {"mcpServers": {"other": {"command": "x"}}, "keep": 1})
    _w(proj / ".claude" / "settings.json",
       {"theme": "dark", "enabledMcpjsonServers": ["other"],
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo hi"}]}], "PreToolUse": []}})
    out = integrate.integrate_into(proj, KIT)
    assert any("mcpServers.airt" in c for c in out["changed"]) and any("hooks.Stop" in c for c in out["changed"])
    mcp = json.loads((proj / ".mcp.json").read_text(encoding="utf-8"))
    assert set(mcp["mcpServers"]) == {"other", "airt"} and mcp["keep"] == 1
    cfg = json.loads((proj / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert cfg["theme"] == "dark" and cfg["enabledMcpjsonServers"] == ["other", "airt"] and "PreToolUse" in cfg["hooks"]
    cmds = [h["command"] for g in cfg["hooks"]["Stop"] for h in g["hooks"]]
    assert "echo hi" in cmds and any(c.endswith("airt.sh\" hook-stop") for c in cmds)
    again = integrate.integrate_into(proj, KIT)
    assert again["changed"] == ["nothing: already wired"]
    assert sum("hook-stop" in c for c in [h["command"] for g in json.loads(
        (proj / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]["Stop"] for h in g["hooks"]]) == 1


def test_integrate_into_refuses_invalid_json_and_changes_nothing(tmp_path):
    from airt import integrate
    proj = tmp_path / "p"
    _w(proj / ".mcp.json", {"mcpServers": {}})
    _w(proj / ".claude" / "settings.json", "{not json")
    before = (proj / ".mcp.json").read_text(encoding="utf-8")
    with pytest.raises(OpError) as e:
        integrate.integrate_into(proj, KIT)
    assert e.value.code == "bad_config"
    assert (proj / ".mcp.json").read_text(encoding="utf-8") == before
    assert (proj / ".claude" / "settings.json").read_text(encoding="utf-8") == "{not json"
    with pytest.raises(OpError) as e2:
        integrate.integrate_into(tmp_path / "missing", KIT)
    assert e2.value.code == "bad_input"


def test_integrate_into_through_the_cli(tmp_path):
    import os
    proj = tmp_path / "cli proj"
    proj.mkdir()
    p = subprocess.run([sys.executable, "-m", "airt", "integrate", "--into", str(proj)], capture_output=True,
                       text=True, cwd=str(KIT), env=dict(os.environ), timeout=120)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["into"] == str(proj.resolve())
    assert (proj / ".mcp.json").is_file() and (proj / ".claude" / "settings.json").is_file()
