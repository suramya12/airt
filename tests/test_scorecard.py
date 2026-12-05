"""Detection scorecard: actions derived from the event log, the telemetry catalog, the verdicts the defenders give, the
scorecard, the activity export and the report section. A local HTTP site (the firewall test's fixture); nothing here
sends a request beyond that site."""
import csv
import json

import pytest
import yaml

from airt import ops, reference, scorecard
from airt.store import Store

from .test_depth_floors_and_critique import code, rules_fixture, send, sql, start  # noqa: F401
from .test_waf import site  # noqa: F401

STEP = "read the exported configuration of the second system with the credentials this response shows"
ATTACK_ALLOWED = {"T1190", "T1595", "T1595.001", "T1595.002", "T1595.003", "T1046", "T1590", "T1592", "T1110", "T1078",
                  "T1552", "T1539", "T1550", "T1212", "T1530", "T1594"}


def emit(ws, run_id, type_, payload):
    store = Store(ws.data)
    try:
        return store.emit(run_id, type_, payload)
    finally:
        store.close()


def ledger(ws, run_id):
    store = Store(ws.data)
    try:
        return scorecard.actions(store, run_id)
    finally:
        store.close()


def card(run_id):
    return ops.call("detection_scorecard", {"run_id": run_id})


def judge(run_id, verdict="detected", by="SOC night shift", **kw):
    return ops.call("record_detection", {"run_id": run_id, "verdict": verdict, "by": by, **kw})


@pytest.fixture
def run(workspace, site, rules_fixture):  # noqa: F811
    """A run with: A tagged request, a firewall-blocked tagged request, an untagged request, a shell run, a port scan."""
    ws, run_id = start(workspace, site)
    clean = send(run_id, site + "/ok?q=secret-value", test_class="xss_reflected", test_param="q", test_family="html")
    blocked = send(run_id, site + "/blocked?q=secret-value", test_class="sqli", test_param="q", test_family="boolean")
    plain = send(run_id, site + "/missing")
    emit(ws, run_id, "shell.run", {"command": "tool --flag", "exit_code": 0, "evidence": "EV-shell", "proxy_allowed": 3})
    emit(ws, run_id, "recon.scan_ports", {"target": "10.0.0.5", "profile": "top", "ports": 100, "open": 2,
                                          "evidence": "EV-ports"})
    return ws, run_id, site, {"clean": clean["evidence_id"], "blocked": blocked["evidence_id"], "plain": plain["evidence_id"]}


def by_kind(acts, kind):
    return [a for a in acts if a["kind"] == kind]


# ---------------------------------------------------------------- actions
def test_requests_shell_runs_and_recon_become_actions(run):
    ws, run_id, base, ev = run
    acts = ledger(ws, run_id)
    assert [a["kind"] for a in acts] == ["probe.sent"] * 3 + ["shell.run", "recon.scan_ports"]
    first = acts[0]
    assert first["action_id"].startswith("A-") and len(first["action_id"]) == 8
    assert first["method"] == "GET" and first["target"] == base + "/ok?q=" and first["status"] == 200
    assert first["host"] == "127.0.0.1" and first["evidence_id"] == ev["clean"] and first["outcome"] == "sent"
    assert (first["test_class"], first["test_family"], first["test_param"]) == ("xss_reflected", "html", "q")
    assert first["attack_id"] == "T1190" and first["technique"] == "Reflected cross-site scripting test"
    assert 2 <= len(first["expected_telemetry"]) <= 4 and first["detection"] == {"verdict": "not_reviewed"}
    untagged = acts[2]
    assert untagged["test_class"] is None and untagged["status"] == 404 and untagged["technique"] == "Application request"
    shell = acts[3]                                           # no target in the event: the engagement's address
    assert shell["method"] is None and shell["target"].startswith("http") and shell["technique"].startswith("Tool run")
    scan = acts[4]
    assert (scan["target"], scan["host"], scan["attack_id"]) == ("10.0.0.5", "10.0.0.5", "T1046")
    assert "secret-value" not in json.dumps(acts)
    assert acts == ledger(ws, run_id)                         # derived the same way every time


def test_refusals_offline_matching_and_other_events_are_not_actions(run):
    ws, run_id, base, ev = run
    before = [a["action_id"] for a in ledger(ws, run_id)]
    for type_ in ("probe.blocked", "scope.blocked", "guard.blocked", "toolbelt.refused", "recon.match_known_vulns",
                  "waf.block", "zap.context", "skill.read", "coverage.recorded"):
        emit(ws, run_id, type_, {"url": base + "/x", "reason": "r", "evidence_id": "EV-none"})
    assert [a["action_id"] for a in ledger(ws, run_id)] == before
    assert scorecard.is_action("recon.anything_new") and not scorecard.is_action("recon.match_known_vulns")
    for kind in scorecard.KINDS:
        assert scorecard.is_action(kind)


def test_a_failed_send_is_kept_as_an_error_and_a_state_change_borrows_its_request(run):
    ws, run_id, base, ev = run
    emit(ws, run_id, "probe.sent", {"method": "POST", "url": base + "/gone?a=b", "error": "URLError", "via_burp": False})
    emit(ws, run_id, "probe.sent", {"method": "POST", "url": base + "/change?token=abc", "status": 200,
                                    "evidence": "EV-change", "via_burp": False})
    emit(ws, run_id, "state_change.sent", {"decision_id": "D1", "finding_id": "F-1", "evidence_id": "EV-change",
                                           "status": 200})
    acts = ledger(ws, run_id)
    err = [a for a in acts if a["target"] == base + "/gone?a="][0]
    assert err["outcome"] == "error" and err["status"] is None and err["method"] == "POST"
    (change,) = by_kind(acts, "state_change.sent")
    assert change["method"] == "POST" and change["target"] == base + "/change?token=" and change["status"] == 200
    assert change["attack_id"] == "T1190" and "abc" not in json.dumps(acts)
    assert [a["kind"] for a in acts if a["evidence_id"] == "EV-change"] == ["state_change.sent"]   # one write, one id


def test_a_sign_in_airt_performs_is_an_action_and_a_jar_the_analyst_filled_is_not(run):
    ws, run_id, base, ev = run
    before = len(ledger(ws, run_id))
    emit(ws, run_id, "session.created", {"session": "account:user-a", "cookies": ["sid"]})
    emit(ws, run_id, "session.created", {"session": "manual:sso", "via": "browser_login"})
    emit(ws, run_id, "session.created", {"session": "captured:har", "via": "captured_import"})
    acts = ledger(ws, run_id)
    (signin,) = by_kind(acts, "session.created")
    assert len(acts) == before + 1 and signin["attack_id"] == "T1078" and signin["detection"]["verdict"] == "not_reviewed"


def test_a_firewall_block_marks_the_outcome_and_names_the_control(run):
    ws, run_id, base, ev = run
    acts = ledger(ws, run_id)
    blocked = acts[1]
    assert blocked["outcome"] == "blocked_by_control" and blocked["control"] == "AWS WAF" and blocked["status"] == 403
    assert blocked["test_class"] == "sqli" and blocked["test_family"] == "boolean" and blocked["technique"].startswith("SQL")
    assert "control" not in acts[0] and acts[0]["outcome"] == "sent"


# ---------------------------------------------------------------- the catalog
def class_names():
    rules = yaml.safe_load((scorecard.CATALOG.parent / "coverage-rules.yaml").read_text(encoding="utf-8"))
    names = set(rules["classes"])
    for tier in rules["impact_tiers"].values():
        names |= set(tier)
    for value in rules["infra"].values():
        if isinstance(value, list) and value and value[0] != "ports_scanned":
            names |= set(value)
    for key, value in rules.items():
        if key.endswith("_cells") and isinstance(value, list):
            for item in value:
                names |= set(item["classes"]) if isinstance(item, dict) else {item}
    return names


def test_the_catalog_covers_every_class_and_kind_and_class_wins_over_kind():
    cat = scorecard.catalog()
    assert class_names() - set(cat["class"]) == set()
    assert {k for k in scorecard.KINDS} - set(cat["kind"]) == set()
    rows = list(cat["class"].values()) + list(cat["kind"].values()) + [cat["default"]]
    assert all(2 <= len(r["expected_telemetry"]) <= 4 or r is cat["default"] for r in rows)
    assert all(r["technique"] and r["attack"] in ATTACK_ALLOWED for r in rows)
    assert scorecard.label("probe.sent", "sqli") is cat["class"]["sqli"]                       # class wins over kind
    assert scorecard.label("probe.sent", None) is cat["kind"]["probe.sent"]
    assert scorecard.label("probe.sent", "not_a_class") is cat["kind"]["probe.sent"]
    assert scorecard.label("recon.future_step", None) is cat["default"] and cat["default"]["attack"] == "T1190"
    text = scorecard.CATALOG.read_text(encoding="utf-8")
    assert "T1068" not in text and "T1059" not in text


def attack_ids():
    cat = scorecard.catalog()
    ids = sorted({r["attack"] for r in list(cat["class"].values()) + list(cat["kind"].values()) + [cat["default"]]})
    return ids


@pytest.mark.parametrize("attack", attack_ids())
def test_every_attack_id_resolves_in_the_offline_reference(attack):
    found = reference.lookup_reference(attack)["matches"]
    assert any(m["id"] == attack and m["type"] == "attack" for m in found)


# ---------------------------------------------------------------- record_detection
def test_each_selector_picks_its_actions(run):
    ws, run_id, base, ev = run
    acts = ledger(ws, run_id)
    ids = [a["action_id"] for a in acts]
    one = judge(run_id, action_ids=[ids[0], ids[3]])
    assert one["covered"] == 2 and one["action_ids"] == [ids[0], ids[3]] and one["record_id"].startswith("D-")
    assert by_kind(ledger(ws, run_id), "shell.run")[0]["detection"]["verdict"] == "detected"
    judge(run_id, "not_detected", test_class="sqli")
    judge(run_id, "telemetry_unavailable", kind="recon.scan_ports", alert_ref="n/a", note="no sensor on that segment")
    state = {a["action_id"]: a["detection"] for a in ledger(ws, run_id)}
    assert [state[i]["verdict"] for i in ids] == ["detected", "not_detected", "not_reviewed", "detected",
                                                  "telemetry_unavailable"]
    assert state[ids[4]]["note"] == "no sensor on that segment" and state[ids[4]]["by"] == "SOC night shift"
    lo, hi = acts[2]["ts_utc"], acts[3]["ts_utc"]
    inside = [a["action_id"] for a in acts if lo <= a["ts_utc"] <= hi]
    out = judge(run_id, "detected_late", from_ts=lo, to_ts=hi, detected_at="2026-12-05T10:15:00Z")
    assert out["action_ids"] == inside and out["detected_at"] == "2026-12-05T10:15:00.000Z"
    both = judge(run_id, "detected", action_ids=ids[:3], kind="probe.sent", test_class="xss_reflected")
    assert both["action_ids"] == [ids[0]]                                       # a filter narrows explicit ids
    (payload,) = [json.loads(r["payload_json"]) for r in sql(ws, "SELECT payload_json FROM events WHERE run_id=? AND type="
                                                             "'detection.recorded' AND id=?", run_id,
                                                             int(both["record_id"][2:]))]
    assert payload["action_ids"] == [ids[0]] and payload["verdict"] == "detected" and payload["by"] == "SOC night shift"


def test_the_latest_record_that_covers_an_action_wins(run):
    ws, run_id, base, ev = run
    first = judge(run_id, "not_detected", test_class="sqli", by="Blue team", note="searched the WAF console")
    judge(run_id, "detected_late", kind="probe.sent", by="SOC night shift", alert_ref="INC-42")
    state = ledger(ws, run_id)[1]["detection"]
    assert state["verdict"] == "detected_late" and state["alert_ref"] == "INC-42" and state["by"] == "SOC night shift"
    assert state["record_id"] != first["record_id"] and state["note"] is None
    judge(run_id, "not_detected", action_ids=[ledger(ws, run_id)[1]["action_id"]], by="Blue team")
    assert ledger(ws, run_id)[1]["detection"]["verdict"] == "not_detected"
    assert ledger(ws, run_id)[0]["detection"]["verdict"] == "detected_late"


def test_every_bad_input_is_refused_and_nothing_is_recorded(run):
    ws, run_id, base, ev = run
    first = ledger(ws, run_id)[0]["action_id"]

    def bad(**kw):
        args = {"run_id": run_id, "verdict": "detected", "by": "SOC", "action_ids": [first], **kw}
        return code(lambda: ops.call("record_detection", args))
    assert bad(action_ids=None) == "bad_input"                                    # no selector at all
    assert bad(verdict="maybe") == "bad_input" and bad(verdict="not_reviewed") == "bad_input"
    assert bad(by="x") == "bad_input" and bad(by="y" * 101) == "bad_input" and bad(by="   ") == "bad_input"
    assert code(lambda: ops.call("record_detection", {"run_id": run_id, "verdict": "detected", "action_ids": [first]})) == "bad_input"
    assert bad(action_ids=["A-999999"]) == "bad_input"
    assert bad(action_ids=None, test_class="no_such_class") == "bad_input"        # matches nothing
    assert bad(from_ts="yesterday") == "bad_input" and bad(detected_at="soon") == "bad_input"
    assert bad(from_ts="2026-12-06T00:00:00Z", to_ts="2026-12-05T00:00:00Z") == "bad_input"
    assert bad(note="n" * 301) == "bad_input" and bad(alert_ref="r" * 101) == "bad_input"
    assert code(lambda: ops.call("record_detection", {"run_id": "RUN-nope", "verdict": "detected", "by": "SOC",
                                                      "action_ids": [first]})) == "run_not_found"
    assert sql(ws, "SELECT COUNT(*) n FROM events WHERE run_id=? AND type='detection.recorded'", run_id, one=True)["n"] == 0
    assert "never infer" in ops.OPS["record_detection"].doc and "stays not_reviewed" in ops.OPS["record_detection"].doc


# ---------------------------------------------------------------- import_detections
def test_import_from_json_records_valid_rows_and_reports_the_bad_ones(run, tmp_path):
    ws, run_id, base, ev = run
    ids = [a["action_id"] for a in ledger(ws, run_id)]
    rows = [{"action_id": ids[0], "verdict": "detected", "by": "SOC night shift", "alert_ref": "INC-7",
             "detected_at": "2026-12-05T10:00:00Z", "note": "web log burst"},
            {"action_id": "A-999999", "verdict": "detected", "by": "SOC"},
            {"action_id": ids[1], "verdict": "maybe", "by": "SOC"},
            {"action_id": ids[2], "verdict": "not_detected", "by": ""},
            {"action_id": ids[3].lower(), "verdict": "telemetry_unavailable", "by": "Network team"},
            "not an object"]
    path = tmp_path / "answers.json"
    path.write_text(json.dumps(rows), encoding="utf-8")
    out = ops.call("import_detections", {"run_id": run_id, "path": str(path)})
    assert (out["rows"], out["recorded"], out["rejected"]) == (6, 2, 4)
    assert [e["row"] for e in out["errors"]] == [2, 3, 4, 6] and "A-999999" in out["errors"][0]["error"]
    state = {a["action_id"]: a["detection"] for a in ledger(ws, run_id)}
    assert state[ids[0]]["alert_ref"] == "INC-7" and state[ids[0]]["detected_at"] == "2026-12-05T10:00:00.000Z"
    assert state[ids[3]]["verdict"] == "telemetry_unavailable" and state[ids[1]]["verdict"] == "not_reviewed"


def test_import_from_csv_and_the_path_rules(run, tmp_path):
    ws, run_id, base, ev = run
    ids = [a["action_id"] for a in ledger(ws, run_id)]
    path = tmp_path / "answers.csv"
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["action_id", "verdict", "by", "alert_ref", "detected_at", "note"])
        w.writerow([ids[0], "detected_late", "Blue team", "T-9", "2026-12-05T11:00:00+00:00", ""])
        w.writerow([ids[1], "nope", "Blue team", "", "", ""])
        w.writerow([ids[2], "not_detected", "Blue team", "", "not a time", ""])
        w.writerow([ids[4], "not_detected", "Blue team", "", "", "looked in the firewall log"])
    out = ops.call("import_detections", {"run_id": run_id, "path": str(path)})
    assert (out["rows"], out["recorded"], out["rejected"]) == (4, 2, 2) and [e["row"] for e in out["errors"]] == [2, 3]
    state = {a["action_id"]: a["detection"] for a in ledger(ws, run_id)}
    assert state[ids[0]]["verdict"] == "detected_late" and state[ids[4]]["note"] == "looked in the firewall log"
    inside = ws.data / "answers.json"
    inside.write_text("[]", encoding="utf-8")
    assert code(lambda: ops.call("import_detections", {"run_id": run_id, "path": str(inside)})) == "bad_input"
    assert code(lambda: ops.call("import_detections", {"run_id": run_id, "path": str(tmp_path / "none.csv")})) == "bad_input"
    other = tmp_path / "answers.txt"
    other.write_text("x", encoding="utf-8")
    assert code(lambda: ops.call("import_detections", {"run_id": run_id, "path": str(other)})) == "bad_input"
    obj = tmp_path / "object.json"
    obj.write_text("{}", encoding="utf-8")
    assert code(lambda: ops.call("import_detections", {"run_id": run_id, "path": str(obj)})) == "bad_input"


# ---------------------------------------------------------------- the scorecard
def test_the_scorecard_counts_by_state_technique_and_class(run):
    ws, run_id, base, ev = run
    empty = card(run_id)
    assert empty["actions"] == 5 and empty["reviewed"] == 0 and empty["by_verdict"]["not_reviewed"] == 5
    assert set(empty["by_verdict"]) == set(scorecard.STATES) and empty["response_observations"] == {
        "blocked_by_control": 1, "by_control": {"AWS WAF": 1}}
    judge(run_id, "detected", test_class="xss_reflected")
    judge(run_id, "not_detected", test_class="sqli")
    judge(run_id, "telemetry_unavailable", kind="recon.scan_ports")
    out = card(run_id)
    assert out["actions"] == 5 and out["reviewed"] == 3
    assert out["by_verdict"] == {"not_reviewed": 2, "detected": 1, "detected_late": 0, "not_detected": 1,
                                 "telemetry_unavailable": 1}
    tech = {t["technique"]: t for t in out["by_technique"]}
    sql_row = tech["SQL injection test"]
    assert sql_row["attack_id"] == "T1190" and sql_row["actions"] == 1 and sql_row["blocked_by_control"] == 1
    assert sql_row["verdicts"]["not_detected"] == 1 and set(sql_row) == {
        "attack_id", "technique", "actions", "blocked_by_control", "verdicts", "first_ts", "last_ts"}
    assert tech["Port scan"]["verdicts"]["telemetry_unavailable"] == 1 and tech["Port scan"]["attack_id"] == "T1046"
    assert {c["test_class"] for c in out["by_class"]} == {"xss_reflected", "sqli"}      # only classes present
    assert sum(t["actions"] for t in out["by_technique"]) == 5
    assert out["window"]["first_ts"] <= out["window"]["last_ts"] and out["window"]["first_ts"]
    for phrase in ("not_detected", "telemetry_unavailable", "not_reviewed"):
        assert phrase in out["note"]
    assert ops.OPS["detection_scorecard"].exposure == "passive"
    assert all(ops.OPS[n].exposure == "passive" for n in ("record_detection", "import_detections", "export_activity"))
    for name in ("record_detection", "import_detections"):          # a verdict is the defenders' statement
        assert ops.OPS[name].human_only and name not in ops.model_callable_ops()
    assert {"detection_scorecard", "export_activity"} <= set(ops.model_callable_ops())


# ---------------------------------------------------------------- export_activity
def finding(run_id, base, title, path, ev, cwe="CWE-89"):
    body = {"run_id": run_id, "title": title, "severity": "high", "evidence_ids": [ev], "cwe": cwe, "url": base + path}
    return ops.call("propose_finding", body)["finding_id"]


def read_jsonl(path):
    return [json.loads(line) for line in open(path, encoding="utf-8").read().splitlines()]


def test_the_jsonl_export_has_a_header_actions_blocks_findings_and_stop_lines(run):
    ws, run_id, base, ev = run
    live = finding(run_id, base, "Search term reaches the database", "/ok?q=secret-value", ev["clean"])
    dead = finding(run_id, base, "Reflected output", "/dup", ev["clean"], cwe="CWE-79")
    sql(ws, "UPDATE findings SET review_status='false_positive' WHERE id=?", dead)
    ops.call("record_stop_line", {"run_id": run_id, "finding_id": live, "next_step": STEP, "tier": "observed",
                                  "why_stopped": "stop_line"})
    judge(run_id, "detected", test_class="xss_reflected")
    out = ops.call("export_activity", {"run_id": run_id, "source": "203.0.113.9"})
    assert out["format"] == "jsonl" and out["schema"] == "airt.activity/1" and len(out["sha256"]) == 64
    assert out["path"].endswith("activity.jsonl") and ws.data in __import__("pathlib").Path(out["path"]).parents
    lines = read_jsonl(out["path"])
    head, rest = lines[0], lines[1:]
    assert out["records"] == len(rest) == 5 + 1 + 1 + 1
    assert head["schema"] == "airt.activity/1" and head["run_id"] == run_id and head["source"] == "203.0.113.9"
    assert head["counts"] == {"actions": 5, "control_blocks": 1, "findings": 1, "stop_lines": 1}
    assert head["engagement"] and head["generated_at"].endswith("Z")
    assert [r["record"] for r in rest] == ["action"] * 5 + ["control_block", "finding", "stop_line"]
    action = rest[0]
    assert action["detection"]["verdict"] == "detected" and action["expected_telemetry"] and action["attack_id"] == "T1190"
    assert rest[1]["outcome"] == "blocked_by_control" and rest[1]["control"] == "AWS WAF"
    block = rest[5]
    assert block["control"] == "AWS WAF" and block["action_id"] == rest[1]["action_id"] and block["block_id"].startswith("B-")
    f = rest[6]
    assert f["id"] == live and f["url"] == base + "/ok?q=" and f["vuln_class"] is not None or f["vuln_class"] is None
    assert f["claim_level"] == "discovered"
    assert set(f) == {"record", "id", "title", "severity", "vuln_class", "cwe", "url", "review_status", "evidence_ids",
                      "claim_level",
                      "remediation"} and dead not in json.dumps(rest)
    assert rest[7]["performed"] is False and rest[7]["finding_id"] == live
    assert out["last_action_id"] == rest[4]["action_id"]
    assert sql(ws, "SELECT COUNT(*) n FROM events WHERE run_id=? AND type='activity.exported'", run_id, one=True)["n"] == 1


def test_since_gives_only_later_actions_and_control_blocks(run):
    ws, run_id, base, ev = run
    first = ops.call("export_activity", {"run_id": run_id})
    ids = [a["action_id"] for a in ledger(ws, run_id)]
    assert first["last_action_id"] == ids[-1]
    again = ops.call("export_activity", {"run_id": run_id, "since": ids[-1]})
    rest = read_jsonl(again["path"])
    assert [r["record"] for r in rest[1:]] == [] and again["records"] == 0 and again["last_action_id"] == ids[-1]
    send(run_id, base + "/ok?z=1")
    emit(ws, run_id, "recon.audit_tls", {"target": "10.0.0.5", "port": 443, "evidence": "EV-tls", "issues": []})
    later = ops.call("export_activity", {"run_id": run_id, "since": ids[1]})
    recs = read_jsonl(later["path"])[1:]
    assert [r["record"] for r in recs if r["record"] == "action"] and all(
        r["action_id"] > ids[1] for r in recs if r["record"] == "action")
    assert not [r for r in recs if r["record"] == "control_block"]               # the only block came before `since`
    assert recs[-1]["kind"] == "recon.audit_tls" and recs[-1]["target"] == "10.0.0.5:443"
    assert later["last_action_id"] == recs[-1]["action_id"]
    assert code(lambda: ops.call("export_activity", {"run_id": run_id, "since": "last"})) == "bad_input"
    assert code(lambda: ops.call("export_activity", {"run_id": run_id, "format": "xml"})) == "bad_input"
    assert code(lambda: ops.call("export_activity", {"run_id": run_id, "source": "s" * 101})) == "bad_input"


def test_the_exports_hold_no_query_string_header_or_body(run):
    ws, run_id, base, ev = run
    finding(run_id, base, "Search term reaches the database", "/ok?q=secret-value", ev["clean"])
    judge(run_id, "detected", test_class="sqli", note="alert INC-1")
    out = ops.call("export_activity", {"run_id": run_id})
    text = open(out["path"], encoding="utf-8").read()
    assert "secret-value" not in text and "?q=" in text and "?q=s" not in text
    for needle in ("Content-Length", "page /ok", "body", "headers", "Cookie", "Authorization", "Set-Cookie"):
        assert needle not in text, needle
    flat = ops.call("export_activity", {"run_id": run_id, "format": "csv"})
    assert flat["path"].endswith("activity.csv") and flat["records"] == 5 and flat["schema"] == "airt.activity/1"
    rows = list(csv.DictReader(open(flat["path"], newline="", encoding="utf-8")))
    assert len(rows) == 5 and rows[1]["verdict"] == "detected" and rows[1]["control"] == "AWS WAF"
    assert rows[0]["verdict"] == "not_reviewed" and rows[0]["target"] == base + "/ok?q="
    assert "secret-value" not in open(flat["path"], encoding="utf-8").read()
    import hashlib
    assert hashlib.sha256(open(flat["path"], "rb").read()).hexdigest() == flat["sha256"]


# ---------------------------------------------------------------- the report
def build(run_id, formats="md,json,html"):
    res = ops.call("build_report", {"run_id": run_id, "formats": formats})
    return {f: open(res["files"][f], "rb").read().decode("utf-8", "replace") if f != "docx" else res["files"][f]
            for f in formats.split(",")}


def test_the_report_section_appears_only_with_a_verdict_or_a_control_block(workspace, site, rules_fixture):  # noqa: F811
    docx = pytest.importorskip("docx")
    ws, run_id = start(workspace, site)
    send(run_id, site + "/ok?q=1", test_class="xss_reflected", test_param="q", test_family="html")
    out = build(run_id)
    d = json.loads(out["json"])
    assert d["detection_scorecard"]["actions"] == 1 and d["detection_scorecard"]["reviewed"] == 0
    assert "detection_scorecard" in d["schema_doc"]
    for text in (out["md"], out["html"]):
        assert "Detection scorecard" not in text                                  # no verdict, no block
    judge(run_id, "not_detected", test_class="xss_reflected")
    out = build(run_id, "md,json,html,docx")
    md = out["md"]
    assert "## Detection scorecard" in md and "| Technique | ATT&CK id | Actions | Blocked by a control | Detected | Late |" in md
    assert "| Reflected cross-site scripting test | T1190 | 1 | 0 | 0 | 0 | 1 | 0 | 0 |" in md
    assert "1 not detected" in md and "Not detected means the defenders looked and found nothing" in md
    assert "<h2>Detection scorecard</h2>" in out["html"] and "<td>T1190</td>" in out["html"]
    heads = [p.text for p in docx.Document(out["docx"]).paragraphs if p.style.name.startswith("Heading")]
    assert "Detection scorecard" in heads


def test_a_control_block_alone_is_enough_for_the_section(workspace, site, rules_fixture):  # noqa: F811
    ws, run_id = start(workspace, site)
    send(run_id, site + "/blocked?q=1", test_class="sqli", test_param="q", test_family="boolean")
    out = build(run_id)
    assert "## Detection scorecard" in out["md"] and "1 were blocked by a control" in out["md"]
    assert "<h2>Detection scorecard</h2>" in out["html"]
