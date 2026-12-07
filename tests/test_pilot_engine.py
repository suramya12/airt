"""P11: pilot mode engine (airt/pilot.py) with a scripted fake provider, offline, against the bundled demo app."""
import json
import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import pytest

from airt import bridge, coverage, findings, ops, pilot
from airt.common import data_root_flag
from airt.store import Store

from .test_coverage_report import go

pytestmark = pytest.mark.live
HUMAN_ONLY = {"authorize_active", "decide", "review_finding", "decide_retest", "browser_login", "attach_artifact"}
INJECT = {"error_based": "'", "html_context": "<svg onload=x>{marker}"}
ORIGIN = "https://evil.example/x?q=1"


class Fake:
    """Scripted provider: parses the micro-prompt and answers JSON. Records every call."""

    def __init__(self, write=None, judge=None, prose=None, on_call=None):
        self.calls, self.write, self.judge, self.prose, self.on_call = [], write, judge, prose, on_call

    def reply(self, system, history, specs, on_text=None):
        self.calls.append({"system": system, "history": history, "specs": specs})
        if self.on_call:
            self.on_call(self)
        prompt = history[0]["content"]
        if "Write the report text" in prompt:
            text = self.prose(prompt) if self.prose else json.dumps({
                "observation": "The parameter reaches the database or the page unescaped.",
                "impact": "An attacker can read or alter data.", "scenario": ["Send the payload", "Read the output"],
                "remediation": ["Use parameterized queries", "Encode output"], "cvss_vector": ""})
        elif "Does the response show" in prompt:
            text = self.judge(prompt) if self.judge else '{"verdict": "clean", "reason": "no difference"}'
        else:
            text = self.write(prompt) if self.write else default_write(prompt)
        return {"content": text, "calls": []}, {"total_tokens": 100, "cost": 0}


def default_write(prompt):
    cls, fam = re.search(r"Class: (\w+)\. Family: (\w+)", prompt).groups()
    param = re.search(r"Parameter under test: ([^\s]+?)\.\n", prompt).group(1)
    marker = re.search(r"Marker to use in the payload: (airt[0-9a-f]{8})", prompt).group(1)
    method, url = re.search(r"Baseline request:\n(\w+) (\S+)", prompt).groups()
    body = re.search(r"Baseline request:\n[^\n]*\nbody: ([^\n]*)", prompt)
    payload = INJECT.get(fam, "harmless").replace("{marker}", marker)

    def swap(query):
        pairs = [(k, payload if k == param else v) for k, v in parse_qsl(query, keep_blank_values=True)]
        return urlencode(pairs, quote_via=quote)

    parts = urlsplit(url)
    new_url = parts._replace(query=swap(parts.query)).geturl()
    req = {"method": method, "url": new_url, "headers": {}, "body": swap(body.group(1)) if body else None,
           "match": "", "why": f"try {fam}"}
    if (cls, fam) == ("sqli", "boolean_blind"):
        return json.dumps({"true": req, "false": req})
    return json.dumps(req)


@pytest.fixture
def spy(monkeypatch):
    """Every bridge.invoke call: (name, args, ok, result code)."""
    log = []
    real = bridge.invoke

    def wrapped(name, args=None):
        ok, res = real(name, args)
        log.append((name, dict(args or {}), ok, res.get("code") if isinstance(res, dict) else None))
        return ok, res
    monkeypatch.setattr(bridge, "invoke", wrapped)
    return log


def setup(workspace, approve=True, budget=5000, model_max=3000, crawl=True):
    ws = workspace(build="b1", demo_idle=300)
    text = ws.manifest.read_text(encoding="utf-8").replace("max_requests: 500", f"max_requests: {budget}")
    text = text.replace("https://localhost:", "https://127.0.0.1:")      # skips a slow IPv6 attempt on localhost
    ws.target = f"https://127.0.0.1:{ws.port}"
    ws.manifest.write_text(text, encoding="utf-8")
    run_id = go(ws, approve=approve, extra=f"\nmodel_requests: {{enabled: true, max_requests: {model_max}}}\n")
    if approve and crawl:                      # the demo's home page links nowhere: start the crawl at /page
        ops.call("browser_crawl", {"run_id": run_id, "url": ws.target + "/page?content=a", "max_pages": 6})
    return ws, run_id


def only(*keep):
    return [c for c in coverage.class_order() if c not in keep]


def engine(run_id, provider, events=None, cancelled=lambda: False, **config):
    sink = events if events is not None else []
    return pilot.PilotEngine(run_id, provider, config, sink.append, cancelled), sink


def cells(ws, run_id, **where):
    s = Store(ws.data)
    try:
        q = "SELECT c.*, s.path_template FROM coverage c JOIN surface s ON s.run_id=c.run_id AND s.id=c.surface_id " \
            "WHERE c.run_id=?"
        return [dict(r) for r in s.conn.execute(q, (run_id,)) if all(r[k] == v for k, v in where.items())]
    finally:
        s.close()


# --------------------------------------------------------------------------- the full loop
def test_full_loop_finds_demo_issues_and_builds_draft(workspace, spy):
    ws, run_id = setup(workspace)
    fake = Fake()
    eng, events = engine(run_id, fake, pilot_skip_classes=only("sqli", "xss_reflected", "idor"))
    out = eng.run()
    assert out["stopped"] is None, out
    guidance = [line for c in fake.calls for line in c["history"][0]["content"].splitlines()
                if line.startswith("Guidance: ")]
    assert guidance and all(g.startswith("Guidance: - `") for g in guidance)   # the family's bullet, not the file's head
    s = Store(ws.data)
    try:
        found = {(f["cwe"], f["url"].split("?")[0].rsplit("/", 1)[-1], f["review_status"])
                 for f in s.conn.execute("SELECT * FROM findings WHERE run_id=?", (run_id,))}
        attempts = {}
        for a in s.conn.execute("SELECT surface_id, param, vuln_class, COUNT(DISTINCT family) n "
                                "FROM coverage_attempts WHERE run_id=? GROUP BY 1,2,3", (run_id,)):
            attempts[(a["surface_id"], a["param"], a["vuln_class"])] = a["n"]
    finally:
        s.close()
    assert ("89", "search", "validated") in found and ("89", "item", "validated") in found, found
    assert ("79", "search", "validated") in found, found
    vulnerable = cells(ws, run_id, status="vulnerable")
    assert {(c["path_template"], c["vuln_class"]) for c in vulnerable} >= {
        ("/search", "sqli"), ("/item", "sqli"), ("/search", "xss_reflected")}
    clean = cells(ws, run_id, status="tested_clean")
    assert clean, "some cells must reach the depth floor and be recorded clean"
    for c in clean:                                    # tested_clean only after the depth floor
        floor = coverage.min_families(c["vuln_class"])
        assert attempts[(c["surface_id"], c["param"], c["vuln_class"])] >= floor, c
    assert out["report"] and (ws.data / "exports" / run_id).is_dir()
    s = Store(ws.data)
    try:                                                 # report prose and the proving figure were attached
        for f in findings.list_findings(s, run_id):
            assert findings.missing_report_fields(f) == [], (f["title"], findings.missing_report_fields(f))
    finally:
        s.close()
    assert out["findings"] and not any(isinstance(v, str) and "sid=" in v for v in map(str, out.values()))
    # the model never had tools, and no prompt is long
    assert fake.calls and all(c["specs"] == [] for c in fake.calls)
    assert all(len(c["system"]) + len(c["history"][0]["content"]) <= pilot.MAX_PROMPT for c in fake.calls)
    assert all(m["role"] in ("user", "assistant") for c in fake.calls for m in c["history"])
    # every target request went through a registered op; pilot never calls a human_only op
    names = {n for n, *_ in spy}
    assert "send_request" in names and not names & HUMAN_ONLY
    assert any(e["stage"] == "family" and "sqli" in e["line"] for e in events)
    assert events[-1]["stage"] == "done"


def test_unmapped_classes_stay_open_and_are_listed(workspace, spy):
    ws, run_id = setup(workspace)
    eng, _ = engine(run_id, Fake(), pilot_skip_classes=only("sqli"), pilot_max_cells=3)
    out = eng.run()
    assert out["complete"] is False and out["open_cells"] is not None
    assert cells(ws, run_id, status="open")             # never marked clean without testing


# --------------------------------------------------------------------------- invalid model output
def test_invalid_json_is_repaired_once_then_skipped_and_cell_stays_open(workspace, spy):
    ws, run_id = setup(workspace)
    seen = {}

    def write(prompt):
        key = re.search(r"Class: (\w+)\. Family: (\w+)", prompt).groups() + (
            re.search(r"Parameter under test: ([^\s]+?)\.\n", prompt).group(1),
            re.search(r"Surface: \w+ (\S+)\.", prompt).group(1))
        seen[key] = seen.get(key, 0) + 1
        if key[3] == "/item":
            return "I would try a quote here."               # never valid: all three tries fail
        if seen[key] == 1:
            return "```\nnot json\n```"                       # invalid first, valid on the repair
        return default_write(prompt)

    fake = Fake(write=write)
    eng, events = engine(run_id, fake, pilot_skip_classes=only("sqli"))
    out = eng.run()
    assert any(h["role"] == "user" and "Return only the JSON object" in h["content"]
               for c in fake.calls for h in c["history"])
    item = [c for c in cells(ws, run_id, vuln_class="sqli") if c["path_template"] == "/item" and c["param"] == "id"]
    assert item and item[0]["status"] == "open"
    assert any(i["family"] and "item" in i["cell"] for i in out["invalid_outputs"])
    assert any(e["stage"] == "model_output_invalid" for e in events)
    assert any("model_output_invalid" in str(v) for v in out["open_cells"])
    search = [c for c in cells(ws, run_id, vuln_class="sqli") if c["path_template"] == "/search" and c["param"] == "q"]
    assert search[0]["status"] == "vulnerable"                # the repaired request worked


# --------------------------------------------------------------------------- refusals and stops
def test_out_of_scope_is_logged_and_not_retried(workspace, spy):
    ws, run_id = setup(workspace)

    def write(prompt):
        req = json.loads(default_write(prompt)) if "boolean" not in prompt.split("Family:")[1][:20] else None
        if req is None:
            return default_write(prompt)
        req["url"] = ORIGIN
        return json.dumps(req)

    fake = Fake(write=write)
    eng, _ = engine(run_id, fake, pilot_skip_classes=only("sqli"), pilot_max_cells=2)
    out = eng.run()
    evil = [x for x in spy if x[0] == "send_request" and x[1].get("url") == ORIGIN]
    assert evil and all(not ok and code == "out_of_scope" for _, _, ok, code in evil)
    assert out["refusals"]["out_of_scope"] == len(evil)
    # one model write per (cell, family): a refusal never triggers another attempt at the same family
    keys = [re.search(r"Class: (\w+)\. Family: (\w+)", c["history"][0]["content"]).groups() + (
        c["history"][0]["content"].split("Surface: ")[1].split("\n")[0],) for c in fake.calls
        if "Write one request" in c["history"][0]["content"]]
    assert len(keys) == len(set(keys))
    assert out["stopped"] is None


def test_budget_exhausted_stops_with_a_summary(workspace, spy):
    ws, run_id = setup(workspace, model_max=4)
    eng, _ = engine(run_id, Fake(), pilot_skip_classes=only("sqli"))
    out = eng.run()
    assert out["stopped"] == "budget" and out["complete"] is False
    assert out["cells"]["open"] > 0 and out["report"], out      # a draft report is still built
    sent = [x for x in spy if x[0] == "send_request" and x[2]]
    assert len(sent) <= 4


def test_pause_stops_before_the_next_call(workspace, spy):
    ws, run_id = setup(workspace)
    state = {}

    def pause_after_first(fake):
        if len(fake.calls) == 2 and not state:
            ops.call("pause", {"run_id": run_id})
            state["calls"] = len(fake.calls)

    fake = Fake(on_call=pause_after_first)
    eng, _ = engine(run_id, fake, pilot_skip_classes=only("sqli"))
    out = eng.run()
    assert out["stopped"] == "paused"
    assert len(fake.calls) == state["calls"]                   # no provider call after the pause
    after = [x for x in spy if x[0] == "send_request"][-1]
    assert after is not None


def test_cancelled_stops_the_run(workspace, spy):
    ws, run_id = setup(workspace)
    eng, _ = engine(run_id, Fake(), cancelled=lambda: True)
    out = eng.run()
    assert out["stopped"] == "cancelled" and not [x for x in spy if x[0] == "send_request"]


def test_unapproved_run_stops_at_preflight_with_the_analyst_command(workspace, spy):
    ws, run_id = setup(workspace, approve=False)
    fake = Fake()
    eng, events = engine(run_id, fake)
    out = eng.run()
    assert out["stopped"] == "preflight" and out["report"] is None
    assert out["command"].endswith(f"authorize_active --run-id {run_id}{data_root_flag()}")
    assert out["command"].startswith((".\\airt.cmd", "./airt.sh"))
    assert not fake.calls and not [x for x in spy if x[0] in ("send_request", "browser_crawl")]
    assert events[0]["stage"] == "preflight" and events[0]["command"] == out["command"]


def test_spend_cap_stops_the_run(workspace, spy):
    ws, run_id = setup(workspace)
    eng, _ = engine(run_id, Fake(), pilot_skip_classes=only("sqli"), max_tokens_per_run=250)
    out = eng.run()
    assert out["stopped"] == "spend_cap" and out["model_calls"] <= 3


# --------------------------------------------------------------------------- unit pieces
def test_parse_and_schema_checks():
    assert pilot.parse_json('{"a": 1}') == {"a": 1}
    assert pilot.parse_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert pilot.parse_json("sure! {\"a\": 1}") is None and pilot.parse_json("[1]") is None
    req = {"method": "get", "url": "https://x.test/a", "headers": {}, "body": None, "match": "", "why": "w"}
    assert pilot.check_request(req)[0]["method"] == "GET"
    for bad in ({**req, "extra": 1}, {**req, "method": "TRACE"}, {**req, "url": "/relative"},
                {**req, "headers": {"a": 1}}, {**req, "body": {"a": 1}}):
        assert pilot.check_request(bad)[0] is None
    assert pilot.check_judge({"verdict": "vulnerable", "reason": "x"})[0]
    assert pilot.check_judge({"verdict": "maybe", "reason": "x"})[0] is None
    assert pilot.check_pair({"true": req, "false": req})[0] and pilot.check_pair({"true": req})[0] is None
    assert pilot.check_prose({"observation": "o", "impact": "i", "scenario": "a\nb", "remediation": ["r"],
                              "cvss_vector": ""})[0]


def test_playbook_guidance_and_prompt_size():
    text = ("---\nname: x\n---\n## Families\n- `error_based` (E): break the syntax.\n- `time_blind` (T): delay.\n\n"
            "## Proof\nstuff")
    assert pilot.playbook_guidance(text, "time_blind").startswith("- `time_blind`")
    assert pilot.playbook_guidance(text, "unknown_family").startswith("- `error_based`")
    cell = {"vuln_class": "sqli", "method": "GET", "path_template": "/s", "param": "q"}
    base = {"req": {"method": "GET", "url": "https://x/s?q=1", "body": None},
            "summary": {"status": 200, "length": 9000, "elapsed_ms": 5, "body": "x" * 9000}}
    prompt = pilot.build_write_prompt(cell, {"id": "error_based", "name": "E"}, "g" * 5000, base, "airt00000000",
                                      "https://x", False)
    assert len(pilot.SYSTEM) + len(prompt) <= pilot.MAX_PROMPT
    assert len(pilot.SYSTEM) < 1300                              # about 300 tokens


def test_baseline_request_uses_observed_values_or_benign_ones():
    srf = {"method": "GET", "example_url": "https://x.test/item?id=", "path_template": "/item",
           "params": json.dumps([{"name": "id", "location": "query", "type_hint": "numeric"}])}
    assert pilot.baseline_request(srf, "id")["url"].endswith("/item?id=1")
    post = {"method": "POST", "example_url": "https://x.test/login", "path_template": "/login",
            "params": json.dumps([{"name": "username", "location": "body", "type_hint": "text"}])}
    req = pilot.baseline_request(post, "username")
    assert req["body"] == "username=airtbase" and "form-urlencoded" in req["headers"]["Content-Type"]
