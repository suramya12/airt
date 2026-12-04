"""The template scanner (scan_templates): the allow list and its rules, what reaches the scanner's command line,
what counts as a hit, the refusals, and the control that validate_finding runs.

The scanner's output lines here are written by hand in the scanner's JSON-lines shape. tests/test_lab_live.py runs
the real scanner against the lab."""
import copy
import json
import shutil
from types import SimpleNamespace

import pytest
import yaml

from airt import netgate, ops, recon, runner, templates
from airt.common import OpError
from airt.store import Store

from . import netlab
from .test_recon_inventory import finding, propose

pytestmark = pytest.mark.unit
PLUGIN, MANIFEST, THEME = "CVE-2019-14793", "CVE-2016-8870", "CVE-2016-10972"
ROWS = {r["id"]: r for r in templates.index()["templates"]}
README = "=== Meta Box ===\nContributors: metabox\nStable tag: 4.16.1\n"


def line(template, base, body=README, path=None):
    """One result line of the scanner: the template that matched, where, and the answer it read."""
    at = base + (path or ROWS[template]["paths"][0])
    return json.dumps({"template-id": template, "matched-at": at, "type": "http", "host": base,
                       "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body})


def site(*found, everywhere=False):
    """A scanner stand-in: the templates in `found` match under the real base, and under any folder if `everywhere`."""
    def answers(tool, args):
        assert tool == "nuclei"
        base = args[args.index("-target") + 1]
        if "airt-control-" in base and not everywhere:
            return ""
        staged = {p.stem for p in (Store().data_root / "workspace").glob("*/" + args[args.index("-templates") + 1]
                                                                          .rsplit("/", 1)[1] + "/*.yaml")}
        return "".join(line(t, base) + "\n" for t in found if t in staged)
    return answers


def refused(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


def scan(run_id, ws, **more):
    return ops.call("scan_templates", {"run_id": run_id, "url": ws.target + "/", **more})


# ----------------------------------------------------------------------------- the allow list
def test_the_committed_allow_list_is_exactly_its_index_and_every_file_passes_the_rules():
    assert templates.problems() == []
    index = templates.index()
    assert index["source"]["repository"] == "projectdiscovery/nuclei-templates" and index["source"]["license"] == "MIT"
    assert len(index["source"]["commit"]) == 40 and index["source"]["tag"].startswith("v")
    assert len(ROWS) >= 30 and {PLUGIN, MANIFEST, THEME} <= set(ROWS)
    for row in ROWS.values():
        text = (templates.DIR / row["file"]).read_text(encoding="utf-8")
        assert row["cve"] and 1 <= len(row["paths"]) <= templates.MAX_PATHS and len(row["sha256"]) == 64, row
        assert all(p.startswith("/") and ".." not in p and "{" not in p for p in row["paths"]), row
        assert "# digest:" in text and "compare_versions(" in text, row["file"]       # upstream's own signature line
        request = yaml.safe_load(text)["http"][0]
        assert set(request) <= templates.HTTP_KEYS and "interactsh" not in text, row["file"]
    assert (templates.DIR / "LICENSE.md").is_file()


def change(doc, how):
    doc = copy.deepcopy(doc)
    block = doc["http"][0]
    if how == "post":
        block["method"] = "POST"
    elif how == "header":
        block["headers"] = {"X-Forwarded-For": "127.0.0.1"}
    elif how == "body":
        block["body"] = "a=b"
    elif how == "payload":
        block["payloads"] = {"name": ["a", "b"]}
    elif how == "raw":
        block["raw"] = ["GET / HTTP/1.1"]
    elif how == "four paths":
        block["path"] = ["{{BaseURL}}/a", "{{BaseURL}}/b", "{{BaseURL}}/c", "{{BaseURL}}/d"]
    elif how == "a variable in the path":
        block["path"] = ["{{BaseURL}}/a?x={{name}}"]
    elif how == "another host":
        block["path"] = ["http://other.example.test/readme.txt"]
    elif how == "a path that climbs":
        block["path"] = ["{{BaseURL}}/a/../../b"]
    elif how == "a callback":
        block["matchers"].append({"type": "word", "part": "interactsh_protocol", "words": ["dns"]})
    elif how == "no version comparison":
        block["matchers"] = [{"type": "word", "words": ["Meta Box"]}]
    elif how == "no matcher":
        block.pop("matchers")
    elif how == "two requests":
        doc["http"].append(copy.deepcopy(block))
    elif how == "a second protocol":
        doc["tcp"] = [{"host": ["{{Hostname}}"]}]
    elif how == "code":
        doc["code"] = [{"engine": ["sh"], "source": "id"}]
    elif how == "variables":
        doc["variables"] = {"name": "x"}
    elif how == "no CVE":
        doc["info"]["classification"].pop("cve-id")
    elif how == "an intrusive tag":
        doc["info"]["tags"] = "cve,wordpress,intrusive"
    return doc


@pytest.mark.parametrize("how", [
    "post", "header", "body", "payload", "raw", "four paths", "a variable in the path", "another host",
    "a path that climbs", "a callback", "no version comparison", "no matcher", "two requests", "a second protocol",
    "code", "variables", "no CVE", "an intrusive tag"])
def test_a_template_that_is_more_than_a_version_check_is_refused(how):
    good = yaml.safe_load((templates.DIR / ROWS[PLUGIN]["file"]).read_text(encoding="utf-8"))
    assert templates.why_not(good) is None
    why = templates.why_not(change(good, how))
    assert why and len(why) > 10, how


@pytest.fixture
def copied(tmp_path, monkeypatch):
    """The allow list in a folder a test may damage."""
    folder = tmp_path / "templates"
    shutil.copytree(templates.DIR, folder)
    monkeypatch.setattr(templates, "DIR", folder)
    monkeypatch.setattr(templates, "INDEX", folder / "index.yaml")
    return folder


def test_a_changed_an_added_or_a_missing_template_fails_the_check_and_nothing_is_run(copied, workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch, site(PLUGIN))
    target = copied / ROWS[PLUGIN]["file"]
    original = target.read_bytes()

    target.write_bytes(original.replace(b"method: GET", b"method: POST"))
    assert templates.problems() == [f"{target.name}: its SHA-256 is not the one in index.yaml"]
    e = refused(lambda: scan(run_id, ws))
    assert e.code == "bad_config" and "nothing was run" in str(e) and g.calls == []

    target.write_bytes(original)
    (copied / "CVE-2099-0001.yaml").write_bytes(original)
    assert templates.problems() == ["CVE-2099-0001.yaml: not in index.yaml"]
    assert refused(lambda: scan(run_id, ws)).code == "bad_config" and g.calls == []

    (copied / "CVE-2099-0001.yaml").unlink()
    target.unlink()
    assert templates.problems() == [f"{target.name}: listed in index.yaml, not in the folder"]
    assert refused(lambda: scan(run_id, ws)).code == "bad_config" and g.calls == []


def test_an_index_row_cannot_bless_a_template_outside_the_rules(copied):
    """Someone edits a template and its hash in the index together: the rules still refuse the file."""
    target = copied / ROWS[PLUGIN]["file"]
    data = target.read_bytes().replace(b"method: GET", b"method: POST")
    target.write_bytes(data)
    index = templates.index()
    next(r for r in index["templates"] if r["id"] == PLUGIN)["sha256"] = templates.sha256_bytes(data)
    templates.INDEX.write_text(yaml.safe_dump(index, sort_keys=False), encoding="utf-8")
    assert templates.problems() == [f"{target.name}: not a plain known-version check: its request is not a GET"]


def test_stage_copies_the_chosen_templates_unchanged_and_nothing_else(tmp_path):
    folder, rows = templates.stage(tmp_path, [PLUGIN, THEME])
    assert sorted(p.name for p in folder.iterdir()) == sorted(ROWS[t]["file"] for t in (PLUGIN, THEME))
    assert [r["id"] for r in rows] == [r for r in ROWS if r in (PLUGIN, THEME)]
    for r in rows:
        assert templates.sha256_bytes((folder / r["file"]).read_bytes()) == r["sha256"]
    everything, all_rows = templates.stage(tmp_path)
    assert len(list(everything.iterdir())) == len(all_rows) == len(ROWS) and everything != folder
    with pytest.raises(OpError) as e:
        templates.stage(tmp_path, ["CVE-2099-0001"])
    assert e.value.code == "bad_config"


# ----------------------------------------------------------------------------- what counts as a hit
def test_only_a_listed_template_at_the_scanned_base_counts():
    base, rows = "http://localhost:8080", [ROWS[PLUGIN], ROWS[THEME]]
    output = "\n".join([
        line(PLUGIN, base),
        line(PLUGIN, base),                                                   # the same hit twice
        line(MANIFEST, base),                                                 # a template that was not run
        line("CVE-2099-0001", base, path="/readme.txt"),                      # a template nobody listed
        line(PLUGIN, "http://other.example.test"),                            # a hit somewhere else
        line(PLUGIN, "http://localhost:80809"),                               # a longer authority, not a sub-path
        "[INF] a log line", "{not json", ""])
    hits, other = templates.parse(output, rows, base)
    assert other == 6 and len(hits) == 1
    assert hits[0] == {"template": PLUGIN, "cve": [PLUGIN], "severity": "high", "name": ROWS[PLUGIN]["name"],
                       "url": base + ROWS[PLUGIN]["paths"][0], "version": "4.16.1",
                       "template_sha256": ROWS[PLUGIN]["sha256"]}
    assert templates.parse(line(PLUGIN, base, body="nothing to read"), rows, base)[0][0]["version"] == ""


# ----------------------------------------------------------------------------- the operation
def test_scan_templates_runs_the_scanner_with_fixed_arguments_and_records_the_hit(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch, site(PLUGIN))
    before = Store().get_run(run_id)["requests_used"]
    out = scan(run_id, ws)
    assert [(h["template"], h["version"], h["in_seed_catalog"]) for h in out["hits"]] == [(PLUGIN, "4.16.1", False)]
    assert out["hits"][0]["url"] == ws.target + ROWS[PLUGIN]["paths"][0] and "validate_finding" in out["next"]
    assert out["templates_run"] <= len(ROWS) and out["requests"] >= out["templates_run"] > 30
    assert Store().get_run(run_id)["requests_used"] == before + out["requests"]          # the run's budget counts them

    call, = g.calls
    args = call["args"]
    folder = args[args.index("-templates") + 1]
    assert folder.startswith(runner.WORK_MOUNT + "/templates-") and args[args.index("-target") + 1] == ws.target
    for flag in ("-no-interactsh", "-disable-update-check", "-disable-unsigned-templates", "-disable-redirects",
                 "-no-stdin", "-jsonl"):
        assert flag in args, flag
    assert args[args.index("-retries") + 1] == "0" and int(args[args.index("-rate-limit") + 1]) <= 50
    assert g.addresses == ["127.0.0.1"]
    assert call["hosts"] == {"localhost": "127.0.0.1"}                 # the name is pinned to the checked address
    staged = Store().data_root / "workspace" / run_id / folder.rsplit("/", 1)[1]
    assert len(list(staged.glob("*.yaml"))) == out["templates_run"] and not (staged / "index.yaml").exists()

    rec = netlab.record(out["evidence_id"])
    obs = rec["observation"]
    assert rec["covers"] == [f"svc:127.0.0.1:{ws.port}"] and rec["tool"]["name"] == "nuclei"
    assert obs["allow_list"]["tag"] == templates.index()["source"]["tag"] and len(obs["allow_list"]["index_sha256"]) == 64
    assert obs["hits"] == out["hits"] and len(rec["raw"]["sha256"]) == 64
    assert netlab.events(run_id, "recon.scan_templates")[0]["hits"] == 1


def test_no_match_is_a_result_and_says_so(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch, site())
    out = scan(run_id, ws)
    assert out["hits"] == [] and out["next"] == "No template of the allow list matched."
    assert netlab.record(out["evidence_id"])["observation"]["hits"] == []


def test_scan_templates_refusals(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch, untick=("template_scan",))
    g = netlab.gate(monkeypatch, site(PLUGIN))
    assert refused(lambda: scan(run_id, ws)).code == "power_not_granted"
    assert g.calls == []


def test_scan_templates_stays_inside_the_manifest_urls(workspace, monkeypatch):
    ws2, run2, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch, site(PLUGIN))
    for url in (f"https://{netlab.HOST}/", "ftp://localhost/", f"https://localhost:{ws2.port + 1}/"):
        assert refused(lambda: ops.call("scan_templates", {"run_id": run2, "url": url})).code == "out_of_scope", url
    assert refused(lambda: scan(run2, ws2, address="not an address")).code in ("bad_input", "out_of_scope")
    assert g.calls == []


def test_a_runner_image_without_the_scanner_is_said_plainly(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)

    def missing(ctx, tool, args, egress, timeout):
        return ({"stdout": "", "stderr": "env: '/opt/airt/tools/nuclei': No such file or directory", "exit_code": 127,
                 "timed_out": False}, {})
    monkeypatch.setattr(recon, "gated", missing)
    e = refused(lambda: scan(run_id, ws))
    assert e.code == "tool_unavailable" and "--with-tools" in str(e)
    assert netlab.events(run_id, "recon.scan_templates") == []


def test_the_scanner_gets_a_home_of_its_own_and_its_version_is_read_from_the_right_line(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    seen = {}
    rt = SimpleNamespace(image_id="sha256:test", image="airt-runner:test", binary="docker", cfg={})

    def fake_docker(binary, args, timeout=30):
        seen["version_args"] = args
        return SimpleNamespace(stdout="", stderr="[ERR] failed to create config directory at /x got: mkdir 13\n"
                                                 "[INF] Nuclei Engine Version: v3.11.1\n", returncode=0)

    def fake_run(store, run, egress, command, timeout, rt=None):
        seen["command"] = command
        return {"stdout": "", "stderr": "", "exit_code": 0, "timed_out": False, "allowed": [], "rate": 1,
                "firewall": {}, "container": {}}
    monkeypatch.setattr(netgate, "runtime", lambda: rt)
    monkeypatch.setattr(runner, "docker", fake_docker)
    monkeypatch.setattr(netgate, "run_gated", fake_run)
    with recon.Ctx(run_id) as ctx:
        _, facts = recon.gated(ctx, "nuclei", ["-version"], netgate.Egress(), 5)
    assert seen["command"][:3] == ["/usr/bin/env", "HOME=/tmp", "/opt/airt/tools/nuclei"]
    assert facts["version"] == "3.11.1" and seen["version_args"][-2:] == ["/opt/airt/tools/nuclei", "-version"]
    monkeypatch.setattr(runner, "docker", lambda *a, **k: SimpleNamespace(stdout="", stderr="exec: 127 not found",
                                                                          returncode=127))
    with recon.Ctx(run_id) as ctx:
        assert recon.tool_version(ctx.store, SimpleNamespace(image_id="sha256:other", image="x", binary="docker"),
                                  "nuclei") == ""


# ----------------------------------------------------------------------------- validation: the re-check and its control
def test_a_template_finding_is_proved_by_a_second_run_and_a_made_up_folder(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    g = netlab.gate(monkeypatch, site(PLUGIN))
    ev = scan(run_id, ws)["evidence_id"]
    fid = propose(run_id, "Meta Box 4.16.1 is in the range of CVE-2019-14793", ev, "CWE-1104")
    args = {"run_id": run_id, "finding_id": fid, "evidence_id": ev}
    wrong = ops.call("validate_finding", {**args, "expect_regex": rf"template hit {THEME} "})
    assert wrong["passed"] is False and "does not show it" in wrong["note"]
    out = ops.call("validate_finding", {**args, "expect_regex": rf"template hit {PLUGIN} \S+ at \S+ version 4\.16\.1"})
    assert out["passed"] is True and out["checks"]["recheck"]["operation"] == "scan_templates", out
    control = out["checks"]["control"]
    assert control["held"] is True and control["all"] is False and "made-up folder" in control["kind"]
    assert control["facts"][0].startswith(f"template control {PLUGIN} under {ws.target}/airt-control-")
    assert control["facts"][0].endswith(": no match") and finding(fid)["review_status"] == "validated"
    last = g.calls[-1]["args"]                                           # the control ran that one template only
    staged = Store().data_root / "workspace" / run_id / last[last.index("-templates") + 1].rsplit("/", 1)[1]
    assert [p.stem for p in staged.glob("*.yaml")] == [PLUGIN] and "/airt-control-" in last[last.index("-target") + 1]
    rec = netlab.record(control["evidence_ids"][0])
    assert rec["observation"]["of"] == "scan_templates" and rec["tool"]["name"] == "nuclei"


def test_a_server_that_answers_every_path_with_the_same_page_proves_nothing(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch, site(PLUGIN, everywhere=True))
    ev = scan(run_id, ws)["evidence_id"]
    fid = propose(run_id, "Meta Box 4.16.1 is in the range of CVE-2019-14793", ev, "CWE-1104")
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
                                        "expect_regex": rf"template hit {PLUGIN} "})
    assert out["passed"] is False and "the control did not hold" in out["note"], out
    assert "a folder that cannot exist" in out["note"] and finding(fid)["review_status"] != "validated"


def test_a_fixed_service_fails_the_re_check(workspace, monkeypatch):
    ws, run_id, _ = netlab.start(workspace, monkeypatch)
    netlab.gate(monkeypatch, site(PLUGIN))
    ev = scan(run_id, ws)["evidence_id"]
    fid = propose(run_id, "Meta Box 4.16.1 is in the range of CVE-2019-14793", ev, "CWE-1104")
    netlab.gate(monkeypatch, site())                                     # the owner removed the plugin
    out = ops.call("validate_finding", {"run_id": run_id, "finding_id": fid, "evidence_id": ev,
                                        "expect_regex": rf"template hit {PLUGIN} "})
    assert out["passed"] is False and out["checks"]["recheck"]["facts"] == 0
