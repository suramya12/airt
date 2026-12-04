"""P4c: the pentest toolbelt through run_shell (stub tools on a temp tools folder), import_tool_output,
doctor detection, the checksum-verifying installer, and the skill."""
import hashlib
import io
import json
import re
import sys
import zipfile
from urllib.parse import urlsplit

import pytest

from airt import ops, toolbelt
from airt.common import OpError
from airt.scope import load_manifest
from airt.store import Store

from .conftest import KIT, start_args
from .test_authz import authorize

FIX = KIT / "examples" / "adapter-fixtures" / "toolbelt"
WIN = sys.platform == "win32"


def stub(folder, name):
    """A tool that prints its own argv."""
    if WIN:
        (folder / f"{name}.cmd").write_text("@echo off\r\necho ARGV %*\r\n", encoding="utf-8")
    else:
        p = folder / name
        p.write_text('#!/bin/sh\necho ARGV "$@"\n', encoding="utf-8")
        p.chmod(0o755)


@pytest.fixture
def belt(workspace, tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    for n in ("sqlmap", "ffuf", "nuclei", "katana", "dalfox", "arjun", "wafw00f", "sslscan"):
        stub(tools, n)
    monkeypatch.setattr(toolbelt, "tools_dir", lambda: tools)

    def make(extra_autonomy="", tls=None):
        ws = workspace()
        if tls is not None:
            ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8").replace(
                "tls: {verify: false}", "tls: {verify: %s}" % str(tls).lower()), encoding="utf-8")
        ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                               + "\nautonomy: {mode: full, max_shell_commands: 30, shell_timeout_s: 60"
                               + extra_autonomy + "}\n", encoding="utf-8")
        run_id = ops.call("start_engagement", start_args(ws))["run_id"]
        authorize(run_id)
        ws.run_id, ws.tools = run_id, tools
        return ws
    return make


def sh(ws, argv, **kw):
    return ops.call("run_shell", {"run_id": ws.run_id, "shell": "none", "argv": argv, **kw})


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value


def events(ws, kind):
    s = Store(ws.data)
    try:
        return [json.loads(r["payload_json"])
                for r in s.conn.execute("SELECT payload_json FROM events WHERE run_id=? AND type=?",
                                        (ws.run_id, kind))]
    finally:
        s.close()


def argv_line(res):
    m = re.search(r"ARGV (.*)", res["output"])
    assert m, res["output"]
    return m.group(1).strip()


# ---------------------------------------------------------------- injection
def test_proxy_flag_is_injected_per_tool(belt):
    ws = belt()
    t = ws.target
    cases = [
        ("sqlmap", ["sqlmap", "-u", t + "/search?q=1"], "--proxy http://127.0.0.1:"),
        ("ffuf", ["ffuf", "-u", t + "/FUZZ", "-w", "words.txt"], "-x http://127.0.0.1:"),
        ("nuclei", ["nuclei", "-u", t], "-proxy http://127.0.0.1:"),
        ("katana", ["katana", "-u", t], "-proxy http://127.0.0.1:"),
        ("dalfox", ["dalfox", "scan", t + "/search?q=1"], "--proxy http://127.0.0.1:"),
        ("wafw00f", ["wafw00f", t], "-p http://127.0.0.1:"),
    ]
    for tool, argv, want in cases:
        res = sh(ws, argv)
        assert want in argv_line(res), (tool, res["output"])
        assert res["toolbelt"]["tool"] == tool and res["toolbelt"]["injected"]
        assert "direct_connection" not in res
    # arjun has no proxy flag: it relies on the proxy variables run_shell sets
    res = sh(ws, ["arjun", "-u", t + "/search"])
    assert "--proxy" not in argv_line(res) and res["toolbelt"]["tool"] == "arjun"
    inj = events(ws, "toolbelt.injected")
    assert len(inj) == len(cases) + 1
    # the final argv is in the evidence
    ev = ops.call("get_evidence", {"evidence_id": res["evidence_id"]})
    assert "toolbelt" in json.dumps(ev)


def test_nuclei_gets_no_interactsh_and_no_update(belt):
    ws = belt()
    line = argv_line(sh(ws, ["nuclei", "-u", ws.target]))
    assert "-no-interactsh" in line and "-disable-update-check" in line


def test_rate_limit_default_cap_and_model_value(belt):
    ws = belt(", tool_rate_max: 5")
    t = ws.target
    assert "-rate 5" in argv_line(sh(ws, ["ffuf", "-u", t + "/FUZZ", "-w", "w.txt"]))         # default 10, capped to 5
    res = sh(ws, ["nuclei", "-u", t, "-rl", "100"])
    assert "-rl 5" in argv_line(res) and "-rate-limit" not in argv_line(res)
    assert any("tool_rate_max" in c for c in res["toolbelt"]["injected"])
    assert "-rl 3" in argv_line(sh(ws, ["nuclei", "-u", t, "-rl", "3"]))                      # the model's lower value stays


def test_default_rate_cap_is_twenty(belt):
    ws = belt()
    assert "-rate 20" in argv_line(sh(ws, ["ffuf", "-u", ws.target + "/FUZZ", "-rate", "900", "-w", "w.txt"]))


def test_sqlmap_delay_is_raised_to_the_cap(belt):
    ws = belt(", tool_rate_max: 4")
    assert "--delay=0.25" in argv_line(sh(ws, ["sqlmap", "-u", ws.target + "/s?q=1", "--delay=0.01"]))


def test_tls_insecure_follows_the_manifest(belt):
    ws = belt(tls=True)
    assert "--insecure=false" in argv_line(sh(ws, ["dalfox", "scan", ws.target + "/search?q=1"]))


def test_no_tls_flag_when_the_manifest_does_not_verify(belt):
    ws = belt()                         # tls.verify false: dalfox keeps its own default (it accepts the certificate)
    assert "--insecure" not in argv_line(sh(ws, ["dalfox", "scan", ws.target + "/search?q=1"]))


# ---------------------------------------------------------------- refusals
def test_forbidden_flags_are_refused(belt):
    ws = belt()
    t = ws.target
    for argv in (["sqlmap", "-u", t + "/s?q=1", "--os-shell"],
                 ["sqlmap", "-u", t + "/s?q=1", "--os-sh"],                  # abbreviation of a forbidden flag
                 ["sqlmap", "-u", t + "/s?q=1", "--dump-all"],
                 ["sqlmap", "-u", t + "/s?q=1", "--proxy", "http://other:8080"],
                 ["dalfox", "scan", t + "/s?q=1", "--blind", "https://x.example/cb"],
                 ["nuclei", "-u", t, "-interactsh-url", "https://oast.example"],
                 ["nuclei", "-u", t, "-update-templates"],
                 ["ffuf", "-u", t + "/FUZZ", "-replay-proxy", "http://other:8080"],
                 ["katana", "-u", t, "-proxy", "http://other:8080"]):
        e = code(lambda a=argv: sh(ws, a))
        assert e.code == "tool_flag_forbidden", (argv, e)
    refused = events(ws, "toolbelt.refused")
    assert len(refused) == 9
    assert not events(ws, "shell.run")


def test_out_of_scope_url_argument_is_refused(belt):
    ws = belt()
    t = ws.target
    for argv in (["ffuf", "-u", "https://evil.example.com/FUZZ", "-w", "w.txt"],
                 ["nuclei", "-u", "https://evil.example.com"],
                 ["katana", "-u", t, "-u", "https://evil.example.com"],
                 ["wafw00f", "evil.example.com"],
                 ["dalfox", "scan", "https://evil.example.com/s?q=1"]):
        assert code(lambda a=argv: sh(ws, a)).code == "out_of_scope", argv
    assert not events(ws, "shell.run")


def test_target_file_is_scope_checked_and_must_be_in_the_work_folder(belt):
    ws = belt()
    work = ws.data / "workspace" / ws.run_id
    work.mkdir(parents=True, exist_ok=True)
    (work / "urls.txt").write_text(ws.target + "/a\nhttps://evil.example.com/b\n", encoding="utf-8")
    assert code(lambda: sh(ws, ["nuclei", "-l", "urls.txt"])).code == "out_of_scope"
    (work / "ok.txt").write_text(ws.target + "/a\n", encoding="utf-8")
    assert "-l ok.txt" in argv_line(sh(ws, ["nuclei", "-l", "ok.txt"]))
    outside = ws.data.parent / "outside.txt"
    outside.write_text(ws.target + "/a\n", encoding="utf-8")
    assert code(lambda: sh(ws, ["nuclei", "-l", str(outside)])).code == "tool_file_outside_work"


def test_powershell_invocation_of_a_known_tool_is_refused_with_an_argv_hint(belt):
    ws = belt()
    cmd = f"sqlmap -u {ws.target}/search?q=1 --batch"
    for shell in (None, "powershell", "cmd"):
        kw = {} if shell is None else {"shell": shell}
        e = code(lambda kw=kw: ops.call("run_shell", {"run_id": ws.run_id, "command": cmd, **kw}))
        assert e.code == "use_argv"
        hint = json.loads(str(e).split("hint: ", 1)[1])
        assert hint["shell"] == "none" and hint["argv"][0] == "sqlmap" and ws.target in " ".join(hint["argv"])
    # the hint is usable as is
    res = sh(ws, hint["argv"])
    assert res["exit_code"] == 0
    # a piped or chained command is caught too
    assert code(lambda: ops.call("run_shell", {"run_id": ws.run_id, "command": "echo hi; ffuf -u x"})).code == "use_argv"
    # unrelated commands are untouched
    assert ops.call("run_shell", {"run_id": ws.run_id, "command": "echo hello"})["exit_code"] == 0


def test_missing_tool_is_reported(belt, monkeypatch):
    ws = belt()
    for p in ws.tools.glob("katana*"):
        p.unlink()
    monkeypatch.setattr(toolbelt, "search_path", lambda: str(ws.tools))
    e = code(lambda: sh(ws, ["katana", "-u", ws.target]))
    assert e.code == "tool_unavailable" and "Install" in str(e)


def test_sslscan_is_direct_and_only_for_an_in_scope_host(belt):
    ws = belt()
    u = urlsplit(ws.target)
    res = sh(ws, ["sslscan", f"{u.hostname}:{u.port}"])
    assert res["direct_connection"] is True and res["toolbelt"]["direct_connection"] is True
    assert "--no-colour" in argv_line(res) and "--proxy" not in argv_line(res)
    assert code(lambda: sh(ws, ["sslscan", "example.com:443"])).code == "out_of_scope"
    assert code(lambda: sh(ws, ["sslscan", f"{u.hostname}:{u.port + 1}"])).code == "out_of_scope"
    assert code(lambda: sh(ws, ["sslscan", "--rdp=1.2.3.4", f"{u.hostname}:{u.port}"])).code == "tool_flag_forbidden"
    assert code(lambda: sh(ws, ["sslscan"])).code == "bad_input"
    # proxied tools never report a direct connection
    assert "direct_connection" not in sh(ws, ["wafw00f", ws.target])


def test_scope_is_the_manifest_not_the_flags(belt):
    ws = belt()
    scope = load_manifest(ws.manifest)
    plan = toolbelt.screen(["ffuf", "-u", ws.target + "/FUZZ", "-w", "w.txt"], scope, ws.data)
    assert plan is not None and plan.tool == "ffuf"
    assert toolbelt.screen(["echo", "hi"], scope, ws.data) is None


# ---------------------------------------------------------------- doctor
def test_doctor_lists_found_and_missing_tools(belt, monkeypatch):
    ws = belt()
    for p in ws.tools.glob("nuclei*"):
        p.unlink()
    monkeypatch.setattr(toolbelt, "search_path", lambda: str(ws.tools))
    monkeypatch.setattr(toolbelt, "path_dirs", lambda: [str(ws.tools)])
    d = {e["name"]: e for e in toolbelt.doctor_entries()}
    assert len(d) == 10
    assert d["toolbelt:ffuf"]["ok"] and "ffuf" in d["toolbelt:ffuf"]["detail"] and "ARGV" in d["toolbelt:ffuf"]["detail"]
    assert not d["toolbelt:nuclei"]["ok"] and "Install:" in d["toolbelt:nuclei"]["detail"]
    assert not d["toolbelt:jwt_tool"]["ok"]
    full = ops.call("doctor", {})
    assert any(o["name"] == "toolbelt:ffuf" and o["ok"] for o in full["optional"])
    assert any(o["name"] == "toolbelt:nuclei" and not o["ok"] for o in full["optional"])
    assert full["ok"] == all(c["ok"] for c in full["checks"])             # a missing tool never fails doctor itself


def test_a_missing_tool_does_not_make_doctor_fail(belt, monkeypatch):
    belt()
    monkeypatch.setattr(toolbelt, "search_path", lambda: "")
    monkeypatch.setattr(toolbelt, "path_dirs", lambda: [])
    full = ops.call("doctor", {})
    assert not any(c["name"].startswith("toolbelt:") for c in full["checks"])
    assert sum(1 for o in full["optional"] if o["name"].startswith("toolbelt:") and not o["ok"]) == 10
    assert full["ok"] == all(c["ok"] for c in full["checks"])


# ---------------------------------------------------------------- import_tool_output
def put(ws, name):
    work = ws.data / "workspace" / ws.run_id
    work.mkdir(parents=True, exist_ok=True)
    text = (FIX / name).read_text(encoding="utf-8").replace("8443", str(urlsplit(ws.target).port))
    (work / name).write_text(text, encoding="utf-8")
    return name


def test_import_nuclei_creates_tool_findings_and_drops_out_of_scope(belt):
    ws = belt()
    name = put(ws, "nuclei.jsonl")
    out = ops.call("import_tool_output", {"run_id": ws.run_id, "tool": "nuclei", "path": name})
    assert out["records"] == 4 and out["unparsable_lines"] == 1
    assert out["findings"] == 2 and out["duplicates_merged"] == 1 and out["out_of_scope_dropped"] == 1
    fl = ops.call("list_findings", {"run_id": ws.run_id})["findings"]
    assert len(fl) == 2
    assert all(f["review_status"] == "proposed" and f["source_kind"] == "tool" for f in fl)
    assert {f["cwe"] for f in fl} == {"200", "79"}
    assert not any("evil.example.com" in json.dumps(f) for f in fl)
    # importing again adds instances, never new findings
    again = ops.call("import_tool_output", {"run_id": ws.run_id, "tool": "nuclei", "path": name})
    assert again["findings"] == 0


def test_import_ffuf_and_katana_feed_surface_and_frontier(belt):
    ws = belt()
    out = ops.call("import_tool_output", {"run_id": ws.run_id, "tool": "ffuf", "path": put(ws, "ffuf.json")})
    # /admin is path_deny in the demo manifest and evil.example.com is another host: both dropped and counted
    assert out["records"] == 4 and out["out_of_scope_dropped"] == 2 and out["surfaces"] == 2
    assert out["frontier_added"] == 2
    out = ops.call("import_tool_output", {"run_id": ws.run_id, "tool": "katana", "path": put(ws, "katana.jsonl")})
    assert out["records"] == 3 and out["out_of_scope_dropped"] == 1 and out["surfaces"] == 2
    s = Store(ws.data)
    try:
        templates = {r["path_template"] for r in s.conn.execute("SELECT path_template FROM surface WHERE run_id=?",
                                                                 (ws.run_id,))}
    finally:
        s.close()
    assert {"/backup", "/login", "/search", "/item"} <= templates
    assert "/admin" not in templates


def test_import_refuses_files_outside_the_work_folder_and_unknown_tools(belt):
    ws = belt()
    outside = ws.data.parent / "x.jsonl"
    outside.write_text("{}", encoding="utf-8")
    assert code(lambda: ops.call("import_tool_output", {"run_id": ws.run_id, "tool": "nuclei",
                                                        "path": str(outside)})).code == "bad_input"
    put(ws, "nuclei.jsonl")
    assert code(lambda: ops.call("import_tool_output", {"run_id": ws.run_id, "tool": "sqlmap",
                                                        "path": "nuclei.jsonl"})).code == "bad_input"
    assert ops.OPS["import_tool_output"].exposure == "passive"


# ---------------------------------------------------------------- installer helpers
def zip_with(name, payload=b"MZ-fake-binary"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"dist/{name}", payload)
    return buf.getvalue()


def fake_release(blob, digest):
    asset = "ffuf_9.9_windows_amd64.zip"
    sums = "ffuf_9.9_checksums.txt"
    rel = {"tag_name": toolbelt.RELEASES["ffuf"]["tag"], "assets": [
        {"name": asset, "browser_download_url": "https://github.com/ffuf/ffuf/releases/download/v9.9/" + asset},
        {"name": sums, "browser_download_url": "https://github.com/ffuf/ffuf/releases/download/v9.9/" + sums}]}
    sums_text = f"{digest}  {asset}\n{'0' * 64}  other.tar.gz\n"
    files = {"https://github.com/ffuf/ffuf/releases/download/v9.9/" + asset: blob,
             "https://github.com/ffuf/ffuf/releases/download/v9.9/" + sums: sums_text.encode()}

    def fetch(url):
        if url.startswith("https://api.github.com/"):
            return json.dumps(rel).encode()
        return files[url]
    return fetch


def test_checksum_helper_accepts_a_match_and_refuses_a_mismatch(tmp_path):
    data = b"payload"
    good = hashlib.sha256(data).hexdigest()
    assert toolbelt.verify_checksum(data, f"{good}  pkg.zip\n", "pkg.zip") == good
    assert toolbelt.verify_checksum(data, f"{good.upper()} *dist/pkg.zip\n", "pkg.zip") == good
    with pytest.raises(ValueError, match="checksum mismatch"):
        toolbelt.verify_checksum(data, f"{'a' * 64}  pkg.zip\n", "pkg.zip")
    with pytest.raises(ValueError, match="not listed"):
        toolbelt.verify_checksum(data, f"{good}  other.zip\n", "pkg.zip")


def test_installer_refuses_a_bad_checksum_and_installs_a_good_one(tmp_path):
    blob = zip_with("ffuf.exe")
    dest = tmp_path / "tools"
    lines = []
    with pytest.raises(ValueError, match="checksum mismatch"):
        toolbelt.install_release("ffuf", dest, fetch=fake_release(blob, "b" * 64), plat="windows-amd64",
                                 log=lines.append)
    assert not list(dest.glob("*")) if dest.exists() else True
    out = toolbelt.install_release("ffuf", dest, fetch=fake_release(blob, hashlib.sha256(blob).hexdigest()),
                                   plat="windows-amd64", log=lines.append)
    assert out.name == "ffuf.exe" and out.read_bytes() == b"MZ-fake-binary"
    assert any("download https://github.com/ffuf/ffuf/releases/download/v9.9/ffuf_9.9_windows_amd64.zip" in ln
               for ln in lines)                                            # every download URL is printed


def test_installer_only_downloads_from_github_over_https():
    for url in ("http://github.com/x", "https://evil.example.com/x", "https://github.com.evil.example/x"):
        assert code(lambda u=url: toolbelt._fetch(u)).code == "bad_input"


def test_install_is_opt_in_in_the_setup_scripts():
    sh_text = (KIT / "setup.sh").read_text(encoding="utf-8")
    ps_text = (KIT / "setup.ps1").read_text(encoding="utf-8-sig")
    assert 'AIRT_TOOLBELT:-0}" = "1"' in sh_text and "airt.toolbelt install" in sh_text
    assert "[switch]$Toolbelt" in ps_text and "if ($Toolbelt)" in ps_text and "airt.toolbelt install" in ps_text
    assert "tools/" in (KIT / ".gitignore").read_text(encoding="utf-8").split()


# ---------------------------------------------------------------- catalog and skill
def test_every_catalog_entry_has_a_source_and_its_flags_are_consistent():
    cat = toolbelt.catalog()
    assert set(cat) == {"sqlmap", "ffuf", "nuclei", "katana", "dalfox", "arjun", "sslscan", "jwt_tool", "commix",
                        "wafw00f"}
    for name, spec in cat.items():
        assert spec["source"].startswith("https://"), name
        assert spec["install"] and spec["classes"], name
    assert "-no-interactsh" in cat["nuclei"]["required"]
    assert {"os-shell", "os-pwn", "os-cmd", "file-write", "file-dest", "priv-esc", "sql-shell", "dns-domain",
            "dump-all"} <= set(cat["sqlmap"]["forbidden"])
    assert {"b", "blind"} <= {f.lstrip("-") for f in cat["dalfox"]["forbidden"]}
    assert {"interactsh-url", "update-templates"} <= {f.lstrip("-") for f in cat["nuclei"]["forbidden"]}


def test_skill_exists_is_linked_and_names_every_tool():
    skill = (KIT / ".agents" / "skills" / "airt-toolbelt" / "SKILL.md").read_text(encoding="utf-8")
    for name in toolbelt.catalog():
        assert name in skill, name
    for needle in ("run_shell", "--shell none", "import_tool_output", "record_coverage", "tool_rate_max",
                   "toolbelt.injected", "send_request"):
        assert needle in skill, needle
    for other in ("airt-autonomous", "airt-playbooks"):
        assert "airt-toolbelt" in (KIT / ".agents" / "skills" / other / "SKILL.md").read_text(encoding="utf-8")
    assert "airt-toolbelt" in (KIT / "AGENTS.md").read_text(encoding="utf-8")
    assert (KIT / ".claude" / "skills" / "airt-toolbelt" / "SKILL.md").read_text(encoding="utf-8") == skill
