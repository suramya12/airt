"""Payload library: catalog files, the importer's filters, and the lookup_payloads operation. Offline.

Assertions compare ids, counts and rule names, never payload values, so a failure never prints a payload.
"""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from airt import coverage, ops, payloads
from airt.common import OpError
from airt.store import Store

from .conftest import start_args
from .test_authz import authorize

KIT = Path(__file__).resolve().parent.parent
SCRIPT = KIT / "scripts" / "import_payloads.py"
SOURCES = KIT / "scripts" / "payload_sources.yaml"
REQUIRED = ("sqli", "xss_reflected", "xss_stored", "ssrf", "path_traversal", "open_redirect", "ssti", "xxe", "nosqli",
            "ldap_injection", "xpath_injection", "command_injection", "crlf_injection")


def _load_script():
    spec = importlib.util.spec_from_file_location("import_payloads", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


imp = _load_script()
CFG = imp.load_config(SOURCES)
FLT = imp.Filters(CFG["filters"])


def all_entries():
    for name, doc in payloads.catalog()["files"].items():
        for e in doc["entries"]:
            yield name, doc, e


def code(fn):
    with pytest.raises(OpError) as e:
        fn()
    return e.value.code


# ---------------------------------------------------------------------------------------------- catalog files
def test_every_catalog_file_validates_and_matches_coverage_rules():
    files = payloads.catalog()["files"]
    assert files and set(REQUIRED) <= set(payloads.catalog()["by_class"])
    for name, doc in files.items():
        assert payloads.validate(doc, name) is doc
        for cls in doc["classes"]:
            assert cls in coverage.class_entries(), name
            fams = {f["id"] for f in coverage.class_families(cls)}
            bad = [e["id"] for e in doc["entries"] if e["family"] not in fams]
            assert bad == [], (name, cls)


def test_ids_are_unique_across_the_library():
    ids = [e["id"] for _, _, e in all_entries()]
    assert len(ids) == len(set(ids))


def test_every_required_class_has_at_least_ten_entries():
    for cls in REQUIRED:
        assert len(payloads.catalog()["by_class"][cls]) >= 10, cls


def test_no_entry_breaks_the_filters():
    broken = []
    for name, doc, e in all_entries():
        v = e["value"]
        if not (FLT.min_len <= len(v) <= FLT.max_len):
            broken.append((e["id"], "length"))
            continue
        rule, kept = FLT.check(v)
        if rule is not None or kept != v:
            broken.append((e["id"], rule or "not_stable"))
    assert broken == []


def test_no_entry_names_a_disallowed_host_or_destructive_rule():
    bad = []
    for _, _, e in all_entries():
        if FLT.destructive(e["value"]):
            bad.append((e["id"], "destructive"))
        if any(not FLT.allowed_host(h) for h in FLT.hosts_named(e["value"])):
            bad.append((e["id"], "host"))
    assert bad == []


def test_caps_and_duplicates_hold_per_file():
    caps = CFG["filters"]["caps"]
    for name, doc in payloads.catalog()["files"].items():
        entries = doc["entries"]
        assert len(entries) <= int(caps["per_file"]), name
        values = [e["value"] for e in entries]
        assert len(values) == len(set(values)), name
        buckets: dict = {}
        for e in entries:
            k = (e["family"], e["context"])
            buckets[k] = buckets.get(k, 0) + 1
        assert max(buckets.values()) <= int(caps["per_family_context"]), name


def test_disk_files_are_utf8_with_unix_newlines():
    for p in payloads.CATALOG_DIR.glob("*.yaml"):
        raw = p.read_bytes()
        raw.decode("utf-8")
        assert b"\r" not in raw, p.name


def test_validate_rejects_bad_documents():
    good = next(iter(payloads.catalog()["files"].values()))
    e0 = good["entries"][0]
    assert code(lambda: payloads.validate([])) == "bad_catalog"
    assert code(lambda: payloads.validate({**good, "classes": ["no_such_class"]})) == "bad_catalog"
    assert code(lambda: payloads.validate({**good, "entries": [e0, e0]})) == "bad_catalog"
    assert code(lambda: payloads.validate({**good, "entries": [{**e0, "family": "no_such_family"}]})) == "bad_catalog"
    assert code(lambda: payloads.validate({**good, "entries": [{**e0, "source": "other"}]})) == "bad_catalog"
    assert code(lambda: payloads.validate({**good, "entries": []})) == "bad_catalog"


# ---------------------------------------------------------------------------------------------- the importer
FAKE_README = """# Fake list

## Boolean Based

Some text that is not a payload.

```
zz' AND 'q'='q
'; DROP TABLE fake_users--
zz' AND 'q'='q
x=http://unlisted-attacker-site.io/a
x=http://localhost/a'q
```
"""


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def fake(tmp_path):
    root = tmp_path / "src"
    repo = root / "fake-src"
    repo.mkdir(parents=True)
    (repo / "README.md").write_text(FAKE_README, encoding="utf-8", newline="\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "fake")
    sha = imp.git_head(repo)
    cfg = yaml.safe_load(SOURCES.read_text(encoding="utf-8"))
    cfg["sources"] = [{"name": "fake-src", "url": "https://example.com/fake", "commit": sha, "licence": "MIT"}]
    cfg["mappings"] = [{"source": "fake-src", "path": "README.md", "heading": "Boolean", "classes": ["sqli"],
                        "family": "boolean_blind", "context": "readme"}]
    cfg_path = tmp_path / "sources.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return {"root": root, "cfg_path": cfg_path, "sha": sha, "out": tmp_path / "out", "tmp": tmp_path}


def test_importer_keeps_and_drops_the_right_lines(fake):
    cfg = imp.load_config(fake["cfg_path"])
    files, stats = imp.generate(cfg, fake["root"])
    doc = yaml.safe_load(files["sqli.yaml"].split("\n", 1)[1])
    values = [e["value"] for e in doc["entries"]]
    assert values == ["zz' AND 'q'='q", "x=http://localhost/a'q"]
    assert doc["classes"] == ["sqli"] and doc["sources"] == [{"name": "fake-src", "commit": fake["sha"]}]
    assert [e["id"] for e in doc["entries"]] == ["sqli-001", "sqli-002"]
    d = stats["dropped"]
    assert d["sql_destructive"] == 1 and d["external_host"] == 1 and d["duplicate"] == 1


def test_importer_is_byte_identical_on_a_second_run_and_check_detects_a_change(fake, capsys):
    argv = ["--source-root", str(fake["root"]), "--config", str(fake["cfg_path"]), "--out-dir", str(fake["out"])]
    assert imp.main(argv) == 0
    first = (fake["out"] / "sqli.yaml").read_bytes()
    assert imp.main(argv) == 0
    assert (fake["out"] / "sqli.yaml").read_bytes() == first and b"\r" not in first
    assert imp.main([*argv, "--check"]) == 0
    (fake["out"] / "sqli.yaml").write_bytes(first + b"# changed\n")
    assert imp.main([*argv, "--check"]) == 1
    capsys.readouterr()


def test_importer_enforces_the_commit_pin(fake):
    cfg = imp.load_config(fake["cfg_path"])
    cfg["sources"][0]["commit"] = "0" * 40
    with pytest.raises(imp.ImportError_):
        imp.generate(cfg, fake["root"])
    (fake["root"] / "fake-src" / "README.md").write_text(FAKE_README + "\nmore\n", encoding="utf-8")
    git(fake["root"] / "fake-src", "commit", "-q", "-a", "-m", "second")
    argv = ["--source-root", str(fake["root"]), "--config", str(fake["cfg_path"]), "--out-dir", str(fake["out"])]
    assert imp.main(argv) == 2                                    # the repository moved off the pinned commit
    assert not fake["out"].exists()


def test_filters_by_rule_name():
    def rule(v):
        return FLT.check(v)[0]
    assert rule("zz'") is None                                       # 3 characters is allowed
    assert rule("ab") == "length" and rule("a" * 301) == "length"
    assert rule("a\x00bc") == "not_printable"
    assert rule("This is a plain sentence about something.") == "prose"
    assert rule("sqlmap -u target --batch") == "tool_invocation"
    assert rule("'; DROP TABLE t--") == "sql_destructive"
    assert rule("x=http://unlisted-attacker-site.io/a") == "external_host"
    assert rule("x=http://localhost/a'q") is None
    rewritten = FLT.check("x=http://burpcollaborator.net/a")[1]
    assert "{CALLBACK_HOST}" in rewritten


# ---------------------------------------------------------------------------------------------- the operation
def start(workspace, model_requests=True):
    return start_ws(workspace, model_requests)[1]


def start_ws(workspace, model_requests=True):
    ws = workspace()
    if model_requests:
        ws.manifest.write_text(ws.manifest.read_text(encoding="utf-8")
                               + "\nmodel_requests: {enabled: true, max_requests: 50}\n", encoding="utf-8")
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    authorize(run_id)
    return ws, run_id


def lookup(run_id, **kw):
    return ops.call("lookup_payloads", {"run_id": run_id, **kw})


def test_op_is_registered_passive_and_model_callable():
    o = ops.OPS["lookup_payloads"]
    assert o.exposure == "passive" and not o.human_only
    assert o.required == ("run_id", "test_class") and o.optional == ("test_family", "context", "limit", "offset",
                                                                       "callback_host")
    assert "lookup_payloads" in ops.model_callable_ops()


def test_op_refuses_when_model_requests_are_off(workspace):
    run_id = start(workspace, model_requests=False)
    assert code(lambda: lookup(run_id, test_class="sqli")) == "model_requests_disabled"


def test_op_default_page_and_paging(workspace):
    run_id = start(workspace)
    first = lookup(run_id, test_class="sqli")
    assert first["returned"] == 10 and len(first["entries"]) == 10 and first["total"] >= 10
    assert first["next_offset"] == 10 and first["test_class"] == "sqli" and first["note"]
    assert set(first["entries"][0]) == {"id", "family", "context", "value"}
    assert first["sources"] and set(first["sources"][0]) == {"name", "commit"}
    assert sum(first["families"].values()) == first["total"] == sum(first["contexts"].values())
    small = lookup(run_id, test_class="sqli", limit=3)
    assert small["returned"] == 3 and small["next_offset"] == 3
    assert [e["id"] for e in small["entries"]] == [e["id"] for e in first["entries"][:3]]
    nxt = lookup(run_id, test_class="sqli", limit=3, offset=3)
    assert [e["id"] for e in nxt["entries"]] == [e["id"] for e in first["entries"][3:6]]
    last = lookup(run_id, test_class="sqli", limit=25, offset=first["total"] - 1)
    assert last["returned"] == 1 and last["next_offset"] is None
    past = lookup(run_id, test_class="sqli", offset=first["total"] + 5)
    assert past["returned"] == 0 and past["entries"] == [] and past["next_offset"] is None
    assert lookup(run_id, test_class="sqli", limit="4", offset="1")["returned"] == 4          # CLI strings work


def test_op_filters_by_family_and_context(workspace):
    run_id = start(workspace)
    base = lookup(run_id, test_class="sqli", limit=25)
    fam = sorted(base["families"])[0]
    out = lookup(run_id, test_class="sqli", test_family=fam, limit=25)
    assert out["test_family"] == fam and out["total"] == base["families"][fam]
    assert {e["family"] for e in out["entries"]} == {fam}
    ctx = sorted(base["contexts"])[0]
    out = lookup(run_id, test_class="sqli", context=ctx, limit=25)
    assert out["context"] == ctx and out["total"] == base["contexts"][ctx]
    assert {e["context"] for e in out["entries"]} == {ctx}
    none = lookup(run_id, test_class="sqli", context="no_such_context")
    assert none["total"] == 0 and none["entries"] == [] and none["next_offset"] is None


def test_op_rejects_bad_input(workspace):
    run_id = start(workspace)
    assert code(lambda: lookup(run_id, test_class="no_such_class")) == "bad_input"
    assert code(lambda: lookup(run_id, test_class="sqli", test_family="no_such_family")) == "bad_input"
    for kw in ({"limit": 0}, {"limit": 26}, {"limit": "x"}, {"limit": True}, {"offset": -1}, {"offset": "x"}):
        assert code(lambda kw=kw: lookup(run_id, test_class="sqli", **kw)) == "bad_input", kw
    assert code(lambda: ops.call("lookup_payloads", {"run_id": run_id})) == "bad_input"


def test_op_class_without_payloads_lists_the_classes_that_have_them(workspace):
    run_id = start(workspace)
    empty = [c for c in coverage.class_entries() if c not in payloads.catalog()["by_class"]]
    if not empty:
        pytest.skip("every class has payloads")
    out = lookup(run_id, test_class=empty[0])
    assert out["total"] == 0 and out["entries"] == [] and out["classes_with_payloads"] == payloads.classes_with_payloads()


PLACEHOLDER = "{CALLBACK_HOST}"


def callback_classes():
    by_class = payloads.catalog()["by_class"]
    return [c for c in REQUIRED if any(PLACEHOLDER in e["value"] for e in by_class[c])]


def test_token_appears_only_as_the_literal_placeholder():
    import re
    seen = 0
    for _, _, e in all_entries():
        v = e["value"]
        seen += v.count(PLACEHOLDER)
        rest = v.replace(PLACEHOLDER, "")
        assert "callback_host" not in rest.lower(), e["id"]
        assert not re.search(r"\{\s*callback", rest, re.I), e["id"]
    assert seen > 0 and callback_classes()


def test_op_hides_callback_entries_without_a_callback_host(workspace):
    run_id = start(workspace)
    cls = callback_classes()[0]
    every = payloads.catalog()["by_class"][cls]
    n_cb = sum(1 for e in every if PLACEHOLDER in e["value"])
    out = lookup(run_id, test_class=cls, limit=25)
    assert out["callback_entries_hidden"] == n_cb and out["callback_host"] is None
    assert out["total"] == len(every) - n_cb
    assert [e["id"] for e in out["entries"] if PLACEHOLDER in e["value"]] == []
    assert sum(out["families"].values()) == len(every)                 # the counts keep the whole class
    assert "callback_host" in out["note"]
    fam = next(e["family"] for e in every if PLACEHOLDER in e["value"])
    by_fam = lookup(run_id, test_class=cls, test_family=fam, limit=25)
    assert by_fam["callback_entries_hidden"] == sum(1 for e in every if e["family"] == fam and PLACEHOLDER in e["value"])
    clean = [c for c in REQUIRED if c not in callback_classes()]
    if clean:
        none = lookup(run_id, test_class=clean[0])
        assert none["callback_entries_hidden"] == 0 and "callback_host" not in none["note"]


def test_op_substitutes_an_in_scope_callback_host(workspace):
    from urllib.parse import urlsplit
    ws, run_id = start_ws(workspace)
    host = urlsplit(ws.target).netloc
    cls = callback_classes()[0]
    every = payloads.catalog()["by_class"][cls]
    n_cb = sum(1 for e in every if PLACEHOLDER in e["value"])
    out = lookup(run_id, test_class=cls, limit=25, callback_host=host)
    assert out["callback_host"] == host and out["callback_entries_hidden"] == 0 and out["total"] == len(every)
    assert [e["id"] for e in out["entries"] if PLACEHOLDER in e["value"]] == []
    got = {e["id"]: e["value"] for e in out["entries"]}
    swapped = [e["id"] for e in every if PLACEHOLDER in e["value"] and e["id"] in got
               and got[e["id"]] == e["value"].replace(PLACEHOLDER, host)]
    assert len(swapped) == sum(1 for e in every if PLACEHOLDER in e["value"] and e["id"] in got) > 0
    assert n_cb > 0


def test_op_refuses_an_out_of_scope_or_malformed_callback_host(workspace):
    run_id = start(workspace)
    cls = callback_classes()[0]
    for host in ("collaborator.example.net", "203.0.113.9:8080", "localhost:1"):
        assert code(lambda host=host: lookup(run_id, test_class=cls, callback_host=host)) == "out_of_scope", host
    for host in ("http://localhost:8443", "localhost/a", "a b", "user:pw@localhost", "host{x}", "[", "a..b", "x:99999x"):
        assert code(lambda host=host: lookup(run_id, test_class=cls, callback_host=host)) == "bad_input", host


def test_op_logs_the_event_without_values(workspace):
    run_id = start(workspace)
    out = lookup(run_id, test_class="sqli", limit=5)
    store = Store()
    try:
        rows = [r[0] for r in store.conn.execute(
            "SELECT payload_json FROM events WHERE run_id=? AND type='payloads.lookup'", (run_id,))]
    finally:
        store.close()
    assert len(rows) == 1
    ev = json.loads(rows[0])
    assert ev == {"test_class": "sqli", "test_family": None, "context": None, "returned": 5, "total": out["total"],
                  "callback_host": None, "callback_entries_hidden": out["callback_entries_hidden"]}
    leaked = [e["id"] for e in payloads.catalog()["by_class"]["sqli"] if e["value"] in rows[0]]
    assert leaked == []
