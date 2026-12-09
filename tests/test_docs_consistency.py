"""P14: the docs, skills, catalogs and version numbers agree with the code."""
import re
from pathlib import Path

import yaml

from airt import coverage, hints, ops
from airt.common import data_root
from airt.store import Store

from .conftest import start_args

KIT = Path(__file__).resolve().parent.parent
SKILLS, MIRROR = KIT / ".agents" / "skills", KIT / ".claude" / "skills"
SNAKE = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")

# Backticked words that look like ops (they start with an op verb) but are not ops. Keep this short.
NOT_OPS = {
    "capture_token", "session_import", "retest_note", "run_id", "next_action", "import_sessions", "share_traces",
    "guess_names",                                                                                  # fields, config keys
    "target_unavailable", "target_busy", "run_not_active", "zap_auth_failed", "burp_chain_note", "guard_missing",              # error codes, notes
    "test_class", "test_param", "test_family", "token_variant",                                     # send_request fields
    "token_origin_mismatch", "token_use", "session_untried",                                                        # error code, a field
    "cleanup_failed", "run_not_found",                                                              # a marker outcome, an error code
    "check_docs", "check_release",                                                                 # scripts in scripts/
    "send_this", "session_gained",                                                                  # result fields
    "record_field",                                                                                 # an agent channel kind
}


def classes_and_families():
    rules = yaml.safe_load((KIT / "airt" / "catalog" / "coverage-rules.yaml").read_text(encoding="utf-8"))
    words = set()
    for cid, entry in (rules.get("classes") or {}).items():
        words.add(cid)
        for f in entry.get("families") or []:
            words.add(f["id"] if isinstance(f, dict) else str(f))
    return words, rules


def doc_files():
    guides = [KIT / "docs" / f"{n}.md" for n in ("GUIDE", "FEATURES", "TOOLS", "LIMITATIONS", "OPERATIONS", "GUARD",
                                                  "SCOPE", "RECON", "INFRASTRUCTURE", "BENCHMARK")]
    return [KIT / "README.md", KIT / "AGENTS.md", KIT / "CLAUDE.md"] + guides + sorted(SKILLS.glob("*/SKILL.md"))


def test_every_op_named_in_the_docs_exists():
    verbs = {n.split("_")[0] for n in ops.OPS if "_" in n}
    known, _ = classes_and_families()
    known |= {h["id"] for h in hints.hints()} | {l["id"] for l in hints.lenses()}
    bad = {}
    for f in doc_files():
        for span in re.findall(r"`([^`\n]+)`", f.read_text(encoding="utf-8")):
            for tok in SNAKE.findall(span):
                if tok.split("_")[0] in verbs and tok not in ops.OPS and tok not in known and tok not in NOT_OPS:
                    bad.setdefault(tok, set()).add(f.parent.name if f.name == "SKILL.md" else f.name)
    assert not bad, f"unknown op names in docs (stale? add to NOT_OPS only if it is not an op): {bad}"


def test_every_class_has_a_playbook_and_all_skill_mirrors_are_identical():
    _, rules = classes_and_families()
    for cid in rules["classes"]:
        name = coverage.playbook_skill(cid)
        assert (SKILLS / name / "SKILL.md").is_file(), (cid, name)
        assert (MIRROR / name / "SKILL.md").is_file(), (cid, name)
    a = {p.parent.name: p for p in SKILLS.glob("*/SKILL.md")}
    b = {p.parent.name: p for p in MIRROR.glob("*/SKILL.md")}
    assert set(a) == set(b), sorted(set(a) ^ set(b))
    for name in a:
        assert a[name].read_bytes() == b[name].read_bytes(), name


def test_every_hint_in_the_catalog_fires_through_the_delivery_code(workspace):
    ws = workspace()
    run_id = ops.call("start_engagement", start_args(ws))["run_id"]
    store = Store(data_root())
    try:
        for h in hints.hints():
            vals = h["when"].get("values")
            got = hints.fire(store, run_id, h["when"]["observation"], vals[:1] if vals else None,
                             surface="GET /x", param="p")
            assert any(r["id"] == h["id"] for r in got), h["id"]
    finally:
        store.close()


def test_versions_agree():
    py = re.search(r'(?m)^version = "([^"]+)"', (KIT / "pyproject.toml").read_text(encoding="utf-8")).group(1)
    init = re.search(r'__version__ = "([^"]+)"', (KIT / "airt" / "__init__.py").read_text(encoding="utf-8")).group(1)
    badge = re.search(r"badge/version-([0-9.]+)-", (KIT / "README.md").read_text(encoding="utf-8")).group(1)
    status = (KIT / "docs" / "STATUS.md").read_text(encoding="utf-8").splitlines()[2]
    assert py == init == badge, (py, init, badge)
    assert re.match(rf"Updated \d{{4}}-\d{{2}}-\d{{2}}\. v{re.escape(py)} \(", status), status


def test_no_tracked_text_file_holds_a_control_character():
    """A patch script once turned the backslash-a of a Windows path into a bell character in a document."""
    import subprocess
    root = Path(__file__).resolve().parents[1]
    names = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True).stdout.split()
    kinds = (".py", ".md", ".yaml", ".yml", ".toml", ".ps1", ".sh", ".json", ".html", ".js", ".css", ".txt")
    stray = re.compile("[" + "".join(chr(c) for c in range(32) if c not in (9, 10, 13)) + "]")
    found = []
    for name in names:
        if not name.endswith(kinds) or not (root / name).is_file():
            continue
        text = (root / name).read_text(encoding="utf-8", errors="replace")
        hit = stray.search(text)
        if hit:
            found.append(f"{name}:{text.count(chr(10), 0, hit.start()) + 1}")
    assert not found, found
