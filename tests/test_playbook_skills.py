"""P10: the per-class playbook skills, framework packs and the coverage catalog agree with each other.

Doc-structure tests: every airt-pb-* and airt-fw-* skill has frontmatter and its sections, every coverage class
has families, min_families, a CWE, a WSTG reference and an existing skill that names each family id, and the
.claude mirrors are byte-identical.
"""
import re
from pathlib import Path

import pytest
import yaml

KIT = Path(__file__).resolve().parent.parent
SKILLS = KIT / ".agents" / "skills"
MIRROR = KIT / ".claude" / "skills"
CATALOG = KIT / "airt" / "catalog"

PB_SECTIONS = ["Fingerprint", "Families", "Proof", "Traps", "Chain ideas", "Safe limits"]
FW_SECTIONS = ["Fingerprint", "Exposed endpoints", "Misconfig classes", "Priority classes", "Safe limits"]
SPEC_CLASSES = ["sqli", "xss_reflected", "xss_stored", "idor", "ssrf", "path_traversal", "open_redirect", "csrf",
                "auth_session", "file_upload", "info_disclosure", "graphql", "oauth_oidc", "saml", "jwt",
                "race_condition", "request_smuggling", "cache_poisoning", "prototype_pollution", "ssti", "xxe",
                "deserialization", "mass_assignment", "cors", "host_header", "websocket", "nosqli", "ldap_injection",
                "xpath_injection", "command_injection", "mfa_bypass", "password_reset", "account_takeover",
                "rate_limit_bypass", "business_logic", "access_control_matrix", "llm_app", "crlf_injection", "clickjacking"]
FW_PACKS = ["springboot", "nextjs", "django", "laravel", "aspnet", "node-express", "wordpress", "firebase-supabase",
            "cognito", "gitlab", "build-pipeline", "k8s-ingress", "aws-edge"]
SNAKE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*\Z")


def rules():
    return yaml.safe_load((CATALOG / "coverage-rules.yaml").read_text(encoding="utf-8"))


def skill_dirs(prefix):
    return sorted(p for p in SKILLS.glob(f"{prefix}*") if p.is_dir())


def frontmatter(text):
    assert text.startswith("---\n"), "no frontmatter"
    head, _, body = text[4:].partition("\n---\n")
    return yaml.safe_load(head), body


def headings(body):
    return re.findall(r"(?m)^## (.+?)\s*$", body)


def test_yaml_catalog_files_load():
    for f in (CATALOG / "coverage-rules.yaml", CATALOG / "toolbelt.yaml",
              CATALOG / "taxonomy" / "cwe-owasp-2021.yaml"):
        assert isinstance(yaml.safe_load(f.read_text(encoding="utf-8")), dict), f.name


def test_expected_skills_exist():
    names = {p.name for p in skill_dirs("airt-")}
    for fw in FW_PACKS:
        assert f"airt-fw-{fw}" in names, fw
    assert "airt-pb-triage-and-chaining" in names and "airt-pb-business-logic" in names
    assert "airt-pb-access-control-matrix" in names


@pytest.mark.parametrize("d", skill_dirs("airt-pb-") + skill_dirs("airt-fw-"), ids=lambda p: p.name)
def test_skill_frontmatter_and_sections(d):
    text = (d / "SKILL.md").read_text(encoding="utf-8")
    meta, body = frontmatter(text)
    assert meta["name"] == d.name and len(str(meta["description"])) > 60
    expected = PB_SECTIONS if d.name.startswith("airt-pb-") else FW_SECTIONS
    assert headings(body) == expected, d.name
    for h in expected:
        part = re.split(rf"(?m)^## {re.escape(h)}\s*$", body)[1]
        part = re.split(r"(?m)^## ", part)[0]
        assert len(part.strip()) > 40, f"{d.name}: empty section {h}"
    if d.name.startswith("airt-pb-"):
        assert "airt-pb-" not in d.name.replace("airt-pb-", "", 1)


def test_every_coverage_class_is_complete():
    r = rules()
    classes = r["classes"]
    assert isinstance(classes, dict) and list(classes) == list(dict.fromkeys(classes))
    assert set(SPEC_CLASSES) <= set(classes), set(SPEC_CLASSES) - set(classes)
    assert set(r["playbooks"]) == set(classes)
    for cls, c in classes.items():
        fams = c["families"]
        ids = [f["id"] for f in fams]
        assert ids and len(set(ids)) == len(ids), cls
        for f in fams:
            assert set(f) == {"id", "name"} and SNAKE.match(f["id"]) and f["name"].strip(), (cls, f)
        assert isinstance(c["min_families"], int) and 1 <= c["min_families"] <= len(ids), cls
        assert c["cwe"] and all(isinstance(x, int) for x in c["cwe"]), cls
        assert c["wstg"] and all(str(x).startswith("WSTG-") for x in c["wstg"]), cls
        assert c["name"].strip(), cls
        assert 3 <= len(ids) <= 12 or c["min_families"] == 1, cls         # 3-12 families; clickjacking has fewer
        skill = r["playbooks"][cls]
        path = SKILLS / skill / "SKILL.md"
        assert path.is_file() and skill.startswith("airt-pb-"), (cls, skill)
        text = path.read_text(encoding="utf-8")
        for fid in ids:
            assert f"`{fid}`" in text, f"{skill} does not name the family {fid} of {cls}"
        assert f"`{cls}`" in text, f"{skill} does not name its class {cls}"


def test_default_depth_and_one_probe_classes():
    classes = rules()["classes"]
    assert classes["clickjacking"]["min_families"] == 1
    assert classes["business_logic"]["min_families"] == 4
    assert [f["id"] for f in classes["business_logic"]["families"]] == [
        "step_skip", "step_reorder", "replay", "parallel", "parameter_tamper", "identity_swap", "state_rollback",
        "time_shift"]
    assert sum(1 for c in classes.values() if c["min_families"] == 3) >= 10
    assert {"error_based", "boolean_blind", "time_blind", "union_enum", "second_order"} <= \
        {f["id"] for f in classes["sqli"]["families"]}


def test_rule_maps_point_at_known_classes():
    r = rules()
    classes = set(r["classes"])
    assert set(r["cwe_class"].values()) <= classes and set(r["wstg"].values()) <= classes
    for key in ("every_param", "form_body_param", "idor_cells", "url_cells", "file_cells", "state_changing_cells",
                "auth_cells", "file_input_cells", "every_surface_cells", "workflow_cells", "session_matrix_cells"):
        assert set(r[key]) <= classes, key
    for rule in r["param_name_cells"]:
        assert set(rule["classes"]) <= classes and all(n == n.lower() for n in rule["names"])
    for rule in r["path_cells"]:
        assert set(rule["classes"]) <= classes
        re.compile(rule["pattern"])
    assert r["cwe_class"]["78"] == "command_injection" and r["wstg"]["WSTG-INPV-18"] == "ssti"
    assert r["wstg"]["WSTG-INPV-05"] == "sqli" and r["wstg"]["WSTG-ATHN-*"] == "auth_session"


def test_every_class_cwe_has_an_owasp_category():
    tax = yaml.safe_load((CATALOG / "taxonomy" / "cwe-owasp-2021.yaml").read_text(encoding="utf-8"))["map"]
    mapped = {n for nums in tax.values() for n in nums}
    for cls, c in rules()["classes"].items():
        for cwe in c["cwe"]:
            assert cwe in mapped, f"{cls}: CWE-{cwe} has no OWASP category"
    for cwe in rules()["cwe_class"]:
        assert int(cwe) in mapped, cwe


def test_toolbelt_families_and_commix_mapping():
    r = rules()
    tools = yaml.safe_load((CATALOG / "toolbelt.yaml").read_text(encoding="utf-8"))["tools"]
    for name, spec in tools.items():
        assert isinstance(spec.get("families"), dict), name
        for cls, ids in spec["families"].items():
            assert cls in r["classes"] and cls in spec["classes"], (name, cls)
            known = {f["id"] for f in r["classes"][cls]["families"]}
            assert ids and set(ids) <= known, (name, cls, set(ids) - known)
    assert tools["commix"]["classes"] == ["command_injection"]
    assert "command_injection" in tools["commix"]["families"] and "info_disclosure" not in tools["commix"]["classes"]
    assert {"error_based", "boolean_blind", "time_blind"} <= set(tools["sqlmap"]["families"]["sqli"])
    assert "jwt" in tools["jwt_tool"]["classes"]


def test_framework_packs_name_real_classes():
    classes = set(rules()["classes"])
    for fw in FW_PACKS:
        text = (SKILLS / f"airt-fw-{fw}" / "SKILL.md").read_text(encoding="utf-8")
        body = text.split("## Priority classes", 1)[1].split("## Safe limits", 1)[0]
        named = set(re.findall(r"`([a-z_]+)`", body))
        assert named and named <= classes, (fw, named - classes)


def test_index_lists_every_class_and_skill():
    r = rules()
    index = (SKILLS / "airt-playbooks" / "SKILL.md").read_text(encoding="utf-8")
    meta, _ = frontmatter(index)
    assert meta["name"] == "airt-playbooks"
    for cls in r["classes"]:
        assert f"`{cls}`" in index and f"`{r['playbooks'][cls]}`" in index, cls
    for d in skill_dirs("airt-pb-") + skill_dirs("airt-fw-"):
        assert f"`{d.name}`" in index, d.name
    assert len(index.split()) < 1200                                            # an index, not a manual


def test_claude_mirror_is_byte_identical():
    agents = {p.parent.name for p in SKILLS.glob("*/SKILL.md")}
    assert agents == {p.parent.name for p in MIRROR.glob("*/SKILL.md")}
    for name in agents:
        a = (SKILLS / name / "SKILL.md").read_bytes()
        assert (MIRROR / name / "SKILL.md").read_bytes() == a, name


def test_skills_stay_non_destructive_and_in_clean_wording():
    banned = ("rm -rf", "drop table", "shutdown -", "mkfs", "reverse shell payload", "web shell upload")
    for d in skill_dirs("airt-pb-") + skill_dirs("airt-fw-"):
        low = (d / "SKILL.md").read_text(encoding="utf-8").lower()
        for b in banned:
            assert b not in low, (d.name, b)
        assert "mcp__airt__" not in low
    for name in ("airt-pb-request-smuggling", "airt-pb-cache-poisoning"):
        low = (SKILLS / name / "SKILL.md").read_text(encoding="utf-8").lower()
        assert "shared cache" in low or "shared cache key" in low or "cache-buster" in low
    smug = (SKILLS / "airt-pb-request-smuggling" / "SKILL.md").read_text(encoding="utf-8").lower()
    assert "detection" in smug and "never poison shared cache" in smug
    race = (SKILLS / "airt-pb-race-condition" / "SKILL.md").read_text(encoding="utf-8")
    assert "20 parallel" in race
