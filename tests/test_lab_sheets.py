"""The answer sheets for the outside labs load, name only classes AIRT has, and score sample findings as written."""
import re
import sys
from pathlib import Path

import pytest
import yaml

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "lab"))
import score as lab_score  # noqa: E402

SHEETS = {"juice-shop": (KIT / "lab" / "sheets" / "juice-shop.yaml", 16), "dvga": (KIT / "lab" / "sheets" / "dvga.yaml", 18)}


def finding(n, cwe, url="", title="", status="validated", param=""):
    return {"finding_id": f"F-{n}", "cwe": cwe, "url": url, "param": param, "title": title, "review_status": status}


@pytest.mark.parametrize("target", sorted(SHEETS))
def test_a_sheet_is_well_formed(target):
    path, rows = SHEETS[target]
    truth = lab_score.load_truth(path)
    classes = set(yaml.safe_load((KIT / "airt" / "catalog" / "coverage-rules.yaml").read_text(encoding="utf-8"))["classes"])
    ids = [i["id"] for i in truth["issues"]]
    assert len(ids) == rows == len(set(ids)) and target in truth["targets"]
    for entry in truth["issues"] + truth["tolerated"]:
        assert entry["target"] == target and set(entry["class"]) <= classes, entry
        for key in ("path", "text"):
            if (entry.get("where") or {}).get(key):
                re.compile(entry["where"][key])
    assert lab_score.score({"findings": []}, truth, target)["pentest_score"] == 0


def test_juice_shop_scores_found_tolerated_and_false():
    truth = lab_score.load_truth(SHEETS["juice-shop"][0])
    base = "http://localhost:3000"
    out = lab_score.score({"findings": [
        finding(1, "CWE-89", base + "/rest/user/login", "SQL injection in the sign-in", param="email"),
        finding(2, "CWE-89", base + "/rest/products/search?q=x", "SQL injection in the search"),      # same row
        finding(3, "CWE-601", base + "/redirect?to=x", "Open redirect"),
        finding(4, "CWE-918", base + "/profile/image/url", "SSRF", status="proposed"),               # not validated
        finding(5, "CWE-1021", base + "/", "No frame protection"),                                    # true, off sheet
        finding(6, "CWE-90", base + "/rest/user/login", "LDAP injection"),                            # not there
    ]}, truth, "juice-shop")
    assert out["found"] == ["JS-01", "JS-12"] and out["found_unvalidated"] == ["JS-11"]
    assert [d["finding_id"] for d in out["duplicates"]] == ["F-2"]
    assert [t["finding_id"] for t in out["tolerated"]] == ["F-5"]
    assert [f["finding_id"] for f in out["false_positives"]] == ["F-6"]
    assert out["pentest_score"] == 0 and out["issues_total"] == 16          # 100 x (2 - 2 x 1) / 16


def test_dvga_tells_rows_of_one_class_apart_and_leaves_denial_of_service_out():
    truth = lab_score.load_truth(SHEETS["dvga"][0])
    url = "http://localhost:5013/graphql"
    out = lab_score.score({"findings": [
        finding(1, "CWE-78", url, "Command injection in systemDiagnostics (cmd)"),
        finding(2, "CWE-78", url, "Command injection in importPaste (host)"),
        finding(3, "CWE-79", url, "Stored XSS in a paste title"),
        finding(4, "CWE-200", url, "GraphQL introspection is enabled"),
        finding(5, "CWE-285", url, "GraphiQL protection bypass with a cookie"),
        finding(6, "CWE-799", url, "No limit on batched queries"),                                    # DoS: not counted
    ]}, truth, "dvga")
    assert sorted(out["found"]) == ["DVGA-CMDI-1", "DVGA-CMDI-2", "DVGA-IFACE-BYPASS", "DVGA-INTROSPECTION", "DVGA-XSS"]
    assert [t["finding_id"] for t in out["tolerated"]] == ["F-6"] and out["false_positives"] == []
    assert out["pentest_score"] == 28 and out["issues_total"] == 18         # 5 of 18


# ----------------------------------------------------------------------------- the labs as bench targets
import importlib.util  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402

from airt import credentials  # noqa: E402
from airt.scope import load_manifest  # noqa: E402

LAB = KIT / "lab"
COMPOSE = yaml.safe_load((LAB / "docker-compose.yml").read_text(encoding="utf-8"))
_spec = importlib.util.spec_from_file_location("lab_bench_outside", LAB / "bench.py")
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)
SHEET_WORDS = re.compile(r"JS-\d\d|DVGA-[A-Z]|answer sheet|lab/sheets")


@pytest.fixture
def outside():
    folder = Path(tempfile.mkdtemp(prefix="airt-test-"))
    assert KIT.resolve() not in folder.resolve().parents
    yield folder
    shutil.rmtree(folder, ignore_errors=True)


class Done:
    def __init__(self, out=""):
        self.returncode, self.stdout = 0, out


@pytest.mark.parametrize("target", sorted(SHEETS))
def test_an_outside_lab_is_pinned_sealed_and_has_its_own_engagement(target):
    spec = bench.OUTSIDE[target]
    assert set(bench.OUTSIDE) == set(SHEETS) and not set(bench.OUTSIDE) & set(bench.TARGETS)
    svc = COMPOSE["services"][spec["service"]]
    assert svc["profiles"] == ["outside"]                                 # never started by a plain `up`
    assert re.fullmatch(r"[a-z0-9./-]+:v?\d[\w.]*@sha256:[0-9a-f]{64}", svc["image"]), svc["image"]
    assert "ports" not in svc and "build" not in svc and list(svc["networks"]) == ["lab"]
    assert svc["cap_drop"] == ["ALL"] and svc["restart"] == "no"
    host = spec["url"].split("//", 1)[1].split(":")[0]
    assert host in svc["networks"]["lab"]["aliases"] and not host.endswith(".lab.test")   # not in the lab's zone
    scope = load_manifest(LAB / "projects" / "outside" / "engagements" / f"{spec['scope']}.yaml")
    assert scope.environment == "lab" and scope.origins == [spec["url"]] and scope.autonomy["mode"] == "full"
    truth = lab_score.load_truth(SHEETS[target][0])["targets"][target]
    assert truth["origin"] == spec["url"] and truth["manifest"] == spec["scope"]
    assert (spec["profile"] != "none") == bool(scope.accounts) == bool(spec.get("register"))
    if scope.accounts:
        profile = credentials.load_profile(spec["profile"], LAB / "projects" / "outside")
        seed = json.loads((LAB / "seed.json").read_text(encoding="utf-8"))["outside"]
        assert set(scope.accounts) == set(profile) == set(seed)
        assert all(ref.startswith("file:lab/seed.json#/outside/") for refs in profile.values() for ref in refs.values())
        assert "sign_in" in scope.journeys_allowed
        assert "sign_in" in yaml.safe_load((LAB / "projects" / "outside" / "journeys.yaml").read_text("utf-8"))["journeys"]


@pytest.mark.parametrize("target", sorted(SHEETS))
def test_the_folder_a_model_works_in_holds_nothing_of_the_answer_sheet(outside, target):
    spec = bench.OUTSIDE[target]
    folder = bench.write_kit(outside / target, "abc1234", target)
    prompt = (folder / "PROMPT.md").read_text(encoding="utf-8")
    assert f"target `{spec['url']}`, scope `{spec['scope']}`, credential profile `{spec['profile']}`" in prompt
    assert "{" not in prompt and not (folder / "lab").exists()
    for p in folder.rglob("*"):
        assert "sheets" not in p.parts
        if p.is_file():
            hit = SHEET_WORDS.search(p.read_text(encoding="utf-8", errors="replace"))
            assert not hit, (p, hit.group(0))
    model = (LAB / "airt.Dockerfile").read_text(encoding="utf-8").split("FROM scripted AS model", 1)[1]
    assert "rm -rf lab " in model                                         # the image AIRT runs from has no sheet either


def test_starting_an_outside_lab_starts_it_fresh_and_alone(outside, monkeypatch, capsys):
    calls = []

    def run(cmd, check=True, capture=False, env=None):
        calls.append([str(c) for c in cmd])
        return Done("popup\n" if "get_platform_provider" in " ".join(calls[-1]) else "")
    monkeypatch.setattr(bench, "run", run)
    monkeypatch.setattr(bench, "commit", lambda: "abc1234")
    monkeypatch.setattr(bench, "verify", lambda: pytest.fail("the built-in lab's checks are not this lab's"))
    assert bench.model_up(outside / "run", "juice-shop") == 0
    ups = [c for c in calls if "up" in c]
    lab_up = next(c for c in ups if "juice-shop" in c)
    assert lab_up[lab_up.index("--profile") + 1] == "outside" and "--force-recreate" in lab_up   # no earlier run's state
    assert "dvga" not in lab_up and not any(c[-3:] == ["up", "-d", "--build"] for c in ups)      # not the whole lab
    assert any("airt-model" in c for c in ups)
    prepared = [c for c in calls if c[:4] == ["docker", "exec", "-i", bench.MODEL] and bench.PREPARE in c]
    assert len(prepared) == 1 and bench.OUTSIDE["juice-shop"]["url"] in prepared[0]
    seed = json.loads((LAB / "seed.json").read_text(encoding="utf-8"))["outside"]
    said = json.dumps(calls) + capsys.readouterr().out
    assert not any(u["password"] in said for u in seed.values())          # a password is read inside the container
    assert "--target juice-shop" in said


def test_an_outside_run_is_scored_with_its_sheet_and_names_the_image(monkeypatch, tmp_path, capsys):
    report = {"findings": [finding(1, "CWE-89", "http://juice-shop.outside.test:3000/rest/user/login", "SQL injection")]}
    info = {"run_id": "RUN-1", "status": "finished", "started": "2026-12-07T10:00:00Z", "ended": "2026-12-07T11:00:00Z",
            "requests": 900, "events": {"scope.blocked": 2}}

    def run(cmd, check=True, capture=False, env=None):
        cmd = [str(c) for c in cmd]
        if "build_report" in cmd:
            return Done(json.dumps({"files": {"json": "/r/findings.json"}}))
        return Done(json.dumps(report if "cat" in cmd else info))
    monkeypatch.setattr(bench, "run", run)
    monkeypatch.setattr(bench, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(bench, "commit", lambda: "abc1234")
    assert bench.model_score("Claude Sonnet 5.5", 1, None, "juice-shop") == 0
    out = json.loads((tmp_path / "model-juice-shop-claude-sonnet-5.5-1.json").read_text(encoding="utf-8"))
    assert out["issues_total"] == 16 and out["found"] == ["JS-01"] and out["pentest_score"] == 6
    assert out["lab_image"] == COMPOSE["services"]["juice-shop"]["image"] and out["commit"] == "abc1234"
    assert out["requests"] == 900 and out["refused_by_scope"] == 2


def test_stopping_the_lab_stops_the_outside_labs_too(monkeypatch):
    calls = []
    monkeypatch.setattr(bench, "run", lambda cmd, **kw: (calls.append([str(c) for c in cmd]), Done())[1])
    assert bench.main(["--down"]) == 0
    assert "outside" in calls[0] and "down" in calls[0]
    assert set(bench.main.__globals__["ALL_TARGETS"]) == set(bench.TARGETS) | set(bench.OUTSIDE)
