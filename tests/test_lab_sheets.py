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
