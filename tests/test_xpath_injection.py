"""The xpath_injection class: coverage rules, the engine-error and pair detectors, the payload catalog and the sweep.

Assertions compare ids, signals and counts, never payload values, so a failure never prints a payload.
"""
import pytest

from airt import coverage, payloads, pilot_detect
from airt.sweep import _rules as sweep_rules

from .test_sweep import Fake, start_demo, sweep, value_of

FAMILIES = ["error_based", "boolean", "auth_bypass", "blind_extraction"]


def page(body="<p>Results: 1</p>", status=200):
    return pilot_detect.summary(status=status, headers={"content-type": "text/html"}, body=body)


# ----------------------------------------------------------------------------- the class
def test_the_class_is_ordered_and_has_four_families_and_its_playbook():
    assert "xpath_injection" in coverage.class_order()
    assert [f["id"] for f in coverage.class_families("xpath_injection")] == FAMILIES
    assert coverage.class_entries()["xpath_injection"]["min_families"] == coverage.class_entries()[
        "ldap_injection"]["min_families"] == 3
    assert coverage.class_for_wstg("WSTG-INPV-09") == "xpath_injection" == coverage.class_for_cwe(643)
    assert "xpath_injection" in coverage.NEVER_AUTO


# ----------------------------------------------------------------------------- the detector
@pytest.mark.parametrize("text", [
    "javax.xml.xpath.XPathExpressionException: Unfinished literal",
    "System.Xml.XPath.XPathException: has an invalid token.",
    "Warning: DOMXPath::query(): Invalid expression in /var/www/login.php",
    "XPath error : Invalid expression",
    "lxml.etree.XPathEvalError: Invalid predicate",
])
def test_an_engine_error_in_the_probe_only_is_a_strong_signal(text):
    out = pilot_detect.detect("xpath_injection", "error_based", page(), page(f"<pre>{text}</pre>"))
    assert out["signal"] == "xpath_error" and out["strength"] == "strong" and out["expect"]["regex"]
    assert pilot_detect.detect("xpath_injection", "error_based", page(f"<pre>{text}</pre>"),
                               page(f"<pre>{text}</pre>"))["strength"] == "none"          # already in the baseline


def test_a_plain_page_and_a_sql_error_are_not_an_xpath_error():
    assert pilot_detect.detect("xpath_injection", "error_based", page(), page("<p>Results: 2</p>"))["strength"] == "none"
    sql = page("You have an error in your SQL syntax near x", status=200)
    assert pilot_detect.detect("xpath_injection", "error_based", page(), sql)["strength"] == "none"
    assert pilot_detect.detect("sqli", "error_based", page(), sql)["strength"] == "strong"


@pytest.mark.parametrize("family", ["boolean", "auth_bypass", "blind_extraction"])
def test_true_and_false_conditions_are_compared_as_a_pair(family):
    assert pilot_detect.wants_pair("xpath_injection", family)
    big, small = page("x" * 600), page("none")
    out = pilot_detect.detect("xpath_injection", family, big, big, {"probe_false": small})
    assert out["signal"] == "boolean_pair" and out["strength"] == "strong"
    same = pilot_detect.detect("xpath_injection", family, big, big, {"probe_false": big})
    assert same["strength"] == "none"
    assert not pilot_detect.wants_pair("xpath_injection", "error_based")


# ----------------------------------------------------------------------------- the catalog
def test_the_payload_catalog_has_entries_for_every_family():
    entries = payloads.catalog()["by_class"]["xpath_injection"]
    assert {e["family"] for e in entries} == set(FAMILIES) and len(entries) <= 30
    assert {e["source"] for e in entries} == {"airt"}


def test_the_sweep_catalog_covers_every_family():
    rule = sweep_rules()["xpath_injection"]
    assert rule["mode"] == "append" and rule["pairs"]
    sent = {f for f in FAMILIES if pilot_detect.wants_pair("xpath_injection", f) and rule["pairs"]}
    by_family = {e["family"] for e in payloads.catalog()["by_class"]["xpath_injection"]}
    templated = set(rule["templates"])
    assert set(FAMILIES) <= sent | templated | by_family and "xpath_injection" in payloads.classes_with_payloads()


# ----------------------------------------------------------------------------- the sweep (offline, fake answers)
@pytest.mark.live
def test_a_parameter_that_draws_an_engine_error_is_a_candidate_and_a_clean_one_is_not(workspace, monkeypatch):
    ws, run_id = start_demo(workspace)

    def answer(args):
        broken = value_of(args)[-1:] in ("'", '"')
        if broken:
            return 500, [("Content-Type", "text/html")], "<pre>XPathException: Unfinished literal</pre>"
        return 200, [("Content-Type", "text/html")], "<ul><li>one</li></ul>"
    Fake(monkeypatch, answer)
    out = sweep(ws, run_id, "/page", "content", "xpath_injection", families=["error_based"], per_family=1)
    (fam,) = out["families"]
    assert fam["verdict"] == "candidate" and fam["signal"]["signal"] == "xpath_error" and out["candidates"] == 1

    Fake(monkeypatch, lambda args: (200, [("Content-Type", "text/html")], "<ul><li>one</li></ul>"))
    clean = sweep(ws, run_id, "/page", "content", "xpath_injection", families=["error_based"], per_family=1)
    (fam,) = clean["families"]
    assert fam["verdict"] == "no_signal" and clean["candidates"] == 0 and clean["leads"] == 0
