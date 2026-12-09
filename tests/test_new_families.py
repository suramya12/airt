"""Two test families a tester expects: an upload the server parses (XML, SVG, YAML, office files), and a redirect
allowlist checked by substring, passed by a foreign URL that carries the allowed one. The redirect sweep builds
that from the parameter's own value. Offline. No application names."""
import pytest

from airt import coverage, pilot_detect, sweep

pytestmark = pytest.mark.unit


def test_the_new_families_are_in_the_catalog_and_the_floors_did_not_move():
    fams = {c: [f["id"] for f in coverage.class_families(c)] for c in ("open_redirect", "file_upload")}
    assert "allowlist_embedding" in fams["open_redirect"] and "parsed_formats" in fams["file_upload"]
    assert "allowlist_embedding" in sweep._rules()["open_redirect"]["templates"]


def test_the_redirect_sweep_carries_the_allowed_value():
    fill = sweep._with_current
    assert fill("https://{MARKER}.invalid/?r={CURRENT}", "https%3A%2F%2Fok.example%2Fx") == \
        "https://{MARKER}.invalid/?r=https://ok.example/x"
    assert fill("https://{CURRENT_HOST}.{MARKER}.invalid/", "https://ok.example/x") == \
        "https://ok.example.{MARKER}.invalid/"
    assert fill("https://{MARKER}.invalid/?r={CURRENT}", "home") is None        # no allowed URL to carry
    assert fill("https://{MARKER}.invalid/", "home") == "https://{MARKER}.invalid/"
    assert sweep._origin("http://app.test:8080/go?next=home") == "http://app.test:8080/"
    assert sweep._origin("not a url") == ""


def test_a_carried_value_is_judged_by_the_host_of_the_location():
    base = {"status": 302, "headers": [["Location", "https://ok.example/x"]], "body": ""}
    same = {"status": 302, "headers": [["Location", "https://ok.example/x%27"]], "body": ""}
    away = {"status": 302, "headers": [["Location", "https://airt1.invalid/?r=https://ok.example/x"]], "body": ""}
    sub = {"status": 302, "headers": [["Location", "https://ok.example.airt1.invalid/"]], "body": ""}
    origins = ["http://app.test"]
    assert pilot_detect.open_redirect(base, same, origins)["strength"] == pilot_detect.NONE
    assert pilot_detect.open_redirect(base, away, origins)["strength"] == pilot_detect.STRONG
    assert pilot_detect.open_redirect(base, sub, origins)["strength"] == pilot_detect.STRONG
