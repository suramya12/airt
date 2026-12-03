"""P11: deterministic pilot detectors (airt/pilot_detect.py). Pure functions, positives and negatives."""
import json
from pathlib import Path

from airt import pilot_detect as d

FX = json.loads((Path(__file__).parent / "fixtures" / "pilot_probes.json").read_text(encoding="utf-8"))
M = FX["marker"]


def page(body="", status=200, headers=None, ms=50):
    return d.summary(status, headers, body, ms)


BASE = page(FX["baseline_page"])


def check(out, strength, signal=None):
    assert set(out) >= {"signal", "strength", "detail"} and out["strength"] == strength, out
    assert signal is None or out["signal"] == signal


# ---- SQL and NoSQL errors
def test_sql_error_new_in_probe_is_strong_and_carries_a_regex():
    out = d.sql_error(BASE, page(FX["sql_error_text"]))
    check(out, "strong", "sql_error")
    assert out["expect"]["regex"]


def test_sql_error_already_in_baseline_is_not_a_signal():
    noisy = page(FX["sql_error_text"])
    check(d.sql_error(noisy, noisy), "none")


def test_nosql_error_and_server_error_weak():
    check(d.sql_error(BASE, page(FX["nosql_error_text"])), "strong", "nosql_error")
    check(d.sql_error(BASE, page("oops", status=500)), "weak")
    check(d.sql_error(BASE, page("fine")), "none")


# ---- reflection
def test_reflection_verbatim_payload_is_strong():
    check(d.reflection(BASE, page(FX["reflected_raw"]), M, FX["xss_payload"]), "strong", "reflection")


def test_reflection_encoded_or_text_only_is_weak():
    check(d.reflection(BASE, page(FX["reflected_encoded"]), M, FX["xss_payload"]), "weak")
    check(d.reflection(BASE, page(FX["reflected_text_only"]), M), "weak")


def test_reflection_tag_open_and_script_break_are_strong():
    check(d.reflection(BASE, page(FX["reflected_tag_open"]), M), "strong")
    check(d.reflection(BASE, page(FX["reflected_script_break"]), M, FX["script_payload"]), "strong")


def test_reflection_absent_or_in_baseline_is_none():
    check(d.reflection(BASE, page("nothing here"), M, FX["xss_payload"]), "none")
    check(d.reflection(page(FX["reflected_text_only"]), page(FX["reflected_text_only"]), M), "none")


# ---- boolean pair
def test_boolean_pair_true_like_baseline_false_different_is_strong():
    base, t, f = page("x" * 1000), page("x" * 1010), page("y" * 200)
    check(d.boolean_pair(base, t, f), "strong", "boolean_pair")


def test_boolean_pair_status_difference_counts():
    check(d.boolean_pair(page("a" * 500), page("a" * 500), page("", status=404)), "strong")


def test_boolean_pair_reverse_is_weak_and_alike_is_none():
    base, t, f = page("x" * 1000), page("y" * 100), page("x" * 1000)
    check(d.boolean_pair(base, t, f), "weak")
    check(d.boolean_pair(base, page("x" * 1000), page("x" * 1005)), "none")
    check(d.boolean_pair(base, None, f), "none")


# ---- timing
def test_timing_needs_repeat_for_strong():
    slow = page("x", ms=5200)
    check(d.timing(page("x", ms=100), slow), "weak")
    check(d.timing(page("x", ms=100), slow, repeat=page("x", ms=5100)), "strong")
    check(d.timing(page("x", ms=100), slow, repeat=page("x", ms=120)), "weak")
    check(d.timing(page("x", ms=100), page("x", ms=900)), "none")


# ---- traversal
def test_traversal_signatures_new_in_probe():
    out = d.traversal(BASE, page(FX["lfi_passwd"]))
    check(out, "strong", "traversal")
    check(d.traversal(BASE, page(FX["lfi_ini"])), "strong")
    check(d.traversal(page(FX["lfi_passwd"]), page(FX["lfi_passwd"])), "none")
    check(d.traversal(BASE, page("not found", status=404)), "none")


# ---- template evaluation
def test_template_evaluated_is_strong_echo_is_none():
    out = d.template_eval(BASE, page(FX["ssti_evaluated"]), M, FX["ssti_payload"])
    check(out, "strong", "template_eval")
    check(d.template_eval(BASE, page(FX["ssti_echoed"]), M, FX["ssti_payload"]), "none")
    check(d.template_eval(BASE, page(FX["ssti_evaluated"]), M, "no arithmetic here"), "none")
    check(d.template_eval(BASE, page(FX["ssti_evaluated"]), M, expected="49"), "strong")


# ---- open redirect
def test_open_redirect_off_origin_location():
    origins = FX["origins"]
    check(d.open_redirect(BASE, page("", 302, {"Location": "https://evil.example/x"}), origins), "strong")
    check(d.open_redirect(BASE, page("", 302, [["location", "//evil.example/x"]]), origins), "strong")
    check(d.open_redirect(BASE, page("", 200, {"Location": "https://evil.example/x"}), origins), "weak")
    check(d.open_redirect(BASE, page("", 302, {"Location": "https://localhost:8443/home"}), origins), "none")
    check(d.open_redirect(BASE, page("", 302, {"Location": "/home"}), origins), "none")
    same = page("", 302, {"Location": "https://sso.example/login"})
    check(d.open_redirect(same, same, origins), "none")


# ---- command injection
def test_command_injection_marker_printed_not_echoed():
    check(d.command_injection(BASE, page(FX["cmd_printed"]), M, FX["cmd_payload"]), "strong", "command_injection")
    check(d.command_injection(BASE, page(FX["cmd_echoed"]), M, "; echo " + M), "none")
    check(d.command_injection(page("x", ms=50), page("x", ms=6000), M, FX["cmd_payload"]), "weak")
    check(d.command_injection(page("x", ms=50), page("x", ms=6000), M, FX["cmd_payload"],
                              repeat=page("x", ms=6100)), "strong")


# ---- header injection
def test_header_injection_present_only_in_probe():
    name = FX["inject_header"]
    check(d.header_injection(BASE, page("", headers={name: M}), name, M), "strong", "header_injection")
    check(d.header_injection(BASE, page("", headers=[[name.lower(), M]]), name), "strong")
    check(d.header_injection(BASE, page("", headers={"X-Other": M}), name), "none")
    check(d.header_injection(page("", headers={name: M}), page("", headers={name: M}), name), "none")
    check(d.header_injection(BASE, page(""), ""), "none")


# ---- dispatch
def test_detect_dispatch_by_class_and_family():
    check(d.detect("sqli", "error_based", BASE, page(FX["sql_error_text"])), "strong")
    check(d.detect("sqli", "boolean_blind", page("x" * 900), page("x" * 900), {"probe_false": page("", 500)}), "strong")
    check(d.detect("sqli", "time_blind", page("x", ms=10), page("x", ms=5000)), "weak")
    check(d.detect("xss_reflected", "html_context", BASE, page(FX["reflected_raw"]),
                   {"marker": M, "payload": FX["xss_payload"]}), "strong")
    check(d.detect("idor", "horizontal_id_swap", BASE, page("other user")), "none")
    assert d.wants_pair("sqli", "boolean_blind") and not d.wants_pair("sqli", "error_based")
