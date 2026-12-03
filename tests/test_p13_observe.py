"""P13 item 2: observation functions, positives and negatives."""
import base64

import pytest

from airt import observe as o


@pytest.mark.parametrize("name,value,role", [
    ("redirect", "x", "url"), ("q", "http://evil.example/", "url"), ("next", "", "url"),
    ("lang", "de", "locale"), ("x", "en_US", "locale"), ("amount", "10", "amount"), ("qty", "2", "amount"),
    ("mail", "a@b.example", "email"), ("when", "2026-12-01", "date"),
    ("template", "x", "template"), ("content", "x", "page"), ("page", "home", "page"),
    ("file", "report.pdf", "file"), ("doc", "x", "file"), ("x", "report.pdf", "file"),
    ("p", "../../etc/passwd", "path"), ("dir", "x", "path"),
    ("id", "42", "id"), ("accountId", "800002", "id"), ("order_id", "7", "id"),
    ("debug", "true", "flag"), ("x", "yes", "flag"),
    ("comment", "hi", "text"), ("name", "alice", "text"),
])
def test_param_role_positive(name, value, role):
    assert o.param_role(name, value) == role


@pytest.mark.parametrize("name,value", [("zzz", "abc"), ("token", "Xk3"), ("user", "alice"), ("x", "")])
def test_param_role_negative(name, value):
    assert o.param_role(name, value) is None


def test_value_reflected_contexts_and_negatives():
    assert o.value_reflected("needle99", "<p>hello needle99</p>") == ["text"]
    assert o.value_reflected("needle99", '<input value="needle99">') == ["attribute"]
    assert o.value_reflected("needle99", "<script>var a='needle99';</script>") == ["script"]
    assert o.value_reflected("needle99", "ok", [("Location", "/x?q=needle99")]) == ["location"]
    assert o.value_reflected("needle99", "ok", [("X-Echo", "needle99")]) == ["header"]
    assert o.value_reflected("a<b", "x a&lt;b y") == ["text"]                       # reflected HTML-escaped still counts
    assert o.value_reflected("needle99", "nothing here") == [] and o.value_reflected("ab", "ab ab") == []


def test_response_kind():
    assert o.response_kind(200, [], "Traceback (most recent call last):\n File x") == {"error"}
    assert "error" in o.response_kind(500, [], "You have an error in your SQL syntax near")
    assert "error" in o.response_kind(500, [], "at com.x.Y.run(Y.java:12)")
    assert o.response_kind(302, [("Location", "/a")], "") == {"redirect"}
    assert o.response_kind(302, [], "") == set()
    assert o.response_kind(200, [("Content-Type", "text/html")], '{"a": 1}') == {"json_as_html"}
    assert o.response_kind(200, [("Content-Type", "application/json")], '{"a": 1}') == set()
    assert o.response_kind(200, [("Content-Type", "text/html")], "{ not json") == set()
    assert "api_docs" in o.response_kind(200, [], '{"openapi": "3.0.1", "paths": {}}')
    assert "api_docs" in o.response_kind(200, [], '<div id="swagger-ui"></div>')
    assert "directory_listing" in o.response_kind(200, [], "<title>Index of /backup</title>")
    assert o.response_kind(200, [], "<html>welcome home</html>") == set()


def test_cookie_content():
    b64 = base64.b64encode(b"user=alice;role=admin").decode()
    assert o.cookie_content(b64) == "base64"
    assert o.cookie_content("user%3Dalice%3Brole%3Dadmin") == "url"
    assert o.cookie_content(b"user=alice;role=admin".hex()) == "hex"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln"
    assert o.cookie_content(jwt) == "jwt"
    assert o.cookie_content("8f3a9c1d2b7e4f60a5d1c3b9e8f7a6d5") is None             # opaque hex session id
    assert o.cookie_content("Zk3pQ9xLm2Vb7TnWc4YdHs8A") is None                      # opaque random token
    assert o.cookie_content("short") is None and o.cookie_content("") is None


def test_form_kind():
    login = {"method": "post", "action": "/login", "fields": [{"name": "user", "type": "text"}, {"name": "pw", "type": "password"}]}
    assert o.form_kind(login) == {"secret", "no_csrf_token"}
    guarded = {"method": "POST", "action": "/login", "fields": [{"name": "u", "type": "text"},
                                                                {"name": "csrf_token", "type": "hidden"}]}
    assert o.form_kind(guarded) == set()
    pay = {"method": "POST", "action": "/transfer", "inputs": ["from_account", "to_account", "amount"]}
    assert o.form_kind(pay) == {"value", "no_csrf_token"}
    assert o.form_kind({"method": "GET", "action": "/search", "inputs": ["q"]}) == set()
    assert "value" not in o.form_kind({"method": "GET", "action": "/list", "inputs": ["sort"]})
    up = {"method": "POST", "action": "/up", "fields": [{"name": "f", "type": "file"}, {"name": "_token", "type": "hidden"}]}
    assert o.form_kind(up) == {"file"}
    assert o.form_kind({"method": "POST", "action": "/x", "fields": []}) == set()


def test_channel_pair():
    pairs = o.channel_pair(["/transfer.jsp", "/api/transfer", "/about", "/api/v1/users/{id}", "/api/v2/users/{id}",
                            "/m/home", "/home"])
    got = {(p["a"], p["b"]) for p in pairs}
    assert ("/transfer.jsp", "/api/transfer") in got and ("/api/v1/users/{id}", "/api/v2/users/{id}") in got
    assert ("/m/home", "/home") in got
    assert o.channel_pair(["/a", "/b", "/api/c"]) == [] and o.channel_pair(["/api/x", "/api/x"]) == []


def test_method_accepts():
    reqs = [{"method": "POST", "path_template": "/login", "params": ["u", "p"], "status": 200},
            {"method": "GET", "path_template": "/login", "params": ["p", "u"], "status": 200},
            {"method": "GET", "path_template": "/only", "params": ["a"], "status": 200},
            {"method": "POST", "path_template": "/only", "params": ["a"], "status": 405},
            {"method": "GET", "path_template": "/noparams", "params": [], "status": 200},
            {"method": "POST", "path_template": "/noparams", "params": [], "status": 200}]
    assert o.method_accepts(reqs) == [{"path_template": "/login", "params": ["p", "u"], "methods": ["GET", "POST"]}]


def test_class_hit_and_tested_once():
    assert o.class_hit({"cwe": "89", "url": "/a", "param": "q"}, lambda c: {"89": "sqli"}.get(c)) == {"class": "sqli", "url": "/a", "param": "q"}
    assert o.class_hit({"cwe": "1", "url": "/a"}, lambda c: None) is None and o.class_hit({}, lambda c: "x") is None
    cells = [{"vuln_class": "sqli", "status": "tested_clean"}, {"vuln_class": "xss_reflected", "status": "open"},
             {"vuln_class": "ssti", "status": "open"}]
    assert o.class_tested_once(cells) == {"closed": ["sqli"], "open": ["ssti", "xss_reflected"]}
    assert o.class_tested_once([{"vuln_class": "sqli", "status": "open"}]) is None
    assert o.class_tested_once([{"vuln_class": "sqli", "status": "tested_clean"}]) is None


def test_auth_scheme():
    assert o.auth_scheme(["JSESSIONID"]) == ["cookie"]
    assert o.auth_scheme(["JSESSIONID"], token_jars=1) == ["cookie", "bearer", "mixed"]
    assert o.auth_scheme([], header_names=["X-Api-Key"]) == ["api_key"]
    assert o.auth_scheme(["theme"]) == [] and o.auth_scheme([], 0, ["Server"]) == []


def test_source_artifacts():
    assert o.source_artifacts("<!-- TODO remove admin backdoor -->") == {"comments"}
    assert o.source_artifacts("<!--[if IE]> x <![endif]-->") == set()
    assert o.source_artifacts(hidden_fields=["role"]) == {"hidden_fields"}
    assert o.source_artifacts(hidden_fields=["csrf_token"]) == set()
    assert o.source_artifacts('<script>var appConfig = {"apiKey": "k"}</script>') >= {"inline_config"}
    assert o.source_artifacts("//# sourceMappingURL=app.js.map") == {"source_map"}
    assert o.source_artifacts("localStorage.setItem('jwt', x)") == {"storage_keys"}
    assert o.source_artifacts("<html><p>plain</p></html>") == set()


def test_sessions_crawl_transport():
    assert o.sessions_seen(["a", "b"]) == "two_or_more" and o.sessions_seen(["a"]) is None and o.sessions_seen([]) is None
    assert o.crawl_done(5, 0) is True and o.crawl_done(5, 2) is False and o.crawl_done(0, 0) is False
    assert o.transport("https://x.example/a", []) == "https://x.example:443"
    assert o.transport("https://x.example/b", ["https://x.example:443"]) is None
    assert o.transport("http://x.example:8080/", []) == "http://x.example:8080" and o.transport("ftp://x/", []) is None


@pytest.mark.parametrize("name,value,role", [
    ("fromAccount", "1", "id"), ("toAccount", "2", "id"), ("transferAmount", "5", "amount"),
    ("user[id]", "5", "id"), ("returnUrl", "x", "url"), ("order-id", "7", "id"), ("thing", "42", "id"),
])
def test_param_role_reads_camel_case_and_bracket_names(name, value, role):
    assert o.param_role(name, value) == role


@pytest.mark.parametrize("name,value", [("limit", "10"), ("offset", "20"), ("pageSize", "50"), ("v", "3"),
                                        ("zoom", "7"), ("thing", "1234567890")])
def test_a_counter_or_a_long_number_is_not_an_id(name, value):
    assert o.param_role(name, value) is None


def test_channel_pair_matches_a_page_and_an_api_route_about_the_same_thing():
    pairs = o.channel_pair(["/bank/showAccount", "/api/account/{id}", "/bank/doTransfer", "/api/transfer",
                            "/admin/users", "/api/v1/users/{id}", "/about", "/api/x"])
    got = {(p["a"], p["b"]) for p in pairs}
    assert {("/bank/showAccount", "/api/account/{id}"), ("/bank/doTransfer", "/api/transfer"),
            ("/admin/users", "/api/v1/users/{id}")} <= got
    assert not any("/about" in pair or "/api/x" in pair for pair in got)                 # nothing to pair, or too short
    many = [f"/p{i}/report" for i in range(40)] + [f"/api/q{i}/report" for i in range(40)]
    assert 0 < len(o.channel_pair(many)) <= o.MAX_PAIRS
    assert o.channel_pair(["/bank/account", "/bank/accounts"]) == []                     # same channel: no pair


def test_body_format():
    assert o.body_format('{"a": 1}') == "json" and o.body_format("[1]", "application/json") == "json"
    assert o.body_format("<?xml version='1.0'?><a/>") == "xml" and o.body_format("<a>1</a>", "text/xml") == "xml"
    assert o.body_format("a=1&b=2") == "form" and o.body_format("x", "multipart/form-data; boundary=x") == "multipart"
    assert o.body_format("") is None and o.body_format(None) is None and o.body_format("just words here") is None
    assert o.body_format("{not json") is None and o.body_format("{not json", "application/json") == "json"
