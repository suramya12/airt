"""Pages that build themselves in script: routes in the fragment, routes a script declares, the fields an API call
carries, and which cookie values are worth withholding. No browser: the helpers are fed plain stand-ins."""
from types import SimpleNamespace

from airt import coverage, redact
from airt.browser import adapter


def test_a_fragment_is_a_page_only_when_it_is_a_route():
    assert coverage.hash_route("https://app.example.test/#/orders") == "#/orders"
    assert coverage.hash_route("https://app.example.test/shell#!/orders/open") == "#!/orders/open"
    assert coverage.hash_route("https://app.example.test/#/reset?code=abc123") == "#/reset"
    assert coverage.hash_route("https://app.example.test/help#top") == ""
    assert coverage.hash_route("https://app.example.test/help") == ""
    one = coverage.frontier_key("https://app.example.test/?b=2&a=1#/orders")
    assert one == coverage.normalize_url("https://app.example.test/?a=1&b=2") + "#/orders"
    assert coverage.frontier_key("https://app.example.test/help#top") == coverage.normalize_url(
        "https://app.example.test/help")


def script(text, length=None):
    return SimpleNamespace(headers={"content-length": str(len(text) if length is None else length)}, text=lambda: text)


def test_routes_a_script_declares_are_read_without_parameters_or_wildcards():
    text = ('const r=[{path:"home"},{path:\'/orders\'},{path:`score-board`},{path:"orders/:id"},{path:"**"},'
            '{path:""},{xpath:"no"},{path: "address/saved"},{path:"home"}]')
    assert adapter._script_routes(script(text)) == ["home", "orders", "score-board", "address/saved"]
    assert adapter._script_routes(script(text, adapter.MAX_SCRIPT_BYTES + 1)) == []

    def broken():
        raise OSError("gone")
    assert adapter._script_routes(SimpleNamespace(headers={}, text=broken)) == []


def call(body, ctype):
    return SimpleNamespace(post_data=body, headers={"content-type": ctype})


def test_an_api_call_gives_field_names_and_no_values():
    fields = adapter._body_fields(call('{"email": "someone@example.test", "qty": 2}', "application/json; charset=utf-8"))
    assert fields == [{"name": "email", "location": "json"}, {"name": "qty", "location": "json"}]
    assert adapter._body_fields(call("user=a&note=", "application/x-www-form-urlencoded")) == [
        {"name": "user", "location": "body"}, {"name": "note", "location": "body"}]
    assert adapter._body_fields(call("[1, 2]", "application/json")) == []
    assert adapter._body_fields(call("{not json", "application/json")) == []
    assert adapter._body_fields(call("plain", "text/plain")) == []
    assert adapter._body_fields(call(None, "application/json")) == []


def test_a_short_cookie_value_is_not_cut_out_of_the_output(monkeypatch):
    monkeypatch.setattr(redact, "_secrets", set())
    adapter.parse_set_cookie("language=en; Path=/")
    adapter.parse_set_cookie("banner=dismiss")
    adapter.parse_set_cookie("session=q7Hk2mZp90Lw; Path=/; HttpOnly")
    assert redact.scrub("/two-factor-authentication and dismiss") == "/two-factor-authentication and dismiss"
    assert "q7Hk2mZp90Lw" not in redact.scrub("Cookie: session=q7Hk2mZp90Lw")


def test_a_page_airt_did_not_open_has_no_owner():
    assert adapter.owner(SimpleNamespace()) is None and adapter.owner(object()) is None
