"""Built-in review clients use a fake provider and a memory keychain. No paid requests."""
import json
import os
import sys
import threading
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airt import bridge, cli, evidence, ops, providers, redact, review_chat, ui
from airt.common import OpError, load_config
from airt.providers import anthropic
from airt.providers.client import Provider
from airt.store import Store
from .conftest import KIT, start_args


class MemoryKeychain:
    def __init__(self):
        self.items = {}

    def set_password(self, service, user, key):
        self.items[service, user] = key

    def get_password(self, service, user):
        return self.items.get((service, user))

    def delete_password(self, service, user):
        del self.items[service, user]


@pytest.fixture
def local(tmp_path, monkeypatch):
    keychain = MemoryKeychain()
    monkeypatch.setattr(providers, "_backend", lambda: keychain)
    monkeypatch.setattr(ui, "_backend", lambda: keychain)
    monkeypatch.setenv("AIRT_KIT_ROOT", str(tmp_path))
    monkeypatch.setenv("AIRT_DATA_ROOT", str(tmp_path / "data"))
    for p in providers.PRESETS.values():
        if p.get("env"):
            monkeypatch.delenv(p["env"], raising=False)
    redact.clear()
    yield tmp_path, keychain
    redact.clear()


@contextmanager
def running(server):
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


class FakeHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_call(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.calls.append((self.path, self.headers, json.loads(body) if body else None))
        if not self.server.script:
            self.send_error(418)
            return
        status, data = self.server.script.pop(0)
        self.send_response(status)
        if status == 302:
            self.send_header("Location", data)
        stream = isinstance(data, list)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.end_headers()
        if stream:
            for chunk in data:
                self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
            self.wfile.write(b"data: [DONE]\n\n")
        else:
            self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = handle_call


@pytest.fixture
def fake(local, monkeypatch):
    with running(ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)) as server:
        server.script, server.calls = [], []
        url = f"http://127.0.0.1:{server.server_port}/v1"
        monkeypatch.setitem(providers.PRESETS["openrouter"], "base_url", url)
        yield server


def reply(text="", calls=(), tokens=7, cost=.002):
    message = {"role": "assistant", "content": text, "tool_calls": [
        {"id": "c" + str(i), "type": "function", "function": {"name": name, "arguments": args}}
        for i, (name, args) in enumerate(calls)]}
    return {"choices": [{"message": message, "finish_reason": "tool_calls" if calls else "stop"}],
            "usage": {"total_tokens": tokens, "cost": cost}}


def test_launcher_remembers_installed_clients(local, monkeypatch, capsys):
    root, _ = local
    monkeypatch.setenv("PATH", str(root))
    for name in ("claude", "codex"):
        stub = root / (name + ".exe" if os.name == "nt" else name)
        stub.touch()
        stub.chmod(0o755)
    monkeypatch.setattr("builtins.input", lambda prompt: "2")
    assert cli.main([]) == 0
    first = capsys.readouterr().out
    assert "Claude Code (claude), Codex (codex)" in first and "not installed" not in first
    assert str(root) in first and first.rstrip().endswith("codex")
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("remembered choice prompted"))
    assert cli.main(["start"]) == 0
    assert load_config()["launcher"] == {"default": "2"} and "Found:" not in capsys.readouterr().out


def test_launcher_missing_and_builtin(local, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(local[0]))
    monkeypatch.setattr("builtins.input", lambda prompt: "1")
    assert cli.main(["start", "--menu"]) == 1
    out = capsys.readouterr().out
    assert "none found" in out and out.count("not installed") == 2 and out.rstrip().endswith("claude")
    monkeypatch.setattr(ui, "serve", lambda: 7)
    assert cli.main(["start", "--builtin"]) == 7 and cli.main(["ui"]) == 7
    assert load_config()["launcher"]["default"] == "3"


def test_model_list_and_headers(fake, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "secret-header-fixture")
    fake.script.extend([(200, {}), (200, {"data": [
        {"id": "a", "supported_parameters": ["tools"], "context_length": 8192,
         "pricing": {"prompt": "0.000002", "completion": "0"}},
        {"id": "b"}, {"id": "c", "supported_parameters": ["temperature"]}]})])
    assert Provider({"provider": "openrouter"}).models(True) == [
        {"id": "a", "context": 8192, "prompt": 2, "completion": 0}]
    assert [c[0] for c in fake.calls] == ["/v1/key", "/v1/models"]
    headers = fake.calls[-1][1]
    assert headers["HTTP-Referer"] and headers["X-Title"] == "AIRT"
    assert headers["Authorization"] == "Bearer secret-header-fixture"


def test_tool_roundtrip_retry_and_scrubbed_storage(fake, local, monkeypatch):
    key = "test-only-provider-secret"
    providers.save_settings("openrouter", "", "demo", key)
    providers.update_section("chat", {"toolset": "full"})      # parity with MCP needs every op; auto sends a phase subset
    monkeypatch.setenv("AIRT_KIT_ROOT", str(KIT))
    assert "sanitized" in ops.call("read_skill", {"name": "airt-review-evidence"})["text"]
    monkeypatch.setenv("AIRT_KIT_ROOT", str(local[0]))
    monkeypatch.setattr(review_chat.review_skills, "read", lambda name: "Evidence review guidance")
    fake.script.extend([(429, {}), (200, reply(calls=[("read_skill", '{"name":"airt-review-evidence"}'),
        ("status", "{"), ("authorize_active", "{}")])), (200, reply(key))])
    chat_id = review_chat.new_chat()
    events = []
    review_chat.send(chat_id, "Review " + key, events.append, streaming=False)
    tools = [e for e in events if e["type"] == "tool"]
    assert tools[0]["result"]["text"] == "Evidence review guidance"
    assert [t["result"]["code"] for t in tools[1:]] == ["bad_arguments", "not_model_callable"]
    names = {t["function"]["name"] for t in fake.calls[0][2]["tools"]}
    assert names == set(ops.model_callable_ops())          # parity with the MCP/stdio clients
    assert not names & {n for n, o in ops.OPS.items() if o.human_only}
    history = fake.calls[-1][2]["messages"]
    assert [m["tool_call_id"] for m in history if m["role"] == "tool"] == ["c0", "c1", "c2"]
    assert key not in json.dumps(events) and events[-1]["text"] == redact.REDACTED
    assert all(key.encode() not in p.read_bytes() for p in local[0].rglob("*") if p.is_file())


def test_keyring_fallback_and_custom_origin(local, monkeypatch):
    root, _ = local
    providers.save_settings("other", "https://one.example/v1", "m", "custom-secret")
    assert providers.api_key(load_config()["chat"]) == "custom-secret"
    assert not providers.api_key(providers.settings("other", "https://two.example/v1"))
    providers.save_settings("other", "https://two.example/v1", "m")
    assert not providers.api_key(load_config()["chat"])
    monkeypatch.setattr(providers, "_backend", lambda: None)
    monkeypatch.setenv("GROQ_API_KEY", "env-only-secret")
    with pytest.raises(OpError, match="GROQ_API_KEY"):
        providers.save_settings("groq", "", "new", "typed-secret")
    result = providers.save_settings("groq", "", "new")
    assert result["key_source"] == "GROQ_API_KEY"
    assert providers.api_key(result["chat"]) == "env-only-secret" and redact.contains("env-only-secret")
    assert "secret" not in (root / "config.yaml").read_text()
    for base in ["http://external.example/v1", "https://key@host/v1", "https://host/v1?key=x"]:
        with pytest.raises(OpError):
            providers.settings("other", base)
    with pytest.raises(OpError):
        providers.settings("groq", "https://different.example")


def test_redirect_never_receives_credentials(fake):
    fake.script.append((302, "/leaked"))
    with pytest.raises(OpError, match="HTTP 302"):
        Provider({"provider": "openrouter"}, "fixture-key").models()
    assert [c[0] for c in fake.calls] == ["/v1/models"]


def test_skill_scope_and_traversal(monkeypatch):
    monkeypatch.setenv("AIRT_KIT_ROOT", str(KIT))
    assert "read_skill" in {s["name"] for s in bridge.tool_specs()}
    assert ops.call("read_skill", {"name": "airt-review-evidence"})["text"].startswith("---")
    assert "airt-review-evidence:" in review_chat.review_skills.catalog()
    assert "airt-toolbelt:" in review_chat.review_skills.catalog()   # all kit skills, not only review
    assert ops.call("read_skill", {"name": "airt-playbooks"})["text"].startswith("---")
    for name in ("../AGENTS.md", "C:/windows", "../../skills/airt-report", "airt-../x", "airt-nonexistent"):
        with pytest.raises(OpError, match="Unknown skill|unavailable"):
            ops.call("read_skill", {"name": name})


@pytest.mark.parametrize("setting,limit", [("max_usd", .002), ("max_tokens_per_session", 7)])
def test_session_limit_survives_resume(fake, setting, limit):
    providers.save_settings("openrouter", "", "m", "fixture-guard-key")
    providers.update_section("chat", {setting: limit})
    fake.script.append((200, reply(calls=[("read_skill", "{}")])))
    chat_id = review_chat.new_chat()
    events = []
    review_chat.send(chat_id, "review", events.append, False)
    review_chat.send(chat_id, "continue", events.append, False)
    assert len(fake.calls) == 1 and "session limit" in events[-1]["text"]
    assert review_chat.list_chats()[0]["id"] == chat_id


def test_stream_and_split_secret(fake):
    providers.save_settings("openrouter", "", "m", "split-secret")
    stream = [{"choices": [{"delta": {"content": part}, "finish_reason": stop}]}
              for part, stop in [("Hello split-", None), ("secret!", "stop")]]
    fake.script.append((200, stream + [{"choices": [], "usage": {"total_tokens": 11}}]))
    events = []
    chat_id = review_chat.new_chat()
    review_chat.send(chat_id, "hello", events.append)
    assert "".join(e["text"] for e in events if e["type"] == "delta") == "Hello [REDACTED]!"
    assert review_chat.transcript(chat_id)[-1]["usage"]["total_tokens"] == 11


def test_gate_continues_then_releases_and_run_bound(fake, workspace, local, monkeypatch):
    ws = workspace()
    run = ops.call("start_engagement", start_args(ws))["run_id"]
    monkeypatch.setenv("AIRT_KIT_ROOT", str(local[0]))
    providers.save_settings("openrouter", "", "m", "fixture-review-key")
    decisions = iter([{"block": True, "reason": "Coverage incomplete: 4 cells open.", "max_auto_continue": 1,
                       "run_id": run}] * 3)
    monkeypatch.setattr("airt.chat.gate", lambda: next(decisions))
    fake.script.extend([(200, reply("Done?")), (200, reply("Still done.")), (200, reply("unused"))])
    events = []
    review_chat.send(review_chat.new_chat(run), "test it", events.append, False)
    gates = [e["text"] for e in events if e["type"] == "system"]
    assert gates[0].startswith("Coverage gate: Coverage incomplete") and "auto-continue limit" in gates[-1]
    assert len(fake.calls) == 2                      # one continue, then the cap released the turn
    assert fake.calls[-1][2]["messages"][-1]["content"].startswith("Coverage incomplete")
    assert not review_chat.review_op(run, "get_row", {"row": "1"})[0]  # unknown row
    ok, refused = review_chat.review_op(run, "zap_active_scan", {})   # active op without the run popup
    assert not ok and refused["code"] == "active_not_authorized"
    with pytest.raises(OpError, match="Select the run"):
        review_chat.review_op(run, "status", {"run_id": "RUN-another"})


def http(server, path, body=None, headers=None, auth=True):
    conn = HTTPConnection(server.host, timeout=5)
    hdr = {"Authorization": "Bearer " + server.token} if auth else {}
    data = None
    if body is not None:
        hdr["Content-Type"] = "application/json"
        data = json.dumps(body)
    with closing(conn):
        conn.request("POST" if data else "GET", path, data, {**hdr, **(headers or {})})
        response = conn.getresponse()
        return response.status, response.read()


def test_ui_auth_routes_and_save(local):
    root, keychain = local
    with running(ui.LocalServer()) as server:
        assert http(server, "/", auth=False)[0] == 401
        for p in ("/app", "/state", "/sessions/arbitrary"):
            assert http(server, p, auth=False)[0] == 401
        assert http(server, "/state", headers={"Host": "evil.example"})[0] == 403
        assert http(server, "/state", headers={"Origin": "null"})[0] == 403
        assert http(server, "/state", headers={"Origin": "https://elsewhere.example"})[0] == 403
        assert http(server, "/state", headers={"Authorization": "wrong"})[0] == 401
        assert http(server, "/state", headers={"Origin": "http://" + server.host})[0] == 200
        key = "wizard-only-key"
        code, output = http(server, "/settings", {"provider": "openai", "model": "my-model", "key": key})
        assert code == 200 and key.encode() not in output and keychain.items["airt", "openai"] == key
        assert load_config()["chat"] == providers.settings("openai", model="my-model")
        chat_id = json.loads(http(server, "/sessions", {})[1])["id"]
        for name in [n for n, op in ops.OPS.items() if op.human_only] + ["run_shell"]:
            assert http(server, "/" + name, {})[0] == 404
            assert http(server, "/panel", {"id": chat_id, "action": name})[0] in {400, 404}
            if ops.OPS[name].human_only:
                with pytest.raises(OpError):
                    review_chat.review_op("", name, {})
        assert http(server, "/remove-key", {"provider": "openai"})[0] == 200
        assert not keychain.items
        assert all(key.encode() not in p.read_bytes() for p in root.rglob("*") if p.is_file())


def test_ui_evidence_ownership_and_type(workspace):
    ws = workspace()
    one = ops.call("start_engagement", start_args(ws))["run_id"]
    two = ops.call("start_engagement", start_args(ws))["run_id"]
    data = b"\x89PNG\r\n\x1a\nfixture"
    with closing(Store(ws.data)) as store:
        def image(run, content, kind):
            e = evidence.store_image(ws.data, content, kind, kind=kind, adapter="fixture", run_id=run, row_id="")
            with store.conn:
                store.insert("evidence", e)
            return e["id"]
        own = image(one, data, "png")
        foreign = image(two, data + b"2", "png")
        other = image(one, b"jpeg", "jpeg")
        invalid = image(one, b"not an image", "png")
    with running(ui.LocalServer()) as server:
        chat_id = json.loads(http(server, "/sessions", {"run_id": one})[1])["id"]
        url = "/evidence/" + chat_id + "/"
        assert http(server, url + own) == (200, data)
        for denied in (foreign, other, invalid, "../config.yaml"):
            assert http(server, url + denied)[0] == 404
        with pytest.raises(OpError, match="unavailable"):
            review_chat.review_op(one, "get_evidence", {"evidence_id": foreign})
        assert http(server, "/panel", {"id": chat_id, "action": "authorize_active"})[0] == 404
        assert json.loads(http(server, "/panel", {"id": chat_id, "action": "status"})[1])["run_id"] == one


def test_anthropic_wire_roundtrip():
    msg, usage = anthropic.decode([{"type": "message", "content": [
        {"type": "text", "text": "Review"}, {"type": "tool_use", "id": "t", "name": "status", "input": {}}],
        "usage": {"input_tokens": 5, "output_tokens": 2}}], False, lambda text: None)
    history = [{"role": "user", "content": "Review"}, msg,
               {"role": "tool", "id": "t", "content": "{}", "error": False}]
    body = anthropic.payload("m", "system", history, [], False)
    assert usage["total_tokens"] == 7
    assert body["messages"][1]["content"][1]["input"] == {}
    assert body["messages"][2]["content"][0]["tool_use_id"] == "t"


@pytest.mark.parametrize("use_sdk", [False, True])
def test_anthropic_transport(fake, monkeypatch, use_sdk):
    if use_sdk:
        pytest.importorskip("anthropic")
    else:
        monkeypatch.setitem(sys.modules, "anthropic", None)
    url = f"http://127.0.0.1:{fake.server_port}/v1"
    monkeypatch.setitem(providers.PRESETS["anthropic"], "base_url", url)
    fake.script.append((200, {"id": "message-test", "type": "message", "role": "assistant",
        "model": "test", "content": [{"type": "text", "text": "Done."}], "stop_reason": "end_turn",
        "stop_sequence": None, "usage": {"input_tokens": 9, "output_tokens": 3}}))
    client = Provider({"provider": "anthropic", "model": "test"}, "test-sdk-key")
    message, usage = client.reply("Review", [{"role": "user", "content": "Hello"}], [])
    assert fake.calls[0][0] == "/v1/messages"
    assert message["content"] == "Done." and usage["total_tokens"] == 12


def test_browser_wizard_stream_and_resume(fake):
    from playwright.sync_api import expect, sync_playwright

    fake.script.extend([(200, {}), (200, {"data": [{"id": "review-model", "supported_parameters": ["tools"]}]}),
                        (200, [{"choices": [{"delta": {"content": "Evidence reviewed."}, "finish_reason": "stop"}]},
                               {"choices": [], "usage": {"total_tokens": 19, "cost": .001}}])])
    with running(ui.LocalServer()) as server, sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1030, "height": 760})
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://{server.host}/#{server.token}")
            expect(page.locator("#wizard")).to_be_visible()
            page.locator("#key").fill("browser-test-secret")
            page.locator("#test").click()
            expect(page.locator("#models option")).to_have_count(1)
            page.locator("#model").fill("review-model")
            page.get_by_role("button", name="Save settings").click()
            expect(page.locator("#wizard")).to_be_hidden()
            page.locator("#question").fill("Review the evidence.")
            page.locator("#send").click()
            expect(page.locator("#budget")).to_contain_text("19 tokens")
            expect(page.locator("#thread")).to_contain_text("Evidence reviewed.")
            chat_id = page.locator("#historyList").input_value()
            assert len(chat_id) == 32
            page.set_viewport_size({"width": 375, "height": 760})
            assert page.locator("html").evaluate("(el) => el.scrollWidth <= innerWidth")
            page.reload()
            page.locator("#historyList").select_option(chat_id)
            expect(page.locator("#thread")).to_contain_text("Evidence reviewed.")
            assert not errors
        finally:
            browser.close()
